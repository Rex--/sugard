//! Minimal Polybar / i3bar / i3blocks / i3status-rust widget for glucose & pump IOB.
//!
//! Reads the latest reading and pump telemetry directly from `sugar.db` in read-only WAL mode.

use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};

use chrono::{DateTime, Utc};
use serde_json::{json, Value};

use crate::protocol::{
    is_expired_state, is_failed_state, is_stopped_state, is_temp_issue_state,
    is_warmup_state, parse_utc, warmup_remaining_seconds, G7GlucoseReading,
};
use crate::storage::{G7State, PumpState};
use crate::store::SugarDb;

// Catppuccin-friendly high-contrast hex colors (re-exported from canonical domain definitions)
pub use crate::domain::glucose::{
    COLOR_HIGH, COLOR_INFO, COLOR_IOB, COLOR_LOW, COLOR_OK, COLOR_STALE, COLOR_VHIGH,
};

/// Default CGM staleness threshold for 5-minute sensors (Dexcom G6/G7, Libre 2): 5.5 minutes.
pub const DEFAULT_STALE_MINUTES: f64 = 5.5;
/// Default CGM staleness threshold for 1-minute sensors (FreeStyle Libre 3 / 3+): 1.5 minutes.
pub const DEFAULT_LIBRE3_STALE_MINUTES: f64 = 1.5;
/// Default IOB staleness threshold: 2.5 minutes (two missed 60s pump polls + 30s grace).
pub const DEFAULT_IOB_STALE_MINUTES: f64 = 2.5;

/// Default CGM staleness threshold (minutes) for a sensor type (1.5m for Libre 3+, 5.5m otherwise).
pub fn default_stale_minutes_for_sensor(sensor_type: Option<&str>) -> f64 {
    if crate::domain::glucose::cgm_interval_seconds(sensor_type) <= 60 {
        DEFAULT_LIBRE3_STALE_MINUTES
    } else {
        DEFAULT_STALE_MINUTES
    }
}

/// Which telemetry fields `sugarbar` should render.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShowMode {
    /// Both CGM glucose/trend and pump IOB when available (default).
    All,
    /// CGM glucose + trend arrow only.
    Cgm,
    /// Pump Insulin On Board (IOB) only.
    Iob,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WidgetData {
    pub text: String,
    pub color: &'static str,
    pub urgent: bool,
    pub i3rs_state: &'static str,
    pub stale: bool,
    pub age_s: Option<i64>,
    /// Optional per-segment `(text, hex_color, urgent)` list for multi-color formats like Polybar.
    pub segments: Vec<(String, &'static str, bool)>,
}

/// Read `(latest_reading, optional_bar_state)` from `sugar.db` strictly read-only.
pub fn read_bar_snapshot(
    db_path: &Path,
    need_reading: bool,
    need_state: bool,
) -> (Option<G7GlucoseReading>, Option<G7State>) {
    let Ok(db) = SugarDb::open_readonly(db_path) else {
        return (None, None);
    };
    let reading = if need_reading {
        db.latest_reading().ok().flatten()
    } else {
        None
    };
    let state = if need_state {
        let pump = db.latest_pump_state(None).ok().flatten();
        let srcs = db.active_sources().unwrap_or_default();
        let active_source = if srcs.contains(&crate::domain::source::SourceKind::Tandem)
            && pump.is_some()
        {
            Some("tandem".to_string())
        } else if srcs.contains(&crate::domain::source::SourceKind::G7) {
            Some("g7".to_string())
        } else {
            srcs.iter().next().map(|s| s.to_string())
        };
        Some(G7State {
            active_source,
            pump,
            ..Default::default()
        })
    } else {
        None
    };
    (reading, state)
}

/// Compute text, color, urgency, and state for the latest glucose reading.
pub fn format_widget(
    record: Option<&G7GlucoseReading>,
    now: Option<DateTime<Utc>>,
    stale_minutes: f64,
    use_mmol: bool,
) -> WidgetData {
    let now_dt = now.unwrap_or_else(Utc::now);
    let Some(rec) = record else {
        return WidgetData {
            text: "--- ?".into(),
            color: COLOR_STALE,
            urgent: false,
            i3rs_state: "Idle",
            stale: true,
            age_s: None,
            segments: vec![("--- ?".into(), COLOR_STALE, false)],
        };
    };
    let sample_dt = parse_utc(rec.effective_utc());
    let age_s = sample_dt.map(|dt| (now_dt - dt).num_seconds().max(0));
    let is_stale = match age_s {
        None => true,
        Some(a) => stale_minutes > 0.0 && (a as f64) > stale_minutes * 60.0,
    };

    let Some(mgdl) = rec.glucose_mgdl else {
        if is_warmup_state(rec.state_code) {
            let rem_s = warmup_remaining_seconds(rec, now_dt, None).unwrap_or(0);
            let rem_min = (rem_s + 59) / 60;
            let text = if !is_stale && rem_min > 0 {
                format!("WARMUP {rem_min}m")
            } else {
                "WARMUP".into()
            };
            let (color, i3rs_state) = if is_stale {
                (COLOR_STALE, "Idle")
            } else {
                (COLOR_INFO, "Info")
            };
            return WidgetData {
                segments: vec![(text.clone(), color, false)],
                text,
                color,
                urgent: false,
                i3rs_state,
                stale: is_stale,
                age_s,
            };
        }
        if is_expired_state(rec.state_code) {
            return WidgetData {
                text: "EXPIRED".into(),
                color: COLOR_HIGH,
                urgent: false,
                i3rs_state: "Warning",
                stale: is_stale,
                age_s,
                segments: vec![("EXPIRED".into(), COLOR_HIGH, false)],
            };
        }
        if is_stopped_state(rec.state_code) {
            return WidgetData {
                text: "STOPPED".into(),
                color: COLOR_HIGH,
                urgent: false,
                i3rs_state: "Warning",
                stale: is_stale,
                age_s,
                segments: vec![("STOPPED".into(), COLOR_HIGH, false)],
            };
        }
        if is_failed_state(rec.state_code) {
            return WidgetData {
                text: "FAILED".into(),
                color: COLOR_LOW,
                urgent: false,
                i3rs_state: "Critical",
                stale: is_stale,
                age_s,
                segments: vec![("FAILED".into(), COLOR_LOW, false)],
            };
        }
        if is_temp_issue_state(rec.state_code) {
            let color = if is_stale { COLOR_STALE } else { COLOR_HIGH };
            return WidgetData {
                text: "WAIT".into(),
                color,
                urgent: false,
                i3rs_state: if is_stale { "Idle" } else { "Warning" },
                stale: is_stale,
                age_s,
                segments: vec![("WAIT".into(), color, false)],
            };
        }
        return WidgetData {
            text: "--- ?".into(),
            color: COLOR_STALE,
            urgent: false,
            i3rs_state: "Idle",
            stale: true,
            age_s,
            segments: vec![("--- ?".into(), COLOR_STALE, false)],
        };
    };

    let mmol = rec
        .glucose_mmol
        .unwrap_or_else(|| (mgdl as f64 / 18.0182 * 10.0).round() / 10.0);
    let arrow = if rec.trend_arrow.is_empty() {
        "?"
    } else {
        rec.trend_arrow.as_str()
    };

    let val_str = if use_mmol {
        format!("{mmol:.1}")
    } else {
        mgdl.to_string()
    };
    let text = format!("{val_str} {arrow}");

    let mut urgent = false;
    let (color, i3rs_state) = if is_stale {
        (COLOR_STALE, "Idle")
    } else if mgdl < 70 {
        urgent = true;
        (COLOR_LOW, "Critical")
    } else if mgdl <= 180 {
        (COLOR_OK, "Good")
    } else if mgdl <= 250 {
        (COLOR_HIGH, "Warning")
    } else {
        (COLOR_VHIGH, "Critical")
    };

    WidgetData {
        segments: vec![(text.clone(), color, urgent)],
        text,
        color,
        urgent,
        i3rs_state,
        stale: is_stale,
        age_s,
    }
}

/// Format Insulin On Board (IOB) telemetry from cached Tandem `PumpState`.
pub fn format_iob_widget(
    pump: Option<&PumpState>,
    now: Option<DateTime<Utc>>,
    stale_minutes: f64,
) -> WidgetData {
    let now_dt = now.unwrap_or_else(Utc::now);
    let Some(p) = pump else {
        return WidgetData {
            text: "---u".into(),
            color: COLOR_STALE,
            urgent: false,
            i3rs_state: "Idle",
            stale: true,
            age_s: None,
            segments: vec![("---u".into(), COLOR_STALE, false)],
        };
    };
    let Some(iob) = p.iob_units else {
        return WidgetData {
            text: "---u".into(),
            color: COLOR_STALE,
            urgent: false,
            i3rs_state: "Idle",
            stale: true,
            age_s: None,
            segments: vec![("---u".into(), COLOR_STALE, false)],
        };
    };
    let age_s = p
        .iob_updated_utc
        .as_deref()
        .or(p.updated_utc.as_deref())
        .and_then(parse_utc)
        .map(|dt| (now_dt - dt).num_seconds().max(0));
    let is_stale = match age_s {
        None => true,
        Some(a) => stale_minutes > 0.0 && (a as f64) > stale_minutes * 60.0,
    };
    let text = format!("{iob:.2}u");
    let (color, i3rs_state) = if is_stale {
        (COLOR_STALE, "Idle")
    } else {
        (COLOR_IOB, "Info")
    };
    WidgetData {
        segments: vec![(text.clone(), color, false)],
        text,
        color,
        urgent: false,
        i3rs_state,
        stale: is_stale,
        age_s,
    }
}

/// Build widget output for the requested [`ShowMode`] (`All`, `Cgm`, or `Iob`).
pub fn format_widget_for_mode(
    record: Option<&G7GlucoseReading>,
    state: Option<&G7State>,
    mode: ShowMode,
    now: Option<DateTime<Utc>>,
    stale_minutes: f64,
    iob_stale_minutes: f64,
    use_mmol: bool,
) -> WidgetData {
    match mode {
        ShowMode::Cgm => format_widget(record, now, stale_minutes, use_mmol),
        ShowMode::Iob => {
            format_iob_widget(state.and_then(|s| s.pump.as_ref()), now, iob_stale_minutes)
        }
        ShowMode::All => {
            let cgm = format_widget(record, now, stale_minutes, use_mmol);
            let show_pump_iob = state
                .map(|s| {
                    s.active_source.as_deref() != Some("g7")
                        && s.pump.as_ref().and_then(|p| p.iob_units).is_some()
                })
                .unwrap_or(false);
            if !show_pump_iob {
                return cgm;
            }
            let iob =
                format_iob_widget(state.and_then(|s| s.pump.as_ref()), now, iob_stale_minutes);
            let text = format!("{} {}", cgm.text, iob.text);
            let mut segments = cgm.segments;
            segments.extend(iob.segments);
            WidgetData {
                text,
                color: cgm.color,
                urgent: cgm.urgent,
                i3rs_state: cgm.i3rs_state,
                stale: cgm.stale && iob.stale,
                age_s: cgm.age_s,
                segments,
            }
        }
    }
}

pub fn make_i3bar_block(widget: &WidgetData) -> Value {
    let mut block = json!({
        "name": "sugarbar",
        "instance": "glucose",
        "full_text": widget.text,
        "short_text": widget.text,
        "color": widget.color,
    });
    if widget.urgent {
        block["urgent"] = Value::Bool(true);
    }
    block
}

/// Format reading with Polybar foreground color tags (and underline on urgent low).
/// Supports per-segment colors (e.g. glucose color + cyan IOB).
pub fn format_polybar(widget: &WidgetData) -> String {
    let fmt_seg = |t: &str, c: &str, urgent: bool| -> String {
        if urgent {
            format!("%{{F{c}}}%{{u{c}}}%{{+u}}{t}%{{-u}}%{{F-}}")
        } else {
            format!("%{{F{c}}}{t}%{{F-}}")
        }
    };
    if !widget.segments.is_empty() {
        widget
            .segments
            .iter()
            .map(|(t, c, u)| fmt_seg(t, c, *u))
            .collect::<Vec<_>>()
            .join(" ")
    } else {
        fmt_seg(&widget.text, widget.color, widget.urgent)
    }
}

/// Wrap an `i3status` JSON stream and prepend the glucose / IOB block to every update.
pub fn run_i3status_wrapper(
    db_path: &Path,
    show: ShowMode,
    i3status_config: Option<&str>,
    stale_minutes: Option<f64>,
    iob_stale_minutes: f64,
    use_mmol: bool,
) -> anyhow::Result<i32> {
    let mut cmd = Command::new("i3status");
    if let Some(cfg) = i3status_config {
        cmd.arg("-c").arg(cfg);
    }
    let mut child = cmd.stdout(Stdio::piped()).spawn()?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow::anyhow!("failed to capture i3status stdout"))?;

    let mut reader = BufReader::new(stdout);
    let mut out = std::io::stdout().lock();

    let mut header = String::new();
    if reader.read_line(&mut header)? == 0 {
        return Ok(child.wait()?.code().unwrap_or(0));
    }
    out.write_all(header.as_bytes())?;

    let mut opening = String::new();
    if reader.read_line(&mut opening)? == 0 {
        return Ok(child.wait()?.code().unwrap_or(0));
    }
    out.write_all(opening.as_bytes())?;
    out.flush()?;

    let mut line = String::new();
    while reader.read_line(&mut line)? > 0 {
        let trimmed = line.trim_start();
        let (prefix, body) = if let Some(rest) = trimmed.strip_prefix(',') {
            (",", rest)
        } else {
            ("", trimmed)
        };
        if let Ok(Value::Array(mut blocks)) = serde_json::from_str::<Value>(body) {
            let (rec, st) = read_bar_snapshot(
                db_path,
                show != ShowMode::Iob,
                show != ShowMode::Cgm || stale_minutes.is_none(),
            );
            let sensor_type = st
                .as_ref()
                .and_then(|s| s.pump.as_ref())
                .and_then(|p| p.cgm_sensor_type.as_deref());
            let stale_min =
                stale_minutes.unwrap_or_else(|| default_stale_minutes_for_sensor(sensor_type));
            let iob_stale = if stale_min == 0.0 {
                0.0
            } else {
                iob_stale_minutes
            };
            let widget = format_widget_for_mode(
                rec.as_ref(),
                st.as_ref(),
                show,
                None,
                stale_min,
                iob_stale,
                use_mmol,
            );
            blocks.insert(0, make_i3bar_block(&widget));
            writeln!(out, "{prefix}{}", serde_json::to_string(&blocks)?)?;
        } else {
            out.write_all(line.as_bytes())?;
        }
        out.flush()?;
        line.clear();
    }

    let _ = child.kill();
    let _ = child.wait();
    Ok(0)
}
