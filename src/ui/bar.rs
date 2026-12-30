//! Minimal Polybar / i3bar / i3blocks / i3status-rust widget for Dexcom G7 glucose readings.
//!
//! Reads the tail of `captures/glucose.jsonl` (falling back to `.1` during rollover) in ~1ms
//! and outputs the latest glucose value + trend arrow with range & staleness coloring.

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::process::{Command, Stdio};

use chrono::{DateTime, Utc};
use serde_json::{json, Value};

use crate::protocol::{
    is_expired_state, is_failed_state, is_stopped_state, is_temp_issue_state,
    is_terminal_sensor_state, is_warmup_state, parse_utc, warmup_remaining_seconds,
    G7GlucoseReading,
};
use crate::storage::{rotated_log_path, G7State, PumpState};
use crate::store::load_bar_state;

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

fn read_tail_records(path: &Path, tail_lines: usize) -> Vec<G7GlucoseReading> {
    if !path.exists() {
        return Vec::new();
    }
    let Ok(meta) = fs::metadata(path) else {
        return Vec::new();
    };
    let Ok(mut file) = File::open(path) else {
        return Vec::new();
    };

    let size = meta.len();
    let mut buf = Vec::new();
    if size > 65_536 {
        if file.seek(SeekFrom::Start(size - 65_536)).is_ok() {
            let mut reader = BufReader::new(file);
            let mut discard = String::new();
            let _ = reader.read_line(&mut discard);
            let _ = reader.read_to_end(&mut buf);
        }
    } else {
        let _ = file.read_to_end(&mut buf);
    }

    let text = String::from_utf8_lossy(&buf);
    let lines: Vec<&str> = text.lines().collect();
    let start = lines.len().saturating_sub(tail_lines);
    let mut records = Vec::new();
    for line in &lines[start..] {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(rec) = serde_json::from_str::<G7GlucoseReading>(trimmed) {
            let meaningful_state = is_warmup_state(rec.state_code)
                || is_terminal_sensor_state(rec.state_code)
                || is_temp_issue_state(rec.state_code);
            if rec.glucose_mgdl.is_some() || meaningful_state {
                records.push(rec);
            }
        }
    }
    records
}

/// Return the chronologically newest valid glucose record from the JSONL log (falls back to `.1` during rollover).
pub fn read_latest_reading(jsonl_path: &Path, tail_lines: usize) -> Option<G7GlucoseReading> {
    let mut records = read_tail_records(jsonl_path, tail_lines);
    if records.is_empty() {
        let prev = rotated_log_path(jsonl_path, 1);
        records = read_tail_records(&prev, tail_lines);
    }
    records.into_iter().max_by(|a, b| {
        a.effective_utc()
            .cmp(b.effective_utc())
            .then_with(|| a.effective_reading_ts().cmp(&b.effective_reading_ts()))
    })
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
    jsonl_path: &Path,
    state_path: &Path,
    show: ShowMode,
    i3status_config: Option<&str>,
    stale_minutes: f64,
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

    // Line 1: header {"version": 1}
    let mut header = String::new();
    if reader.read_line(&mut header)? == 0 {
        return Ok(child.wait()?.code().unwrap_or(0));
    }
    out.write_all(header.as_bytes())?;

    // Line 2: opening '['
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
            let rec = if show != ShowMode::Iob {
                read_latest_reading(jsonl_path, 128)
            } else {
                None
            };
            let st = if show != ShowMode::Cgm {
                Some(load_bar_state(state_path))
            } else {
                None
            };
            let stale_min = stale_minutes;
            let widget = format_widget_for_mode(
                rec.as_ref(),
                st.as_ref(),
                show,
                None,
                stale_min,
                iob_stale_minutes,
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
