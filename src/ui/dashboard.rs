//! Zero-dependency live ANSI terminal dashboard for Dexcom G7 readings & health.

use std::collections::HashSet;

use chrono::{DateTime, Duration, Local, Utc};

use crate::protocol::{
    fmt_volts, is_expired_state, is_failed_state, is_stopped_state, is_temp_issue_state,
    is_warmup_state, local_tz_abbrev, parse_utc, warmup_remaining_seconds, G7GlucoseReading,
};
use crate::storage::{BolusEvent, PairRequest, PumpState, SensorState};

pub const RESET: &str = "\x1b[0m";
pub const BOLD: &str = "\x1b[1m";
pub const DIM: &str = "\x1b[2m";
pub const RED: &str = "\x1b[31m";
pub const GREEN: &str = "\x1b[32m";
pub const YELLOW: &str = "\x1b[33m";
pub const CYAN: &str = "\x1b[36m";
pub const MAGENTA: &str = "\x1b[35m";
pub const WHITE: &str = "\x1b[37m";

const RED_BOLD: &str = "\x1b[31m\x1b[1m";
const GREEN_BOLD: &str = "\x1b[32m\x1b[1m";
const YELLOW_BOLD: &str = "\x1b[33m\x1b[1m";
const CYAN_BOLD: &str = "\x1b[36m\x1b[1m";
const BLUE_BOLD: &str = "\x1b[94m\x1b[1m";
const MAGENTA_BOLD: &str = "\x1b[35m\x1b[1m";

pub const SYNC_START: &str = "\x1b[?2026h";
pub const SYNC_END: &str = "\x1b[?2026l";
pub const ENTER_ALT_SCREEN: &str = "\x1b[?1049h\x1b[?25l\x1b[H\x1b[2J";
pub const EXIT_ALT_SCREEN: &str = "\x1b[?25h\x1b[?1049l";

const SPARK_BLOCKS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
pub const CHART_MIN_LOW: i32 = 60;
pub const CHART_MIN_HIGH: i32 = 300;

pub fn is_stdout_tty() -> bool {
    unsafe { libc::isatty(libc::STDOUT_FILENO) != 0 }
}

pub fn terminal_size() -> (usize, usize) {
    unsafe {
        let mut ws: libc::winsize = std::mem::zeroed();
        if libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut ws) == 0
            && ws.ws_col > 0
            && ws.ws_row > 0
        {
            return (ws.ws_col as usize, ws.ws_row as usize);
        }
    }
    (96, 29)
}

fn big_digit_glyph(ch: char) -> (&'static str, &'static str, &'static str) {
    match ch {
        '0' => ("█▀█", "█ █", "█▄█"),
        '1' => ("▄█ ", " █ ", "▄█▄"),
        '2' => ("▀▀█", "▄▀▀", "█▄▄"),
        '3' => ("▀▀█", " ▀█", "▄▄█"),
        '4' => ("█ █", "▀▀█", "  █"),
        '5' => ("█▀▀", "▀▀█", "▄▄█"),
        '6' => ("█▀▀", "█▀█", "█▄█"),
        '7' => ("▀▀█", "  █", "  █"),
        '8' => ("█▀█", "█▀█", "█▄█"),
        '9' => ("█▀█", "▀▀█", "▄▄█"),
        '.' => (" ", " ", "▄"),
        '-' => ("   ", "▀▀▀", "   "),
        _ => ("   ", "   ", "   "),
    }
}

/// Render a short glucose string (e.g. `"107"`, `"5.9"`, `"---"`) as 3-row Unicode block art.
pub fn render_big_number(text: &str) -> [String; 3] {
    let glyphs: Vec<_> = text.chars().map(big_digit_glyph).collect();
    let r0 = glyphs.iter().map(|g| g.0).collect::<Vec<_>>().join(" ");
    let r1 = glyphs.iter().map(|g| g.1).collect::<Vec<_>>().join(" ");
    let r2 = glyphs.iter().map(|g| g.2).collect::<Vec<_>>().join(" ");
    [r0, r1, r2]
}

/// Render a Dexcom trend arrow as 3-row Unicode half-block art.
pub fn render_big_arrow(arrow: &str) -> [&'static str; 3] {
    match arrow {
        "→" => ["  ▀▄ ", "█████", "  ▄▀ "],
        "↗" => ["  ▀▀█", " ▄▀ █", "▀    "],
        "↘" => ["▄    ", " ▀▄ █", "  ▄▄█"],
        "↑" => [" ▄█▄ ", "▀ █ ▀", "  █  "],
        "↓" => ["  █  ", "▄ █ ▄", " ▀█▀ "],
        "↑↑" | "⇈" => ["▄█▄ ▄█▄", " █   █ ", " █   █ "],
        "↓↓" | "⇊" => [" █   █ ", " █   █ ", "▀█▀ ▀█▀"],
        _ => ["▀▀█", " ▄▀", " ▄ "],
    }
}

/// Wrap a rendered frame for flicker-free in-place terminal updates without xenl border erasure.
pub fn format_live_frame(frame: &str) -> String {
    format_live_frame_sized(frame, None)
}

/// Like [`format_live_frame`], omitting `clear_below` when the frame already fills `term_rows`
/// so VT100 cursor clamping never erases the bottom border on the last row.
pub fn format_live_frame_sized(frame: &str, term_rows: Option<usize>) -> String {
    let rows: Vec<&str> = frame.lines().collect();
    let mut out = String::with_capacity(frame.len() + rows.len() * 16 + 32);
    out.push_str(SYNC_START);
    for (idx, line) in rows.iter().enumerate() {
        out.push_str(&format!("\x1b[{};1H{}\x1b[K", idx + 1, line));
    }
    let should_clear_below = match term_rows {
        Some(h) => rows.len() < h,
        None => true,
    };
    if should_clear_below {
        out.push_str(&format!("\x1b[{};1H\x1b[J", rows.len() + 1));
    }
    out.push_str(SYNC_END);
    out
}

pub fn format_mmss(seconds: i64) -> String {
    let s = seconds.max(0);
    let mins = s / 60;
    let secs = s % 60;
    if mins >= 60 {
        let hrs = mins / 60;
        let rem_m = mins % 60;
        format!("{hrs}h {rem_m:02}m")
    } else {
        format!("{mins}m {secs:02}s")
    }
}

pub fn next_reading_countdown(
    sample_dt: Option<DateTime<Utc>>,
    now_dt: DateTime<Utc>,
    interval_s: i64,
) -> String {
    let Some(sdt) = sample_dt else {
        return "unknown".into();
    };
    let elapsed = (now_dt - sdt).num_seconds();
    if elapsed < 0 {
        return "due soon".into();
    }
    if elapsed < interval_s {
        return format_mmss(interval_s - elapsed);
    }
    if elapsed < interval_s + 30 {
        return "due now".into();
    }
    let rem = interval_s - (elapsed % interval_s);
    format!("~{}", format_mmss(rem))
}

fn bg_color(mgdl: Option<u16>) -> String {
    match mgdl {
        None => DIM.to_string(),
        Some(v) if v < 70 => format!("{RED}{BOLD}"),
        Some(v) if v <= 180 => format!("{GREEN}{BOLD}"),
        Some(v) if v <= 250 => format!("{YELLOW}{BOLD}"),
        Some(_) => format!("{MAGENTA}{BOLD}"),
    }
}

fn fmt_local_ts(ts: &str) -> String {
    if let Some(dt) = parse_utc(ts) {
        dt.with_timezone(&Local)
            .format("%Y-%m-%d %H:%M:%S")
            .to_string()
    } else {
        let clipped: String = ts.chars().take(19).collect();
        clipped.replace('T', " ")
    }
}

fn short_duration(seconds: i64) -> String {
    let s = seconds.max(0);
    let days = s / 86_400;
    let rem = s % 86_400;
    let hours = rem / 3_600;
    let mins = (rem % 3_600) / 60;
    if days > 0 {
        format!("{days}d {hours}h")
    } else if hours > 0 {
        format!("{hours}h {mins}m")
    } else {
        format!("{mins}m")
    }
}

fn char_len(s: &str) -> usize {
    s.chars().count()
}

fn clip_chars(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

fn box_plain_line(text: &str, inner_w: usize) -> String {
    let clipped = clip_chars(text, inner_w);
    let pad = inner_w.saturating_sub(char_len(&clipped));
    format!("│{clipped}{}│", " ".repeat(pad))
}

/// Render a sequence of optionally ANSI-colored text segments clipped cleanly to `inner_w` visible cells.
fn box_styled_line(segments: &[(Option<&str>, String)], inner_w: usize, use_color: bool) -> String {
    let mut out = String::with_capacity(inner_w + 32);
    out.push('│');
    let mut rem = inner_w;
    for (style, text) in segments {
        if rem == 0 {
            break;
        }
        let clipped = clip_chars(text, rem);
        let used = char_len(&clipped);
        if used == 0 {
            continue;
        }
        if use_color {
            if let Some(code) = style {
                out.push_str(code);
                out.push_str(&clipped);
                out.push_str(RESET);
            } else {
                out.push_str(&clipped);
            }
        } else {
            out.push_str(&clipped);
        }
        rem = rem.saturating_sub(used);
    }
    if rem > 0 {
        out.push_str(&" ".repeat(rem));
    }
    out.push('│');
    out
}

#[derive(Debug, Clone, PartialEq)]
pub struct GlucoseStats24h {
    pub count: usize,
    pub avg_mgdl: f64,
    pub median_mgdl: f64,
    pub min_mgdl: u16,
    pub max_mgdl: u16,
    pub std_dev_mgdl: f64,
    pub cv_pct: f64,
    pub pct_low: f64,      // < 70 mg/dL
    pub pct_in_range: f64, // 70 - 180 mg/dL
    pub pct_high: f64,     // 181 - 250 mg/dL
    pub pct_vhigh: f64,    // > 250 mg/dL
}

/// Compute 24-hour glucose summary statistics (avg, median, low, high, SD, CV%, and TIR buckets).
pub fn compute_24h_stats(
    readings: &[G7GlucoseReading],
    now: DateTime<Utc>,
) -> Option<GlucoseStats24h> {
    let cutoff = now - Duration::hours(24);
    let max_dt = now + Duration::minutes(5);
    let mut vals: Vec<u16> = readings
        .iter()
        .filter_map(|r| {
            let bg = r.glucose_mgdl?;
            let dt = parse_utc(r.effective_utc())?;
            if dt >= cutoff && dt <= max_dt {
                Some(bg)
            } else {
                None
            }
        })
        .collect();

    if vals.is_empty() {
        return None;
    }

    vals.sort_unstable();
    let n = vals.len();
    let nf = n as f64;
    let sum: f64 = vals.iter().map(|&v| v as f64).sum();
    let avg_mgdl = sum / nf;
    let median_mgdl = if n % 2 == 1 {
        vals[n / 2] as f64
    } else {
        (vals[n / 2 - 1] as f64 + vals[n / 2] as f64) / 2.0
    };
    let min_mgdl = vals[0];
    let max_mgdl = vals[n - 1];
    let variance: f64 = vals
        .iter()
        .map(|&v| {
            let diff = v as f64 - avg_mgdl;
            diff * diff
        })
        .sum::<f64>()
        / nf;
    let std_dev_mgdl = variance.sqrt();
    let cv_pct = if avg_mgdl > 0.0 {
        (std_dev_mgdl / avg_mgdl) * 100.0
    } else {
        0.0
    };

    let mut c_low = 0usize;
    let mut c_in = 0usize;
    let mut c_high = 0usize;
    let mut c_vhigh = 0usize;
    for &v in &vals {
        if v < 70 {
            c_low += 1;
        } else if v <= 180 {
            c_in += 1;
        } else if v <= 250 {
            c_high += 1;
        } else {
            c_vhigh += 1;
        }
    }

    Some(GlucoseStats24h {
        count: n,
        avg_mgdl,
        median_mgdl,
        min_mgdl,
        max_mgdl,
        std_dev_mgdl,
        cv_pct,
        pct_low: c_low as f64 * 100.0 / nf,
        pct_in_range: c_in as f64 * 100.0 / nf,
        pct_high: c_high as f64 * 100.0 / nf,
        pct_vhigh: c_vhigh as f64 * 100.0 / nf,
    })
}

fn build_tir_bar_segments(stats: &GlucoseStats24h, bar_w: usize) -> Vec<(Option<&'static str>, String)> {
    let pcts = [
        (RED_BOLD, stats.pct_low),
        (GREEN_BOLD, stats.pct_in_range),
        (YELLOW_BOLD, stats.pct_high),
        (MAGENTA_BOLD, stats.pct_vhigh),
    ];
    let mut counts = [0usize; 4];
    let mut fracs = [0.0f64; 4];
    let mut total = 0usize;
    for (i, &(_, p)) in pcts.iter().enumerate() {
        let exact = p * bar_w as f64 / 100.0;
        counts[i] = exact.floor() as usize;
        fracs[i] = exact - counts[i] as f64;
        total += counts[i];
    }
    // Distribute remaining cells to largest fractional remainders
    while total < bar_w {
        let mut best_i = 0;
        let mut best_f = -1.0;
        for (i, &frac) in fracs.iter().enumerate() {
            if frac > best_f {
                best_f = frac;
                best_i = i;
            }
        }
        counts[best_i] += 1;
        fracs[best_i] = -1.0;
        total += 1;
    }

    let mut segs: Vec<(Option<&'static str>, String)> = Vec::with_capacity(6);
    segs.push((None, "  [".to_string()));
    for (i, &(col, _)) in pcts.iter().enumerate() {
        if counts[i] > 0 {
            segs.push((Some(col), "█".repeat(counts[i])));
        }
    }
    segs.push((None, "]".to_string()));
    segs
}

/// Map chronologically ordered glucose records onto a uniform 5-minute grid (`None` = missed slot).
///
/// When `now` is provided and more than `step_s + grace_s` has elapsed since the latest reading,
/// trailing `None` slots are appended up to the current 5-minute cycle so missed readings show
/// immediately as blank gaps on the right edge of the chart.
pub fn build_time_grid(
    records: &[G7GlucoseReading],
    max_slots: usize,
    step_s: i64,
    now: Option<DateTime<Utc>>,
    grace_s: i64,
) -> (Vec<Option<i32>>, Option<DateTime<Utc>>) {
    let mut valid: Vec<(Option<DateTime<Utc>>, i32)> = Vec::new();
    for r in records {
        let Some(bg) = r.glucose_mgdl else {
            continue;
        };
        let dt = parse_utc(r.effective_utc());
        valid.push((dt, bg as i32));
    }
    if valid.is_empty() {
        return (Vec::new(), None);
    }

    let latest_dt = valid.last().unwrap().0;
    let Some(latest_dt) = latest_dt else {
        let start = valid.len().saturating_sub(max_slots);
        let sliced = valid[start..].iter().map(|(_, bg)| Some(*bg)).collect();
        return (sliced, None);
    };

    let dated: Vec<(DateTime<Utc>, i32)> = valid
        .into_iter()
        .filter_map(|(dt, bg)| dt.map(|d| (d, bg)))
        .collect();
    let oldest_dt = dated[0].0;
    let mut anchor_dt = latest_dt;
    if let Some(now_dt) = now {
        let elapsed_s = (now_dt - latest_dt).num_seconds() as f64;
        if elapsed_s >= (step_s + grace_s) as f64 {
            let missed_slots = ((elapsed_s - grace_s as f64) / step_s as f64).floor() as i64;
            anchor_dt = latest_dt + Duration::seconds(missed_slots * step_s);
        }
    }

    let span_slots = (((anchor_dt - oldest_dt).num_seconds() as f64 / step_s as f64).round()
        as i64
        + 1)
    .max(1) as usize;
    let slots = max_slots.min(span_slots);
    let mut grid: Vec<Option<i32>> = vec![None; slots];
    for (dt, bg) in dated {
        let steps_back = ((anchor_dt - dt).num_seconds() as f64 / step_s as f64).round() as i64;
        if steps_back >= 0 && (steps_back as usize) < slots {
            grid[(slots - 1) - steps_back as usize] = Some(bg);
        }
    }
    (grid, Some(anchor_dt))
}

/// Build a multi-row (`rows * 8` vertical levels) Unicode block chart.
///
/// Supports `None` entries for missed 5-minute readings (rendered as blank columns).
/// Uses a fixed `[min_low, min_high]` (`60–300 mg/dL`) Y-axis unless values fall outside that range.
pub fn sparkline_rows(
    values: &[Option<i32>],
    width: usize,
    rows: usize,
    use_color: bool,
    min_low: i32,
    min_high: i32,
) -> (Vec<String>, i32, i32, usize) {
    let start = values.len().saturating_sub(width);
    let sliced = &values[start..];
    let present_min = sliced.iter().flatten().copied().min();
    let present_max = sliced.iter().flatten().copied().max();
    let y_lo = present_min.map(|m| m.min(min_low)).unwrap_or(min_low);
    let y_hi = present_max.map(|m| m.max(min_high)).unwrap_or(min_high);
    let span = (y_hi - y_lo).max(20) as f64;
    let max_level = (rows * 8) as i32;

    let mut grid: Vec<String> = vec![String::new(); rows];
    for &opt_v in sliced {
        let Some(v) = opt_v else {
            for row in &mut grid {
                row.push(' ');
            }
            continue;
        };
        let level = (1 + (((v - y_lo) as f64 / span) * (max_level - 1) as f64).round() as i32)
            .clamp(1, max_level);
        let col = if use_color {
            bg_color(Some(v.max(0) as u16))
        } else {
            String::new()
        };
        for (row_idx, row) in grid.iter_mut().enumerate() {
            let band_bottom = ((rows - 1 - row_idx) * 8) as i32;
            let sub = level - band_bottom;
            let ch = if sub >= 8 {
                SPARK_BLOCKS[7]
            } else if sub >= 1 {
                SPARK_BLOCKS[(sub - 1) as usize]
            } else {
                ' '
            };
            if use_color && ch != ' ' {
                row.push_str(&col);
                row.push(ch);
                row.push_str(RESET);
            } else {
                row.push(ch);
            }
        }
    }
    (grid, y_lo, y_hi, sliced.len())
}

/// Map bolus events onto the 5-minute chart slot grid (`Some(false)` = manual `●`, `Some(true)` = auto `○`).
/// Manual boluses take precedence if both occur in the same 5-minute slot.
fn map_boluses_to_slots(
    boluses: &[BolusEvent],
    anchor_dt: Option<DateTime<Utc>>,
    slots: usize,
    step_s: i64,
) -> Vec<Option<bool>> {
    let mut out = vec![None; slots];
    let Some(anchor) = anchor_dt else {
        return out;
    };
    if slots == 0 {
        return out;
    }
    for b in boluses {
        if b.units <= 0.0 {
            continue;
        }
        let Some(dt) = parse_utc(&b.timestamp_utc) else {
            continue;
        };
        let steps_back = ((anchor - dt).num_seconds() as f64 / step_s as f64).round() as i64;
        if steps_back >= 0 && (steps_back as usize) < slots {
            let idx = (slots - 1) - steps_back as usize;
            if out[idx] != Some(false) {
                out[idx] = Some(b.is_auto_bolus);
            }
        }
    }
    out
}

fn build_x_axis(
    slots: usize,
    axis_prefix_len: usize,
    bolus_slots: &[Option<bool>],
    step_s: i64,
    use_color: bool,
) -> (String, String) {
    if slots == 0 {
        return (String::new(), String::new());
    }
    let mut rule = vec!['─'; slots];
    let mut labels = vec![' '; slots];

    let mut ticks: Vec<(usize, String)> = vec![(slots - 1, "now".to_string())];
    let slots_per_hour = (3600 / step_s.max(60)) as usize;
    let step_mins = (step_s.max(60) / 60) as usize;
    if slots > slots_per_hour {
        for h in 1..=((slots - 1) / slots_per_hour) {
            let idx = (slots - 1) - h * slots_per_hour;
            ticks.push((idx, format!("{h}h ago")));
        }
    } else if step_s <= 60 && slots >= 20 {
        let quarter = (slots - 1) / 15;
        for q in 1..=quarter {
            let idx = (slots - 1) - q * 15;
            ticks.push((idx, format!("{}m ago", q * 15)));
        }
    } else if slots >= 6 {
        ticks.push((0, format!("{}m ago", (slots - 1) * step_mins)));
    }

    let mut occupied: HashSet<usize> = HashSet::new();
    for (idx, txt) in ticks {
        let tlen = txt.len();
        if tlen > slots {
            continue;
        }
        let mut start = if idx == slots - 1 {
            slots.saturating_sub(tlen)
        } else {
            idx.saturating_sub(tlen / 2).min(slots - tlen)
        };
        if idx == slots - 1 {
            start = slots.saturating_sub(tlen);
        }
        let end = start + tlen;
        let check_start = start.saturating_sub(1);
        let check_end = (end + 1).min(slots);
        if (check_start..check_end).any(|p| occupied.contains(&p)) {
            continue;
        }
        rule[idx] = '┬';
        for (offset, ch) in txt.chars().enumerate() {
            labels[start + offset] = ch;
            occupied.insert(start + offset);
        }
    }

    let has_manual = bolus_slots.contains(&Some(false));
    let has_auto = bolus_slots.contains(&Some(true));
    let margin_w = axis_prefix_len.saturating_sub(1);

    let rule_prefix = if has_manual && has_auto && margin_w >= 16 {
        let trail = " ".repeat(margin_w - 16);
        if use_color {
            format!("  {CYAN_BOLD}●{RESET} Bolus {BLUE_BOLD}○{RESET} Auto{trail}└")
        } else {
            format!("  ● Bolus ○ Auto{trail}└")
        }
    } else if has_manual && margin_w >= 9 {
        let trail = " ".repeat(margin_w - 9);
        if use_color {
            format!("  {CYAN_BOLD}●{RESET} Bolus{trail}└")
        } else {
            format!("  ● Bolus{trail}└")
        }
    } else if has_auto && margin_w >= 14 {
        let trail = " ".repeat(margin_w - 14);
        if use_color {
            format!("  {BLUE_BOLD}○{RESET} Auto Bolus{trail}└")
        } else {
            format!("  ○ Auto Bolus{trail}└")
        }
    } else {
        format!("{}└", " ".repeat(margin_w))
    };

    let mut rule_str = String::with_capacity(slots * 4);
    for (idx, base_ch) in rule.into_iter().enumerate() {
        match bolus_slots.get(idx).copied().flatten() {
            Some(false) => {
                if use_color {
                    rule_str.push_str(CYAN_BOLD);
                    rule_str.push('●');
                    rule_str.push_str(RESET);
                } else {
                    rule_str.push('●');
                }
            }
            Some(true) => {
                if use_color {
                    rule_str.push_str(BLUE_BOLD);
                    rule_str.push('○');
                    rule_str.push_str(RESET);
                } else {
                    rule_str.push('○');
                }
            }
            None => rule_str.push(base_ch),
        }
    }

    let label_prefix = " ".repeat(axis_prefix_len);
    (
        format!("{rule_prefix}{rule_str}"),
        format!("{label_prefix}{}", labels.into_iter().collect::<String>()),
    )
}

fn format_tandem_cgm_line(p: &PumpState, now_dt: DateTime<Utc>) -> String {
    let sess = p.cgm_session_state.as_deref().unwrap_or("Unknown");
    let head = match p.cgm_sensor_type.as_deref() {
        Some(kind) => format!("{kind} ({sess})"),
        None => format!("Session: {sess}"),
    };

    let age_s = p
        .sensor_started_utc
        .as_deref()
        .and_then(parse_utc)
        .map(|dt| (now_dt - dt).num_seconds().max(0));

    if matches!(sess, "Stopped" | "Stopping") {
        return format!("  CGM:      {head}");
    }

    // Prefer exact session_time_remaining_s from CGMStatusC (adjusted for elapsed wall-clock time),
    // falling back to sensor_started_utc + session_duration_s (or known sensor type lifetime).
    let rem_s: Option<i64> = if let Some(pump_rem) = p.cgm_session_remaining_s {
        let elapsed = p
            .cgm_status_updated_utc
            .as_deref()
            .or(p.updated_utc.as_deref())
            .and_then(parse_utc)
            .map(|dt| (now_dt - dt).num_seconds().max(0))
            .unwrap_or(0);
        Some(pump_rem as i64 - elapsed)
    } else if let Some(a_s) = age_s {
        let total_s = p
            .cgm_session_duration_s
            .map(|d| d as i64)
            .or(match p.cgm_sensor_type.as_deref() {
                Some("Libre 3+") => Some(15 * 86_400),
                Some("Libre 2") => Some(14 * 86_400),
                Some("Dexcom G6") => Some(10 * 86_400),
                Some("Dexcom G7") => Some(10 * 86_400 + 12 * 3_600),
                _ => None,
            });
        total_s.map(|tot| tot - a_s)
    } else {
        None
    };

    let grace = p.cgm_grace_period == Some(true);
    let tail = match (rem_s, age_s) {
        (Some(r), Some(a)) if r > 0 => {
            if grace {
                format!("{} left (grace, age {})", short_duration(r), short_duration(a))
            } else {
                format!("{} left (age {})", short_duration(r), short_duration(a))
            }
        }
        (Some(r), None) if r > 0 => {
            if grace {
                format!("{} left (grace)", short_duration(r))
            } else {
                format!("{} left", short_duration(r))
            }
        }
        (Some(_), Some(a)) => format!("EXPIRED (age {})", short_duration(a)),
        (Some(_), None) => "EXPIRED".into(),
        (None, Some(a)) => format!("Sensor Age: {}", short_duration(a)),
        (None, None) => "Sensor Age: unknown".into(),
    };

    format!("  CGM:      {head}  |  {tail}")
}

#[derive(Debug, Clone, Default)]
pub struct DashboardMeta {
    pub name: Option<String>,
    pub address: Option<String>,
    pub code: Option<String>,
    pub sensor: SensorState,
    pub pair_request: Option<PairRequest>,
    pub pump: Option<PumpState>,
    pub active_source: Option<String>,
}

impl DashboardMeta {
    pub fn from_state(
        sensor: Option<SensorState>,
        name: Option<String>,
        address: Option<String>,
        code: Option<String>,
    ) -> Self {
        let s = sensor.unwrap_or_default();
        let resolved_name = s.name.clone().or(name);
        let resolved_code = code.or_else(|| s.code.clone());
        Self {
            name: resolved_name,
            address,
            code: resolved_code,
            sensor: s,
            pair_request: None,
            pump: None,
            active_source: None,
        }
    }

    pub fn with_pair_request(mut self, pair_request: Option<PairRequest>) -> Self {
        self.pair_request = pair_request;
        self
    }

    pub fn with_pump(mut self, pump: Option<PumpState>) -> Self {
        self.pump = pump;
        self
    }

    pub fn with_active_source(mut self, active_source: Option<String>) -> Self {
        self.active_source = active_source;
        self
    }
}

pub struct DashboardOptions<'a> {
    pub status_line: Option<&'a str>,
    pub now: Option<DateTime<Utc>>,
    pub use_color: bool,
    pub use_mmol: bool,
    pub cols: Option<usize>,
    pub rows: Option<usize>,
    pub boluses: &'a [BolusEvent],
}

pub fn render_dashboard(
    readings: &[G7GlucoseReading],
    meta: &DashboardMeta,
    opts: &DashboardOptions<'_>,
) -> String {
    let now_dt = opts.now.unwrap_or_else(Utc::now);
    let (term_c, term_r) = terminal_size();
    let avail_cols = opts.cols.unwrap_or_else(|| term_c.saturating_sub(1).max(48));
    let width = avail_cols.max(48);
    let inner_w = width - 2;
    let term_rows = opts.rows.unwrap_or_else(|| term_r.max(5)).max(5);
    let hr = "─".repeat(inner_w);

    let mut ordered = readings.to_vec();
    crate::storage::sort_readings(&mut ordered);
    let latest = ordered.last();
    let prev = if ordered.len() >= 2 {
        Some(&ordered[ordered.len() - 2])
    } else {
        None
    };

    let name = meta.name.as_deref().unwrap_or("Dexcom G7");
    let addr = meta.address.as_deref().unwrap_or("unpaired");
    let code = meta.code.as_deref().unwrap_or("----");
    let ver = meta.sensor.version.as_ref();
    let ext = meta.sensor.version_ext.as_ref();
    let bat = meta.sensor.battery.as_ref();
    let cal = meta.sensor.calibration.as_ref();

    let fw = ver.map(|v| v.firmware_version.as_str()).unwrap_or("unknown");
    let serial = ver.map(|v| v.serial_number.as_str()).unwrap_or("unknown");

    let latest_for_sensor = match meta.address.as_deref() {
        Some(active_addr) => ordered
            .iter()
            .rev()
            .find(|r| match r.sensor_address.as_deref() {
                Some(ra) => ra.eq_ignore_ascii_case(active_addr),
                None => true,
            }),
        None => latest,
    };

    let life_str = if let Some(l) = latest_for_sensor {
        let uptime_s = l.timestamp_s as i64;
        let session_len_s = ext.map(|e| e.session_length_s as i64);
        let total_s = session_len_s.unwrap_or(10 * 86_400 + 12 * 3_600);
        let rem_s = total_s - uptime_s;
        let grace_tag = if session_len_s.is_some() && rem_s > 0 && rem_s <= 12 * 3_600 {
            " (grace)"
        } else {
            ""
        };
        if is_expired_state(l.state_code) {
            format!("EXPIRED (age {})", short_duration(uptime_s))
        } else if is_stopped_state(l.state_code) {
            format!("STOPPED (age {})", short_duration(uptime_s))
        } else if is_failed_state(l.state_code) {
            format!("FAILED (age {})", short_duration(uptime_s))
        } else if rem_s > 0 {
            format!(
                "{} left{grace_tag} (age {})",
                short_duration(rem_s),
                short_duration(uptime_s)
            )
        } else {
            format!("EXPIRED ({} ago)", short_duration(-rem_s))
        }
    } else {
        "unknown".into()
    };

    let active_pair = meta
        .pair_request
        .as_ref()
        .filter(|pr| pr.is_active());

    let is_pump_mode = match meta.active_source.as_deref() {
        Some("tandem") => meta.pump.is_some(),
        Some("g7") => false,
        _ => {
            meta.pump.is_some()
                && (latest
                    .map(|l| l.source == "tandem" || l.source == "pump" || l.source == "pump_history")
                    .unwrap_or(false)
                    || meta.pump.as_ref().and_then(|p| p.updated_utc.as_deref())
                        > meta.sensor.updated_utc.as_deref())
        }
    };

    let sensor_type = is_pump_mode
        .then(|| meta.pump.as_ref().and_then(|p| p.cgm_sensor_type.as_deref()))
        .flatten();
    let recent_epochs: Vec<i64> = ordered
        .iter()
        .rev()
        .take(30)
        .filter_map(|r| parse_utc(r.effective_utc()).map(|dt| dt.timestamp()))
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    let step_s = crate::domain::glucose::infer_cgm_interval_seconds(sensor_type, &recent_epochs);

    // 1. Hero section
    let mut hero_lines: Vec<String> = Vec::new();
    if let Some(l) = latest {
        let bg = l.glucose_mgdl;
        let mmol = l.glucose_mmol;
        let trend = l.trend_mgdl_min;
        let arrow = if l.trend_arrow.is_empty() {
            "?"
        } else {
            l.trend_arrow.as_str()
        };
        let state_name = if l.state_name.is_empty() {
            "Unknown"
        } else {
            l.state_name.as_str()
        };
        let pred = l.predicted_mgdl;
        let seq_s = l
            .sequence
            .map(|s| s.to_string())
            .unwrap_or_else(|| "None".into());

        let delta_str = match (bg, prev.and_then(|p| p.glucose_mgdl)) {
            (Some(b), Some(pb)) => {
                let d = b as i32 - pb as i32;
                if opts.use_mmol {
                    format!("  ({:+.1} mmol/L)", d as f64 / 18.0182)
                } else {
                    format!("  ({d:+} mg/dL)")
                }
            }
            _ => String::new(),
        };

        let sample_dt = parse_utc(l.effective_utc());
        let age_s = sample_dt.map(|dt| (now_dt - dt).num_seconds().max(0));
        let age_str = age_s.map(format_mmss).unwrap_or_else(|| "unknown".into());
        let next_str = next_reading_countdown(sample_dt, now_dt, step_s);

        let (num_str, unit_txt, rate_txt, pred_text) = if opts.use_mmol {
            let mm_val = mmol.or_else(|| bg.map(|g| g as f64 / 18.0182));
            let n = mm_val
                .map(|m| format!("{m:.1}"))
                .unwrap_or_else(|| "---".into());
            let r = trend
                .map(|t| format!("{:+.2} mmol/L/min", t / 18.0182))
                .unwrap_or_else(|| "trend N/A".into());
            let p = pred
                .map(|v| format!("{:.1} mmol/L", v as f64 / 18.0182))
                .unwrap_or_else(|| "N/A".into());
            (n, "mmol/L", r, p)
        } else {
            let n = bg.map(|g| g.to_string()).unwrap_or_else(|| "---".into());
            let r = trend
                .map(|t| format!("{t:+.1} mg/dL/min"))
                .unwrap_or_else(|| "trend N/A".into());
            let p = pred
                .map(|v| format!("{v} mg/dL"))
                .unwrap_or_else(|| "N/A".into());
            (n, "mg/dL", r, p)
        };

        let big_num = render_big_number(&num_str);
        let big_arr = render_big_arrow(arrow);
        let bg_col = if !opts.use_color {
            String::new()
        } else if bg.is_some() {
            bg_color(bg)
        } else if is_warmup_state(l.state_code) {
            CYAN_BOLD.to_string()
        } else if is_expired_state(l.state_code)
            || is_stopped_state(l.state_code)
            || is_temp_issue_state(l.state_code)
        {
            YELLOW_BOLD.to_string()
        } else if is_failed_state(l.state_code) {
            RED_BOLD.to_string()
        } else {
            bg_color(None)
        };

        let row0 = if let Some(pr) = active_pair {
            format!("PAIRING code {}  |  {}", pr.code, pr.status)
        } else if bg.is_none() && is_warmup_state(l.state_code) {
            let rem_s = warmup_remaining_seconds(l, now_dt, ext.map(|e| e.warmup_length_s as u32))
                .unwrap_or(0);
            let rem_min = (rem_s + 59) / 60;
            if rem_min > 0 {
                format!("WARMUP  |  ~{rem_min}m remaining")
            } else {
                "WARMUP  |  finishing soon".into()
            }
        } else if bg.is_none() && is_expired_state(l.state_code) {
            "SENSOR EXPIRED  |  run: sugard pair <CODE>".into()
        } else if bg.is_none() && is_stopped_state(l.state_code) {
            "SENSOR STOPPED  |  run: sugard pair <CODE>".into()
        } else if bg.is_none() && is_failed_state(l.state_code) {
            "SENSOR FAILED  |  run: sugard pair <CODE>".into()
        } else if bg.is_none() && is_temp_issue_state(l.state_code) {
            "TEMP SENSOR ISSUE (WAIT)".into()
        } else {
            format!("{unit_txt}{delta_str}  |  {rate_txt}")
        };

        let right_rows = if is_pump_mode {
            let p = meta.pump.as_ref().unwrap();
            let mut r1_parts: Vec<String> = Vec::new();
            if let Some(iob) = p.iob_units {
                r1_parts.push(format!("IOB: {iob:.2}u"));
            }
            if let Some(basal) = p.current_basal_rate {
                r1_parts.push(format!("Basal: {basal:.2} u/hr"));
            }
            if let Some(ref mode) = p.control_iq_mode {
                r1_parts.push(format!("CIQ: {mode}"));
            }
            let r1 = if r1_parts.is_empty() {
                format!("State: {state_name}")
            } else {
                r1_parts.join("  |  ")
            };

            let mut r2_parts: Vec<String> = vec![
                format!("Age: {age_str}"),
                format!("Next: {next_str}"),
            ];
            if let Some(ins) = p.remaining_insulin_units {
                r2_parts.push(format!("{ins}u"));
            }
            if let Some(bat_pct) = p.battery_pct {
                let chg = if p.charging == Some(true) { "+" } else { "" };
                r2_parts.push(format!("Bat {bat_pct}%{chg}"));
            }
            [row0, r1, r2_parts.join("  |  ")]
        } else {
            [
                row0,
                format!("State: {state_name}  |  Predicted: {pred_text}"),
                format!("Age: {age_str}  |  Next: {next_str}  |  Seq: {seq_s}"),
            ]
        };
        for i in 0..3 {
            let hero_art = format!("{}  {}", big_num[i], big_arr[i]);
            let left_plain = format!("  {hero_art}   ");
            let left_w = char_len(&left_plain);
            let avail_right = inner_w.saturating_sub(left_w);
            let right_clipped = clip_chars(&right_rows[i], avail_right);
            let pad = inner_w.saturating_sub(left_w + char_len(&right_clipped));
            if opts.use_color {
                hero_lines.push(format!(
                    "│  {bg_col}{hero_art}{RESET}   {right_clipped}{}│",
                    " ".repeat(pad)
                ));
            } else {
                hero_lines.push(format!(
                    "│{left_plain}{right_clipped}{}│",
                    " ".repeat(pad)
                ));
            }
        }
    } else {
        hero_lines.push(box_plain_line("  GLUCOSE:  Waiting for first reading...", inner_w));
    }

    // 2. Trend Graph section
    let mut graph_lines: Vec<String> = Vec::new();
    let spark_w = inner_w.saturating_sub(24).max(10);
    let (grid_values, anchor_dt) = build_time_grid(&ordered, spark_w, step_s, Some(now_dt), 30);
    if !grid_values.is_empty() {
        let chart_rows = 5;
        let (chart_lines, y_lo, y_hi, slots) = sparkline_rows(
            &grid_values,
            spark_w,
            chart_rows,
            opts.use_color,
            CHART_MIN_LOW,
            CHART_MIN_HIGH,
        );
        let present_pts = grid_values.iter().filter(|v| v.is_some()).count();
        let span_f = (y_hi - y_lo) as f64;
        let t3 = y_lo as f64 + span_f * 0.75;
        let t2 = y_lo as f64 + span_f * 0.50;
        let t1 = y_lo as f64 + span_f * 0.25;

        let fmt_tick = |v: f64| -> String {
            if opts.use_mmol {
                format!("{:>4.1}", v / 18.0182)
            } else {
                format!("{:>4}", v.round() as i32)
            }
        };

        let unit_lbl = if opts.use_mmol { "mmol/L" } else { "mg/dL" };
        let total_mins = (slots as i64 * step_s) / 60;
        let hrs = total_mins as f64 / 60.0;
        let span_lbl = if hrs >= 1.0 {
            format!("(~{hrs:.1}h)")
        } else {
            format!("(~{total_mins}m)")
        };
        let left_labels = [
            format!("  TREND ({present_pts:>3} pts) {}│", fmt_tick(y_hi as f64)),
            format!("                  {}│", fmt_tick(t3)),
            format!("  {unit_lbl:<16}{}│", fmt_tick(t2)),
            format!("                  {}│", fmt_tick(t1)),
            format!("  {span_lbl:<16}{}│", fmt_tick(y_lo as f64)),
        ];
        let prefix_len = char_len(&left_labels[0]);
        let pad = inner_w.saturating_sub(prefix_len + slots);
        let pad_s = " ".repeat(pad);
        for (lbl, row_str) in left_labels.iter().zip(chart_lines.iter()) {
            graph_lines.push(format!("│{lbl}{row_str}{pad_s}│"));
        }
        let bolus_slots = map_boluses_to_slots(opts.boluses, anchor_dt, slots, step_s);
        let (x_rule, x_labels) =
            build_x_axis(slots, prefix_len, &bolus_slots, step_s, opts.use_color);
        graph_lines.push(format!("│{x_rule}{pad_s}│"));
        graph_lines.push(format!("│{x_labels}{pad_s}│"));
    } else {
        graph_lines.push(box_plain_line("  TREND:    (no readings logged yet)", inner_w));
    }

    // 2b. 24-Hour Summary Stats section
    let mut stats_lines: Vec<String> = Vec::new();
    if let Some(st24) = compute_24h_stats(&ordered, now_dt) {
        let row1 = if opts.use_mmol {
            format!(
                "  24H STATS: Avg {:.1} | Med {:.1} | Low {:.1} | High {:.1} | SD {:.1} (CV {:.0}%)",
                st24.avg_mgdl / 18.0182,
                st24.median_mgdl / 18.0182,
                st24.min_mgdl as f64 / 18.0182,
                st24.max_mgdl as f64 / 18.0182,
                st24.std_dev_mgdl / 18.0182,
                st24.cv_pct,
            )
        } else {
            format!(
                "  24H STATS: Avg {:.0} | Med {:.0} | Low {} | High {} | SD {:.0} (CV {:.0}%)",
                st24.avg_mgdl,
                st24.median_mgdl,
                st24.min_mgdl,
                st24.max_mgdl,
                st24.std_dev_mgdl,
                st24.cv_pct,
            )
        };
        stats_lines.push(box_plain_line(&row1, inner_w));

        let (lbl_in, lbl_lo, lbl_hi, lbl_vh) = if opts.use_mmol {
            ("In 3.9-10.0: ", " | <3.9: ", " | 10.1-13.9: ", " | >13.9: ")
        } else {
            ("In 70-180: ", " | <70: ", " | 181-250: ", " | >250: ")
        };
        let mut r2_segs: Vec<(Option<&str>, String)> = vec![
            (None, format!("  24H RANGE: {lbl_in}")),
            (Some(GREEN_BOLD), format!("{:.0}%", st24.pct_in_range)),
            (None, lbl_lo.to_string()),
            (
                if st24.pct_low > 0.0 {
                    Some(RED_BOLD)
                } else {
                    None
                },
                format!("{:.0}%", st24.pct_low),
            ),
            (None, lbl_hi.to_string()),
            (
                if st24.pct_high > 0.0 {
                    Some(YELLOW_BOLD)
                } else {
                    None
                },
                format!("{:.0}%", st24.pct_high),
            ),
            (None, lbl_vh.to_string()),
            (
                if st24.pct_vhigh > 0.0 {
                    Some(MAGENTA_BOLD)
                } else {
                    None
                },
                format!("{:.0}%", st24.pct_vhigh),
            ),
        ];
        if opts.use_color {
            let text_w: usize = r2_segs.iter().map(|(_, s)| char_len(s)).sum();
            let free = inner_w.saturating_sub(text_w);
            if free >= 14 {
                let bar_w = (free - 4).min(24);
                r2_segs.extend(build_tir_bar_segments(&st24, bar_w));
            }
        }
        stats_lines.push(box_styled_line(&r2_segs, inner_w, opts.use_color));
    } else {
        stats_lines.push(box_plain_line("  24H STATS: (no readings in last 24h)", inner_w));
    }

    // 3. Pump Status (Tandem mode) or Sensor Info / Health / Calibration (Direct G7 mode)
    let mut sensor_lines: Vec<String> = Vec::new();
    if is_pump_mode {
        let p = meta.pump.as_ref().unwrap();
        let pname = p.name.as_deref().unwrap_or("t:slim X2");
        let paddr = p.address.as_deref().unwrap_or("unpaired");
        let sn_part = p
            .serial_num
            .map(|s| format!("  SN {s}"))
            .unwrap_or_default();
        let api_part = p
            .api_version
            .as_deref()
            .map(|a| format!("  API {a}"))
            .unwrap_or_default();
        let header_left = clip_chars(
            &format!("  Tandem {pname} ({paddr}){sn_part}{api_part}"),
            inner_w,
        );
        let h_pad = inner_w.saturating_sub(char_len(&header_left));
        if opts.use_color {
            sensor_lines.push(format!(
                "│{BOLD}{CYAN}{header_left}{RESET}{}│",
                " ".repeat(h_pad)
            ));
        } else {
            sensor_lines.push(format!("│{header_left}{}│", " ".repeat(h_pad)));
        }

        let iob_s = match (p.iob_units, p.iob_time_remaining_s) {
            (Some(u), Some(rem)) if rem > 0 => format!("{u:.2}u (rem {})", short_duration(rem as i64)),
            (Some(u), _) => format!("{u:.2}u"),
            _ => "N/A".into(),
        };
        let cart_s = p
            .remaining_insulin_units
            .map(|u| format!("{u}u"))
            .unwrap_or_else(|| "N/A".into());
        let bat_s = match p.battery_pct {
            Some(pct) => {
                let chg = if p.charging == Some(true) {
                    " (charging)"
                } else {
                    ""
                };
                format!("{pct}%{chg}")
            }
            None => "N/A".into(),
        };
        sensor_lines.push(box_plain_line(
            &format!("  IOB:      {iob_s}  |  Cartridge: {cart_s}  |  Battery: {bat_s}"),
            inner_w,
        ));

        let basal_s = match (p.current_basal_rate, p.profile_basal_rate) {
            (Some(cur), Some(prof)) => format!("{cur:.2} u/hr (Profile {prof:.2})"),
            (Some(cur), None) => format!("{cur:.2} u/hr"),
            _ => "N/A".into(),
        };
        let ciq_s = match (p.control_iq_mode.as_deref(), p.ap_control_state.as_deref()) {
            (Some(m), Some(ap)) if ap != "Unknown" && ap != "Off" => format!("{m} ({ap})"),
            (Some(m), _) => m.to_string(),
            _ => "N/A".into(),
        };
        sensor_lines.push(box_plain_line(
            &format!("  BASAL:    {basal_s}  |  Control-IQ: {ciq_s}"),
            inner_w,
        ));

        let bolus_s = match (p.last_bolus_units, p.last_bolus_utc.as_deref()) {
            (Some(u), Some(ts)) => {
                if let Some(dt) = parse_utc(ts) {
                    let ago = short_duration((now_dt - dt).num_seconds().max(0));
                    let tz = local_tz_abbrev(dt);
                    let local_hm = dt.with_timezone(&Local).format("%H:%M");
                    format!("{u:.2}u @ {local_hm} {tz} ({ago} ago)")
                } else {
                    format!("{u:.2}u")
                }
            }
            (Some(u), None) => format!("{u:.2}u"),
            _ => "none".into(),
        };
        sensor_lines.push(box_plain_line(
            &format!("  BOLUS:    Last: {bolus_s}"),
            inner_w,
        ));

        sensor_lines.push(box_plain_line(&format_tandem_cgm_line(p, now_dt), inner_w));
    } else {
        let header_left = clip_chars(&format!("  Dexcom G7 — {name} ({addr})  code={code}"), inner_w);
        let h_pad = inner_w.saturating_sub(char_len(&header_left));
        if opts.use_color {
            sensor_lines.push(format!(
                "│{BOLD}{CYAN}{header_left}{RESET}{}│",
                " ".repeat(h_pad)
            ));
        } else {
            sensor_lines.push(format!("│{header_left}{}│", " ".repeat(h_pad)));
        }

        let sub = format!("  FW: {fw} | SN: {serial} | Life: {life_str}");
        sensor_lines.push(box_plain_line(&sub, inner_w));

        let bat_line = if let Some(b) = bat {
            let va = fmt_volts(b.voltage_a);
            let vb = fmt_volts(b.voltage_b);
            let rt_s = if b.runtime_days >= 0 {
                format!("{}d", b.runtime_days)
            } else {
                "N/A".into()
            };
            let res_s = match b.resistance {
                Some(r) => format!("  Resist: {r}"),
                None => String::new(),
            };
            format!(
                "  BATTERY:  Static {va} | Load {vb} | Temp: {}°C | Runtime: {rt_s}{res_s}",
                b.temperature_c
            )
        } else {
            "  BATTERY:  (pending 0x22 query)".into()
        };
        sensor_lines.push(box_plain_line(&bat_line, inner_w));

        let cal_line = if let Some(c) = cal {
            let perm = if c.calibrations_permitted { "Yes" } else { "No" };
            let lbg_s = if c.last_bg_mgdl > 0 {
                let val = if opts.use_mmol {
                    format!("{:.1}", c.last_bg_mgdl as f64 / 18.0182)
                } else {
                    c.last_bg_mgdl.to_string()
                };
                format!("{val} ({})", c.last_bg_display)
            } else {
                "None".into()
            };
            format!(
                "  CALIB:    {} | Permitted: {perm} | Last BG: {lbg_s} | Sess #{}",
                c.processing_status, c.session_number
            )
        } else {
            "  CALIB:    (pending 0x32 query)".into()
        };
        sensor_lines.push(box_plain_line(&cal_line, inner_w));

        if let Some(e) = ext {
            let ext_line = format!(
                "  HARDWARE: Max Life: {}d | Algo: 0x{:08x} | HW: 0x{:02x}",
                e.max_lifetime_days, e.algorithm_version, e.hardware_version
            );
            sensor_lines.push(box_plain_line(&ext_line, inner_w));
        }
    }

    // 4. Dynamic height budget allocation
    // Priority: 1. Hero, 2. Trend Graph, 3. 24h Stats, 4. Recent Readings, 5. Sensor Info, 6. Status Footer (active BLE only)
    let mut used_rows = 2 + hero_lines.len();
    let show_graph = (used_rows + 1 + graph_lines.len()) <= term_rows;
    if show_graph {
        used_rows += 1 + graph_lines.len();
    }

    let show_stats = (used_rows + 1 + stats_lines.len()) <= term_rows;
    if show_stats {
        used_rows += 1 + stats_lines.len();
    }

    let mut show_recent = false;
    let mut recent_limit = 0usize;
    let mut show_sensor = false;
    let mut show_footer = false;
    let sensor_cost = 1 + sensor_lines.len();
    let recent_header_cost = 3usize;
    let has_status = opts.status_line.map(|s| !s.is_empty()).unwrap_or(false);

    if !ordered.is_empty() && (used_rows + recent_header_cost + 1) <= term_rows {
        show_recent = true;
        let min_recent_with_sensor = 3.min(ordered.len());
        if (used_rows + recent_header_cost + min_recent_with_sensor + sensor_cost) <= term_rows {
            show_sensor = true;
            used_rows += sensor_cost;
            if has_status && (used_rows + recent_header_cost + min_recent_with_sensor + 2) <= term_rows
            {
                show_footer = true;
                used_rows += 2;
            }
        }
        recent_limit = term_rows
            .saturating_sub(used_rows + recent_header_cost)
            .clamp(1, 30);
    } else if (used_rows + sensor_cost) <= term_rows {
        show_sensor = true;
        used_rows += sensor_cost;
        if has_status && (used_rows + 2) <= term_rows {
            show_footer = true;
            // used_rows += 2;
        }
    }

    // 5. Assemble visible sections in display order
    let mut lines: Vec<String> = Vec::with_capacity(term_rows);
    lines.push(format!("┌{hr}┐"));
    lines.extend(hero_lines);

    if show_graph {
        lines.push(format!("├{hr}┤"));
        lines.extend(graph_lines);
    }

    if show_stats {
        lines.push(format!("├{hr}┤"));
        lines.extend(stats_lines);
    }

    if show_recent {
        lines.push(format!("├{hr}┤"));
        lines.push(box_plain_line("  RECENT READINGS (newest first)", inner_w));
        let tz_name = local_tz_abbrev(now_dt);
        let time_hdr = format!("Time ({tz_name})");
        let val_hdr = if opts.use_mmol { "mmol/L" } else { "mg/dL" };
        let hdr = format!(
            "  {time_hdr:<19}  {val_hdr:>6}  {:>5}  {:<11}  {:<8}  {:<8}",
            "Delta", "Trend", "State", "Src"
        );
        lines.push(box_plain_line(&hdr, inner_w));

        let take_n = recent_limit.min(ordered.len());
        let start_idx = ordered.len() - take_n;
        for (idx, r) in ordered[start_idx..].iter().rev().enumerate() {
            let ts_s = fmt_local_ts(r.effective_utc());
            let bg_v = r.glucose_mgdl;
            let mm_v = r.glucose_mmol;
            let val_s = if opts.use_mmol {
                match mm_v.or_else(|| bg_v.map(|g| g as f64 / 18.0182)) {
                    Some(v) => format!("{v:6.1}"),
                    None => "   N/A".into(),
                }
            } else {
                match bg_v {
                    Some(v) => format!("{v:6}"),
                    None => "   N/A".into(),
                }
            };

            let cur_pos = ordered.len() - 1 - idx;
            let d_s = if cur_pos > 0 {
                match (bg_v, ordered[cur_pos - 1].glucose_mgdl) {
                    (Some(b), Some(pb)) => {
                        let d = b as i32 - pb as i32;
                        if opts.use_mmol {
                            format!("{:+5.1}", d as f64 / 18.0182)
                        } else {
                            format!("{d:+5}")
                        }
                    }
                    _ => "    -".into(),
                }
            } else {
                "    -".into()
            };

            let arr = if r.trend_arrow.is_empty() {
                "?"
            } else {
                r.trend_arrow.as_str()
            };
            let arr_pad = format!("{arr}{}", " ".repeat(2usize.saturating_sub(char_len(arr))));
            let tr_s = match r.trend_mgdl_min {
                Some(t) if opts.use_mmol => format!("{arr_pad}{:+6.2}/m", t / 18.0182),
                Some(t) => format!("{arr_pad}{t:+5.1}/m"),
                None => format!("{arr_pad}   N/A"),
            };
            let tr_pad = format!("{tr_s}{}", " ".repeat(11usize.saturating_sub(char_len(&tr_s))));
            let st_s = clip_chars(
                if r.state_name.is_empty() {
                    "?"
                } else {
                    &r.state_name
                },
                8,
            );
            let src_base = match r.source.as_str() {
                "" | "live" | "backfill" => "g7",
                "pump" | "pump_history" => "tandem",
                other => other,
            };
            let is_bf = r.is_backfill || matches!(r.source.as_str(), "backfill" | "pump_history");
            let src_full = if is_bf {
                format!("{src_base}+")
            } else {
                src_base.to_string()
            };
            let src_s = clip_chars(&src_full, 8);
            let row = format!("  {ts_s:<19}  {val_s}  {d_s}  {tr_pad}  {st_s:<8}  {src_s:<8}");
            lines.push(box_plain_line(&row, inner_w));
        }
    }

    if show_sensor {
        lines.push(format!("├{hr}┤"));
        lines.extend(sensor_lines);
    }

    if show_footer {
        if let Some(status) = opts.status_line {
            lines.push(format!("├{hr}┤"));
            let foot = format!("  Status: {status}  (Ctrl+C to exit)");
            lines.push(box_plain_line(&foot, inner_w));
        }
    }

    lines.push(format!("└{hr}┘"));
    lines.join("\n")
}
