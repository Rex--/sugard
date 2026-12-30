//! Pure UTC formatting, parsing, local timezone abbreviation, and duration helpers.

use chrono::{DateTime, Local, NaiveDateTime, Utc};

pub fn format_duration(seconds: i64) -> String {
    if seconds < 0 {
        return format!("-{}", format_duration(-seconds));
    }
    let days = seconds / 86_400;
    let rem = seconds % 86_400;
    let hours = rem / 3_600;
    let rem = rem % 3_600;
    let mins = rem / 60;
    let secs = rem % 60;
    if days > 0 {
        format!("{days}d {hours}h {mins}m")
    } else if hours > 0 {
        format!("{hours}h {mins}m")
    } else if mins > 0 {
        format!("{mins}m {secs}s")
    } else {
        format!("{secs}s")
    }
}

pub fn local_tz_abbrev(dt: DateTime<Utc>) -> String {
    unsafe {
        let secs = dt.timestamp() as libc::time_t;
        let mut tm: libc::tm = std::mem::zeroed();
        if !libc::localtime_r(&secs, &mut tm).is_null() && !tm.tm_zone.is_null() {
            if let Ok(s) = std::ffi::CStr::from_ptr(tm.tm_zone).to_str() {
                if !s.is_empty() {
                    return s.to_string();
                }
            }
        }
    }
    let fallback = dt.with_timezone(&Local).format("%Z").to_string();
    if fallback.is_empty() {
        "Local".to_string()
    } else {
        fallback
    }
}

pub fn fmt_utc(dt: DateTime<Utc>) -> String {
    dt.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

pub fn parse_utc(ts: &str) -> Option<DateTime<Utc>> {
    if let Ok(naive) = NaiveDateTime::parse_from_str(ts, "%Y-%m-%dT%H:%M:%SZ") {
        return Some(DateTime::from_naive_utc_and_offset(naive, Utc));
    }
    DateTime::parse_from_rfc3339(ts)
        .ok()
        .map(|d| d.with_timezone(&Utc))
}
