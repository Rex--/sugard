//! Shared backfill configuration, pairing request model, and path/sensor helpers.

use std::collections::BTreeMap;
use std::path::PathBuf;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use crate::domain::dedup::{
    is_duplicate_bolus, is_duplicate_reading, logged_timestamps_for_sensor, sort_readings,
};
pub use crate::domain::gaps::{
    add_history_gap, compute_unfetched_gaps, find_backfill_gap, merge_ranges, missing_ranges_in,
    resolve_history_gap,
};
pub use crate::domain::pump::{BolusEvent, PumpState};
pub use crate::domain::sensor::SensorState;
use crate::protocol::parse_utc;

pub const HEALTH_REFRESH_SECONDS: i64 = 1800; // 30 min
/// Maximum on-sensor history buffer supported by Dexcom G7 via `0x59` backfill (24 hours).
pub const G7_MAX_BACKFILL_MINUTES: u32 = 1440;

/// Source-aware backfill configuration parsed from `--backfill <all|max|none|off|0|N|Nm|Nh|Nd>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackfillMode {
    /// Disable backfill (`0`, `off`, `none`).
    Disabled,
    /// Backfill up to `N` minutes of history (clamped to the active source's maximum).
    Minutes(u32),
    /// Backfill all available history from the active source (`all` / `max`):
    /// - Tandem pump: walks the entire `HistoryLog` down to `first_seq`.
    /// - Dexcom G7: full 24-hour (`1440` min) on-sensor buffer.
    All,
}

impl BackfillMode {
    pub fn is_enabled(self) -> bool {
        !matches!(self, Self::Disabled)
    }

    pub fn g7_minutes(self) -> u32 {
        match self {
            Self::Disabled => 0,
            Self::All => G7_MAX_BACKFILL_MINUTES,
            Self::Minutes(m) => m.min(G7_MAX_BACKFILL_MINUTES),
        }
    }

    pub fn tandem_limit_minutes(self) -> Option<u32> {
        match self {
            Self::Disabled => Some(0),
            Self::Minutes(m) => Some(m),
            Self::All => None,
        }
    }
}

impl std::fmt::Display for BackfillMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Disabled => write!(f, "0"),
            Self::Minutes(m) => write!(f, "{m}"),
            Self::All => write!(f, "all"),
        }
    }
}

impl std::str::FromStr for BackfillMode {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let s = raw.trim().to_ascii_lowercase();
        match s.as_str() {
            "all" | "max" => return Ok(Self::All),
            "0" | "none" | "off" | "false" => return Ok(Self::Disabled),
            _ => {}
        }
        let (num_str, mult): (&str, u32) = if let Some(n) = s.strip_suffix('d') {
            (n, 1440)
        } else if let Some(n) = s.strip_suffix('h') {
            (n, 60)
        } else if let Some(n) = s.strip_suffix('m') {
            (n, 1)
        } else {
            (s.as_str(), 1)
        };
        let n: u32 = num_str.parse().map_err(|_| {
            format!(
                "invalid --backfill value '{raw}' (use 'all', 'max', '0'/'off', or duration like '1440', '24h', '7d')"
            )
        })?;
        if n == 0 {
            Ok(Self::Disabled)
        } else {
            Ok(Self::Minutes(n.saturating_mul(mult)))
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PairRequest {
    pub code: String,
    pub requested_utc: String,
    #[serde(default)]
    pub exclude_addrs: Vec<String>,
    #[serde(default)]
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paired_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paired_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_utc: Option<String>,
}

impl PairRequest {
    pub fn is_active(&self) -> bool {
        matches!(
            self.status.as_str(),
            "pending" | "scanning" | "connecting"
        )
    }
}

/// In-memory view combining sensor metadata, pump state, and active source (for UI / resolution).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct G7State {
    #[serde(default)]
    pub sensors: BTreeMap<String, SensorState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_sensor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pump: Option<PumpState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pair_request: Option<PairRequest>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Resolve the default data directory (`~/.sugar`).
pub fn default_data_dir() -> PathBuf {
    for var in ["SUGAR_DATA_DIR", "SUGARD_DATA_DIR"] {
        if let Ok(dir) = std::env::var(var) {
            if !dir.trim().is_empty() {
                return PathBuf::from(dir);
            }
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            return PathBuf::from(home).join(".sugar");
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

/// Resolve `(code, name, address)` for direct Dexcom G7 discovery.
pub fn resolve_saved_sensor(
    state: &G7State,
    code: Option<&str>,
    name: Option<&str>,
    address: Option<&str>,
) -> (Option<String>, Option<String>, Option<String>) {
    let sensors = &state.sensors;

    if let Some(addr) = address.filter(|s| !s.is_empty()) {
        let up = addr.to_uppercase();
        let entry = sensors.get(&up);
        return (
            code.map(String::from)
                .or_else(|| entry.and_then(|e| e.code.clone())),
            name.map(String::from)
                .or_else(|| entry.and_then(|e| e.name.clone())),
            Some(up),
        );
    }

    if let Some(nm) = name.filter(|s| !s.is_empty()) {
        for (mac, entry) in sensors {
            if entry.name.as_deref() == Some(nm) {
                return (
                    code.map(String::from).or_else(|| entry.code.clone()),
                    Some(nm.to_string()),
                    Some(mac.to_uppercase()),
                );
            }
        }
        return (code.map(String::from), Some(nm.to_string()), None);
    }

    if let Some(cd) = code.filter(|s| !s.is_empty()) {
        for (mac, entry) in sensors {
            if entry.code.as_deref() == Some(cd) {
                return (
                    Some(cd.to_string()),
                    entry.name.clone(),
                    Some(mac.to_uppercase()),
                );
            }
        }
        if sensors.len() == 1 {
            if let Some((mac, entry)) = sensors.iter().next() {
                if entry.code.as_deref().unwrap_or("").is_empty() {
                    return (
                        Some(cd.to_string()),
                        entry.name.clone(),
                        Some(mac.to_uppercase()),
                    );
                }
            }
        }
        return (Some(cd.to_string()), None, None);
    }

    if let Some(ref active_mac) = state.active_sensor {
        let up = active_mac.to_uppercase();
        if let Some(entry) = sensors.get(&up) {
            return (entry.code.clone(), entry.name.clone(), Some(up));
        }
    }
    if let Some((mac, entry)) = sensors
        .iter()
        .max_by_key(|(_, e)| e.updated_utc.as_deref().unwrap_or(""))
    {
        return (
            entry.code.clone(),
            entry.name.clone(),
            Some(mac.to_uppercase()),
        );
    }

    (None, None, None)
}

pub fn is_health_stale(sensor_entry: &SensorState, now: DateTime<Utc>, max_age_s: i64) -> bool {
    let bat_ok = sensor_entry
        .battery
        .as_ref()
        .and_then(|b| parse_utc(&b.updated_utc))
        .map(|dt| (now - dt).num_seconds() <= max_age_s)
        .unwrap_or(false);
    if !bat_ok {
        return true;
    }
    let cal_ok = sensor_entry
        .calibration
        .as_ref()
        .and_then(|c| parse_utc(&c.updated_utc))
        .map(|dt| (now - dt).num_seconds() <= max_age_s)
        .unwrap_or(false);
    !cal_ok
}
