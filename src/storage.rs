//! Persistent state (`state.json`), JSONL deduplication, size-based log rolling, and backfill gap finder.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tracing::{info, warn};

use crate::protocol::{
    parse_utc, G7BatteryStatus, G7CalibrationBounds, G7ExtendedVersionInfo, G7GlucoseReading,
    G7VersionInfo,
};

pub const HEALTH_REFRESH_SECONDS: i64 = 1800; // 30 min
pub const DEFAULT_LOG_MAX_BYTES: u64 = 10 * 1024 * 1024; // 10 MiB (~96 days of 5m CGM / ~19 days of 1m CGM per file)
pub const DEFAULT_LOG_BACKUPS: usize = 100; // ~1 GiB total (~26 years of 5m CGM / ~5+ years of 1m CGM)
pub const MAX_MEMORY_READINGS: usize = 2000; // ~7 days in RAM
pub const MAX_MEMORY_BOLUSES: usize = 5000; // ~1+ year of boluses in RAM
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

    /// Resolve effective backfill window in minutes for Dexcom G7 (capped at 24h hardware buffer).
    pub fn g7_minutes(self) -> u32 {
        match self {
            Self::Disabled => 0,
            Self::All => G7_MAX_BACKFILL_MINUTES,
            Self::Minutes(m) => m.min(G7_MAX_BACKFILL_MINUTES),
        }
    }

    /// Resolve optional lookback cutoff in minutes for Tandem (`None` = walk entire pump flash).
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
            format!("invalid --backfill value '{raw}' (use 'all', 'max', '0'/'off', or duration like '1440', '24h', '7d')")
        })?;
        if n == 0 {
            Ok(Self::Disabled)
        } else {
            Ok(Self::Minutes(n.saturating_mul(mult)))
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SensorState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_utc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<G7VersionInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_ext: Option<G7ExtendedVersionInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub battery: Option<G7BatteryStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub calibration: Option<G7CalibrationBounds>,
    /// Preserve any extra fields written by future or Python versions.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BolusEvent {
    pub timestamp_utc: String,
    #[serde(default)]
    pub bolus_id: u16,
    pub units: f64,
    #[serde(default)]
    pub is_auto_bolus: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PumpState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pairing_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub derived_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial_num: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pump_rev: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub battery_pct: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub charging: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iob_units: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iob_time_remaining_s: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iob_updated_utc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_insulin_units: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_basal_rate: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_basal_rate: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_bolus_units: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_bolus_utc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_iq_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ap_control_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgm_session_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgm_sensor_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgm_session_duration_s: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgm_session_remaining_s: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgm_grace_period: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgm_status_updated_utc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sensor_started_utc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_history_seq: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub earliest_history_seq: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub earliest_history_utc: Option<String>,
    /// Un-fetched inclusive `[lo, hi]` sequence ranges left behind when a forward
    /// `HistoryLog` sync stopped early (e.g., mid-stream BLE disconnect).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_history_gaps: Vec<(u32, u32)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_utc: Option<String>,
}

/// Insert an inclusive sequence range `[lo, hi]` into `gaps`, sorting and coalescing
/// any overlapping or adjacent ranges.
pub fn add_history_gap(gaps: &mut Vec<(u32, u32)>, lo: u32, hi: u32) {
    if lo > hi {
        return;
    }
    gaps.push((lo, hi));
    gaps.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(gaps.len());
    for (s, e) in gaps.drain(..) {
        if let Some(last) = merged.last_mut() {
            if s <= last.1.saturating_add(1) {
                last.1 = last.1.max(e);
                continue;
            }
        }
        merged.push((s, e));
    }
    *gaps = merged;
}

/// Remove an inclusive fetched range `[done_lo, done_hi]` from `gaps`, splitting ranges if needed.
pub fn resolve_history_gap(gaps: &mut Vec<(u32, u32)>, done_lo: u32, done_hi: u32) {
    if done_lo > done_hi || gaps.is_empty() {
        return;
    }
    let mut out = Vec::with_capacity(gaps.len());
    for (s, e) in gaps.drain(..) {
        if done_hi < s || done_lo > e {
            out.push((s, e));
        } else {
            if s < done_lo {
                out.push((s, done_lo - 1));
            }
            if done_hi < e {
                out.push((done_hi + 1, e));
            }
        }
    }
    *gaps = out;
}

/// Compute un-fetched inclusive sub-ranges within `req_lo..=req_hi` after receiving `got_lo..=got_hi`.
pub fn compute_unfetched_gaps(
    req_lo: u32,
    req_hi: u32,
    got_lo: Option<u32>,
    got_hi: Option<u32>,
) -> Vec<(u32, u32)> {
    if req_lo > req_hi {
        return Vec::new();
    }
    let (Some(glo), Some(ghi)) = (got_lo, got_hi) else {
        return vec![(req_lo, req_hi)];
    };
    let clamped_lo = glo.max(req_lo);
    let clamped_hi = ghi.min(req_hi);
    if clamped_lo > clamped_hi {
        return vec![(req_lo, req_hi)];
    }
    let mut missing = Vec::new();
    if clamped_lo > req_lo {
        missing.push((req_lo, clamped_lo - 1));
    }
    if clamped_hi < req_hi {
        missing.push((clamped_hi + 1, req_hi));
    }
    missing
}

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

/// Resolve the default data directory (`~/.sugar`) for `state.json`, `certs.json`, and `logs/`.
///
/// Order:
/// 1. `SUGAR_DATA_DIR` environment variable (or legacy `SUGARD_DATA_DIR`) if set.
/// 2. `$HOME/.sugar`.
/// 3. Current working directory fallback if `HOME` is unset.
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

/// Resolve the state path inside `data_dir` (`state.json`), migrating legacy `g7_state.json` if needed.
pub fn state_path_in_dir(dir: &Path) -> PathBuf {
    let path = dir.join("state.json");
    if !path.exists() {
        let legacy = dir.join("g7_state.json");
        if legacy.exists() {
            if fs::rename(&legacy, &path).is_ok() {
                info!(
                    "Migrated legacy {} -> {}",
                    legacy.display(),
                    path.display()
                );
            } else {
                return legacy;
            }
        }
    }
    path
}

/// Default persistent state path (`~/.sugar/state.json`).
///
/// Automatically migrates legacy `~/.sugar/g7_state.json` if `state.json` does not exist yet.
pub fn default_state_path() -> PathBuf {
    state_path_in_dir(&default_data_dir())
}

/// Default directory for rolled JSONL logs (`~/.sugar/logs`, or `SUGAR_LOG_DIR` if set).
pub fn default_log_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("SUGAR_LOG_DIR") {
        if !dir.trim().is_empty() {
            return PathBuf::from(dir);
        }
    }
    default_data_dir().join("logs")
}

/// Default JSONL log path (`~/.sugar/logs/glucose.jsonl`).
pub fn default_jsonl_path() -> PathBuf {
    default_log_dir().join("glucose.jsonl")
}

/// Default bolus history JSONL path (`~/.sugar/logs/boluses.jsonl`).
pub fn default_boluses_path() -> PathBuf {
    default_log_dir().join("boluses.jsonl")
}

fn read_boluses_file(path: &Path, max_lines: Option<usize>) -> Vec<BolusEvent> {
    if !path.exists() {
        return Vec::new();
    }
    let Ok(bytes) = fs::read(path) else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut lines: Vec<&str> = text.lines().collect();
    if let Some(limit) = max_lines {
        if lines.len() > limit {
            lines = lines.split_off(lines.len() - limit);
        }
    }
    let mut out = Vec::with_capacity(lines.len());
    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(b) = serde_json::from_str::<BolusEvent>(trimmed) {
            out.push(b);
        }
    }
    out
}

/// Load recent boluses from `path` (bridging `path.1` after a rollover or out-of-order backfill split).
pub fn load_boluses(path: &Path, max_records: usize) -> Vec<BolusEvent> {
    let mut current = read_boluses_file(path, Some(max_records));
    current.sort_by(|a, b| a.timestamp_utc.cmp(&b.timestamp_utc));
    let mut combined = current.clone();
    let prev_path = rotated_log_path(path, 1);
    let need_prev = if !prev_path.exists() {
        false
    } else if current.len() < max_records {
        true
    } else {
        // Bridge `.1` too if its tail is newer than `current`'s oldest loaded entry
        let cur_oldest = current.first().map(|b| b.timestamp_utc.as_str());
        let prev_newest = read_boluses_file(&prev_path, Some(1))
            .pop()
            .map(|b| b.timestamp_utc);
        matches!((cur_oldest, prev_newest.as_deref()), (Some(co), Some(pn)) if pn > co)
    };
    if need_prev {
        let prev_recs = read_boluses_file(&prev_path, Some(max_records));
        if !prev_recs.is_empty() {
            let mut deduped = prev_recs;
            for rec in current {
                if !is_duplicate_bolus(&rec, &deduped) {
                    deduped.push(rec);
                }
            }
            combined = deduped;
        }
    }
    combined.sort_by(|a, b| a.timestamp_utc.cmp(&b.timestamp_utc));
    if combined.len() > max_records {
        combined = combined.split_off(combined.len() - max_records);
    }
    combined
}

pub fn is_duplicate_bolus(b: &BolusEvent, existing: &[BolusEvent]) -> bool {
    let b_dt = parse_utc(&b.timestamp_utc);
    for ex in existing {
        if b.bolus_id > 0 && ex.bolus_id == b.bolus_id {
            if let (Some(d1), Some(d2)) = (b_dt, parse_utc(&ex.timestamp_utc)) {
                if (d1 - d2).num_seconds().abs() <= 3600 {
                    return true;
                }
            } else {
                return true;
            }
        }
        if let (Some(d1), Some(d2)) = (b_dt, parse_utc(&ex.timestamp_utc)) {
            if (d1 - d2).num_seconds().abs() <= 30 && (b.units - ex.units).abs() < 0.01 {
                return true;
            }
        }
    }
    false
}

pub fn merge_and_write_boluses(
    path: Option<&Path>,
    existing: &[BolusEvent],
    new_boluses: &[BolusEvent],
    max_bytes: u64,
    backup_count: usize,
) -> std::io::Result<Vec<BolusEvent>> {
    let mut merged = existing.to_vec();
    let newest_existing_ts = merged
        .iter()
        .map(|b| b.timestamp_utc.as_str())
        .max()
        .map(String::from);

    let mut sorted_new = new_boluses.to_vec();
    sorted_new.sort_by(|a, b| a.timestamp_utc.cmp(&b.timestamp_utc));

    let mut to_add = Vec::new();
    for b in sorted_new {
        if b.units <= 0.0 {
            continue;
        }
        if !is_duplicate_bolus(&b, &merged) {
            merged.push(b.clone());
            to_add.push(b);
        }
    }

    if let Some(p) = path {
        if !to_add.is_empty() {
            if let Some(parent) = p.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            let has_older = newest_existing_ts
                .as_deref()
                .and_then(parse_utc)
                .map(|max_dt| {
                    to_add.iter().any(|b| {
                        parse_utc(&b.timestamp_utc)
                            .map(|d| (max_dt - d).num_seconds() > 300)
                            .unwrap_or(false)
                    })
                })
                .unwrap_or(false);

            if has_older && p.exists() {
                let mut all = read_boluses_file(p, None);
                for rec in &to_add {
                    if !is_duplicate_bolus(rec, &all) {
                        all.push(rec.clone());
                    }
                }
                all.sort_by(|a, b| a.timestamp_utc.cmp(&b.timestamp_utc));
                let tmp_path = p.with_file_name(format!(
                    ".{}.tmp.{}",
                    p.file_name().and_then(|s| s.to_str()).unwrap_or("boluses.jsonl"),
                    std::process::id()
                ));
                let mut file = OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(&tmp_path)?;
                for rec in &all {
                    let line = serde_json::to_string(rec)
                        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
                    writeln!(file, "{line}")?;
                }
                file.sync_all()?;
                fs::rename(&tmp_path, p)?;
            } else {
                let _ = rotate_jsonl_if_needed(p, max_bytes, backup_count)?;
                let mut file = OpenOptions::new().create(true).append(true).open(p)?;
                for rec in &to_add {
                    let line = serde_json::to_string(rec)
                        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
                    writeln!(file, "{line}")?;
                }
            }
        }
    }

    merged.sort_by(|a, b| a.timestamp_utc.cmp(&b.timestamp_utc));
    if merged.len() > MAX_MEMORY_BOLUSES {
        merged = merged.split_off(merged.len() - MAX_MEMORY_BOLUSES);
    }
    Ok(merged)
}

/// Partition chronologically sorted serialized JSONL lines into `<= max_bytes` chunks and write them
/// across `path.<N>` (oldest) .. `path.1` .. `path` (newest), preserving any pre-existing older backups.
/// Returns total number of files written (0 if no repack was needed).
fn repack_sorted_lines_by_size(
    path: &Path,
    sorted_lines: &[String],
    max_bytes: u64,
    backup_count: usize,
) -> std::io::Result<usize> {
    if max_bytes == 0 || sorted_lines.is_empty() {
        return Ok(0);
    }
    let total_bytes: u64 = sorted_lines.iter().map(|l| l.len() as u64 + 1).sum();
    if total_bytes <= max_bytes {
        return Ok(0);
    }

    let mut chunks: Vec<Vec<&str>> = Vec::new();
    let mut cur: Vec<&str> = Vec::new();
    let mut cur_bytes: u64 = 0;
    for line in sorted_lines {
        let line_bytes = line.len() as u64 + 1;
        if !cur.is_empty() && cur_bytes + line_bytes > max_bytes {
            chunks.push(cur);
            cur = Vec::new();
            cur_bytes = 0;
        }
        cur.push(line.as_str());
        cur_bytes += line_bytes;
    }
    if !cur.is_empty() {
        chunks.push(cur);
    }
    if chunks.len() <= 1 {
        return Ok(0);
    }

    let write_atomic = |dest: &Path, chunk: &[&str]| -> std::io::Result<()> {
        let tmp_path = dest.with_file_name(format!(
            ".{}.repack.{}",
            dest.file_name().and_then(|s| s.to_str()).unwrap_or("log.jsonl"),
            std::process::id()
        ));
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp_path)?;
        for l in chunk {
            writeln!(file, "{l}")?;
        }
        file.sync_all()?;
        fs::rename(&tmp_path, dest)?;
        Ok(())
    };

    let newest_chunk = chunks.pop().unwrap();
    let extra_backups = chunks.len();

    if backup_count > 0 {
        // Shift pre-existing backups up by `extra_backups` so oldest backups stay at higher indices
        for idx in (1..=backup_count).rev() {
            let src = rotated_log_path(path, idx);
            if !src.exists() {
                continue;
            }
            let dest_idx = idx + extra_backups;
            if dest_idx > backup_count {
                let _ = fs::remove_file(&src);
            } else {
                fs::rename(&src, rotated_log_path(path, dest_idx))?;
            }
        }
        // Write newly split older chunks into .extra_backups (oldest) .. .1 (most recent backup)
        for (i, chunk) in chunks.iter().enumerate() {
            let backup_idx = extra_backups - i;
            if backup_idx <= backup_count {
                write_atomic(&rotated_log_path(path, backup_idx), chunk)?;
            }
        }
    }

    write_atomic(path, &newest_chunk)?;
    let written = 1 + extra_backups.min(backup_count);
    info!(
        "Repacked {} into {} chronological files (<= {} bytes each)",
        path.file_name().and_then(|s| s.to_str()).unwrap_or(""),
        written,
        max_bytes
    );
    Ok(written)
}

/// If `path` (`glucose.jsonl`) exceeds `max_bytes` (e.g. after a large historical backfill),
/// sort it chronologically and split cleanly into `path.N` (oldest) .. `path.1` .. `path` (newest).
pub fn repack_jsonl_by_size(
    path: &Path,
    max_bytes: u64,
    backup_count: usize,
) -> std::io::Result<usize> {
    if max_bytes == 0 || !path.exists() {
        return Ok(0);
    }
    let Ok(meta) = fs::metadata(path) else {
        return Ok(0);
    };
    if meta.len() <= max_bytes {
        return Ok(0);
    }
    let mut all = read_jsonl_file(path, None);
    sort_readings(&mut all);
    let mut lines = Vec::with_capacity(all.len());
    for rec in &all {
        lines.push(
            serde_json::to_string(rec)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?,
        );
    }
    repack_sorted_lines_by_size(path, &lines, max_bytes, backup_count)
}

/// If `path` (`boluses.jsonl`) exceeds `max_bytes`, sort chronologically and split into rotated backups.
pub fn repack_boluses_by_size(
    path: &Path,
    max_bytes: u64,
    backup_count: usize,
) -> std::io::Result<usize> {
    if max_bytes == 0 || !path.exists() {
        return Ok(0);
    }
    let Ok(meta) = fs::metadata(path) else {
        return Ok(0);
    };
    if meta.len() <= max_bytes {
        return Ok(0);
    }
    let mut all = read_boluses_file(path, None);
    all.sort_by(|a, b| a.timestamp_utc.cmp(&b.timestamp_utc));
    let mut lines = Vec::with_capacity(all.len());
    for rec in &all {
        lines.push(
            serde_json::to_string(rec)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?,
        );
    }
    repack_sorted_lines_by_size(path, &lines, max_bytes, backup_count)
}

pub fn load_state(path: &Path) -> G7State {
    if !path.exists() {
        return G7State::default();
    }
    match fs::read_to_string(path) {
        Ok(text) => match serde_json::from_str::<G7State>(&text) {
            Ok(state) => state,
            Err(err) => {
                warn!("Could not parse state file {}: {}", path.display(), err);
                G7State::default()
            }
        },
        Err(err) => {
            warn!("Could not read state file {}: {}", path.display(), err);
            G7State::default()
        }
    }
}

pub fn save_state(path: &Path, state: &G7State) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp_path = path.with_file_name(format!(
        ".{}.tmp.{}",
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("state.json"),
        std::process::id()
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp_path)?;
    let mut payload = serde_json::to_string_pretty(state)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    payload.push('\n');
    file.write_all(payload.as_bytes())?;
    file.sync_all()?;
    fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
    fs::rename(&tmp_path, path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

/// Reload the latest `g7_state.json`, apply `mutate`, and atomically write it back.
pub fn update_state<F>(path: &Path, mutate: F) -> std::io::Result<G7State>
where
    F: FnOnce(&mut G7State),
{
    let mut state = load_state(path);
    mutate(&mut state);
    save_state(path, &state)?;
    Ok(state)
}

/// Resolve `(code, name, address)` from `g7_state.json` when user supplies only `--code` or no target.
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
        // 1. Exact code match in state
        for (mac, entry) in sensors {
            if entry.code.as_deref() == Some(cd) {
                return (
                    Some(cd.to_string()),
                    entry.name.clone(),
                    Some(mac.to_uppercase()),
                );
            }
        }
        // 2. Backwards-compat: single saved sensor without 'code' field yet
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
        // 3. Unknown new sensor -> auto-discover any DXCM* matching code
        return (Some(cd.to_string()), None, None);
    }

    // Neither code, name, nor address specified -> prefer explicit active_sensor, then most recently updated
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

pub fn rotated_log_path(path: &Path, index: usize) -> PathBuf {
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("glucose.jsonl");
    path.with_file_name(format!("{fname}.{index}"))
}

fn read_jsonl_file(path: &Path, max_lines: Option<usize>) -> Vec<G7GlucoseReading> {
    if !path.exists() {
        return Vec::new();
    }
    let Ok(bytes) = fs::read(path) else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut raw_lines: Vec<&str> = text.lines().collect();
    if let Some(limit) = max_lines {
        if raw_lines.len() > limit {
            raw_lines = raw_lines.split_off(raw_lines.len() - limit);
        }
    }
    let mut out = Vec::with_capacity(raw_lines.len());
    for line in raw_lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(rec) = serde_json::from_str::<G7GlucoseReading>(trimmed) {
            out.push(rec);
        }
    }
    out
}

/// Roll `path -> path.1 -> ... -> path.<backup_count>` when size >= `max_bytes`.
pub fn rotate_jsonl_if_needed(
    path: &Path,
    max_bytes: u64,
    backup_count: usize,
) -> std::io::Result<bool> {
    if max_bytes == 0 || !path.exists() {
        return Ok(false);
    }
    let Ok(meta) = fs::metadata(path) else {
        return Ok(false);
    };
    if meta.len() < max_bytes {
        return Ok(false);
    }
    if backup_count == 0 {
        let _ = fs::remove_file(path);
        return Ok(true);
    }

    let oldest = rotated_log_path(path, backup_count);
    if oldest.exists() {
        let _ = fs::remove_file(&oldest);
    }
    for idx in (1..backup_count).rev() {
        let src = rotated_log_path(path, idx);
        if src.exists() {
            fs::rename(&src, rotated_log_path(path, idx + 1))?;
        }
    }
    let first = rotated_log_path(path, 1);
    fs::rename(path, &first)?;
    info!(
        "Rotated {} -> {} (max_bytes={}, backups={})",
        path.file_name().and_then(|s| s.to_str()).unwrap_or(""),
        first.file_name().and_then(|s| s.to_str()).unwrap_or(""),
        max_bytes,
        backup_count
    );
    Ok(true)
}

pub fn is_duplicate_reading(rec: &G7GlucoseReading, existing: &[G7GlucoseReading]) -> bool {
    let seq = rec.sequence;
    let rts = rec.effective_reading_ts();
    let raw = rec.raw_hex.as_str();
    let rec_addr = rec.sensor_address.as_deref();
    let rec_dt = parse_utc(rec.effective_utc());

    for ex in existing {
        // Cross-source / cross-sensor wall-clock dedup (e.g. migrating from direct G7 BLE to
        // Tandem pump BLE for the same live sensor): if two records fall within ±30s of the same
        // wall-clock UTC timestamp and report the same glucose (or same non-glucose state), treat
        // them as the same reading. (30s is well under Libre 3+'s 60s cadence.)
        if let (Some(d1), Some(d2)) = (rec_dt, parse_utc(ex.effective_utc())) {
            if (d1 - d2).num_seconds().abs() <= 30 {
                if rec.glucose_mgdl.is_some() && rec.glucose_mgdl == ex.glucose_mgdl {
                    return true;
                }
                if rec.glucose_mgdl.is_none()
                    && ex.glucose_mgdl.is_none()
                    && rec.state_code == ex.state_code
                {
                    return true;
                }
            }
        }

        // Different physical sensors can never collide on sensor-relative sequence or uptime clock
        // (each G7 resets seq & clock to 0; Tandem pump uses Jan-1-2008 epoch).
        match (rec_addr, ex.sensor_address.as_deref()) {
            (Some(a1), Some(a2)) => {
                if !a1.eq_ignore_ascii_case(a2) {
                    continue;
                }
            }
            _ => {
                // Legacy untagged rows: if wall-clock timestamps are >10 min apart, they are not duplicates.
                if let (Some(d1), Some(d2)) = (rec_dt, parse_utc(ex.effective_utc())) {
                    if (d1 - d2).num_seconds().abs() > 600 {
                        continue;
                    }
                }
            }
        }

        if let (Some(s1), Some(s2)) = (seq, ex.sequence) {
            if s1 == s2 {
                return true;
            }
        }
        if let (Some(t1), Some(t2)) = (rts, ex.effective_reading_ts()) {
            if t1.abs_diff(t2) <= 30 {
                return true;
            }
        }
        if !raw.is_empty() && raw == ex.raw_hex {
            return true;
        }
    }
    false
}

/// Filter logged sensor-relative timestamps (`reading_ts_s`) belonging to `sensor_addr`.
///
/// Legacy JSONL rows lacking `sensor_address` are matched by comparing their implied sensor
/// activation time (`effective_utc - reading_ts_s`) against `activation_utc` within ±180s.
pub fn logged_timestamps_for_sensor(
    readings: &[G7GlucoseReading],
    sensor_addr: &str,
    activation_utc: DateTime<Utc>,
) -> Vec<u32> {
    readings
        .iter()
        .filter_map(|r| {
            let rts = r.effective_reading_ts()?;
            if let Some(ref addr) = r.sensor_address {
                if addr.eq_ignore_ascii_case(sensor_addr) {
                    return Some(rts);
                }
                return None;
            }
            let r_dt = parse_utc(r.effective_utc())?;
            let implied_act = r_dt - chrono::Duration::seconds(rts as i64);
            if (implied_act - activation_utc).num_seconds().abs() <= 180 {
                Some(rts)
            } else {
                None
            }
        })
        .collect()
}

pub fn sort_readings(readings: &mut [G7GlucoseReading]) {
    readings.sort_by(|a, b| {
        a.effective_utc()
            .cmp(b.effective_utc())
            .then_with(|| a.effective_reading_ts().cmp(&b.effective_reading_ts()))
    });
}

/// Load recent readings from `path` (seamlessly bridging `path.1` after a log rollover
/// or if `path.1` contains newer records than `path`'s oldest loaded entry).
pub fn load_jsonl_readings(
    path: Option<&Path>,
    include_previous: bool,
    max_records: usize,
) -> Vec<G7GlucoseReading> {
    let Some(p) = path else {
        return Vec::new();
    };
    let mut current = read_jsonl_file(p, Some(max_records));
    sort_readings(&mut current);
    let mut combined = current.clone();
    if include_previous {
        let prev_path = rotated_log_path(p, 1);
        let need_prev = if !prev_path.exists() {
            false
        } else if current.len() < max_records {
            true
        } else {
            // Also bridge `.1` if its newest entry is newer than `current`'s oldest loaded entry
            let cur_oldest = current.first().map(|r| r.effective_utc());
            let prev_newest = read_jsonl_file(&prev_path, Some(1))
                .pop()
                .map(|r| r.effective_utc().to_string());
            matches!((cur_oldest, prev_newest.as_deref()), (Some(co), Some(pn)) if pn > co)
        };
        if need_prev {
            let prev_recs = read_jsonl_file(&prev_path, Some(max_records));
            if !prev_recs.is_empty() {
                let mut deduped = prev_recs;
                for rec in current {
                    if !is_duplicate_reading(&rec, &deduped) {
                        deduped.push(rec);
                    }
                }
                combined = deduped;
            }
        }
    }
    sort_readings(&mut combined);
    if combined.len() > max_records {
        combined = combined.split_off(combined.len() - max_records);
    }
    combined
}

/// Deduplicate new readings against `existing` (by sequence or ±30s sensor timestamp), roll if oversized, and append.
///
/// If historical backfill inserts records older than the newest logged record, rewrites the active
/// JSONL file atomically in chronological order so tail readers (`sugarbar`, `sugard`) always see
/// the most recent readings at the end of the file.
pub fn merge_and_write_jsonl(
    path: Option<&Path>,
    existing: &[G7GlucoseReading],
    new_readings: &[G7GlucoseReading],
    max_bytes: u64,
    backup_count: usize,
) -> std::io::Result<Vec<G7GlucoseReading>> {
    let mut merged = existing.to_vec();
    let newest_existing_utc = merged
        .iter()
        .map(|r| r.effective_utc())
        .max()
        .map(String::from);

    let mut sorted_new = new_readings.to_vec();
    sorted_new.sort_by_key(|r| (r.reading_ts_s.unwrap_or(r.timestamp_s), r.sequence.unwrap_or(0)));

    let mut to_add = Vec::new();
    for r in sorted_new {
        if !is_duplicate_reading(&r, &merged) {
            merged.push(r.clone());
            to_add.push(r);
        }
    }

    if let Some(p) = path {
        if !to_add.is_empty() {
            if let Some(parent) = p.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            let has_older = newest_existing_utc
                .as_deref()
                .and_then(parse_utc)
                .map(|max_dt| {
                    to_add.iter().any(|r| {
                        parse_utc(r.effective_utc())
                            .map(|d| (max_dt - d).num_seconds() > 300)
                            .unwrap_or(false)
                    })
                })
                .unwrap_or(false);

            if has_older && p.exists() {
                let mut all = read_jsonl_file(p, None);
                for rec in &to_add {
                    if !is_duplicate_reading(rec, &all) {
                        all.push(rec.clone());
                    }
                }
                sort_readings(&mut all);
                let tmp_path = p.with_file_name(format!(
                    ".{}.tmp.{}",
                    p.file_name().and_then(|s| s.to_str()).unwrap_or("glucose.jsonl"),
                    std::process::id()
                ));
                let mut file = OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(&tmp_path)?;
                for rec in &all {
                    let line = serde_json::to_string(rec)
                        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
                    writeln!(file, "{line}")?;
                }
                file.sync_all()?;
                fs::rename(&tmp_path, p)?;
            } else {
                let _ = rotate_jsonl_if_needed(p, max_bytes, backup_count)?;
                let mut file = OpenOptions::new().create(true).append(true).open(p)?;
                for rec in &to_add {
                    let line = serde_json::to_string(rec)
                        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
                    writeln!(file, "{line}")?;
                }
            }
        }
    }

    sort_readings(&mut merged);
    if merged.len() > MAX_MEMORY_READINGS {
        merged = merged.split_off(merged.len() - MAX_MEMORY_READINGS);
    }
    Ok(merged)
}

/// Return the newest missing `(start_s, end_s)` backfill chunk within `[min_start_s, end_s]`.
///
/// Detects tail gaps, interior holes (newest-first), and leading history gaps,
/// chunking large holes to `max_chunk_s` (default 6h) per wake-up.
pub fn find_backfill_gap(
    logged_ts: &[u32],
    min_start_s: u32,
    end_s: u32,
    max_chunk_s: u32,
    skip_gaps: &HashSet<(u32, u32)>,
) -> Option<(u32, u32)> {
    if end_s.saturating_sub(min_start_s) < 240 {
        return None;
    }

    let chunk = |gs_in: u32, ge_in: u32| -> Option<(u32, u32)> {
        let mut gs = gs_in.max(min_start_s);
        let ge = ge_in.min(end_s);
        if ge.saturating_sub(gs) < 240 {
            return None;
        }
        if max_chunk_s > 0 && ge - gs > max_chunk_s {
            gs = ge - max_chunk_s;
        }
        let pair = (gs, ge);
        if skip_gaps.contains(&pair) {
            None
        } else {
            Some(pair)
        }
    };

    let upper = end_s.saturating_add(300);
    let pts: Vec<u32> = logged_ts
        .iter()
        .copied()
        .filter(|&t| t >= min_start_s && t <= upper)
        .collect::<BTreeSet<u32>>()
        .into_iter()
        .collect();

    if pts.is_empty() {
        return chunk(min_start_s, end_s);
    }

    // 1. Tail gap between newest logged reading and current reading (end_s + 60)
    let last = *pts.last().unwrap();
    if end_s.saturating_add(60).saturating_sub(last) > 450 {
        if let Some(cand) = chunk(last.saturating_add(60), end_s) {
            return Some(cand);
        }
    }

    // 2. Interior holes (newest first) where consecutive readings are > 7.5 min apart
    for idx in (1..pts.len()).rev() {
        if pts[idx].saturating_sub(pts[idx - 1]) > 450 {
            if let Some(cand) = chunk(pts[idx - 1].saturating_add(60), pts[idx].saturating_sub(60)) {
                return Some(cand);
            }
        }
    }

    // 3. Leading gap before oldest logged reading within [min_start_s, end_s]
    let first = pts[0];
    if first.saturating_sub(min_start_s) > 450 {
        if let Some(cand) = chunk(min_start_s, first.saturating_sub(60)) {
            return Some(cand);
        }
    }

    None
}

/// File metadata signature `(ino, mtime_sec, mtime_nsec, size)` for fast change detection in watch mode.
pub fn file_sig(path: &Path) -> Option<(u64, i64, i64, u64)> {
    let st = fs::metadata(path).ok()?;
    Some((st.ino(), st.mtime(), st.mtime_nsec(), st.size()))
}
