//! Indexed, rollover-policy-aware JSONL log stores for glucose readings and boluses.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use crate::domain::dedup::{sort_readings, BolusIndex, ReadingIndex};
use crate::domain::pump::BolusEvent;
use crate::domain::time::parse_utc;
use crate::protocol::G7GlucoseReading;
use crate::storage::{
    load_boluses, load_jsonl_readings, repack_boluses_by_size, repack_jsonl_by_size,
    rotate_jsonl_if_needed, MAX_MEMORY_BOLUSES, MAX_MEMORY_READINGS,
};

/// RAII guard preventing automatic log rollover while deep backfill or gap-fill is running.
pub struct RolloverHold {
    holds: Arc<AtomicUsize>,
}

impl Drop for RolloverHold {
    fn drop(&mut self) {
        self.holds.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Indexed glucose JSONL store replacing O(n*m) dedup and the `live_max_bytes = 0` convention.
pub struct GlucoseLogStore {
    path: PathBuf,
    max_bytes: u64,
    backup_count: usize,
    readings: Vec<G7GlucoseReading>,
    index: ReadingIndex,
    rollover_holds: Arc<AtomicUsize>,
}

impl GlucoseLogStore {
    pub fn open(path: PathBuf, max_bytes: u64, backup_count: usize) -> Self {
        let readings = load_jsonl_readings(Some(&path), true, MAX_MEMORY_READINGS);
        let index = ReadingIndex::from_readings(&readings);
        Self {
            path,
            max_bytes,
            backup_count,
            readings,
            index,
            rollover_holds: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn readings(&self) -> &[G7GlucoseReading] {
        &self.readings
    }

    pub fn hold_rollover(&self) -> RolloverHold {
        self.rollover_holds.fetch_add(1, Ordering::AcqRel);
        RolloverHold {
            holds: Arc::clone(&self.rollover_holds),
        }
    }

    fn effective_max_bytes(&self) -> u64 {
        if self.rollover_holds.load(Ordering::Acquire) > 0 {
            0
        } else {
            self.max_bytes
        }
    }

    /// Append deduplicated readings using the O(1) hash index; returns only newly inserted rows.
    pub fn append(&mut self, items: &[G7GlucoseReading]) -> io::Result<Vec<G7GlucoseReading>> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        let newest_existing_utc = self
            .readings
            .iter()
            .map(|r| r.effective_utc())
            .max()
            .and_then(parse_utc);

        let mut sorted_new = items.to_vec();
        sorted_new.sort_by_key(|r| (r.reading_ts_s.unwrap_or(r.timestamp_s), r.sequence.unwrap_or(0)));

        let mut to_add = Vec::new();
        for r in sorted_new {
            if !self.index.is_duplicate(&r) {
                self.index.insert(&r);
                self.readings.push(r.clone());
                to_add.push(r);
            }
        }
        if to_add.is_empty() {
            return Ok(Vec::new());
        }

        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let has_older = newest_existing_utc
            .map(|max_dt| {
                to_add.iter().any(|r| {
                    parse_utc(r.effective_utc())
                        .map(|d| (max_dt - d).num_seconds() > 300)
                        .unwrap_or(false)
                })
            })
            .unwrap_or(false);

        if has_older && self.path.exists() {
            let mut all = read_all_glucose(&self.path);
            let mut file_idx = ReadingIndex::from_readings(&all);
            for rec in &to_add {
                if !file_idx.is_duplicate(rec) {
                    file_idx.insert(rec);
                    all.push(rec.clone());
                }
            }
            sort_readings(&mut all);
            write_all_json_lines(&self.path, &all)?;
        } else {
            let _ = rotate_jsonl_if_needed(&self.path, self.effective_max_bytes(), self.backup_count)?;
            let mut file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.path)?;
            for rec in &to_add {
                let line = serde_json::to_string(rec)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                writeln!(file, "{line}")?;
            }
        }

        sort_readings(&mut self.readings);
        if self.readings.len() > MAX_MEMORY_READINGS {
            self.readings = self
                .readings
                .split_off(self.readings.len() - MAX_MEMORY_READINGS);
            self.index = ReadingIndex::from_readings(&self.readings);
        }
        Ok(to_add)
    }

    pub fn repack_if_idle(&self) -> io::Result<usize> {
        if self.rollover_holds.load(Ordering::Acquire) > 0 || self.max_bytes == 0 {
            return Ok(0);
        }
        repack_jsonl_by_size(&self.path, self.max_bytes, self.backup_count)
    }

    pub fn repack_now(&self) -> io::Result<usize> {
        if self.max_bytes == 0 {
            return Ok(0);
        }
        repack_jsonl_by_size(&self.path, self.max_bytes, self.backup_count)
    }
}

/// Indexed bolus JSONL store sharing the same rollover-hold discipline as `GlucoseLogStore`.
pub struct BolusLogStore {
    path: PathBuf,
    max_bytes: u64,
    backup_count: usize,
    boluses: Vec<BolusEvent>,
    index: BolusIndex,
    rollover_holds: Arc<AtomicUsize>,
}

impl BolusLogStore {
    pub fn open(path: PathBuf, max_bytes: u64, backup_count: usize) -> Self {
        let boluses = load_boluses(&path, MAX_MEMORY_BOLUSES);
        let index = BolusIndex::from_boluses(&boluses);
        Self {
            path,
            max_bytes,
            backup_count,
            boluses,
            index,
            rollover_holds: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub fn boluses(&self) -> &[BolusEvent] {
        &self.boluses
    }

    pub fn hold_rollover(&self) -> RolloverHold {
        self.rollover_holds.fetch_add(1, Ordering::AcqRel);
        RolloverHold {
            holds: Arc::clone(&self.rollover_holds),
        }
    }

    fn effective_max_bytes(&self) -> u64 {
        if self.rollover_holds.load(Ordering::Acquire) > 0 {
            0
        } else {
            self.max_bytes
        }
    }

    pub fn append(&mut self, items: &[BolusEvent]) -> io::Result<Vec<BolusEvent>> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        let newest_existing_utc = self
            .boluses
            .iter()
            .map(|b| b.timestamp_utc.as_str())
            .max()
            .and_then(parse_utc);

        let mut sorted_new = items.to_vec();
        sorted_new.sort_by(|a, b| a.timestamp_utc.cmp(&b.timestamp_utc));

        let mut to_add = Vec::new();
        for b in sorted_new {
            if !self.index.is_duplicate(&b) {
                self.index.insert(&b);
                self.boluses.push(b.clone());
                to_add.push(b);
            }
        }
        if to_add.is_empty() {
            return Ok(Vec::new());
        }

        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let has_older = newest_existing_utc
            .map(|max_dt| {
                to_add.iter().any(|b| {
                    parse_utc(&b.timestamp_utc)
                        .map(|d| (max_dt - d).num_seconds() > 300)
                        .unwrap_or(false)
                })
            })
            .unwrap_or(false);

        if has_older && self.path.exists() {
            let mut all = read_all_boluses(&self.path);
            let mut file_idx = BolusIndex::from_boluses(&all);
            for b in &to_add {
                if !file_idx.is_duplicate(b) {
                    file_idx.insert(b);
                    all.push(b.clone());
                }
            }
            all.sort_by(|a, b| a.timestamp_utc.cmp(&b.timestamp_utc));
            write_all_json_lines(&self.path, &all)?;
        } else {
            let _ = rotate_jsonl_if_needed(&self.path, self.effective_max_bytes(), self.backup_count)?;
            let mut file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.path)?;
            for b in &to_add {
                let line = serde_json::to_string(b)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                writeln!(file, "{line}")?;
            }
        }

        self.boluses.sort_by(|a, b| a.timestamp_utc.cmp(&b.timestamp_utc));
        if self.boluses.len() > MAX_MEMORY_BOLUSES {
            self.boluses = self
                .boluses
                .split_off(self.boluses.len() - MAX_MEMORY_BOLUSES);
            self.index = BolusIndex::from_boluses(&self.boluses);
        }
        Ok(to_add)
    }

    pub fn repack_now(&self) -> io::Result<usize> {
        if self.max_bytes == 0 {
            return Ok(0);
        }
        repack_boluses_by_size(&self.path, self.max_bytes, self.backup_count)
    }
}

fn read_all_glucose(path: &Path) -> Vec<G7GlucoseReading> {
    let Ok(bytes) = fs::read(path) else {
        return Vec::new();
    };
    String::from_utf8_lossy(&bytes)
        .lines()
        .filter_map(|l| {
            let t = l.trim();
            (!t.is_empty()).then(|| serde_json::from_str(t).ok()).flatten()
        })
        .collect()
}

fn read_all_boluses(path: &Path) -> Vec<BolusEvent> {
    let Ok(bytes) = fs::read(path) else {
        return Vec::new();
    };
    String::from_utf8_lossy(&bytes)
        .lines()
        .filter_map(|l| {
            let t = l.trim();
            (!t.is_empty()).then(|| serde_json::from_str(t).ok()).flatten()
        })
        .collect()
}

fn write_all_json_lines<T: serde::Serialize>(path: &Path, items: &[T]) -> io::Result<()> {
    let tmp = path.with_file_name(format!(
        ".{}.tmp.{}",
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("log.jsonl"),
        std::process::id()
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp)?;
    for item in items {
        let line = serde_json::to_string(item)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        writeln!(file, "{line}")?;
    }
    file.sync_all()?;
    fs::rename(&tmp, path)?;
    Ok(())
}
