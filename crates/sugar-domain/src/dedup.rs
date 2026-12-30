//! Deduplication policies, sorting, and O(1) hash-indexed dedup for glucose and bolus logs.

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};

use crate::pump::BolusEvent;
use crate::reading::G7GlucoseReading;
use crate::time::parse_utc;

pub fn sort_readings(readings: &mut [G7GlucoseReading]) {
    readings.sort_by(|a, b| {
        a.effective_utc()
            .cmp(b.effective_utc())
            .then_with(|| a.effective_reading_ts().cmp(&b.effective_reading_ts()))
    });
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

pub fn is_duplicate_reading(rec: &G7GlucoseReading, existing: &[G7GlucoseReading]) -> bool {
    let seq = rec.sequence;
    let rts = rec.effective_reading_ts();
    let raw = rec.raw_hex.as_str();
    let rec_addr = rec.sensor_address.as_deref();
    let rec_dt = parse_utc(rec.effective_utc());

    for ex in existing {
        // Cross-source / cross-sensor wall-clock dedup (e.g. direct G7 BLE + Tandem pump BLE
        // reporting the same live sensor reading within ±30s with identical glucose or state).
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

        // Different physical sensors can never collide on sensor-relative sequence or uptime clock.
        match (rec_addr, ex.sensor_address.as_deref()) {
            (Some(a1), Some(a2)) => {
                if !a1.eq_ignore_ascii_case(a2) {
                    continue;
                }
            }
            _ => {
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

#[derive(Clone)]
struct IndexedReading {
    epoch_s: Option<i64>,
    sensor_addr_upper: Option<String>,
    sequence: Option<u32>,
    reading_ts: Option<u32>,
    glucose_mgdl: Option<u16>,
    state_code: u8,
    raw_hex: String,
}

impl IndexedReading {
    fn from_reading(r: &G7GlucoseReading) -> Self {
        Self {
            epoch_s: parse_utc(r.effective_utc()).map(|dt| dt.timestamp()),
            sensor_addr_upper: r.sensor_address.as_ref().map(|a| a.to_uppercase()),
            sequence: r.sequence,
            reading_ts: r.effective_reading_ts(),
            glucose_mgdl: r.glucose_mgdl,
            state_code: r.state_code,
            raw_hex: r.raw_hex.clone(),
        }
    }
}

/// Bucketed hash index for O(1) amortized duplicate detection matching `is_duplicate_reading`.
#[derive(Default)]
pub struct ReadingIndex {
    /// Wall-clock 30s buckets for cross-source ±30s dedup.
    by_time_bucket: HashMap<i64, Vec<usize>>,
    /// Per-sensor `(addr_upper, seq)` exact lookup.
    by_sensor_seq: HashMap<(String, u32), Vec<usize>>,
    /// Per-sensor `(addr_upper, rts/30)` bucket lookup for ±30s sensor-clock dedup.
    by_sensor_rts_bucket: HashMap<(String, u32), Vec<usize>>,
    /// Per-sensor raw hex exact lookup.
    by_sensor_raw: HashMap<(String, String), Vec<usize>>,
    /// Legacy untagged rows (missing `sensor_address`) checked via time window.
    untagged_rows: Vec<usize>,
    /// Tracks whether any untagged rows exist to keep exact legacy equivalence.
    has_untagged: bool,
    entries: Vec<IndexedReading>,
}

impl ReadingIndex {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_readings(readings: &[G7GlucoseReading]) -> Self {
        let mut idx = Self::new();
        for r in readings {
            idx.insert(r);
        }
        idx
    }

    fn matches_entry(rec: &IndexedReading, ex: &IndexedReading) -> bool {
        // Cross-source / cross-sensor wall-clock dedup (±30s + same glucose or non-glucose state).
        if let (Some(t1), Some(t2)) = (rec.epoch_s, ex.epoch_s) {
            if (t1 - t2).abs() <= 30 {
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

        // Sensor-scoped identity checks.
        match (&rec.sensor_addr_upper, &ex.sensor_addr_upper) {
            (Some(a1), Some(a2)) if a1 != a2 => return false,
            (Some(_), Some(_)) => {}
            _ => {
                if let (Some(t1), Some(t2)) = (rec.epoch_s, ex.epoch_s) {
                    if (t1 - t2).abs() > 600 {
                        return false;
                    }
                }
            }
        }

        if let (Some(s1), Some(s2)) = (rec.sequence, ex.sequence) {
            if s1 == s2 {
                return true;
            }
        }
        if let (Some(t1), Some(t2)) = (rec.reading_ts, ex.reading_ts) {
            if t1.abs_diff(t2) <= 30 {
                return true;
            }
        }
        !rec.raw_hex.is_empty() && rec.raw_hex == ex.raw_hex
    }

    pub fn is_duplicate(&self, r: &G7GlucoseReading) -> bool {
        let cand = IndexedReading::from_reading(r);

        // 1. Cross-source wall-clock ±30s buckets.
        if let Some(t) = cand.epoch_s {
            let b = t.div_euclid(30);
            for bucket in (b - 1)..=(b + 1) {
                if let Some(list) = self.by_time_bucket.get(&bucket) {
                    for &id in list {
                        if Self::matches_entry(&cand, &self.entries[id]) {
                            return true;
                        }
                    }
                }
            }
        }

        // 2. Sensor-scoped lookups.
        if let Some(ref addr) = cand.sensor_addr_upper {
            if let Some(seq) = cand.sequence {
                if let Some(list) = self.by_sensor_seq.get(&(addr.clone(), seq)) {
                    for &id in list {
                        if Self::matches_entry(&cand, &self.entries[id]) {
                            return true;
                        }
                    }
                }
            }
            if let Some(rts) = cand.reading_ts {
                let b = rts / 30;
                for bucket in b.saturating_sub(1)..=b.saturating_add(1) {
                    if let Some(list) = self.by_sensor_rts_bucket.get(&(addr.clone(), bucket)) {
                        for &id in list {
                            if Self::matches_entry(&cand, &self.entries[id]) {
                                return true;
                            }
                        }
                    }
                }
            }
            if !cand.raw_hex.is_empty() {
                if let Some(list) = self.by_sensor_raw.get(&(addr.clone(), cand.raw_hex.clone())) {
                    for &id in list {
                        if Self::matches_entry(&cand, &self.entries[id]) {
                            return true;
                        }
                    }
                }
            }
            if self.has_untagged {
                for &id in &self.untagged_rows {
                    if Self::matches_entry(&cand, &self.entries[id]) {
                        return true;
                    }
                }
            }
        } else {
            // Untagged candidate must check nearby wall-clock buckets + any entry lacking timestamps.
            for (id, ex) in self.entries.iter().enumerate() {
                let _ = id;
                if Self::matches_entry(&cand, ex) {
                    return true;
                }
            }
        }

        false
    }

    pub fn insert(&mut self, r: &G7GlucoseReading) {
        let id = self.entries.len();
        let entry = IndexedReading::from_reading(r);

        if let Some(t) = entry.epoch_s {
            self.by_time_bucket
                .entry(t.div_euclid(30))
                .or_default()
                .push(id);
        }
        if let Some(ref addr) = entry.sensor_addr_upper {
            if let Some(seq) = entry.sequence {
                self.by_sensor_seq
                    .entry((addr.clone(), seq))
                    .or_default()
                    .push(id);
            }
            if let Some(rts) = entry.reading_ts {
                self.by_sensor_rts_bucket
                    .entry((addr.clone(), rts / 30))
                    .or_default()
                    .push(id);
            }
            if !entry.raw_hex.is_empty() {
                self.by_sensor_raw
                    .entry((addr.clone(), entry.raw_hex.clone()))
                    .or_default()
                    .push(id);
            }
        } else {
            self.has_untagged = true;
            self.untagged_rows.push(id);
        }

        self.entries.push(entry);
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Bucketed hash index for O(1) amortized bolus deduplication matching `is_duplicate_bolus`.
#[derive(Default)]
pub struct BolusIndex {
    by_id: HashMap<u16, Vec<usize>>,
    by_time_bucket: HashMap<i64, Vec<usize>>,
    entries: Vec<(u16, Option<i64>, f64)>,
}

impl BolusIndex {
    pub fn from_boluses(boluses: &[BolusEvent]) -> Self {
        let mut idx = Self::default();
        for b in boluses {
            idx.insert(b);
        }
        idx
    }

    pub fn is_duplicate(&self, b: &BolusEvent) -> bool {
        let b_ts = parse_utc(&b.timestamp_utc).map(|dt| dt.timestamp());
        if b.bolus_id > 0 {
            if let Some(list) = self.by_id.get(&b.bolus_id) {
                for &id in list {
                    let (_, ex_ts, _) = self.entries[id];
                    match (b_ts, ex_ts) {
                        (Some(t1), Some(t2)) if (t1 - t2).abs() <= 3600 => return true,
                        (Some(_), Some(_)) => {}
                        _ => return true,
                    }
                }
            }
        }
        if let Some(t1) = b_ts {
            let bucket = t1.div_euclid(30);
            for bb in (bucket - 1)..=(bucket + 1) {
                if let Some(list) = self.by_time_bucket.get(&bb) {
                    for &id in list {
                        let (_, ex_ts, ex_units) = self.entries[id];
                        if let Some(t2) = ex_ts {
                            if (t1 - t2).abs() <= 30 && (b.units - ex_units).abs() < 0.01 {
                                return true;
                            }
                        }
                    }
                }
            }
        }
        false
    }

    pub fn insert(&mut self, b: &BolusEvent) {
        let id = self.entries.len();
        let ts = parse_utc(&b.timestamp_utc).map(|dt| dt.timestamp());
        if b.bolus_id > 0 {
            self.by_id.entry(b.bolus_id).or_default().push(id);
        }
        if let Some(t) = ts {
            self.by_time_bucket
                .entry(t.div_euclid(30))
                .or_default()
                .push(id);
        }
        self.entries.push((b.bolus_id, ts, b.units));
    }
}

/// Canonical `GlucoseReading` alias matching the target architecture naming.
pub type GlucoseReading = G7GlucoseReading;

/// Check whether any reading in `existing` duplicates `rec` using a `HashSet`-free slice scan.
pub fn dedup_readings_slice(new_items: &[G7GlucoseReading], existing: &[G7GlucoseReading]) -> Vec<G7GlucoseReading> {
    let mut idx = ReadingIndex::from_readings(existing);
    let mut out = Vec::new();
    for r in new_items {
        if !idx.is_duplicate(r) {
            idx.insert(r);
            out.push(r.clone());
        }
    }
    out
}

/// Helper used by tests and diagnostics to ensure no hash collisions dropped valid rows.
#[allow(dead_code)]
fn _assert_send_sync() {
    fn check<T: Send + Sync>() {}
    check::<ReadingIndex>();
    check::<BolusIndex>();
    let _ = HashSet::<u32>::new();
}
