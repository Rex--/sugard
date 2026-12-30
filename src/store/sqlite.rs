//! Minimal 3NF SQLite storage adapter (`~/.sugar/sugar.db`, WAL mode).
//!
//! Stores readings, boluses, change-only pump telemetry, normalized `sensor_sessions`,
//! transactional Tandem `fetched_seq_ranges` / `pending_history_gaps`, and runtime metadata.
//! Pairing secrets remain separate in `credentials.json` (`0600`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, TimeZone, Utc};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::domain::gaps::{merge_ranges, resolve_history_gap};
use crate::domain::glucose::{trend_arrow, MGDL_PER_MMOL};
use crate::domain::pump::{BolusEvent, PumpState, PumpTelemetryPatch};
use crate::domain::reading::{state_name_for_code, G7GlucoseReading};
use crate::domain::sensor::{SensorInfoPatch, SensorState};
use crate::domain::source::SourceKind;
use crate::domain::time::{fmt_utc, parse_utc};
use crate::storage::PairRequest;

pub const SCHEMA_VERSION: i32 = 1;

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sensor_sessions (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    sensor_type      TEXT,
    sensor_address   TEXT,
    name             TEXT,
    code             TEXT,
    started_epoch_s  INTEGER,
    duration_s       INTEGER,
    ended_epoch_s    INTEGER,
    state            TEXT,
    hw_meta_json     TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_sessions_addr_start
    ON sensor_sessions (UPPER(sensor_address), started_epoch_s)
    WHERE sensor_address IS NOT NULL AND started_epoch_s IS NOT NULL;

CREATE TABLE IF NOT EXISTS readings (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id        INTEGER REFERENCES sensor_sessions(id),
    epoch_s           INTEGER NOT NULL,
    received_epoch_s  INTEGER,
    reading_ts_s      INTEGER,
    sequence          INTEGER,
    glucose_mgdl      INTEGER,
    state_code        INTEGER NOT NULL DEFAULT 6,
    trend_mgdl_min    REAL,
    trend_arrow       TEXT,
    predicted_mgdl    INTEGER,
    source            TEXT    NOT NULL,
    is_backfill       INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_readings_epoch
    ON readings (epoch_s DESC, reading_ts_s DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_readings_session_seq
    ON readings (session_id, sequence)
    WHERE session_id IS NOT NULL AND sequence IS NOT NULL;

CREATE TABLE IF NOT EXISTS boluses (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    epoch_s   INTEGER NOT NULL,
    bolus_id  INTEGER NOT NULL DEFAULT 0,
    units     REAL    NOT NULL,
    is_auto   INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_boluses_epoch
    ON boluses (epoch_s DESC);
CREATE INDEX IF NOT EXISTS idx_boluses_id_epoch
    ON boluses (bolus_id, epoch_s);

CREATE TABLE IF NOT EXISTS pump_telemetry (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    epoch_s                 INTEGER NOT NULL,
    session_id              INTEGER REFERENCES sensor_sessions(id),
    battery_pct             INTEGER,
    charging                INTEGER,
    iob_units               REAL,
    iob_time_remaining_s    INTEGER,
    remaining_insulin_units INTEGER,
    current_basal_rate      REAL,
    profile_basal_rate      REAL,
    control_iq_mode         TEXT,
    ap_control_state        TEXT
);

CREATE INDEX IF NOT EXISTS idx_pump_telemetry_epoch
    ON pump_telemetry (epoch_s DESC);

CREATE TABLE IF NOT EXISTS pump_info (
    id          INTEGER PRIMARY KEY CHECK (id = 1),
    address     TEXT,
    name        TEXT,
    api_version TEXT,
    serial_num  INTEGER,
    pump_rev    TEXT
);

CREATE TABLE IF NOT EXISTS fetched_seq_ranges (
    lo INTEGER NOT NULL,
    hi INTEGER NOT NULL,
    PRIMARY KEY (lo, hi)
);

CREATE TABLE IF NOT EXISTS pending_history_gaps (
    lo INTEGER NOT NULL,
    hi INTEGER NOT NULL,
    PRIMARY KEY (lo, hi)
);

CREATE TABLE IF NOT EXISTS link_status (
    source  TEXT    PRIMARY KEY,
    status  TEXT    NOT NULL,
    epoch_s INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS active_sources (
    source TEXT PRIMARY KEY
);
"#;

#[derive(Debug, Error)]
pub enum DbError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unsupported schema version {0} (expected {SCHEMA_VERSION})")]
    BadSchemaVersion(i32),
}

pub type DbResult<T> = Result<T, DbError>;

/// Map legacy/driver source strings into normalized `(backend, is_backfill)`.
pub fn normalize_source(raw: &str) -> (String, bool) {
    match raw.trim().to_ascii_lowercase().as_str() {
        "live" | "g7" | "g7_live" => ("g7".into(), false),
        "backfill" | "g7_backfill" => ("g7".into(), true),
        "pump" | "tandem" | "tandem_live" => ("tandem".into(), false),
        "pump_history" | "tandem_history" | "tandem_backfill" => ("tandem".into(), true),
        "" => ("g7".into(), false),
        other => (other.to_string(), false),
    }
}

/// Convert normalized `(source, is_backfill)` back to the display string used by UI formatters.
pub fn denormalize_source(source: &str, is_backfill: bool) -> String {
    match (source, is_backfill) {
        ("g7", false) => "live".into(),
        ("g7", true) => "backfill".into(),
        ("tandem", false) => "pump".into(),
        ("tandem", true) => "pump_history".into(),
        (s, false) => s.to_string(),
        (s, true) => format!("{s}_backfill"),
    }
}

fn epoch_to_utc(epoch_s: i64) -> String {
    Utc.timestamp_opt(epoch_s, 0)
        .single()
        .map(fmt_utc)
        .unwrap_or_default()
}

fn parse_epoch(raw: &str) -> Option<i64> {
    parse_utc(raw).map(|dt| dt.timestamp())
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn opt_f64_eq(a: Option<f64>, b: Option<f64>) -> bool {
    match (a, b) {
        (Some(x), Some(y)) => (x - y).abs() < 1e-6,
        (None, None) => true,
        _ => false,
    }
}

#[derive(Debug, Clone, Default)]
struct PumpInfoRow {
    address: Option<String>,
    name: Option<String>,
    api_version: Option<String>,
    serial_num: Option<u32>,
    pump_rev: Option<String>,
}

#[derive(Debug, Clone, Default)]
struct SessionSummaryRow {
    sensor_type: Option<String>,
    started_epoch_s: Option<i64>,
    duration_s: Option<i64>,
    state: Option<String>,
}

#[derive(Debug, Clone, Default)]
struct TelemetryRow {
    session_id: Option<i64>,
    battery_pct: Option<u8>,
    charging: Option<bool>,
    iob_units: Option<f64>,
    iob_time_remaining_s: Option<u32>,
    remaining_insulin_units: Option<u16>,
    current_basal_rate: Option<f64>,
    profile_basal_rate: Option<f64>,
    control_iq_mode: Option<String>,
    ap_control_state: Option<String>,
}

impl TelemetryRow {
    fn same_values(&self, other: &Self) -> bool {
        self.session_id == other.session_id
            && self.battery_pct == other.battery_pct
            && self.charging == other.charging
            && opt_f64_eq(self.iob_units, other.iob_units)
            && self.iob_time_remaining_s == other.iob_time_remaining_s
            && self.remaining_insulin_units == other.remaining_insulin_units
            && opt_f64_eq(self.current_basal_rate, other.current_basal_rate)
            && opt_f64_eq(self.profile_basal_rate, other.profile_basal_rate)
            && self.control_iq_mode == other.control_iq_mode
            && self.ap_control_state == other.ap_control_state
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryExportRow {
    pub updated_utc: String,
    pub epoch_s: i64,
    pub session_id: Option<i64>,
    pub battery_pct: Option<u8>,
    pub charging: Option<bool>,
    pub iob_units: Option<f64>,
    pub iob_time_remaining_s: Option<u32>,
    pub remaining_insulin_units: Option<u16>,
    pub current_basal_rate: Option<f64>,
    pub profile_basal_rate: Option<f64>,
    pub control_iq_mode: Option<String>,
    pub ap_control_state: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportKind {
    Readings,
    Boluses,
    Telemetry,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    Jsonl,
    Csv,
}

/// Thread-safe handle to `~/.sugar/sugar.db` (WAL mode).
#[derive(Clone)]
pub struct SugarDb {
    conn: Arc<Mutex<Connection>>,
    path: PathBuf,
}

impl std::fmt::Debug for SugarDb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SugarDb").field("path", &self.path).finish()
    }
}

impl SugarDb {
    /// Open (creating and initializing schema if needed) in read-write WAL mode (`0600`).
    pub fn open(path: &Path) -> DbResult<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path)?;
        conn.busy_timeout(Duration::from_millis(5000))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;",
        )?;

        let ver: i32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if ver == 0 {
            conn.execute_batch(SCHEMA_SQL)?;
            conn.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        } else if ver != SCHEMA_VERSION {
            return Err(DbError::BadSchemaVersion(ver));
        }

        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            path: path.to_path_buf(),
        })
    }

    /// Open an existing `sugar.db` strictly read-only for `sugarbar`, `--watch`, and `--snapshot`.
    pub fn open_readonly(path: &Path) -> DbResult<Self> {
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.busy_timeout(Duration::from_millis(5000))?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            path: path.to_path_buf(),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Monotonically changes whenever another connection commits to the database (`PRAGMA data_version`).
    pub fn data_version(&self) -> DbResult<i64> {
        let conn = self.conn.lock().unwrap();
        Ok(conn.query_row("PRAGMA data_version", [], |r| r.get(0))?)
    }

    fn set_meta_tx(tx: &Transaction<'_>, key: &str, value: &str) -> DbResult<()> {
        tx.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    fn get_meta_conn(conn: &Connection, key: &str) -> DbResult<Option<String>> {
        Ok(conn
            .query_row("SELECT value FROM meta WHERE key = ?1", params![key], |r| {
                r.get(0)
            })
            .optional()?)
    }

    pub fn get_meta(&self, key: &str) -> DbResult<Option<String>> {
        let conn = self.conn.lock().unwrap();
        Self::get_meta_conn(&conn, key)
    }

    pub fn set_meta(&self, key: &str, value: &str) -> DbResult<()> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        Self::set_meta_tx(&tx, key, value)?;
        tx.commit()?;
        Ok(())
    }

    pub fn delete_meta(&self, key: &str) -> DbResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM meta WHERE key = ?1", params![key])?;
        Ok(())
    }

    pub fn get_daemon_pid(&self) -> DbResult<Option<u32>> {
        Ok(self.get_meta("daemon_pid")?.and_then(|s| s.parse().ok()))
    }

    pub fn set_daemon_pid(&self, pid: Option<u32>) -> DbResult<()> {
        match pid {
            Some(p) => self.set_meta("daemon_pid", &p.to_string()),
            None => self.delete_meta("daemon_pid"),
        }
    }

    pub fn get_active_sensor(&self) -> DbResult<Option<String>> {
        self.get_meta("active_sensor")
    }

    pub fn set_active_sensor(&self, addr: &str) -> DbResult<()> {
        let up = addr.to_uppercase();
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        Self::set_meta_tx(&tx, "active_sensor", &up)?;
        tx.execute(
            "INSERT OR IGNORE INTO active_sources (source) VALUES ('g7')",
            [],
        )?;
        Self::ensure_session_tx(&tx, Some("Dexcom G7"), Some(&up), None, None, None, None)?;
        tx.commit()?;
        Ok(())
    }

    pub fn load_pair_request(&self) -> DbResult<Option<PairRequest>> {
        let Some(raw) = self.get_meta("pair_request")? else {
            return Ok(None);
        };
        Ok(Some(serde_json::from_str(&raw)?))
    }

    pub fn save_pair_request(&self, req: Option<&PairRequest>) -> DbResult<()> {
        match req {
            Some(pr) => {
                let raw = serde_json::to_string(pr)?;
                self.set_meta("pair_request", &raw)
            }
            None => self.delete_meta("pair_request"),
        }
    }

    pub fn set_active_sources(&self, sources: &[SourceKind]) -> DbResult<()> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM active_sources", [])?;
        for s in sources {
            tx.execute(
                "INSERT OR IGNORE INTO active_sources (source) VALUES (?1)",
                params![s.to_string()],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn add_active_source(&self, source: &SourceKind) -> DbResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR IGNORE INTO active_sources (source) VALUES (?1)",
            params![source.to_string()],
        )?;
        Ok(())
    }

    pub fn active_sources(&self) -> DbResult<BTreeSet<SourceKind>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT source FROM active_sources")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = BTreeSet::new();
        for row in rows {
            out.insert(SourceKind::from(row?.as_str()));
        }
        Ok(out)
    }

    pub fn set_link_status(&self, source: &SourceKind, status: &str) -> DbResult<()> {
        let now_s = Utc::now().timestamp();
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let src_s = source.to_string();
        tx.execute(
            "INSERT OR IGNORE INTO active_sources (source) VALUES (?1)",
            params![src_s],
        )?;
        tx.execute(
            "INSERT INTO link_status (source, status, epoch_s) VALUES (?1, ?2, ?3)
             ON CONFLICT(source) DO UPDATE SET status = excluded.status, epoch_s = excluded.epoch_s",
            params![src_s, status, now_s],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn link_statuses(&self) -> DbResult<BTreeMap<String, String>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT source, status FROM link_status")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        let mut out = BTreeMap::new();
        for row in rows {
            let (k, v) = row?;
            out.insert(k, v);
        }
        Ok(out)
    }

    fn ensure_session_tx(
        tx: &Transaction<'_>,
        sensor_type: Option<&str>,
        sensor_address: Option<&str>,
        started_epoch_s: Option<i64>,
        duration_s: Option<u32>,
        state: Option<&str>,
        name: Option<&str>,
    ) -> DbResult<i64> {
        let addr_up = sensor_address.map(|a| a.trim().to_uppercase()).filter(|a| !a.is_empty());

        let existing_id: Option<i64> = match (addr_up.as_deref(), started_epoch_s) {
            (Some(addr), Some(started)) => tx
                .query_row(
                    "SELECT id FROM sensor_sessions
                     WHERE UPPER(sensor_address) = ?1 AND started_epoch_s = ?2
                     LIMIT 1",
                    params![addr, started],
                    |r| r.get(0),
                )
                .optional()?,
            (Some(addr), None) => tx
                .query_row(
                    "SELECT id FROM sensor_sessions
                     WHERE UPPER(sensor_address) = ?1
                     ORDER BY CASE WHEN ended_epoch_s IS NULL THEN 0 ELSE 1 END,
                              COALESCE(started_epoch_s, 0) DESC,
                              id DESC
                     LIMIT 1",
                    params![addr],
                    |r| r.get(0),
                )
                .optional()?,
            (None, Some(started)) => tx
                .query_row(
                    "SELECT id FROM sensor_sessions WHERE started_epoch_s = ?1 LIMIT 1",
                    params![started],
                    |r| r.get(0),
                )
                .optional()?,
            (None, None) => tx
                .query_row(
                    "SELECT id FROM sensor_sessions ORDER BY id DESC LIMIT 1",
                    [],
                    |r| r.get(0),
                )
                .optional()?,
        };

        if let Some(id) = existing_id {
            if sensor_type.is_some()
                || duration_s.is_some()
                || state.is_some()
                || name.is_some()
                || started_epoch_s.is_some()
            {
                tx.execute(
                    "UPDATE sensor_sessions
                     SET sensor_type = COALESCE(?2, sensor_type),
                         duration_s  = COALESCE(?3, duration_s),
                         state       = COALESCE(?4, state),
                         name        = COALESCE(?5, name),
                         started_epoch_s = COALESCE(started_epoch_s, ?6)
                     WHERE id = ?1",
                    params![
                        id,
                        sensor_type,
                        duration_s.map(|d| d as i64),
                        state,
                        name,
                        started_epoch_s,
                    ],
                )?;
            }
            return Ok(id);
        }

        // If starting a new known session on the same address, close any previous active session.
        if let (Some(addr), Some(started)) = (addr_up.as_deref(), started_epoch_s) {
            tx.execute(
                "UPDATE sensor_sessions
                 SET ended_epoch_s = ?2
                 WHERE UPPER(sensor_address) = ?1 AND ended_epoch_s IS NULL AND COALESCE(started_epoch_s, 0) < ?2",
                params![addr, started],
            )?;
        }

        tx.execute(
            "INSERT INTO sensor_sessions (sensor_type, sensor_address, name, started_epoch_s, duration_s, state)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                sensor_type,
                addr_up,
                name,
                started_epoch_s,
                duration_s.map(|d| d as i64),
                state,
            ],
        )?;
        Ok(tx.last_insert_rowid())
    }

    pub fn ensure_session(
        &self,
        sensor_type: Option<&str>,
        sensor_address: Option<&str>,
        started_epoch_s: Option<i64>,
        duration_s: Option<u32>,
        state: Option<&str>,
        name: Option<&str>,
    ) -> DbResult<i64> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let id = Self::ensure_session_tx(
            &tx,
            sensor_type,
            sensor_address,
            started_epoch_s,
            duration_s,
            state,
            name,
        )?;
        tx.commit()?;
        Ok(id)
    }

    fn insert_readings_tx(
        tx: &Transaction<'_>,
        items: &[G7GlucoseReading],
        sensor_kind_hint: Option<&str>,
    ) -> DbResult<Vec<G7GlucoseReading>> {
        let mut inserted = Vec::new();
        for r in items {
            let eff_utc = r.effective_utc();
            let Some(epoch_s) = parse_epoch(eff_utc) else {
                continue;
            };
            let recv_epoch = parse_epoch(&r.received_utc);
            let received_col = recv_epoch.filter(|&e| e != epoch_s);
            let (norm_src, is_bf) = normalize_source(&r.source);
            let addr_up = r
                .sensor_address
                .as_deref()
                .map(|a| a.trim().to_uppercase())
                .filter(|a| !a.is_empty());

            // 1. Cross-source ±30s wall-clock dedup (same glucose, or both NULL + same state_code).
            let cross_dup: bool = tx
                .query_row(
                    "SELECT 1 FROM readings
                     WHERE epoch_s BETWEEN ?1 AND ?2
                       AND (
                           (?3 IS NOT NULL AND glucose_mgdl = ?3)
                           OR (?3 IS NULL AND glucose_mgdl IS NULL AND state_code = ?4)
                       )
                     LIMIT 1",
                    params![
                        epoch_s - 30,
                        epoch_s + 30,
                        r.glucose_mgdl.map(|g| g as i64),
                        r.state_code as i64,
                    ],
                    |_| Ok(()),
                )
                .optional()?
                .is_some();
            if cross_dup {
                continue;
            }

            let session_id = if addr_up.is_some() {
                let s_type = if norm_src == "g7" {
                    Some("Dexcom G7")
                } else {
                    sensor_kind_hint
                };
                Some(Self::ensure_session_tx(
                    tx,
                    s_type,
                    addr_up.as_deref(),
                    None,
                    None,
                    None,
                    None,
                )?)
            } else {
                None
            };

            // 2. Session-scoped (session_id, sequence) exact dedup.
            if let (Some(sid), Some(seq)) = (session_id, r.sequence) {
                let seq_dup: bool = tx
                    .query_row(
                        "SELECT 1 FROM readings WHERE session_id = ?1 AND sequence = ?2 LIMIT 1",
                        params![sid, seq as i64],
                        |_| Ok(()),
                    )
                    .optional()?
                    .is_some();
                if seq_dup {
                    continue;
                }
            }

            // 3. Session-scoped ±30s device-relative timestamp dedup.
            let rts = r.reading_ts_s;
            if let (Some(sid), Some(ts_val)) = (session_id, rts) {
                let ts_dup: bool = tx
                    .query_row(
                        "SELECT 1 FROM readings
                         WHERE session_id = ?1
                           AND reading_ts_s BETWEEN ?2 AND ?3
                         LIMIT 1",
                        params![sid, ts_val.saturating_sub(30) as i64, ts_val.saturating_add(30) as i64],
                        |_| Ok(()),
                    )
                    .optional()?
                    .is_some();
                if ts_dup {
                    continue;
                }
            }

            let derived_arrow = trend_arrow(r.trend_mgdl_min);
            let stored_arrow = if r.trend_arrow.is_empty() || r.trend_arrow == derived_arrow {
                None
            } else {
                Some(r.trend_arrow.as_str())
            };

            tx.execute(
                "INSERT INTO readings (
                    session_id, epoch_s, received_epoch_s, reading_ts_s, sequence,
                    glucose_mgdl, state_code, trend_mgdl_min, trend_arrow, predicted_mgdl,
                    source, is_backfill
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                params![
                    session_id,
                    epoch_s,
                    received_col,
                    rts.map(|v| v as i64),
                    r.sequence.map(|v| v as i64),
                    r.glucose_mgdl.map(|v| v as i64),
                    r.state_code as i64,
                    r.trend_mgdl_min,
                    stored_arrow,
                    r.predicted_mgdl.map(|v| v as i64),
                    norm_src,
                    i64::from(is_bf),
                ],
            )?;
            inserted.push(r.clone());
        }
        Ok(inserted)
    }

    pub fn insert_readings(&self, items: &[G7GlucoseReading]) -> DbResult<Vec<G7GlucoseReading>> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let inserted = Self::insert_readings_tx(&tx, items, None)?;
        tx.commit()?;
        Ok(inserted)
    }

    fn insert_boluses_tx(
        tx: &Transaction<'_>,
        items: &[BolusEvent],
    ) -> DbResult<Vec<BolusEvent>> {
        let mut inserted = Vec::new();
        for b in items {
            if b.units <= 0.0 {
                continue;
            }
            let Some(epoch_s) = parse_epoch(&b.timestamp_utc) else {
                continue;
            };
            if b.bolus_id > 0 {
                let id_dup: bool = tx
                    .query_row(
                        "SELECT 1 FROM boluses
                         WHERE bolus_id = ?1 AND epoch_s BETWEEN ?2 AND ?3
                         LIMIT 1",
                        params![b.bolus_id as i64, epoch_s - 3600, epoch_s + 3600],
                        |_| Ok(()),
                    )
                    .optional()?
                    .is_some();
                if id_dup {
                    continue;
                }
            }
            let time_dup: bool = tx
                .query_row(
                    "SELECT 1 FROM boluses
                     WHERE epoch_s BETWEEN ?1 AND ?2 AND ABS(units - ?3) < 0.01
                     LIMIT 1",
                    params![epoch_s - 30, epoch_s + 30, b.units],
                    |_| Ok(()),
                )
                .optional()?
                .is_some();
            if time_dup {
                continue;
            }
            tx.execute(
                "INSERT INTO boluses (epoch_s, bolus_id, units, is_auto)
                 VALUES (?1, ?2, ?3, ?4)",
                params![epoch_s, b.bolus_id as i64, b.units, i64::from(b.is_auto_bolus)],
            )?;
            inserted.push(b.clone());
        }
        Ok(inserted)
    }

    pub fn insert_boluses(&self, items: &[BolusEvent]) -> DbResult<Vec<BolusEvent>> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let inserted = Self::insert_boluses_tx(&tx, items)?;
        tx.commit()?;
        Ok(inserted)
    }

    /// Replace `fetched_seq_ranges` with the merged union of existing and new ranges.
    fn merge_fetched_ranges_tx(tx: &Transaction<'_>, add: &[(u32, u32)]) -> DbResult<()> {
        if add.is_empty() {
            return Ok(());
        }
        let mut all = Self::load_ranges_tx(tx, "fetched_seq_ranges")?;
        all.extend_from_slice(add);
        let merged = merge_ranges(&all);
        tx.execute("DELETE FROM fetched_seq_ranges", [])?;
        for (lo, hi) in merged {
            tx.execute(
                "INSERT INTO fetched_seq_ranges (lo, hi) VALUES (?1, ?2)",
                params![lo as i64, hi as i64],
            )?;
        }
        Ok(())
    }

    fn load_ranges_tx(tx: &Transaction<'_>, table: &str) -> DbResult<Vec<(u32, u32)>> {
        let sql = format!("SELECT lo, hi FROM {table} ORDER BY lo");
        let mut stmt = tx.prepare(&sql)?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get::<_, i64>(0)? as u32, r.get::<_, i64>(1)? as u32))
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    fn replace_pending_gaps_tx(tx: &Transaction<'_>, gaps: &[(u32, u32)]) -> DbResult<()> {
        let merged = merge_ranges(gaps);
        tx.execute("DELETE FROM pending_history_gaps", [])?;
        for (lo, hi) in merged {
            tx.execute(
                "INSERT INTO pending_history_gaps (lo, hi) VALUES (?1, ?2)",
                params![lo as i64, hi as i64],
            )?;
        }
        Ok(())
    }

    /// Atomically commit readings, boluses, fetched sequence ranges, and pending gaps in one transaction.
    pub fn commit_history_batch(
        &self,
        readings: &[G7GlucoseReading],
        boluses: &[BolusEvent],
        fetched_ranges: &[(u32, u32)],
        pending_gaps: Option<&[(u32, u32)]>,
        sensor_kind: Option<&str>,
    ) -> DbResult<(Vec<G7GlucoseReading>, Vec<BolusEvent>)> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT OR IGNORE INTO active_sources (source) VALUES ('tandem')",
            [],
        )?;
        let new_r = Self::insert_readings_tx(&tx, readings, sensor_kind)?;
        let new_b = Self::insert_boluses_tx(&tx, boluses)?;
        Self::merge_fetched_ranges_tx(&tx, fetched_ranges)?;
        if let Some(gaps) = pending_gaps {
            let mut adjusted = gaps.to_vec();
            for &(lo, hi) in fetched_ranges {
                resolve_history_gap(&mut adjusted, lo, hi);
            }
            Self::replace_pending_gaps_tx(&tx, &adjusted)?;
        }
        if let Some(kind) = sensor_kind {
            if let Some(addr) = tx
                .query_row("SELECT address FROM pump_info WHERE id = 1", [], |r| {
                    r.get::<_, Option<String>>(0)
                })
                .optional()?
                .flatten()
            {
                let _ = Self::ensure_session_tx(&tx, Some(kind), Some(&addr), None, None, None, None)?;
            }
        }
        tx.commit()?;
        Ok((new_r, new_b))
    }

    pub fn update_history_cursors(
        &self,
        fetched_ranges: &[(u32, u32)],
        pending_gaps: Option<&[(u32, u32)]>,
        sensor_kind: Option<&str>,
    ) -> DbResult<()> {
        let _ = self.commit_history_batch(&[], &[], fetched_ranges, pending_gaps, sensor_kind)?;
        Ok(())
    }

    pub fn fetched_seq_ranges(&self) -> DbResult<Vec<(u32, u32)>> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        Self::load_ranges_tx(&tx, "fetched_seq_ranges")
    }

    pub fn pending_history_gaps(&self) -> DbResult<Vec<(u32, u32)>> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        Self::load_ranges_tx(&tx, "pending_history_gaps")
    }

    /// Record a `PumpTelemetryPatch`: always refreshes `meta` freshness epochs and `pump_info` /
    /// `sensor_sessions`, and inserts a `pump_telemetry` row **only when a column changed**.
    pub fn record_pump_telemetry(&self, patch: &PumpTelemetryPatch) -> DbResult<bool> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT OR IGNORE INTO active_sources (source) VALUES ('tandem')",
            [],
        )?;

        let now_s = Utc::now().timestamp();
        let epoch_s = patch
            .updated_utc
            .as_deref()
            .and_then(parse_epoch)
            .unwrap_or(now_s);

        // 1. Update static pump identity.
        let prev_info: Option<PumpInfoRow> = tx
            .query_row(
                "SELECT address, name, api_version, serial_num, pump_rev FROM pump_info WHERE id = 1",
                [],
                |r| {
                    Ok(PumpInfoRow {
                        address: r.get(0)?,
                        name: r.get(1)?,
                        api_version: r.get(2)?,
                        serial_num: r.get::<_, Option<i64>>(3)?.map(|v| v as u32),
                        pump_rev: r.get(4)?,
                    })
                },
            )
            .optional()?;
        let prev = prev_info.unwrap_or_default();
        let addr = patch.address.clone().or(prev.address);
        let name = patch.name.clone().or(prev.name);
        let api = patch.api_version.clone().or(prev.api_version);
        let sn = patch.serial_num.or(prev.serial_num);
        let rev = patch.pump_rev.clone().or(prev.pump_rev);
        tx.execute(
            "INSERT INTO pump_info (id, address, name, api_version, serial_num, pump_rev)
             VALUES (1, ?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET
               address     = excluded.address,
               name        = excluded.name,
               api_version = excluded.api_version,
               serial_num  = excluded.serial_num,
               pump_rev    = excluded.pump_rev",
            params![addr, name, api, sn.map(|v| v as i64), rev],
        )?;

        // 2. Link/update active sensor session if session data or pump address exists.
        let started_epoch = patch.sensor_started_utc.as_deref().and_then(parse_epoch);
        let session_id = if addr.is_some()
            || started_epoch.is_some()
            || patch.cgm_sensor_type.is_some()
            || patch.cgm_session_duration_s.is_some()
            || patch.cgm_session_state.is_some()
        {
            Some(Self::ensure_session_tx(
                &tx,
                patch.cgm_sensor_type.as_deref(),
                addr.as_deref(),
                started_epoch,
                patch.cgm_session_duration_s,
                patch.cgm_session_state.as_deref(),
                None,
            )?)
        } else {
            None
        };

        // 3. Always refresh freshness epochs in `meta`.
        Self::set_meta_tx(&tx, "pump_updated_epoch_s", &epoch_s.to_string())?;
        if let Some(ref iob_ts) = patch.iob_updated_utc {
            if let Some(ie) = parse_epoch(iob_ts) {
                Self::set_meta_tx(&tx, "iob_updated_epoch_s", &ie.to_string())?;
            }
        }
        if let Some(ref cgm_ts) = patch.cgm_status_updated_utc {
            if let Some(ce) = parse_epoch(cgm_ts) {
                Self::set_meta_tx(&tx, "cgm_status_updated_epoch_s", &ce.to_string())?;
            }
        }

        // 4. Merge against latest row and insert ONLY when a value actually changed.
        let latest: Option<TelemetryRow> = tx
            .query_row(
                "SELECT session_id, battery_pct, charging, iob_units, iob_time_remaining_s,
                        remaining_insulin_units, current_basal_rate, profile_basal_rate,
                        control_iq_mode, ap_control_state
                 FROM pump_telemetry
                 ORDER BY id DESC
                 LIMIT 1",
                [],
                |r| {
                    Ok(TelemetryRow {
                        session_id: r.get(0)?,
                        battery_pct: r.get::<_, Option<i64>>(1)?.map(|v| v as u8),
                        charging: r.get::<_, Option<i64>>(2)?.map(|v| v != 0),
                        iob_units: r.get(3)?,
                        iob_time_remaining_s: r.get::<_, Option<i64>>(4)?.map(|v| v as u32),
                        remaining_insulin_units: r.get::<_, Option<i64>>(5)?.map(|v| v as u16),
                        current_basal_rate: r.get(6)?,
                        profile_basal_rate: r.get(7)?,
                        control_iq_mode: r.get(8)?,
                        ap_control_state: r.get(9)?,
                    })
                },
            )
            .optional()?;

        let base = latest.clone().unwrap_or_default();
        let next = TelemetryRow {
            session_id: session_id.or(base.session_id),
            battery_pct: patch.battery_pct.or(base.battery_pct),
            charging: patch.charging.or(base.charging),
            iob_units: patch.iob_units.or(base.iob_units),
            iob_time_remaining_s: patch.iob_time_remaining_s.or(base.iob_time_remaining_s),
            remaining_insulin_units: patch
                .remaining_insulin_units
                .or(base.remaining_insulin_units),
            current_basal_rate: patch.current_basal_rate.or(base.current_basal_rate),
            profile_basal_rate: patch.profile_basal_rate.or(base.profile_basal_rate),
            control_iq_mode: patch.control_iq_mode.clone().or(base.control_iq_mode),
            ap_control_state: patch.ap_control_state.clone().or(base.ap_control_state),
        };

        let should_insert = match latest {
            None => true,
            Some(prev) => !prev.same_values(&next),
        };
        if should_insert {
            tx.execute(
                "INSERT INTO pump_telemetry (
                    epoch_s, session_id, battery_pct, charging, iob_units, iob_time_remaining_s,
                    remaining_insulin_units, current_basal_rate, profile_basal_rate,
                    control_iq_mode, ap_control_state
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    epoch_s,
                    next.session_id,
                    next.battery_pct.map(|v| v as i64),
                    next.charging.map(i64::from),
                    next.iob_units,
                    next.iob_time_remaining_s.map(|v| v as i64),
                    next.remaining_insulin_units.map(|v| v as i64),
                    next.current_basal_rate,
                    next.profile_basal_rate,
                    next.control_iq_mode,
                    next.ap_control_state,
                ],
            )?;
        }
        tx.commit()?;
        Ok(should_insert)
    }

    pub fn apply_sensor_patch(&self, addr: &str, patch: &SensorInfoPatch) -> DbResult<()> {
        let up = addr.trim().to_uppercase();
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT OR IGNORE INTO active_sources (source) VALUES ('g7')",
            [],
        )?;
        let sid = Self::ensure_session_tx(
            &tx,
            Some("Dexcom G7"),
            Some(&up),
            None,
            None,
            None,
            patch.name.as_deref(),
        )?;
        if let Some(ref code) = patch.code {
            tx.execute(
                "UPDATE sensor_sessions SET code = ?2 WHERE id = ?1",
                params![sid, code],
            )?;
        }
        let existing_blob: Option<String> = tx
            .query_row(
                "SELECT hw_meta_json FROM sensor_sessions WHERE id = ?1",
                params![sid],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        let mut meta: SensorState = existing_blob
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or_default();
        patch.apply(&mut meta);
        let blob = serde_json::to_string(&meta)?;
        tx.execute(
            "UPDATE sensor_sessions SET hw_meta_json = ?2 WHERE id = ?1",
            params![sid, blob],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn load_sensor_state(&self, addr: &str) -> DbResult<Option<SensorState>> {
        let up = addr.trim().to_uppercase();
        let conn = self.conn.lock().unwrap();
        let row: Option<(Option<String>, Option<String>, Option<String>)> = conn
            .query_row(
                "SELECT name, code, hw_meta_json FROM sensor_sessions
                 WHERE UPPER(sensor_address) = ?1
                 ORDER BY CASE WHEN ended_epoch_s IS NULL THEN 0 ELSE 1 END, id DESC
                 LIMIT 1",
                params![up],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((name, code, blob)) = row else {
            return Ok(None);
        };
        let mut st: SensorState = blob
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or_default();
        if st.name.is_none() {
            st.name = name;
        }
        if st.code.is_none() {
            st.code = code;
        }
        Ok(Some(st))
    }

    pub fn all_sensors(&self) -> DbResult<BTreeMap<String, SensorState>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT sensor_address, name, code, hw_meta_json
             FROM sensor_sessions
             WHERE sensor_address IS NOT NULL AND (sensor_type IS NULL OR sensor_type = 'Dexcom G7')
             ORDER BY id ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, Option<String>>(3)?,
            ))
        })?;
        let mut out = BTreeMap::new();
        for row in rows {
            let (addr, name, code, blob) = row?;
            let mut st: SensorState = blob
                .as_deref()
                .and_then(|s| serde_json::from_str(s).ok())
                .unwrap_or_default();
            if st.name.is_none() {
                st.name = name;
            }
            if st.code.is_none() {
                st.code = code;
            }
            out.insert(addr.to_uppercase(), st);
        }
        Ok(out)
    }

    fn row_to_reading(r: &rusqlite::Row<'_>) -> rusqlite::Result<G7GlucoseReading> {
        let epoch_s: i64 = r.get(0)?;
        let recv_opt: Option<i64> = r.get(1)?;
        let recv_s = recv_opt.unwrap_or(epoch_s);
        let age_s = recv_s.saturating_sub(epoch_s).max(0) as u32;
        let rts: Option<u32> = r.get::<_, Option<i64>>(2)?.map(|v| v as u32);
        let seq: Option<u32> = r.get::<_, Option<i64>>(3)?.map(|v| v as u32);
        let glucose_mgdl: Option<u16> = r.get::<_, Option<i64>>(4)?.map(|v| v as u16);
        let state_code: u8 = r.get::<_, i64>(5)? as u8;
        let trend_mgdl_min: Option<f64> = r.get(6)?;
        let arrow_override: Option<String> = r.get(7)?;
        let predicted_mgdl: Option<u16> = r.get::<_, Option<i64>>(8)?.map(|v| v as u16);
        let source_raw: String = r.get(9)?;
        let is_backfill: bool = r.get::<_, i64>(10)? != 0;
        let sensor_address: Option<String> = r.get(11)?;

        let reading_utc = epoch_to_utc(epoch_s);
        let received_utc = epoch_to_utc(recv_s);
        let arrow = arrow_override.unwrap_or_else(|| trend_arrow(trend_mgdl_min).to_string());
        let timestamp_s = rts.map(|v| v.saturating_add(age_s)).unwrap_or(0);

        Ok(G7GlucoseReading {
            received_utc,
            opcode: 0,
            status: 0,
            timestamp_s,
            sequence: seq,
            age_s,
            glucose_mgdl,
            glucose_mmol: glucose_mgdl.map(|g| round2(g as f64 / MGDL_PER_MMOL)),
            display_only: false,
            state_code,
            state_name: state_name_for_code(state_code).to_string(),
            trend_mgdl_min,
            trend_arrow: arrow,
            predicted_mgdl,
            info: 0,
            raw_hex: String::new(),
            source: denormalize_source(&source_raw, is_backfill),
            reading_ts_s: rts,
            reading_utc: Some(reading_utc),
            sensor_address,
        })
    }

    /// Return the chronologically newest valid glucose reading (or meaningful sensor state).
    pub fn latest_reading(&self) -> DbResult<Option<G7GlucoseReading>> {
        let conn = self.conn.lock().unwrap();
        Ok(conn
            .query_row(
                "SELECT r.epoch_s, r.received_epoch_s, r.reading_ts_s, r.sequence,
                        r.glucose_mgdl, r.state_code, r.trend_mgdl_min, r.trend_arrow,
                        r.predicted_mgdl, r.source, r.is_backfill, s.sensor_address
                 FROM readings r
                 LEFT JOIN sensor_sessions s ON s.id = r.session_id
                 WHERE r.glucose_mgdl IS NOT NULL
                    OR r.state_code IN (1, 2, 11, 12, 15, 16, 17, 18, 19, 20, 21)
                 ORDER BY r.epoch_s DESC, COALESCE(r.reading_ts_s, 0) DESC, r.id DESC
                 LIMIT 1",
                [],
                Self::row_to_reading,
            )
            .optional()?)
    }

    /// Return the newest `limit` readings sorted chronologically ascending.
    pub fn recent_readings(&self, limit: usize) -> DbResult<Vec<G7GlucoseReading>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT r.epoch_s, r.received_epoch_s, r.reading_ts_s, r.sequence,
                    r.glucose_mgdl, r.state_code, r.trend_mgdl_min, r.trend_arrow,
                    r.predicted_mgdl, r.source, r.is_backfill, s.sensor_address
             FROM readings r
             LEFT JOIN sensor_sessions s ON s.id = r.session_id
             ORDER BY r.epoch_s DESC, COALESCE(r.reading_ts_s, 0) DESC, r.id DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], Self::row_to_reading)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        out.reverse();
        Ok(out)
    }

    pub fn readings_since(&self, since_epoch_s: i64) -> DbResult<Vec<G7GlucoseReading>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT r.epoch_s, r.received_epoch_s, r.reading_ts_s, r.sequence,
                    r.glucose_mgdl, r.state_code, r.trend_mgdl_min, r.trend_arrow,
                    r.predicted_mgdl, r.source, r.is_backfill, s.sensor_address
             FROM readings r
             LEFT JOIN sensor_sessions s ON s.id = r.session_id
             WHERE r.epoch_s >= ?1
             ORDER BY r.epoch_s ASC, COALESCE(r.reading_ts_s, 0) ASC, r.id ASC",
        )?;
        let rows = stmt.query_map(params![since_epoch_s], Self::row_to_reading)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn recent_boluses(&self, limit: usize) -> DbResult<Vec<BolusEvent>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT epoch_s, bolus_id, units, is_auto
             FROM boluses
             ORDER BY epoch_s DESC, id DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |r| {
            let epoch_s: i64 = r.get(0)?;
            let bolus_id: u16 = r.get::<_, i64>(1)? as u16;
            let units: f64 = r.get(2)?;
            let is_auto: bool = r.get::<_, i64>(3)? != 0;
            Ok(BolusEvent {
                timestamp_utc: epoch_to_utc(epoch_s),
                bolus_id,
                units,
                is_auto_bolus: is_auto,
                source: Some(if is_auto { "auto".into() } else { "manual".into() }),
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        out.reverse();
        Ok(out)
    }

    /// Reconstruct full `PumpState` from normalized `pump_info`, latest `pump_telemetry`,
    /// its `sensor_sessions` row, latest `boluses` row, `meta` freshness epochs, and sequence ranges.
    pub fn latest_pump_state(&self, now: Option<DateTime<Utc>>) -> DbResult<Option<PumpState>> {
        let now_s = now.unwrap_or_else(Utc::now).timestamp();
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;

        let info: Option<PumpInfoRow> = tx
            .query_row(
                "SELECT address, name, api_version, serial_num, pump_rev FROM pump_info WHERE id = 1",
                [],
                |r| {
                    Ok(PumpInfoRow {
                        address: r.get(0)?,
                        name: r.get(1)?,
                        api_version: r.get(2)?,
                        serial_num: r.get::<_, Option<i64>>(3)?.map(|v| v as u32),
                        pump_rev: r.get(4)?,
                    })
                },
            )
            .optional()?;

        let tel: Option<(i64, TelemetryRow)> = tx
            .query_row(
                "SELECT epoch_s, session_id, battery_pct, charging, iob_units, iob_time_remaining_s,
                        remaining_insulin_units, current_basal_rate, profile_basal_rate,
                        control_iq_mode, ap_control_state
                 FROM pump_telemetry
                 ORDER BY id DESC
                 LIMIT 1",
                [],
                |r| {
                    Ok((
                        r.get(0)?,
                        TelemetryRow {
                            session_id: r.get(1)?,
                            battery_pct: r.get::<_, Option<i64>>(2)?.map(|v| v as u8),
                            charging: r.get::<_, Option<i64>>(3)?.map(|v| v != 0),
                            iob_units: r.get(4)?,
                            iob_time_remaining_s: r.get::<_, Option<i64>>(5)?.map(|v| v as u32),
                            remaining_insulin_units: r.get::<_, Option<i64>>(6)?.map(|v| v as u16),
                            current_basal_rate: r.get(7)?,
                            profile_basal_rate: r.get(8)?,
                            control_iq_mode: r.get(9)?,
                            ap_control_state: r.get(10)?,
                        },
                    ))
                },
            )
            .optional()?;

        if info.is_none() && tel.is_none() {
            return Ok(None);
        }

        let mut p = PumpState::default();
        if let Some(pi) = info {
            p.address = pi.address;
            p.name = pi.name;
            p.api_version = pi.api_version;
            p.serial_num = pi.serial_num;
            p.pump_rev = pi.pump_rev;
        }

        if let Some((tel_epoch, row)) = tel {
            p.battery_pct = row.battery_pct;
            p.charging = row.charging;
            p.iob_units = row.iob_units;
            p.iob_time_remaining_s = row.iob_time_remaining_s;
            p.remaining_insulin_units = row.remaining_insulin_units;
            p.current_basal_rate = row.current_basal_rate;
            p.profile_basal_rate = row.profile_basal_rate;
            p.control_iq_mode = row.control_iq_mode;
            p.ap_control_state = row.ap_control_state;
            p.updated_utc = Some(epoch_to_utc(tel_epoch));

            if let Some(sid) = row.session_id {
                let sess: Option<SessionSummaryRow> = tx
                    .query_row(
                        "SELECT sensor_type, started_epoch_s, duration_s, state
                         FROM sensor_sessions WHERE id = ?1",
                        params![sid],
                        |r| {
                            Ok(SessionSummaryRow {
                                sensor_type: r.get(0)?,
                                started_epoch_s: r.get(1)?,
                                duration_s: r.get(2)?,
                                state: r.get(3)?,
                            })
                        },
                    )
                    .optional()?;
                if let Some(s) = sess {
                    p.cgm_sensor_type = s.sensor_type;
                    p.cgm_session_state = s.state;
                    p.cgm_session_duration_s = s.duration_s.map(|d| d as u32);
                    if let Some(st_e) = s.started_epoch_s {
                        p.sensor_started_utc = Some(epoch_to_utc(st_e));
                        let total_dur = s.duration_s.or(match p.cgm_sensor_type.as_deref() {
                            Some("Libre 3+") => Some(15 * 86_400),
                            Some("Libre 2") => Some(14 * 86_400),
                            Some("Dexcom G6") => Some(10 * 86_400),
                            Some("Dexcom G7") => Some(10 * 86_400 + 12 * 3_600),
                            _ => None,
                        });
                        if let Some(d_s) = total_dur {
                            let rem = (st_e + d_s - now_s).max(0);
                            p.cgm_session_remaining_s = Some(rem as u32);
                            if p.cgm_sensor_type.as_deref() == Some("Dexcom G7")
                                && rem > 0
                                && rem <= 12 * 3_600
                            {
                                p.cgm_grace_period = Some(true);
                            } else {
                                p.cgm_grace_period = Some(false);
                            }
                        }
                    }
                }
            }
        }

        // Freshness timestamps from meta (updated even when telemetry values don't change).
        if let Some(pe) = Self::get_meta_conn(&tx, "pump_updated_epoch_s")?
            .and_then(|s| s.parse::<i64>().ok())
        {
            p.updated_utc = Some(epoch_to_utc(pe));
        }
        if let Some(ie) = Self::get_meta_conn(&tx, "iob_updated_epoch_s")?
            .and_then(|s| s.parse::<i64>().ok())
        {
            p.iob_updated_utc = Some(epoch_to_utc(ie));
        }
        if let Some(ce) = Self::get_meta_conn(&tx, "cgm_status_updated_epoch_s")?
            .and_then(|s| s.parse::<i64>().ok())
        {
            p.cgm_status_updated_utc = Some(epoch_to_utc(ce));
        }

        // Last bolus derived from `boluses` table.
        let last_b: Option<(i64, f64)> = tx
            .query_row(
                "SELECT epoch_s, units FROM boluses ORDER BY epoch_s DESC, id DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((b_e, b_u)) = last_b {
            p.last_bolus_utc = Some(epoch_to_utc(b_e));
            p.last_bolus_units = Some(b_u);
        }

        let fetched = Self::load_ranges_tx(&tx, "fetched_seq_ranges")?;
        if let Some(first) = fetched.iter().map(|&(lo, _)| lo).min() {
            p.earliest_history_seq = Some(first);
            let earliest_dt: Option<i64> = tx
                .query_row(
                    "SELECT MIN(epoch_s) FROM readings WHERE source = 'tandem' AND is_backfill = 1",
                    [],
                    |r| r.get(0),
                )
                .optional()?
                .flatten();
            p.earliest_history_utc = earliest_dt.map(epoch_to_utc);
        }
        if let Some(last) = fetched.iter().map(|&(_, hi)| hi).max() {
            p.last_history_seq = Some(last);
        }
        p.pending_history_gaps = Self::load_ranges_tx(&tx, "pending_history_gaps")?;

        Ok(Some(p))
    }

    pub fn count_rows(&self, table: &str) -> DbResult<i64> {
        let conn = self.conn.lock().unwrap();
        let sql = format!("SELECT COUNT(*) FROM {table}");
        Ok(conn.query_row(&sql, [], |r| r.get(0))?)
    }

    pub fn export_to<W: Write>(
        &self,
        kind: ExportKind,
        format: ExportFormat,
        since_epoch_s: Option<i64>,
        out: &mut W,
    ) -> DbResult<usize> {
        let since = since_epoch_s.unwrap_or(i64::MIN);
        let mut count = 0usize;
        match kind {
            ExportKind::Readings => {
                let rows = self.readings_since(since)?;
                if format == ExportFormat::Csv {
                    writeln!(
                        out,
                        "reading_utc,glucose_mgdl,glucose_mmol,trend_mgdl_min,trend_arrow,state_code,source,sequence,sensor_address"
                    )?;
                }
                for r in rows {
                    match format {
                        ExportFormat::Jsonl => {
                            writeln!(out, "{}", serde_json::to_string(&r)?)?;
                        }
                        ExportFormat::Csv => {
                            writeln!(
                                out,
                                "{},{},{},{},{},{},{},{},{}",
                                r.effective_utc(),
                                r.glucose_mgdl.map(|v| v.to_string()).unwrap_or_default(),
                                r.glucose_mmol.map(|v| format!("{v:.2}")).unwrap_or_default(),
                                r.trend_mgdl_min.map(|v| format!("{v:.1}")).unwrap_or_default(),
                                r.trend_arrow,
                                r.state_code,
                                r.source,
                                r.sequence.map(|v| v.to_string()).unwrap_or_default(),
                                r.sensor_address.as_deref().unwrap_or(""),
                            )?;
                        }
                    }
                    count += 1;
                }
            }
            ExportKind::Boluses => {
                let conn = self.conn.lock().unwrap();
                let mut stmt = conn.prepare(
                    "SELECT epoch_s, bolus_id, units, is_auto FROM boluses
                     WHERE epoch_s >= ?1 ORDER BY epoch_s ASC, id ASC",
                )?;
                let rows = stmt.query_map(params![since], |r| {
                    let epoch_s: i64 = r.get(0)?;
                    let is_auto: bool = r.get::<_, i64>(3)? != 0;
                    Ok(BolusEvent {
                        timestamp_utc: epoch_to_utc(epoch_s),
                        bolus_id: r.get::<_, i64>(1)? as u16,
                        units: r.get(2)?,
                        is_auto_bolus: is_auto,
                        source: Some(if is_auto { "auto".into() } else { "manual".into() }),
                    })
                })?;
                if format == ExportFormat::Csv {
                    writeln!(out, "timestamp_utc,bolus_id,units,is_auto_bolus")?;
                }
                for row in rows {
                    let b = row?;
                    match format {
                        ExportFormat::Jsonl => writeln!(out, "{}", serde_json::to_string(&b)?)?,
                        ExportFormat::Csv => writeln!(
                            out,
                            "{},{},{:.2},{}",
                            b.timestamp_utc, b.bolus_id, b.units, b.is_auto_bolus
                        )?,
                    }
                    count += 1;
                }
            }
            ExportKind::Telemetry => {
                let conn = self.conn.lock().unwrap();
                let mut stmt = conn.prepare(
                    "SELECT epoch_s, session_id, battery_pct, charging, iob_units, iob_time_remaining_s,
                            remaining_insulin_units, current_basal_rate, profile_basal_rate,
                            control_iq_mode, ap_control_state
                     FROM pump_telemetry
                     WHERE epoch_s >= ?1
                     ORDER BY epoch_s ASC, id ASC",
                )?;
                let rows = stmt.query_map(params![since], |r| {
                    let epoch_s: i64 = r.get(0)?;
                    Ok(TelemetryExportRow {
                        updated_utc: epoch_to_utc(epoch_s),
                        epoch_s,
                        session_id: r.get(1)?,
                        battery_pct: r.get::<_, Option<i64>>(2)?.map(|v| v as u8),
                        charging: r.get::<_, Option<i64>>(3)?.map(|v| v != 0),
                        iob_units: r.get(4)?,
                        iob_time_remaining_s: r.get::<_, Option<i64>>(5)?.map(|v| v as u32),
                        remaining_insulin_units: r.get::<_, Option<i64>>(6)?.map(|v| v as u16),
                        current_basal_rate: r.get(7)?,
                        profile_basal_rate: r.get(8)?,
                        control_iq_mode: r.get(9)?,
                        ap_control_state: r.get(10)?,
                    })
                })?;
                if format == ExportFormat::Csv {
                    writeln!(
                        out,
                        "updated_utc,session_id,battery_pct,charging,iob_units,iob_time_remaining_s,remaining_insulin_units,current_basal_rate,profile_basal_rate,control_iq_mode,ap_control_state"
                    )?;
                }
                for row in rows {
                    let t = row?;
                    match format {
                        ExportFormat::Jsonl => writeln!(out, "{}", serde_json::to_string(&t)?)?,
                        ExportFormat::Csv => writeln!(
                            out,
                            "{},{},{},{},{},{},{},{},{},{},{}",
                            t.updated_utc,
                            t.session_id.map(|v| v.to_string()).unwrap_or_default(),
                            t.battery_pct.map(|v| v.to_string()).unwrap_or_default(),
                            t.charging.map(|v| v.to_string()).unwrap_or_default(),
                            t.iob_units.map(|v| format!("{v:.2}")).unwrap_or_default(),
                            t.iob_time_remaining_s.map(|v| v.to_string()).unwrap_or_default(),
                            t.remaining_insulin_units.map(|v| v.to_string()).unwrap_or_default(),
                            t.current_basal_rate.map(|v| format!("{v:.2}")).unwrap_or_default(),
                            t.profile_basal_rate.map(|v| format!("{v:.2}")).unwrap_or_default(),
                            t.control_iq_mode.as_deref().unwrap_or(""),
                            t.ap_control_state.as_deref().unwrap_or(""),
                        )?,
                    }
                    count += 1;
                }
            }
        }
        Ok(count)
    }
}
