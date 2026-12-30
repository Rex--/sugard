//! Integration tests for the minimal 3NF SQLite store (`SugarDb`) and secret-only `CredentialsStore`.

use std::os::unix::fs::PermissionsExt;

use chrono::{TimeZone, Utc};
use rusqlite::Connection;
use tempfile::TempDir;

use sugard::bar::read_bar_snapshot;
use sugard::domain::gaps::missing_ranges_in;
use sugard::domain::pump::{BolusEvent, PumpTelemetryPatch};
use sugard::domain::source::SourceKind;
use sugard::protocol::G7GlucoseReading;
use sugard::store::{
    denormalize_source, normalize_source, CredentialsStore, ExportFormat, ExportKind, SugarDb,
    SugarPaths, SCHEMA_VERSION,
};

fn reading(
    utc: &str,
    mgdl: Option<u16>,
    ts_s: u32,
    seq: Option<u32>,
    addr: Option<&str>,
    source: &str,
    trend: Option<f64>,
) -> G7GlucoseReading {
    G7GlucoseReading {
        received_utc: utc.to_string(),
        opcode: 0x4E,
        status: 0,
        timestamp_s: ts_s,
        sequence: seq,
        age_s: 0,
        glucose_mgdl: mgdl,
        glucose_mmol: None,
        display_only: false,
        state_code: 0x06,
        state_name: String::new(),
        trend_mgdl_min: trend,
        trend_arrow: String::new(),
        predicted_mgdl: mgdl,
        info: 0,
        raw_hex: "deadbeef".to_string(),
        source: source.to_string(),
        reading_ts_s: Some(ts_s),
        reading_utc: Some(utc.to_string()),
        sensor_address: addr.map(str::to_string),
    }
}

#[test]
fn sqlite_schema_wal_version_and_permissions() {
    let dir = TempDir::new().unwrap();
    let paths = SugarPaths::from_data_dir(dir.path());
    let db = SugarDb::open(&paths.sugar_db).unwrap();

    let mode = std::fs::metadata(&paths.sugar_db)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);

    let conn = Connection::open(&paths.sugar_db).unwrap();
    let journal: String = conn
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .unwrap();
    assert_eq!(journal.to_ascii_lowercase(), "wal");
    let ver: i32 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(ver, SCHEMA_VERSION);

    // Ensure minimal 3NF schema dropped raw_hex / derived columns on readings & boluses.
    let reading_cols: Vec<String> = {
        let mut stmt = conn.prepare("PRAGMA table_info(readings)").unwrap();
        stmt.query_map([], |r| r.get::<_, String>(1))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    for dropped in ["raw_hex", "glucose_mmol", "effective_utc", "age_s", "state_name", "sensor_address"] {
        assert!(
            !reading_cols.contains(&dropped.to_string()),
            "readings should not store {dropped}"
        );
    }
    assert!(reading_cols.contains(&"session_id".to_string()));
    assert!(reading_cols.contains(&"source".to_string()));
    assert!(reading_cols.contains(&"is_backfill".to_string()));

    let bolus_cols: Vec<String> = {
        let mut stmt = conn.prepare("PRAGMA table_info(boluses)").unwrap();
        stmt.query_map([], |r| r.get::<_, String>(1))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    assert!(!bolus_cols.contains(&"source".to_string()));

    // Credentials remain strictly separate in credentials.json (0600).
    let creds = CredentialsStore::from_paths(&paths);
    creds
        .update(|c| {
            c.pump_pairing_code = Some("654321".into());
            c.pump_derived_secret = Some("cafebabe".into());
        })
        .unwrap();
    let c_mode = std::fs::metadata(&paths.credentials_json)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(c_mode, 0o600);
    assert_eq!(db.count_rows("meta").unwrap(), 0);
}

#[test]
fn sqlite_source_normalization_and_computed_read_fields() {
    assert_eq!(normalize_source("live"), ("g7".into(), false));
    assert_eq!(normalize_source("backfill"), ("g7".into(), true));
    assert_eq!(normalize_source("pump"), ("tandem".into(), false));
    assert_eq!(normalize_source("pump_history"), ("tandem".into(), true));
    assert_eq!(denormalize_source("g7", false), "live");
    assert_eq!(denormalize_source("g7", true), "backfill");
    assert_eq!(denormalize_source("tandem", false), "pump");
    assert_eq!(denormalize_source("tandem", true), "pump_history");

    let dir = TempDir::new().unwrap();
    let db = SugarDb::open(&dir.path().join("sugar.db")).unwrap();

    let r_g7 = reading(
        "2026-12-29T12:00:00Z",
        Some(180),
        1000,
        Some(10),
        Some("aa:bb:cc:dd:ee:01"),
        "backfill",
        Some(1.5),
    );
    let r_pump = reading(
        "2026-12-29T12:05:00Z",
        Some(195),
        2000,
        Some(20),
        Some("11:22:33:44:55:02"),
        "pump_history",
        Some(2.2),
    );
    db.insert_readings(&[r_g7, r_pump]).unwrap();

    // Verify normalized storage directly in SQLite.
    let conn = Connection::open(db.path()).unwrap();
    let stored: Vec<(String, i64)> = {
        let mut stmt = conn
            .prepare("SELECT source, is_backfill FROM readings ORDER BY epoch_s ASC")
            .unwrap();
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    assert_eq!(stored, vec![("g7".into(), 1), ("tandem".into(), 1)]);

    // Verify computed fields on read.
    let out = db.recent_readings(10).unwrap();
    assert_eq!(out.len(), 2);
    assert_eq!(out[0].source, "backfill");
    assert_eq!(out[0].sensor_address.as_deref(), Some("AA:BB:CC:DD:EE:01"));
    assert!((out[0].glucose_mmol.unwrap() - 9.99).abs() < 0.02);
    assert_eq!(out[0].state_name, "OK");
    assert_eq!(out[0].trend_arrow, "↗");
    assert_eq!(out[0].raw_hex, "");
    assert_eq!(out[1].source, "pump_history");
    assert_eq!(out[1].trend_arrow, "↑");
}

#[test]
fn sqlite_change_only_telemetry_shared_sessions_and_computed_pump_state() {
    let dir = TempDir::new().unwrap();
    let db = SugarDb::open(&dir.path().join("sugar.db")).unwrap();

    let patch1 = PumpTelemetryPatch {
        address: Some("C4:06:A7:3D:65:A0".into()),
        name: Some("tslim X2".into()),
        api_version: Some("4.1".into()),
        serial_num: Some(123456),
        battery_pct: Some(80),
        charging: Some(false),
        iob_units: Some(1.5),
        iob_time_remaining_s: Some(3600),
        remaining_insulin_units: Some(150),
        current_basal_rate: Some(0.8),
        profile_basal_rate: Some(0.8),
        control_iq_mode: Some("Standard".into()),
        ap_control_state: Some("Active".into()),
        cgm_sensor_type: Some("Dexcom G7".into()),
        cgm_session_state: Some("Active".into()),
        cgm_session_duration_s: Some(10 * 86_400 + 12 * 3_600),
        sensor_started_utc: Some("2026-12-20T00:00:00Z".into()),
        updated_utc: Some("2026-12-30T08:00:00Z".into()),
        iob_updated_utc: Some("2026-12-30T08:00:00Z".into()),
        cgm_status_updated_utc: Some("2026-12-30T08:00:00Z".into()),
        ..Default::default()
    };
    assert!(db.record_pump_telemetry(&patch1).unwrap());
    assert_eq!(db.count_rows("pump_telemetry").unwrap(), 1);
    assert_eq!(db.count_rows("sensor_sessions").unwrap(), 1);

    // Identical telemetry values with newer timestamps must NOT insert a new row,
    // but freshness epochs in `meta` MUST advance.
    let patch_same = PumpTelemetryPatch {
        updated_utc: Some("2026-12-30T08:05:00Z".into()),
        iob_updated_utc: Some("2026-12-30T08:05:00Z".into()),
        cgm_status_updated_utc: Some("2026-12-30T08:05:00Z".into()),
        ..Default::default()
    };
    assert!(!db.record_pump_telemetry(&patch_same).unwrap());
    assert_eq!(db.count_rows("pump_telemetry").unwrap(), 1);

    // Changed IOB DOES insert a second row and links to the SAME sensor_sessions row.
    let patch_changed = PumpTelemetryPatch {
        iob_units: Some(1.25),
        updated_utc: Some("2026-12-30T08:10:00Z".into()),
        iob_updated_utc: Some("2026-12-30T08:10:00Z".into()),
        ..Default::default()
    };
    assert!(db.record_pump_telemetry(&patch_changed).unwrap());
    assert_eq!(db.count_rows("pump_telemetry").unwrap(), 2);
    assert_eq!(db.count_rows("sensor_sessions").unwrap(), 1);

    // Readings from the same pump address link to that same session row.
    db.insert_readings(&[reading(
        "2026-12-30T08:10:00Z",
        Some(122),
        500_000,
        Some(4631000),
        Some("C4:06:A7:3D:65:A0"),
        "pump",
        Some(0.0),
    )])
    .unwrap();
    assert_eq!(db.count_rows("sensor_sessions").unwrap(), 1);

    // Bolus drives last_bolus_* dynamically.
    db.insert_boluses(&[BolusEvent {
        timestamp_utc: "2026-12-30T07:30:00Z".into(),
        bolus_id: 99,
        units: 2.75,
        is_auto_bolus: false,
        source: Some("manual".into()),
    }])
    .unwrap();

    // Compute remaining time & grace period dynamically at 2026-12-30T08:10:00Z (4h remaining -> G7 grace period).
    let now = Utc.with_ymd_and_hms(2026, 12, 30, 8, 10, 0).unwrap();
    let st = db.latest_pump_state(Some(now)).unwrap().unwrap();
    assert_eq!(st.iob_units, Some(1.25));
    assert_eq!(st.updated_utc.as_deref(), Some("2026-12-30T08:10:00Z"));
    assert_eq!(st.iob_updated_utc.as_deref(), Some("2026-12-30T08:10:00Z"));
    assert_eq!(
        st.cgm_status_updated_utc.as_deref(),
        Some("2026-12-30T08:05:00Z")
    );
    assert_eq!(st.last_bolus_units, Some(2.75));
    assert_eq!(st.last_bolus_utc.as_deref(), Some("2026-12-30T07:30:00Z"));
    assert_eq!(st.cgm_grace_period, Some(true));
    assert_eq!(st.cgm_session_remaining_s, Some(3 * 3600 + 50 * 60));

    // Confirm read_bar_snapshot reads everything cleanly from SQLite.
    let (latest_r, bar_st) = read_bar_snapshot(db.path(), true, true);
    assert_eq!(latest_r.unwrap().glucose_mgdl, Some(122));
    assert_eq!(bar_st.unwrap().pump.unwrap().iob_units, Some(1.25));
}

#[test]
fn sqlite_dedup_atomic_history_batch_data_version_and_export() {
    let dir = TempDir::new().unwrap();
    let db = SugarDb::open(&dir.path().join("sugar.db")).unwrap();
    let ro = SugarDb::open_readonly(db.path()).unwrap();
    let v0 = ro.data_version().unwrap();

    // Cross-source ±30s dedup collapses matching G7 + Tandem readings.
    let r1 = reading(
        "2026-12-29T12:00:00Z",
        Some(120),
        1000,
        Some(1),
        Some("AA:AA"),
        "live",
        Some(0.0),
    );
    let r1_dup = reading(
        "2026-12-29T12:00:20Z",
        Some(120),
        9000,
        Some(500),
        Some("BB:BB"),
        "pump",
        Some(0.0),
    );
    let r2 = reading(
        "2026-12-29T12:01:00Z",
        Some(120),
        9060,
        Some(501),
        Some("BB:BB"),
        "pump",
        Some(0.0),
    );
    let (new_r, new_b) = db
        .commit_history_batch(
            &[r1, r1_dup, r2],
            &[
                BolusEvent {
                    timestamp_utc: "2026-12-29T12:00:00Z".into(),
                    bolus_id: 7,
                    units: 1.5,
                    is_auto_bolus: true,
                    source: Some("auto".into()),
                },
                BolusEvent {
                    timestamp_utc: "2026-12-29T12:00:10Z".into(),
                    bolus_id: 7,
                    units: 1.5,
                    is_auto_bolus: true,
                    source: Some("auto".into()),
                },
            ],
            &[(500, 510), (520, 530)],
            Some(&[(480, 505)]),
            Some("Libre 3+"),
        )
        .unwrap();
    assert_eq!(new_r.len(), 2);
    assert_eq!(new_b.len(), 1);
    assert_eq!(db.fetched_seq_ranges().unwrap(), vec![(500, 510), (520, 530)]);
    // 500..=505 resolved out of pending gap 480..=505.
    assert_eq!(db.pending_history_gaps().unwrap(), vec![(480, 499)]);
    assert_eq!(
        missing_ranges_in(495, 535, &db.fetched_seq_ranges().unwrap()),
        vec![(495, 499), (511, 519), (531, 535)]
    );
    assert!(db.active_sources().unwrap().contains(&SourceKind::Tandem));

    // Reader observes commit via PRAGMA data_version change.
    let v1 = ro.data_version().unwrap();
    assert_ne!(v0, v1);
    assert_eq!(ro.recent_readings(10).unwrap().len(), 2);

    // Export JSONL & CSV.
    let mut jsonl_buf = Vec::new();
    let n_j = db
        .export_to(ExportKind::Readings, ExportFormat::Jsonl, None, &mut jsonl_buf)
        .unwrap();
    assert_eq!(n_j, 2);
    assert_eq!(String::from_utf8(jsonl_buf).unwrap().lines().count(), 2);

    let mut csv_buf = Vec::new();
    let n_c = db
        .export_to(ExportKind::Boluses, ExportFormat::Csv, None, &mut csv_buf)
        .unwrap();
    assert_eq!(n_c, 1);
    let csv_txt = String::from_utf8(csv_buf).unwrap();
    assert!(csv_txt.starts_with("timestamp_utc,bolus_id,units,is_auto_bolus\n"));
    assert!(csv_txt.contains(",7,1.50,true"));
}
