//! Safety-net characterization tests verifying SQLite persistence round-trips and
//! deterministic dashboard / bar rendering.

use chrono::{TimeZone, Utc};
use tempfile::TempDir;

use sugard::bar::{format_widget_for_mode, ShowMode};
use sugard::dashboard::{render_dashboard, DashboardMeta, DashboardOptions};
use sugard::domain::pump::PumpTelemetryPatch;
use sugard::domain::sensor::SensorInfoPatch;
use sugard::protocol::G7GlucoseReading;
use sugard::storage::{BolusEvent, G7State, PumpState, SensorState};
use sugard::store::{SugarDb, SugarPaths};

fn sample_reading(utc: &str, mgdl: u16, ts_s: u32, seq: u32, source: &str) -> G7GlucoseReading {
    G7GlucoseReading {
        received_utc: utc.to_string(),
        opcode: 0x4E,
        status: 0,
        timestamp_s: ts_s,
        sequence: Some(seq),
        age_s: 0,
        glucose_mgdl: Some(mgdl),
        glucose_mmol: Some((mgdl as f64 / 18.0182 * 10.0).round() / 10.0),
        display_only: false,
        state_code: 0x06,
        state_name: "OK".to_string(),
        trend_mgdl_min: Some(0.5),
        trend_arrow: "→".to_string(),
        predicted_mgdl: Some(mgdl + 2),
        info: 0,
        raw_hex: format!("{seq:08x}"),
        source: source.to_string(),
        is_backfill: false,
        reading_ts_s: Some(ts_s),
        reading_utc: Some(utc.to_string()),
        sensor_address: Some("AA:BB:CC:DD:EE:FF".to_string()),
    }
}

#[test]
fn safety_sqlite_roundtrip_preserves_state_and_gaps() {
    let dir = TempDir::new().unwrap();
    let paths = SugarPaths::from_data_dir(dir.path());
    let db = SugarDb::open(&paths.sugar_db).unwrap();

    db.set_active_sensor("AA:BB:CC:DD:EE:FF").unwrap();
    db.set_daemon_pid(Some(424242)).unwrap();
    db.apply_sensor_patch(
        "AA:BB:CC:DD:EE:FF",
        &SensorInfoPatch {
            name: Some("DXCM12".into()),
            code: Some("1234".into()),
            ..Default::default()
        },
    )
    .unwrap();
    db.record_pump_telemetry(&PumpTelemetryPatch {
        address: Some("11:22:33:44:55:66".into()),
        name: Some("tslim X2".into()),
        iob_units: Some(1.25),
        iob_updated_utc: Some("2026-12-20T12:00:00Z".into()),
        updated_utc: Some("2026-12-20T12:00:00Z".into()),
        ..Default::default()
    })
    .unwrap();
    db.update_history_cursors(&[(490, 500)], Some(&[(400, 410), (450, 455)]), Some("Libre 3+"))
        .unwrap();

    let ro = SugarDb::open_readonly(&paths.sugar_db).unwrap();
    assert_eq!(ro.get_active_sensor().unwrap().as_deref(), Some("AA:BB:CC:DD:EE:FF"));
    assert_eq!(ro.get_daemon_pid().unwrap(), Some(424242));
    let sensor = ro.load_sensor_state("AA:BB:CC:DD:EE:FF").unwrap().unwrap();
    assert_eq!(sensor.name.as_deref(), Some("DXCM12"));
    assert_eq!(sensor.code.as_deref(), Some("1234"));
    let pump = ro.latest_pump_state(None).unwrap().unwrap();
    assert_eq!(pump.iob_units, Some(1.25));
    assert_eq!(pump.last_history_seq, Some(500));
    assert_eq!(pump.pending_history_gaps, vec![(400, 410), (450, 455)]);
}

#[test]
fn safety_dashboard_and_bar_deterministic_output() {
    let now = Utc.with_ymd_and_hms(2026, 12, 20, 12, 1, 0).unwrap();
    let readings = vec![
        sample_reading("2026-12-20T11:55:00Z", 120, 3600, 1, "pump"),
        sample_reading("2026-12-20T12:00:00Z", 132, 3900, 2, "pump"),
    ];
    let boluses = vec![BolusEvent {
        timestamp_utc: "2026-12-20T11:55:00Z".into(),
        bolus_id: 7,
        units: 2.5,
        is_auto_bolus: false,
        source: Some("manual".into()),
    }];
    let st = G7State {
        active_source: Some("tandem".into()),
        pump: Some(PumpState {
            name: Some("tslim X2".into()),
            address: Some("11:22:33:44:55:66".into()),
            iob_units: Some(1.45),
            iob_updated_utc: Some("2026-12-20T12:00:30Z".into()),
            remaining_insulin_units: Some(180),
            battery_pct: Some(85),
            control_iq_mode: Some("Normal".into()),
            ..Default::default()
        }),
        sensors: [(
            "AA:BB:CC:DD:EE:FF".into(),
            SensorState {
                name: Some("DXCM12".into()),
                code: Some("1234".into()),
                ..Default::default()
            },
        )]
        .into_iter()
        .collect(),
        ..Default::default()
    };

    let meta = DashboardMeta::from_state(
        st.sensors.get("AA:BB:CC:DD:EE:FF").cloned(),
        Some("DXCM12".into()),
        Some("AA:BB:CC:DD:EE:FF".into()),
        Some("1234".into()),
    )
    .with_pump(st.pump.clone())
    .with_active_source(st.active_source.clone());

    let frame = render_dashboard(
        &readings,
        &meta,
        &DashboardOptions {
            status_line: None,
            now: Some(now),
            use_color: false,
            use_mmol: false,
            cols: Some(84),
            rows: Some(28),
            boluses: &boluses,
        },
    );
    assert!(frame.contains("132"));
    assert!(frame.contains("1.45u") || frame.contains("1.45"));
    assert!(frame.contains("tslim X2"));

    let widget = format_widget_for_mode(
        readings.last(),
        Some(&st),
        ShowMode::All,
        Some(now),
        5.5,
        2.5,
        false,
    );
    assert_eq!(widget.text, "132 → 1.45u");
    assert!(!widget.stale);
}

#[test]
fn safety_sqlite_insert_dedup_and_chronological_order() {
    let dir = TempDir::new().unwrap();
    let db = SugarDb::open(&dir.path().join("sugar.db")).unwrap();
    let r1 = sample_reading("2026-12-20T11:50:00Z", 110, 1000, 1, "live");
    let r2 = sample_reading("2026-12-20T11:55:00Z", 115, 1300, 2, "live");
    let r3 = sample_reading("2026-12-20T12:00:00Z", 120, 1600, 3, "live");

    let inserted = db.insert_readings(&[r3, r1, r2.clone()]).unwrap();
    assert_eq!(inserted.len(), 3);
    assert!(db.insert_readings(&[r2]).unwrap().is_empty());

    let recent = db.recent_readings(10).unwrap();
    assert_eq!(recent.len(), 3);
    assert_eq!(recent[0].glucose_mgdl, Some(110));
    assert_eq!(recent[1].glucose_mgdl, Some(115));
    assert_eq!(recent[2].glucose_mgdl, Some(120));
}
