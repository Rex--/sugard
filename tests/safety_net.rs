//! Safety-net characterization tests verifying backward compatibility of on-disk formats,
//! legacy migration, and deterministic rendering across the re-architecture phases.

use std::fs;

use chrono::{TimeZone, Utc};
use tempfile::TempDir;

use sugard::bar::{format_widget_for_mode, ShowMode};
use sugard::dashboard::{render_dashboard, DashboardMeta, DashboardOptions};
use sugard::protocol::G7GlucoseReading;
use sugard::storage::{
    load_state, merge_and_write_jsonl, repack_jsonl_by_size, state_path_in_dir, BolusEvent,
    G7State, PumpState, SensorState,
};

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
        reading_ts_s: Some(ts_s),
        reading_utc: Some(utc.to_string()),
        sensor_address: Some("AA:BB:CC:DD:EE:FF".to_string()),
    }
}

#[test]
fn safety_state_json_roundtrip_preserves_unknown_fields() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("state.json");
    let raw = r#"{
  "active_source": "tandem",
  "active_sensor": "AA:BB:CC:DD:EE:FF",
  "daemon_pid": 424242,
  "future_top_level": {"hello": "world"},
  "sensors": {
    "AA:BB:CC:DD:EE:FF": {
      "name": "DXCM12",
      "code": "1234",
      "saved_key": "00112233445566778899aabbccddeeff",
      "future_sensor_field": 99
    }
  },
  "pump": {
    "address": "11:22:33:44:55:66",
    "name": "tslim X2",
    "iob_units": 1.25,
    "iob_updated_utc": "2026-12-20T12:00:00Z",
    "last_history_seq": 500,
    "pending_history_gaps": [[400, 410], [450, 455]]
  }
}"#;
    fs::write(&path, raw).unwrap();

    let st: G7State = load_state(&path);
    assert_eq!(st.active_source.as_deref(), Some("tandem"));
    assert_eq!(st.daemon_pid, Some(424242));
    assert!(st.extra.contains_key("future_top_level"));
    let sensor = st.sensors.get("AA:BB:CC:DD:EE:FF").unwrap();
    assert!(sensor.extra.contains_key("future_sensor_field"));
    let pump = st.pump.as_ref().unwrap();
    assert_eq!(pump.iob_units, Some(1.25));
    assert_eq!(pump.pending_history_gaps, vec![(400, 410), (450, 455)]);

    sugard::storage::save_state(&path, &st).unwrap();
    let reloaded_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(reloaded_json["future_top_level"]["hello"], "world");
    assert_eq!(
        reloaded_json["sensors"]["AA:BB:CC:DD:EE:FF"]["future_sensor_field"],
        99
    );
}

#[test]
fn safety_legacy_g7_state_migration() {
    let dir = TempDir::new().unwrap();
    let legacy = dir.path().join("g7_state.json");
    fs::write(&legacy, r#"{"active_sensor":"AA:BB:CC:DD:EE:FF","sensors":{}}"#).unwrap();

    let resolved = state_path_in_dir(dir.path());
    assert_eq!(resolved, dir.path().join("state.json"));
    assert!(resolved.exists());
    assert!(!legacy.exists());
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
fn safety_jsonl_write_roll_and_repack() {
    let dir = TempDir::new().unwrap();
    let log = dir.path().join("glucose.jsonl");
    let r1 = sample_reading("2026-12-20T11:50:00Z", 110, 1000, 1, "live");
    let r2 = sample_reading("2026-12-20T11:55:00Z", 115, 1300, 2, "live");
    let r3 = sample_reading("2026-12-20T12:00:00Z", 120, 1600, 3, "live");

    let mem = merge_and_write_jsonl(Some(&log), &[], &[r1, r2, r3], 0, 5).unwrap();
    assert_eq!(mem.len(), 3);
    let moved = repack_jsonl_by_size(&log, 450, 5).unwrap();
    assert!(moved >= 1);
    assert!(log.exists());
    assert!(dir.path().join("glucose.jsonl.1").exists());
}
