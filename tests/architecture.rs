//! Architecture verification tests: indexed dedup, S2 StateStore locking, GattLink allowlist,
//! DiscoveryRefCounter, pure schedulers, control plane, daemon lockfile, and multi-source runtime.

use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::Duration;

use chrono::{TimeZone, Utc};
use tempfile::TempDir;
use tokio::sync::mpsc;

use sugard::app::{
    drain_commands, enqueue_command, new_pair_g7_command, parse_sources, run_event_loop,
    ControlCommand, DomainEvent, RuntimeConfig, Sink,
};
use sugard::devices::g7::{sleep_seconds_until_next_wake, PairingController, SavedTarget};
use sugard::devices::tandem::{HistoryAction, HistoryScheduler};
use sugard::devices::{CancelToken, LinkStatus, SourceCommand, SourceEvent};
use sugard::domain::dedup::{is_duplicate_bolus, is_duplicate_reading, BolusIndex, ReadingIndex};
use sugard::domain::glucose::{GlucoseRange, COLOR_HIGH, COLOR_LOW, COLOR_OK, COLOR_VHIGH};
use sugard::domain::pump::{BolusEvent, PumpTelemetryPatch};
use sugard::domain::source::{ReadingOrigin, SourceKind};
use sugard::protocol::G7GlucoseReading;
use sugard::storage::BackfillMode;
use sugard::store::{
    is_lock_held, load_bar_state, BolusLogStore, FileLock, GlucoseLogStore, StateStore, SugarPaths,
};
use sugard::devices::tandem::session::TandemHistorySync;
use sugard::transport::bluez::{DiscoveryRefCounter, TANDEM_LINK_SPEC};
use sugard::transport::{FakeLink, Link, TransportError};

fn make_reading(
    utc: &str,
    mgdl: Option<u16>,
    ts_s: u32,
    seq: Option<u32>,
    addr: Option<&str>,
    source: &str,
    raw_hex: &str,
) -> G7GlucoseReading {
    G7GlucoseReading {
        received_utc: utc.to_string(),
        opcode: 0x4E,
        status: 0,
        timestamp_s: ts_s,
        sequence: seq,
        age_s: 0,
        glucose_mgdl: mgdl,
        glucose_mmol: mgdl.map(|g| (g as f64 / 18.0182 * 10.0).round() / 10.0),
        display_only: false,
        state_code: 0x06,
        state_name: "OK".to_string(),
        trend_mgdl_min: Some(0.0),
        trend_arrow: "→".to_string(),
        predicted_mgdl: mgdl,
        info: 0,
        raw_hex: raw_hex.to_string(),
        source: source.to_string(),
        reading_ts_s: Some(ts_s),
        reading_utc: Some(utc.to_string()),
        sensor_address: addr.map(str::to_string),
    }
}

#[test]
fn indexed_dedup_matches_linear_reference() {
    let existing = vec![
        make_reading("2026-12-20T12:00:00Z", Some(120), 1000, Some(10), Some("AA:AA"), "live", "aaa"),
        make_reading("2026-12-20T12:05:00Z", Some(125), 1300, Some(11), Some("AA:AA"), "live", "bbb"),
        make_reading("2026-12-20T12:10:00Z", None, 1600, Some(12), Some("AA:AA"), "live", "ccc"),
        make_reading("2026-12-20T12:15:00Z", Some(140), 1900, None, None, "live", "ddd"),
    ];
    let idx = ReadingIndex::from_readings(&existing);

    let candidates = vec![
        // Cross-source same glucose within ±30s
        make_reading("2026-12-20T12:00:15Z", Some(120), 50000, Some(99), Some("BB:BB"), "pump", "xxx"),
        // Same sensor, same seq, different timestamp
        make_reading("2026-12-20T13:00:00Z", Some(200), 9999, Some(10), Some("AA:AA"), "live", "yyy"),
        // Same sensor, sensor clock within ±30s
        make_reading("2026-12-20T14:00:00Z", Some(200), 1320, Some(50), Some("AA:AA"), "live", "zzz"),
        // Same sensor, raw_hex match
        make_reading("2026-12-20T15:00:00Z", Some(200), 8000, Some(51), Some("AA:AA"), "live", "bbb"),
        // Different sensor, different time -> not duplicate
        make_reading("2026-12-20T12:00:00Z", Some(180), 1000, Some(10), Some("CC:CC"), "pump", "aaa"),
        // Cross-source non-glucose same state within ±30s
        make_reading("2026-12-20T12:10:10Z", None, 5000, Some(77), Some("DD:DD"), "pump", "qqq"),
        // Brand new reading
        make_reading("2026-12-20T12:20:00Z", Some(155), 2200, Some(13), Some("AA:AA"), "live", "eee"),
    ];

    for c in &candidates {
        assert_eq!(
            idx.is_duplicate(c),
            is_duplicate_reading(c, &existing),
            "mismatch for candidate {:?}",
            c.raw_hex
        );
    }

    let b_existing = vec![BolusEvent {
        timestamp_utc: "2026-12-20T12:00:00Z".into(),
        bolus_id: 42,
        units: 2.5,
        is_auto_bolus: false,
        source: Some("manual".into()),
    }];
    let b_idx = BolusIndex::from_boluses(&b_existing);
    for cand in [
        BolusEvent {
            timestamp_utc: "2026-12-20T12:10:00Z".into(),
            bolus_id: 42,
            units: 2.5,
            is_auto_bolus: false,
            source: Some("manual".into()),
        },
        BolusEvent {
            timestamp_utc: "2026-12-20T12:00:15Z".into(),
            bolus_id: 0,
            units: 2.5,
            is_auto_bolus: false,
            source: Some("manual".into()),
        },
        BolusEvent {
            timestamp_utc: "2026-12-20T13:30:00Z".into(),
            bolus_id: 43,
            units: 1.0,
            is_auto_bolus: true,
            source: Some("auto".into()),
        },
    ] {
        assert_eq!(b_idx.is_duplicate(&cand), is_duplicate_bolus(&cand, &b_existing));
    }
}

#[test]
fn state_store_split_migration_permissions_and_concurrent_updates() {
    let dir = TempDir::new().unwrap();
    let paths = SugarPaths::from_data_dir(dir.path());
    let store = StateStore::new(paths.clone());

    store
        .update_credentials(|c| {
            c.pump_pairing_code = Some("123456".into());
            c.pump_derived_secret = Some("deadbeef".into());
        })
        .unwrap();
    assert!(paths.credentials_json.exists());
    let mode = std::fs::metadata(&paths.credentials_json)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);

    let patch = PumpTelemetryPatch {
        name: Some("tslim X2".into()),
        iob_units: Some(1.75),
        iob_updated_utc: Some("2026-12-20T12:00:00Z".into()),
        ..Default::default()
    };
    store.apply_pump_patch(&patch).unwrap();
    assert!(paths.live_json.exists());
    assert!(paths.state_json.exists());

    let bar_st = load_bar_state(&paths.state_json);
    assert_eq!(bar_st.active_source.as_deref(), Some("tandem"));
    assert_eq!(bar_st.pump.unwrap().iob_units, Some(1.75));

    // Concurrent updates across 8 threads must not lose any gap insertions.
    let mut handles = Vec::new();
    for i in 0..8u32 {
        let s = store.clone();
        handles.push(thread::spawn(move || {
            s.update_devices(|d| {
                d.pending_history_gaps.push((i * 10, i * 10 + 1));
            })
            .unwrap();
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let devs = store.load_devices();
    assert_eq!(devs.pending_history_gaps.len(), 8);
}

#[tokio::test]
async fn gatt_link_allowlist_denies_tandem_control_chars() {
    let link = FakeLink::new(&TANDEM_LINK_SPEC);
    // Allowed read-only characteristic succeeds:
    assert!(link
        .write("7b83fff6-9f77-4e5c-8064-aae2c24838b9", &[1, 2, 3], true)
        .await
        .is_ok());
    // Tandem CONTROL (7b83fffc) and CONTROL_STREAM (7b83fffd) are denied by construction:
    let err = link
        .write("7b83fffc-9f77-4e5c-8064-aae2c24838b9", &[0], true)
        .await
        .unwrap_err();
    assert!(matches!(err, TransportError::WriteDenied { .. }));
    let err2 = link
        .write("7b83fffd-9f77-4e5c-8064-aae2c24838b9", &[0], true)
        .await
        .unwrap_err();
    assert!(matches!(err2, TransportError::WriteDenied { .. }));
}

#[test]
fn discovery_refcounter_lifecycle() {
    let mut rc = DiscoveryRefCounter::new();
    assert!(rc.acquire()); // 0 -> 1: start discovery
    assert!(!rc.acquire()); // 1 -> 2: keep running
    assert_eq!(rc.active_count(), 2);
    assert!(!rc.release()); // 2 -> 1: keep running
    assert!(rc.release()); // 1 -> 0: stop discovery
    assert!(!rc.release()); // 0 -> 0: no-op
}

#[test]
fn pure_schedulers_and_pairing_controller() {
    // HistoryScheduler priority & gap retry
    let mut sched = HistoryScheduler::new(BackfillMode::All, Some(100), Some(200), Some(250), vec![], false);
    assert_eq!(sched.next_action(Duration::from_secs(60)), HistoryAction::RefreshSnapshot);
    assert_eq!(
        sched.next_action(Duration::from_secs(10)),
        HistoryAction::DeepBackfill { chunk_hi: 199, count: 100 }
    );
    assert!(sched.should_hold_rollover());

    let sync = TandemHistorySync {
        first_seq: Some(260),
        last_seq: Some(270),
        requested_lo_seq: Some(251),
        requested_hi_seq: Some(270),
        ..Default::default()
    };
    let added = sched.record_forward_sync(&sync);
    assert_eq!(added, vec![(251, 259)]);
    assert_eq!(
        sched.next_action(Duration::from_secs(10)),
        HistoryAction::FillGap { gap_lo: 251, gap_hi: 259, count: 9 }
    );
    sched.mark_gap_resolved(251, 259);
    assert!(sched.pending_gaps.is_empty());

    // WakeScheduler
    assert_eq!(sleep_seconds_until_next_wake(0), 255);
    assert_eq!(sleep_seconds_until_next_wake(260), 0);

    // PairingController cancel restores previous sensor target
    let mut pc = PairingController::default();
    let prev = SavedTarget {
        addr: Some("AA:BB:CC:DD:EE:FF".into()),
        name: Some("DXCM01".into()),
        code: "1234".into(),
    };
    assert!(pc.start(prev, "2026-12-20T12:00:00Z".into(), vec!["aa:bb:cc:dd:ee:ff".into()]));
    assert!(pc.rejected_addrs.contains("AA:BB:CC:DD:EE:FF"));
    pc.reject_wrong_code("11:22:33:44:55:66");
    assert!(pc.rejected_addrs.contains("11:22:33:44:55:66"));
    let restored = pc.cancel().unwrap();
    assert_eq!(restored.code, "1234");
    assert!(!pc.active);
}

#[test]
fn domain_glucose_ranges_and_parse_sources() {
    assert_eq!(GlucoseRange::classify(65).hex_color(), COLOR_LOW);
    assert_eq!(GlucoseRange::classify(110).hex_color(), COLOR_OK);
    assert_eq!(GlucoseRange::classify(210).hex_color(), COLOR_HIGH);
    assert_eq!(GlucoseRange::classify(290).hex_color(), COLOR_VHIGH);
    assert_eq!(parse_sources("all").unwrap(), vec![SourceKind::Tandem, SourceKind::G7]);
    assert_eq!(parse_sources("tandem,g7").unwrap(), vec![SourceKind::Tandem, SourceKind::G7]);
    assert_eq!(parse_sources("g7").unwrap(), vec![SourceKind::G7]);
    assert!(parse_sources("unknown").is_err());
}

#[test]
fn control_queue_and_daemon_lockfile() {
    let dir = TempDir::new().unwrap();
    let paths = SugarPaths::from_data_dir(dir.path());

    assert!(!is_lock_held(&paths.daemon_lock));
    let lk = FileLock::try_lock_exclusive(&paths.daemon_lock).unwrap().unwrap();
    assert!(is_lock_held(&paths.daemon_lock));
    assert!(FileLock::try_lock_exclusive(&paths.daemon_lock).unwrap().is_none());
    drop(lk);
    assert!(!is_lock_held(&paths.daemon_lock));

    let c1 = new_pair_g7_command("4321".into(), vec![]);
    let c2 = ControlCommand::CancelPair {
        source: Some(SourceKind::G7),
    };
    enqueue_command(&paths.control_dir, &c1).unwrap();
    enqueue_command(&paths.control_dir, &c2).unwrap();
    let drained = drain_commands(&paths.control_dir);
    assert_eq!(drained.len(), 2);
    assert!(drain_commands(&paths.control_dir).is_empty());
}

struct RecordingSink {
    new_readings: usize,
    state_updates: usize,
    links: Vec<(SourceKind, LinkStatus)>,
}

impl Sink for RecordingSink {
    async fn handle(&mut self, event: &DomainEvent) -> anyhow::Result<()> {
        match event {
            DomainEvent::NewReadings { items, .. } => self.new_readings += items.len(),
            DomainEvent::StateUpdated => self.state_updates += 1,
            DomainEvent::LinkChanged { source, status } => {
                self.links.push((source.clone(), status.clone()));
            }
            _ => {}
        }
        Ok(())
    }
}

#[tokio::test]
async fn multi_source_runtime_deduplicates_and_holds_rollover() {
    let dir = TempDir::new().unwrap();
    let paths = SugarPaths::from_data_dir(dir.path());
    let store = StateStore::new(paths.clone());
    let mut g_log = GlucoseLogStore::open(paths.glucose_jsonl.clone(), 250, 5);
    let mut b_log = BolusLogStore::open(paths.boluses_jsonl.clone(), 250, 5);
    let recent = Arc::new(RwLock::new(Vec::new()));
    let (ev_tx, ev_rx) = mpsc::channel(32);
    let cmd_txs: HashMap<SourceKind, mpsc::Sender<SourceCommand>> = HashMap::new();
    let shutdown = CancelToken::new();
    let mut sink = RecordingSink {
        new_readings: 0,
        state_updates: 0,
        links: Vec::new(),
    };

    let cfg = RuntimeConfig {
        sources: vec![SourceKind::Tandem, SourceKind::G7],
        adapter_path: "/org/bluez/hci0".into(),
        paths: paths.clone(),
        backfill: BackfillMode::All,
        log_max_bytes: 250,
        log_backups: 5,
        scan_timeout: Duration::from_secs(5),
        force_fresh: false,
        refresh_info: false,
        once: false,
        retry_on_error: false,
        daemon: false,
        dashboard: false,
        use_mmol: false,
        code: None,
        name: None,
        address: None,
    };

    // Hold rollover while Tandem backfills; emit same reading from BOTH G7 and Tandem.
    ev_tx
        .send(SourceEvent::BackfillBusy {
            source: SourceKind::Tandem,
        })
        .await
        .unwrap();
    let r_g7 = make_reading("2026-12-20T12:00:00Z", Some(128), 1000, Some(1), Some("AA:11"), "live", "g1");
    let r_pump_dup =
        make_reading("2026-12-20T12:00:10Z", Some(128), 59000, Some(900), Some("BB:22"), "pump", "p1");
    let r_next = make_reading("2026-12-20T12:05:00Z", Some(134), 1300, Some(2), Some("AA:11"), "live", "g2");

    ev_tx
        .send(SourceEvent::Readings {
            source: SourceKind::G7,
            items: vec![r_g7],
            origin: ReadingOrigin::Live,
        })
        .await
        .unwrap();
    ev_tx
        .send(SourceEvent::Readings {
            source: SourceKind::Tandem,
            items: vec![r_pump_dup],
            origin: ReadingOrigin::Pump,
        })
        .await
        .unwrap();
    ev_tx
        .send(SourceEvent::Readings {
            source: SourceKind::G7,
            items: vec![r_next],
            origin: ReadingOrigin::Live,
        })
        .await
        .unwrap();
    ev_tx
        .send(SourceEvent::PumpTelemetry(PumpTelemetryPatch {
            name: Some("tslim X2".into()),
            iob_units: Some(0.95),
            iob_updated_utc: Some("2026-12-20T12:05:00Z".into()),
            ..Default::default()
        }))
        .await
        .unwrap();
    ev_tx
        .send(SourceEvent::Link {
            source: SourceKind::G7,
            status: LinkStatus::Sleeping {
                seconds: 250,
                note: "Reading OK".into(),
            },
        })
        .await
        .unwrap();
    // Drop BackfillIdle triggers repack across 250-byte cap.
    ev_tx
        .send(SourceEvent::BackfillIdle {
            source: SourceKind::Tandem,
        })
        .await
        .unwrap();
    drop(ev_tx);

    run_event_loop(
        &cfg,
        &store,
        &mut g_log,
        &mut b_log,
        recent,
        ev_rx,
        &cmd_txs,
        &mut sink,
        shutdown,
    )
    .await;

    // Cross-source duplicate collapsed: only 2 readings inserted & emitted to sink!
    assert_eq!(g_log.readings().len(), 2);
    assert_eq!(sink.new_readings, 2);
    assert_eq!(sink.state_updates, 1);
    assert!(paths.glucose_jsonl.exists());
    // Repack ran after BackfillIdle lifted the rollover hold.
    assert!(dir.path().join("logs/glucose.jsonl.1").exists());
    // Both sources recorded in live.json!
    let live = store.load_live();
    assert!(live.active_sources.contains(&SourceKind::Tandem));
    assert!(live.active_sources.contains(&SourceKind::G7));
    let _ = Utc.with_ymd_and_hms(2026, 12, 20, 12, 0, 0);
}

#[test]
fn state_store_clears_resolved_gaps_and_compat_does_not_clobber_live() {
    let dir = TempDir::new().unwrap();
    let paths = SugarPaths::from_data_dir(dir.path());
    std::fs::write(
        &paths.state_json,
        r#"{
  "active_source": "tandem",
  "pump": {
    "address": "AA:BB:CC:DD:EE:FF",
    "name": "tslim X2",
    "iob_units": 1.0,
    "last_history_seq": 500,
    "earliest_history_seq": 400,
    "pending_history_gaps": [[100, 120]]
  }
}"#,
    )
    .unwrap();

    let store = StateStore::new(paths.clone());
    store.migrate_if_needed().unwrap();

    // Cursor fields must live in devices.json, not live.json.
    assert!(store
        .load_live()
        .pump
        .unwrap()
        .pending_history_gaps
        .is_empty());

    // Live telemetry patch updates live.json, state.json, and sugarbar view.
    store
        .apply_pump_patch(&PumpTelemetryPatch {
            iob_units: Some(2.35),
            iob_updated_utc: Some("2026-12-20T12:05:00Z".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(load_bar_state(&paths.state_json).pump.unwrap().iob_units, Some(2.35));
    assert_eq!(store.load_merged().pump.unwrap().iob_units, Some(2.35));

    // Add a second active source & link status, then mutate legacy compat field.
    store
        .update_live(|live| {
            live.active_sources.insert(SourceKind::G7);
            live.link_statuses.insert("tandem".into(), "streaming".into());
        })
        .unwrap();
    store
        .update_legacy_compat(|st| {
            st.daemon_pid = Some(9999);
        })
        .unwrap();
    let live_after = store.load_live();
    assert!(live_after.active_sources.contains(&SourceKind::Tandem));
    assert!(live_after.active_sources.contains(&SourceKind::G7));
    assert_eq!(
        live_after.link_statuses.get("tandem").map(String::as_str),
        Some("streaming")
    );
    assert_eq!(live_after.pump.unwrap().iob_units, Some(2.35));

    // Clearing pending_history_gaps in devices.json must clear it in load_merged().
    store
        .update_devices(|d| d.pending_history_gaps.clear())
        .unwrap();
    assert!(store
        .load_merged()
        .pump
        .unwrap()
        .pending_history_gaps
        .is_empty());
}

#[test]
fn history_scheduler_handles_empty_forward_sync_and_dead_ranges() {
    let mut sched =
        HistoryScheduler::new(BackfillMode::All, Some(100), Some(200), Some(250), vec![], false);

    // Empty forward sync must still enqueue the un-fetched range.
    let empty_sync = TandemHistorySync {
        first_seq: None,
        last_seq: None,
        requested_lo_seq: Some(251),
        requested_hi_seq: Some(270),
        ..Default::default()
    };
    assert_eq!(sched.record_forward_sync(&empty_sync), vec![(251, 270)]);
    assert!(sched.queue_gap(210, 220));
    assert_eq!(sched.pending_gaps, vec![(210, 220), (251, 270)]);

    // Three empty retries drop only the dead newest gap, moving to the next gap.
    assert_eq!(sched.record_gap_empty(), None);
    assert_eq!(sched.tick_wait(Duration::ZERO), Duration::from_secs(2));
    assert_eq!(sched.record_gap_empty(), None);
    assert_eq!(sched.record_gap_empty(), Some((251, 270)));
    assert_eq!(sched.pending_gaps, vec![(210, 220)]);
    assert_eq!(
        sched.next_action(Duration::from_secs(5)),
        HistoryAction::FillGap {
            gap_lo: 210,
            gap_hi: 220,
            count: 11,
        }
    );

    // Deep backfill advances past a persistently empty chunk after 3 retries.
    assert!(!sched.record_deep_empty(120));
    assert!(!sched.record_deep_empty(120));
    assert!(sched.record_deep_empty(120));
    assert_eq!(sched.hist_earliest_seq, Some(120));
    assert_eq!(sched.deep_empty_retries, 0);
}

#[test]
fn libre3_plus_interval_dashboard_and_bar() {
    use sugard::bar::{
        default_stale_minutes_for_sensor, DEFAULT_LIBRE3_STALE_MINUTES, DEFAULT_STALE_MINUTES,
    };
    use sugard::dashboard::{render_dashboard, DashboardMeta, DashboardOptions};
    use sugard::domain::glucose::{cgm_interval_seconds, infer_cgm_interval_seconds};
    use sugard::domain::pump::PumpState;

    assert_eq!(cgm_interval_seconds(Some("Libre 3+")), 60);
    assert_eq!(cgm_interval_seconds(Some("Dexcom G7")), 300);
    assert_eq!(infer_cgm_interval_seconds(None, &[0, 60, 120, 180]), 60);
    assert_eq!(infer_cgm_interval_seconds(None, &[0, 300, 600, 900]), 300);
    assert_eq!(
        default_stale_minutes_for_sensor(Some("Libre 3+")),
        DEFAULT_LIBRE3_STALE_MINUTES
    );
    assert_eq!(
        default_stale_minutes_for_sensor(Some("Dexcom G7")),
        DEFAULT_STALE_MINUTES
    );

    let now = Utc.with_ymd_and_hms(2026, 12, 20, 12, 0, 20).unwrap();
    let mut readings = Vec::new();
    for i in 0..40 {
        let dt = Utc.with_ymd_and_hms(2026, 12, 20, 12, 0, 0).unwrap()
            - chrono::Duration::minutes(39 - i);
        let ts_s = dt.timestamp() as u32;
        readings.push(make_reading(
            &dt.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
            Some(120 + (i as u16 % 6)),
            ts_s,
            Some(1000 + i as u32),
            Some("AA:BB"),
            "pump",
            &format!("{i:08x}"),
        ));
    }
    let meta = DashboardMeta::default()
        .with_active_source(Some("tandem".into()))
        .with_pump(Some(PumpState {
            name: Some("tslim X2".into()),
            address: Some("AA:BB".into()),
            cgm_sensor_type: Some("Libre 3+".into()),
            cgm_session_state: Some("Active".into()),
            iob_units: Some(1.10),
            ..Default::default()
        }));
    let rendered = render_dashboard(
        &readings,
        &meta,
        &DashboardOptions {
            status_line: None,
            now: Some(now),
            use_color: false,
            use_mmol: false,
            cols: Some(84),
            rows: Some(24),
            boluses: &[],
        },
    );
    assert!(rendered.contains("Next: 0m 40s"), "expected 1m countdown:\n{rendered}");
    assert!(rendered.contains("(~40m)"), "expected 40m span:\n{rendered}");
    assert!(rendered.contains("15m ago"), "expected 15m tick:\n{rendered}");
    assert!(rendered.contains("30m ago"), "expected 30m tick:\n{rendered}");
}
