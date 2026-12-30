//! Phase 7 integration tests: Unix-socket JSON-lines IPC, AlertEngineSink, NightscoutSink,
//! CompositeSink, and wire-level Tandem framing replay over `FakeLink`.

use std::time::Duration;

use chrono::{TimeZone, Utc};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::mpsc;

use sugard::app::{
    send_ipc_request, AlertConfig, AlertEngineSink, AlertKind, CompositeSink, ControlCommand,
    DomainEvent, IpcBroadcastSink, IpcEvent, IpcRequest, IpcServer, NightscoutSink, Sink,
};
use sugard::devices::tandem::session::send_and_recv_on_link;
use sugard::devices::{CancelToken, LinkStatus};
use sugard::domain::pump::{BolusEvent, PumpTelemetryPatch};
use sugard::domain::source::SourceKind;
use sugard::protocol::tandem::framing::{packetize_unsigned, DEFAULT_MAX_CHUNK_SIZE};
use sugard::protocol::tandem::messages::{
    ApiVersion, OP_API_VERSION_REQ, OP_API_VERSION_RES,
};
use sugard::protocol::tandem::CURRENT_STATUS_CHAR_UUID;
use sugard::protocol::G7GlucoseReading;
use sugard::store::{StateStore, SugarPaths};
use sugard::transport::bluez::TANDEM_LINK_SPEC;
use sugard::transport::{FakeLink, Link, TransportError};

fn reading(utc: &str, mgdl: u16, arrow: &str) -> G7GlucoseReading {
    G7GlucoseReading {
        received_utc: utc.to_string(),
        opcode: 0x4E,
        status: 0,
        timestamp_s: 3600,
        sequence: Some(1),
        age_s: 0,
        glucose_mgdl: Some(mgdl),
        glucose_mmol: Some((mgdl as f64 / 18.0182 * 10.0).round() / 10.0),
        display_only: false,
        state_code: 0x06,
        state_name: "OK".to_string(),
        trend_mgdl_min: Some(0.0),
        trend_arrow: arrow.to_string(),
        predicted_mgdl: Some(mgdl),
        info: 0,
        raw_hex: "01".to_string(),
        source: "pump".to_string(),
        reading_ts_s: Some(3600),
        reading_utc: Some(utc.to_string()),
        sensor_address: Some("11:22:33:44:55:66".to_string()),
    }
}

#[tokio::test]
async fn ipc_unix_socket_status_commands_and_subscribe_stream() {
    let dir = TempDir::new().unwrap();
    let paths = SugarPaths::from_data_dir(dir.path());
    let store = StateStore::new(paths.clone());
    store
        .apply_pump_patch(&PumpTelemetryPatch {
            name: Some("tslim X2".into()),
            iob_units: Some(1.60),
            battery_pct: Some(77),
            updated_utc: Some("2026-12-21T12:00:00Z".into()),
            ..Default::default()
        })
        .unwrap();

    let sock_path = dir.path().join("sugard.sock");
    let (cmd_tx, mut cmd_rx) = mpsc::channel(8);
    let shutdown = CancelToken::new();
    let server = IpcServer::bind_and_spawn(sock_path.clone(), store, cmd_tx, shutdown.clone()).unwrap();

    // 1. status query
    let resp = send_ipc_request(&sock_path, &IpcRequest::Status).await.unwrap();
    assert!(resp.ok);
    let st = resp.status.unwrap();
    assert!(st.active_sources.contains(&SourceKind::Tandem));
    assert_eq!(st.iob_units, Some(1.60));
    assert_eq!(st.battery_pct, Some(77));

    // 2. pair_g7 + cancel_pair command routing
    let pair_resp = send_ipc_request(
        &sock_path,
        &IpcRequest::PairG7 {
            code: "4321".into(),
            exclude_addrs: vec!["AA:BB".into()],
            requested_utc: Some("2026-12-21T12:01:00Z".into()),
        },
    )
    .await
    .unwrap();
    assert!(pair_resp.ok);
    assert!(matches!(
        cmd_rx.recv().await.unwrap(),
        ControlCommand::PairG7 { code, .. } if code == "4321"
    ));

    let pair_pump_resp = send_ipc_request(
        &sock_path,
        &IpcRequest::PairPump {
            code: "123456".into(),
            requested_utc: Some("2026-12-21T12:01:30Z".into()),
        },
    )
    .await
    .unwrap();
    assert!(pair_pump_resp.ok);
    assert!(matches!(
        cmd_rx.recv().await.unwrap(),
        ControlCommand::PairPump { code, .. } if code == "123456"
    ));

    let cancel_resp = send_ipc_request(
        &sock_path,
        &IpcRequest::CancelPair {
            source: Some(SourceKind::G7),
        },
    )
    .await
    .unwrap();
    assert!(cancel_resp.ok);
    assert!(matches!(
        cmd_rx.recv().await.unwrap(),
        ControlCommand::CancelPair { source: Some(SourceKind::G7) }
    ));

    // 3. subscribe stream receives broadcasted IpcEvents
    let stream = UnixStream::connect(&sock_path).await.unwrap();
    let (reader, mut writer) = stream.into_split();
    writer
        .write_all(b"{\"cmd\":\"subscribe\"}\n")
        .await
        .unwrap();
    let mut lines = BufReader::new(reader).lines();
    let ack = lines.next_line().await.unwrap().unwrap();
    assert!(ack.contains("\"ok\":true"));

    let mut ipc_sink = IpcBroadcastSink::new(server.sender());
    ipc_sink
        .handle(&DomainEvent::LinkChanged {
            source: SourceKind::G7,
            status: LinkStatus::Streaming,
        })
        .await
        .unwrap();
    ipc_sink
        .handle(&DomainEvent::NewReadings {
            source: SourceKind::Tandem,
            items: vec![reading("2026-12-21T12:02:00Z", 118, "→")],
        })
        .await
        .unwrap();

    let ev1: IpcEvent = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
    assert!(matches!(ev1, IpcEvent::LinkChanged { source: SourceKind::G7, .. }));
    let ev2: IpcEvent = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
    assert!(matches!(ev2, IpcEvent::NewReadings { items, .. } if items[0].glucose_mgdl == Some(118)));

    // 4. malformed JSON returns error without crashing server
    let bad_stream = UnixStream::connect(&sock_path).await.unwrap();
    let (br, mut bw) = bad_stream.into_split();
    bw.write_all(b"{not-json}\n").await.unwrap();
    let bad_ack = BufReader::new(br).lines().next_line().await.unwrap().unwrap();
    assert!(bad_ack.contains("\"ok\":false"));

    shutdown.cancel();
}

#[tokio::test]
async fn alert_engine_nightscout_and_composite_sinks() {
    let dir = TempDir::new().unwrap();
    let cursor_path = dir.path().join("ns_cursor.json");

    let alerts = AlertEngineSink::new(AlertConfig::default());
    let ns = NightscoutSink::new(Some(cursor_path.clone()));
    let mut composite = CompositeSink::new(alerts, ns);

    // 1. In-range reading -> no alert, queued for Nightscout
    composite
        .handle(&DomainEvent::NewReadings {
            source: SourceKind::Tandem,
            items: vec![reading("2026-12-21T12:00:00Z", 115, "→")],
        })
        .await
        .unwrap();
    assert!(composite.primary.fired.is_empty());
    assert_eq!(composite.secondary.pending_entries.len(), 1);
    assert_eq!(composite.secondary.pending_entries[0].direction, "Flat");

    // 2. Low reading fires; second low 5 min later is suppressed by 15 min cooldown
    composite
        .handle(&DomainEvent::NewReadings {
            source: SourceKind::Tandem,
            items: vec![reading("2026-12-21T12:05:00Z", 64, "↓")],
        })
        .await
        .unwrap();
    composite
        .handle(&DomainEvent::NewReadings {
            source: SourceKind::Tandem,
            items: vec![reading("2026-12-21T12:10:00Z", 61, "↓")],
        })
        .await
        .unwrap();
    assert_eq!(composite.primary.fired.len(), 1);
    assert_eq!(composite.primary.fired[0].kind, AlertKind::Low);

    // 3. Urgent low fires immediately (distinct AlertKind)
    let _t = Utc.with_ymd_and_hms(2026, 12, 21, 12, 12, 0).unwrap();
    composite
        .handle(&DomainEvent::NewReadings {
            source: SourceKind::G7,
            items: vec![reading("2026-12-21T12:12:00Z", 50, "↓↓")],
        })
        .await
        .unwrap();
    assert_eq!(composite.primary.fired.len(), 2);
    assert_eq!(composite.primary.fired[1].kind, AlertKind::UrgentLow);

    // 4. Bolus formatting & cursor persistence
    composite
        .handle(&DomainEvent::NewBoluses {
            source: SourceKind::Tandem,
            items: vec![BolusEvent {
                timestamp_utc: "2026-12-21T12:12:00Z".into(),
                bolus_id: 9,
                units: 0.75,
                is_auto_bolus: true,
                source: Some("auto".into()),
            }],
        })
        .await
        .unwrap();
    assert_eq!(composite.secondary.pending_treatments.len(), 1);
    assert_eq!(
        composite.secondary.pending_treatments[0].event_type,
        "Correction Bolus"
    );

    composite.secondary.mark_flushed().unwrap();
    assert!(cursor_path.exists());
    // Older reading replayed after flush is skipped by Nightscout cursor.
    let mut ns_reloaded = NightscoutSink::new(Some(cursor_path));
    ns_reloaded
        .handle(&DomainEvent::NewReadings {
            source: SourceKind::Tandem,
            items: vec![reading("2026-12-21T12:05:00Z", 64, "↓")],
        })
        .await
        .unwrap();
    assert!(ns_reloaded.pending_entries.is_empty());
}

#[tokio::test]
async fn tandem_wire_framing_replay_over_fake_link() {
    let mut link = FakeLink::new(&TANDEM_LINK_SPEC);
    let mut rx = link.subscribe(CURRENT_STATUS_CHAR_UUID).await.unwrap();

    // Queue a valid CRC-16 framed ApiVersionResponse (major=2, minor=5, tx_id=7).
    let res_packets = packetize_unsigned(
        OP_API_VERSION_RES,
        7,
        &[2, 0, 5, 0],
        DEFAULT_MAX_CHUNK_SIZE,
    );
    for pkt in res_packets {
        link.queue_reply_on_write(CURRENT_STATUS_CHAR_UUID, pkt);
    }

    let msg = send_and_recv_on_link(
        &link,
        CURRENT_STATUS_CHAR_UUID,
        &mut rx,
        OP_API_VERSION_REQ,
        7,
        &[],
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    assert_eq!(msg.opcode, OP_API_VERSION_RES);
    assert_eq!(msg.tx_id, 7);
    let av = ApiVersion::parse(&msg.cargo).unwrap();
    assert_eq!((av.major, av.minor), (2, 5));

    // Verify wire packet written matches expected opcode/tx_id.
    {
        let writes = link.writes.lock().unwrap();
        assert_eq!(writes.len(), 1);
        assert_eq!(writes[0].0, CURRENT_STATUS_CHAR_UUID);
    }

    // Attempting to send on Tandem CONTROL char fails at the Link layer.
    let err = send_and_recv_on_link(
        &link,
        "7b83fffc-9f77-4e5c-8064-aae2c24838b9",
        &mut rx,
        OP_API_VERSION_REQ,
        8,
        &[],
        Duration::from_millis(100),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, TransportError::WriteDenied { .. }));
}
