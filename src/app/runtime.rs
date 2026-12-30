//! Multi-source `app::Runtime`: supervises 1..N `Source` drivers, owns stores, fans out events.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use chrono::Utc;
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::mpsc;
use tracing::{error, info, warn};
use zbus::Connection;

use crate::app::config::RuntimeConfig;
use crate::app::control::{drain_commands, ControlCommand};
use crate::app::ipc::IpcServer;
use crate::app::sinks::{
    alerts::{AlertConfig, AlertEngineSink},
    CompositeSink, DomainEvent, IpcBroadcastSink, LinePrinterSink, LiveDashboardSink, Sink,
};
use crate::devices::g7::G7Driver;
use crate::devices::tandem::TandemDriver;
use crate::devices::{
    CancelToken, HistoryCursorUpdate, PairingProgress, Source, SourceCommand, SourceCtx,
    SourceEvent,
};
use crate::domain::source::SourceKind;
use crate::domain::time::fmt_utc;
use crate::keks::KeksCertBundle;
use crate::protocol::G7GlucoseReading;
use crate::store::{BolusLogStore, FileLock, GlucoseLogStore, RolloverHold, StateStore};
use crate::transport::bluez::AdapterCoordinator;

/// Single-writer event loop consuming `SourceEvent`s from 1..N concurrent sources.
///
/// Exposed directly so integration tests can drive scripted fake Tandem + G7 sources
/// without requiring BlueZ / D-Bus.
#[allow(clippy::too_many_arguments)]
pub async fn run_event_loop<S: Sink>(
    cfg: &RuntimeConfig,
    store: &StateStore,
    glucose_log: &mut GlucoseLogStore,
    bolus_log: &mut BolusLogStore,
    recent_readings: Arc<RwLock<Vec<G7GlucoseReading>>>,
    mut events_rx: mpsc::Receiver<SourceEvent>,
    cmd_txs: &HashMap<SourceKind, mpsc::Sender<SourceCommand>>,
    sink: &mut S,
    shutdown: CancelToken,
) {
    let mut holds: HashMap<SourceKind, RolloverHold> = HashMap::new();
    let mut sighup = signal(SignalKind::hangup()).ok();

    let route_control = |cmd: ControlCommand, cmd_txs: &HashMap<SourceKind, mpsc::Sender<SourceCommand>>| {
        match cmd {
            ControlCommand::PairG7 {
                code,
                exclude_addrs,
                requested_utc,
            } => {
                if let Some(tx) = cmd_txs.get(&SourceKind::G7) {
                    let _ = tx.try_send(SourceCommand::PairG7 {
                        code,
                        exclude_addrs,
                        requested_utc,
                    });
                }
            }
            ControlCommand::PairPump {
                code,
                requested_utc,
            } => {
                if let Some(tx) = cmd_txs.get(&SourceKind::Tandem) {
                    let _ = tx.try_send(SourceCommand::PairPump {
                        code,
                        requested_utc,
                    });
                }
            }
            ControlCommand::CancelPair { source } => {
                let targets: Vec<_> = match source {
                    Some(k) => cmd_txs.get(&k).into_iter().collect(),
                    None => cmd_txs.values().collect(),
                };
                for tx in targets {
                    let _ = tx.try_send(SourceCommand::CancelPair);
                }
            }
            ControlCommand::RefreshInfo { source } => {
                let targets: Vec<_> = match source {
                    Some(k) => cmd_txs.get(&k).into_iter().collect(),
                    None => cmd_txs.values().collect(),
                };
                for tx in targets {
                    let _ = tx.try_send(SourceCommand::RefreshInfo);
                }
            }
        }
    };

    // Process any control commands that were queued before startup.
    for cmd in drain_commands(&cfg.paths.control_dir) {
        route_control(cmd, cmd_txs);
    }

    loop {
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => {
                break;
            }
            _ = async {
                if let Some(ref mut h) = sighup {
                    let _ = h.recv().await;
                } else {
                    futures_util::future::pending::<()>().await;
                }
            } => {
                let cmds = drain_commands(&cfg.paths.control_dir);
                if cmds.is_empty() {
                    // Compatibility: check legacy state.json pair_request when woken by SIGHUP.
                    let st = store.load_merged();
                    if let Some(pr) = st.pair_request {
                        if pr.is_active() {
                            route_control(
                                ControlCommand::PairG7 {
                                    code: pr.code,
                                    exclude_addrs: pr.exclude_addrs,
                                    requested_utc: pr.requested_utc,
                                },
                                cmd_txs,
                            );
                        } else if pr.status == "cancelled" {
                            route_control(ControlCommand::CancelPair { source: Some(SourceKind::G7) }, cmd_txs);
                        }
                    }
                } else {
                    for cmd in cmds {
                        route_control(cmd, cmd_txs);
                    }
                }
            }
            maybe_ev = events_rx.recv() => {
                let Some(ev) = maybe_ev else {
                    break;
                };
                match ev {
                    SourceEvent::Readings { source, items, origin } => {
                        match glucose_log.append(&items) {
                            Ok(inserted) => {
                                if !inserted.is_empty() {
                                    if let Ok(mut guard) = recent_readings.write() {
                                        *guard = glucose_log.readings().to_vec();
                                    }
                                    let _ = origin;
                                    let _ = sink.handle(&DomainEvent::NewReadings {
                                        source,
                                        items: inserted,
                                    }).await;
                                }
                            }
                            Err(err) => warn!("Failed writing glucose.jsonl: {}", err),
                        }
                    }
                    SourceEvent::Boluses { source, items } => {
                        match bolus_log.append(&items) {
                            Ok(inserted) => {
                                if !inserted.is_empty() {
                                    let _ = sink.handle(&DomainEvent::NewBoluses {
                                        source,
                                        items: inserted,
                                    }).await;
                                }
                            }
                            Err(err) => warn!("Failed writing boluses.jsonl: {}", err),
                        }
                    }
                    SourceEvent::PumpTelemetry(patch) => {
                        if let Err(err) = store.apply_pump_patch(&patch) {
                            warn!("Failed persisting pump telemetry: {}", err);
                        }
                        let _ = sink.handle(&DomainEvent::StateUpdated).await;
                    }
                    SourceEvent::SensorInfo { address, patch, .. } => {
                        if let Err(err) = store.apply_sensor_patch(&address, &patch) {
                            warn!("Failed persisting sensor info: {}", err);
                        }
                        let _ = sink.handle(&DomainEvent::StateUpdated).await;
                    }
                    SourceEvent::HistoryCursor(HistoryCursorUpdate::Tandem {
                        last_seq,
                        earliest_seq,
                        earliest_utc,
                        pending_gaps,
                        sensor_kind,
                    }) => {
                        let _ = store.update_devices(|devs| {
                            devs.active_sources.insert(SourceKind::Tandem);
                            if let Some(ls) = last_seq {
                                devs.last_history_seq = Some(devs.last_history_seq.map_or(ls, |p| p.max(ls)));
                            }
                            if let Some(es) = earliest_seq {
                                devs.earliest_history_seq = Some(es);
                            }
                            if let Some(ref u) = earliest_utc {
                                devs.earliest_history_utc = Some(u.clone());
                            }
                            if let Some(ref gaps) = pending_gaps {
                                devs.pending_history_gaps = gaps.clone();
                            }
                        });
                        if let Some(kind) = sensor_kind {
                            let _ = store.update_live(|live| {
                                let p = live.pump.get_or_insert_with(Default::default);
                                if p.cgm_sensor_type.is_none() {
                                    p.cgm_sensor_type = Some(kind.clone());
                                }
                            });
                        }
                    }
                    SourceEvent::BackfillBusy { source } => {
                        holds.entry(source).or_insert_with(|| glucose_log.hold_rollover());
                    }
                    SourceEvent::BackfillIdle { source } => {
                        holds.remove(&source);
                        if holds.is_empty() {
                            let _ = glucose_log.repack_now();
                            let _ = bolus_log.repack_now();
                        }
                    }
                    SourceEvent::Link { source, status } => {
                        let label = status.short_label();
                        let _ = store.update_live(|live| {
                            live.active_sources.insert(source.clone());
                            live.link_statuses.insert(source.to_string(), label);
                            live.updated_utc = Some(fmt_utc(Utc::now()));
                        });
                        let _ = sink.handle(&DomainEvent::LinkChanged { source, status }).await;
                    }
                    SourceEvent::Pairing { source, progress } => {
                        let now_str = fmt_utc(Utc::now());
                        match &progress {
                            PairingProgress::Scanning { message } => {
                                let _ = store.update_legacy_compat(|st| {
                                    if let Some(ref mut req) = st.pair_request {
                                        if req.is_active() {
                                            req.status = "scanning".into();
                                            req.message = Some(message.clone());
                                            req.updated_utc = Some(now_str.clone());
                                        }
                                    }
                                });
                            }
                            PairingProgress::Connecting { message } => {
                                let _ = store.update_legacy_compat(|st| {
                                    if let Some(ref mut req) = st.pair_request {
                                        if req.is_active() {
                                            req.status = "connecting".into();
                                            req.message = Some(message.clone());
                                            req.updated_utc = Some(now_str.clone());
                                        }
                                    }
                                });
                            }
                            PairingProgress::Bonded {
                                address,
                                name,
                                message,
                            } => {
                                let addr_up = address.to_uppercase();
                                let is_g7 = source == SourceKind::G7;
                                let _ = store.update_devices(|d| {
                                    d.active_sources.insert(source.clone());
                                    if is_g7 {
                                        d.active_sensor = Some(addr_up.clone());
                                    }
                                });
                                let _ = store.update_legacy_compat(|st| {
                                    if is_g7 {
                                        st.active_sensor = Some(addr_up.clone());
                                    }
                                    if let Some(ref mut req) = st.pair_request {
                                        req.status = "bonded".into();
                                        req.paired_address = Some(addr_up);
                                        req.paired_name = name.clone();
                                        req.message = Some(message.clone());
                                        req.updated_utc = Some(now_str.clone());
                                    }
                                });
                            }
                            PairingProgress::Failed { message } => {
                                let _ = store.update_legacy_compat(|st| {
                                    if let Some(ref mut req) = st.pair_request {
                                        req.status = "failed".into();
                                        req.message = Some(message.clone());
                                        req.updated_utc = Some(now_str.clone());
                                    }
                                });
                            }
                            PairingProgress::Cancelled => {}
                        }
                        let _ = sink.handle(&DomainEvent::PairingChanged { source, progress }).await;
                    }
                    SourceEvent::StatusNote { source, message } => {
                        let _ = sink.handle(&DomainEvent::StatusNote { source, message }).await;
                    }
                }
            }
        }
    }
}

/// Top-level entry point running 1..N real BlueZ sources (e.g. Tandem + Dexcom G7 concurrently).
pub async fn run_runtime(cfg: RuntimeConfig) -> anyhow::Result<i32> {
    let store = StateStore::new(cfg.paths.clone());
    let _ = store.migrate_if_needed();

    // Crash-safe daemon liveness via exclusive flock (held for process lifetime).
    let _daemon_lock = if cfg.daemon {
        match FileLock::try_lock_exclusive(&cfg.paths.daemon_lock)? {
            Some(lock) => Some(lock),
            None => {
                anyhow::bail!(
                    "another sugard daemon is already holding {}",
                    cfg.paths.daemon_lock.display()
                );
            }
        }
    } else {
        None
    };

    let my_pid = std::process::id();
    if cfg.daemon {
        let srcs = cfg.sources.clone();
        let _ = store.update_devices(|devs| {
            devs.active_sources = srcs.iter().cloned().collect();
        });
        let _ = store.update_legacy_compat(|st| {
            st.daemon_pid = Some(my_pid);
        });
    }

    let mut glucose_log = GlucoseLogStore::open(
        cfg.paths.glucose_jsonl.clone(),
        cfg.log_max_bytes,
        cfg.log_backups,
    );
    let mut bolus_log = BolusLogStore::open(
        cfg.paths.boluses_jsonl.clone(),
        cfg.log_max_bytes,
        cfg.log_backups,
    );
    let recent_readings = Arc::new(RwLock::new(glucose_log.readings().to_vec()));

    let conn = Connection::system().await?;
    let adapter = AdapterCoordinator::init(conn, cfg.adapter_path.clone()).await?;
    let shutdown = CancelToken::new();

    // Install SIGINT / SIGTERM handler driving the shared CancelToken.
    let shutdown_sig = shutdown.clone();
    tokio::spawn(async move {
        let mut sigint = signal(SignalKind::interrupt()).expect("SIGINT handler");
        let mut sigterm = signal(SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = sigint.recv() => info!("Received SIGINT; shutting down..."),
            _ = sigterm.recv() => info!("Received SIGTERM; shutting down..."),
        }
        shutdown_sig.cancel();
    });

    let (events_tx, events_rx) = mpsc::channel::<SourceEvent>(256);
    let mut cmd_txs = HashMap::new();
    let mut handles = Vec::new();

    for source_kind in &cfg.sources {
        let (cmd_tx, cmd_rx) = mpsc::channel::<SourceCommand>(32);
        cmd_txs.insert(source_kind.clone(), cmd_tx);

        let ctx = SourceCtx {
            adapter: Arc::clone(&adapter),
            state_store: store.clone(),
            backfill: cfg.backfill,
            scan_timeout: cfg.scan_timeout,
            force_fresh: cfg.force_fresh,
            refresh_info: cfg.refresh_info,
            once: cfg.once,
            retry_on_error: cfg.retry_on_error,
            code_override: cfg.code.clone(),
            name_override: cfg.name.clone(),
            addr_override: cfg.address.clone(),
            recent_readings: Arc::clone(&recent_readings),
        };
        let ev_tx = events_tx.clone();
        let tok = shutdown.clone();

        match source_kind {
            SourceKind::Tandem => {
                handles.push(tokio::spawn(async move {
                    if let Err(err) = TandemDriver::new().run(ctx, ev_tx, cmd_rx, tok).await {
                        error!("Tandem driver exited with error: {}", err);
                        return 1;
                    }
                    0
                }));
            }
            SourceKind::G7 => {
                let certs = KeksCertBundle::from_json_file(&cfg.paths.certs_json)?;
                handles.push(tokio::spawn(async move {
                    if let Err(err) = G7Driver::new(certs).run(ctx, ev_tx, cmd_rx, tok).await {
                        error!("G7 driver exited with error: {}", err);
                        return 1;
                    }
                    0
                }));
            }
            SourceKind::Other(other) => {
                anyhow::bail!("unsupported source '{other}'");
            }
        }
    }
    drop(events_tx);

    if cfg.daemon {
        let (ipc_cmd_tx, mut ipc_cmd_rx) = mpsc::channel::<ControlCommand>(32);
        let ipc_server = IpcServer::bind_and_spawn(
            cfg.paths.ipc_socket.clone(),
            store.clone(),
            ipc_cmd_tx,
            shutdown.clone(),
        )
        .ok();
        let control_dir_fwd = cfg.paths.control_dir.clone();
        tokio::spawn(async move {
            while let Some(cmd) = ipc_cmd_rx.recv().await {
                if let Err(err) = crate::app::control::enqueue_command(&control_dir_fwd, &cmd) {
                    warn!("Failed forwarding IPC command to control/: {}", err);
                } else {
                    unsafe {
                        libc::kill(std::process::id() as libc::pid_t, libc::SIGHUP);
                    }
                }
            }
        });
        let alert_sink = AlertEngineSink::new(AlertConfig::default());
        if let Some(ref server) = ipc_server {
            let ipc_sink = IpcBroadcastSink::new(server.sender());
            let extra = CompositeSink::new(ipc_sink, alert_sink);
            if cfg.dashboard {
                let mut sink = CompositeSink::new(
                    LiveDashboardSink::new(
                        store.clone(),
                        cfg.use_mmol,
                        glucose_log.readings().to_vec(),
                        bolus_log.boluses().to_vec(),
                    ),
                    extra,
                );
                run_event_loop(
                    &cfg,
                    &store,
                    &mut glucose_log,
                    &mut bolus_log,
                    recent_readings,
                    events_rx,
                    &cmd_txs,
                    &mut sink,
                    shutdown.clone(),
                )
                .await;
            } else {
                let mut sink = CompositeSink::new(LinePrinterSink::new(cfg.use_mmol), extra);
                run_event_loop(
                    &cfg,
                    &store,
                    &mut glucose_log,
                    &mut bolus_log,
                    recent_readings,
                    events_rx,
                    &cmd_txs,
                    &mut sink,
                    shutdown.clone(),
                )
                .await;
            }
        } else {
            let mut sink = CompositeSink::new(LinePrinterSink::new(cfg.use_mmol), alert_sink);
            run_event_loop(
                &cfg,
                &store,
                &mut glucose_log,
                &mut bolus_log,
                recent_readings,
                events_rx,
                &cmd_txs,
                &mut sink,
                shutdown.clone(),
            )
            .await;
        }
        drop(ipc_server);
    } else if cfg.dashboard {
        let mut sink = LiveDashboardSink::new(
            store.clone(),
            cfg.use_mmol,
            glucose_log.readings().to_vec(),
            bolus_log.boluses().to_vec(),
        );
        run_event_loop(
            &cfg,
            &store,
            &mut glucose_log,
            &mut bolus_log,
            recent_readings,
            events_rx,
            &cmd_txs,
            &mut sink,
            shutdown.clone(),
        )
        .await;
    } else {
        let mut sink = LinePrinterSink::new(cfg.use_mmol);
        run_event_loop(
            &cfg,
            &store,
            &mut glucose_log,
            &mut bolus_log,
            recent_readings,
            events_rx,
            &cmd_txs,
            &mut sink,
            shutdown.clone(),
        )
        .await;
    }

    let mut exit_code = 0;
    for h in handles {
        if let Ok(code) = h.await {
            if code != 0 {
                exit_code = code;
            }
        }
    }

    if cfg.daemon {
        let _ = store.update_legacy_compat(|st| {
            if st.daemon_pid == Some(my_pid) {
                st.daemon_pid = None;
            }
        });
    }
    adapter.shutdown().await;
    Ok(exit_code)
}
