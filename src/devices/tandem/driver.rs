//! Tandem t:slim X2 / Mobi `Source` driver orchestrated via `AdapterCoordinator` & `HistoryScheduler`.

use std::time::{Duration, Instant};

use tokio::sync::mpsc;
use tokio::time::sleep;
use tracing::{error, info, warn};

use crate::ble::BleError;
use crate::devices::tandem::scheduler::{HistoryAction, HistoryScheduler};
use crate::devices::{
    CancelToken, HistoryCursorUpdate, LinkStatus, PairingProgress, Source, SourceCommand,
    SourceCtx, SourceError, SourceEvent,
};
use crate::domain::pump::BolusEvent;
use crate::domain::source::{ReadingOrigin, SourceKind};
use crate::protocol::{fmt_utc, parse_utc, G7GlucoseReading};
use crate::devices::tandem::session::{is_tandem_adv, TandemSession};

#[derive(Default)]
pub struct PendingBatch {
    readings: Vec<G7GlucoseReading>,
    boluses: Vec<BolusEvent>,
    chunks: usize,
    earliest_seq: Option<u32>,
    earliest_utc: Option<String>,
    pending_gaps: Option<Vec<(u32, u32)>>,
    sensor_kind: Option<String>,
}

impl PendingBatch {
    async fn flush(&mut self, events: &mpsc::Sender<SourceEvent>, idle_after: bool) {
        if !self.readings.is_empty() {
            let items = std::mem::take(&mut self.readings);
            let _ = events
                .send(SourceEvent::Readings {
                    source: SourceKind::Tandem,
                    items,
                    origin: ReadingOrigin::PumpHistory,
                })
                .await;
        }
        if !self.boluses.is_empty() {
            let items = std::mem::take(&mut self.boluses);
            let _ = events
                .send(SourceEvent::Boluses {
                    source: SourceKind::Tandem,
                    items,
                })
                .await;
        }
        if self.earliest_seq.is_some()
            || self.earliest_utc.is_some()
            || self.pending_gaps.is_some()
            || self.sensor_kind.is_some()
        {
            let _ = events
                .send(SourceEvent::HistoryCursor(HistoryCursorUpdate::Tandem {
                    last_seq: None,
                    earliest_seq: self.earliest_seq.take(),
                    earliest_utc: self.earliest_utc.take(),
                    pending_gaps: self.pending_gaps.take(),
                    sensor_kind: self.sensor_kind.take(),
                }))
                .await;
        }
        self.chunks = 0;
        if idle_after {
            let _ = events
                .send(SourceEvent::BackfillIdle {
                    source: SourceKind::Tandem,
                })
                .await;
        }
    }
}

pub struct TandemDriver;

impl TandemDriver {
    pub fn new() -> Self {
        Self
    }
}

impl Default for TandemDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl Source for TandemDriver {
    fn kind(&self) -> SourceKind {
        SourceKind::Tandem
    }

    async fn run(
        self,
        ctx: SourceCtx,
        events: mpsc::Sender<SourceEvent>,
        mut commands: mpsc::Receiver<SourceCommand>,
        shutdown: CancelToken,
    ) -> Result<(), SourceError> {
        let state_path = ctx.state_store.paths.state_json.clone();
        let mut force_fresh = ctx.force_fresh;
        let mut force_refresh_info = ctx.refresh_info;
        let mut pending_pair_code: Option<String> = None;
        let mut pair_active = false;

        'outer: loop {
            if shutdown.is_cancelled() {
                break;
            }
            while let Ok(cmd) = commands.try_recv() {
                match cmd {
                    SourceCommand::PairPump { code, .. } => {
                        pending_pair_code = Some(code.clone());
                        pair_active = true;
                        force_fresh = true;
                        force_refresh_info = true;
                        let _ = events
                            .send(SourceEvent::Pairing {
                                source: SourceKind::Tandem,
                                progress: PairingProgress::Scanning {
                                    message: format!(
                                        "Scanning for Tandem pump to pair with code {code}..."
                                    ),
                                },
                            })
                            .await;
                    }
                    SourceCommand::CancelPair => {
                        if pair_active {
                            pending_pair_code = None;
                            pair_active = false;
                            force_fresh = false;
                            let _ = events
                                .send(SourceEvent::Pairing {
                                    source: SourceKind::Tandem,
                                    progress: PairingProgress::Cancelled,
                                })
                                .await;
                        }
                    }
                    SourceCommand::RefreshInfo => {
                        force_refresh_info = true;
                    }
                    _ => {}
                }
            }
            let st_now = ctx.state_store.load_merged();
            let saved_addr = ctx
                .addr_override
                .clone()
                .or_else(|| st_now.pump.as_ref().and_then(|p| p.address.clone()))
                .map(|a| a.to_uppercase());
            let saved_name = ctx
                .name_override
                .clone()
                .or_else(|| st_now.pump.as_ref().and_then(|p| p.name.clone()));

            let _ = events
                .send(SourceEvent::Link {
                    source: SourceKind::Tandem,
                    status: LinkStatus::Scanning,
                })
                .await;

            let want_addr = saved_addr.clone();
            let want_name = saved_name.clone();
            let dev = tokio::select! {
                _ = shutdown.cancelled() => break 'outer,
                Some(cmd) = commands.recv() => {
                    match cmd {
                        SourceCommand::PairPump { code, .. } => {
                            pending_pair_code = Some(code.clone());
                            pair_active = true;
                            force_fresh = true;
                            force_refresh_info = true;
                            let _ = events
                                .send(SourceEvent::Pairing {
                                    source: SourceKind::Tandem,
                                    progress: PairingProgress::Scanning {
                                        message: format!(
                                            "Scanning for Tandem pump to pair with code {code}..."
                                        ),
                                    },
                                })
                                .await;
                        }
                        SourceCommand::CancelPair => {
                            if pair_active {
                                pending_pair_code = None;
                                pair_active = false;
                                force_fresh = false;
                                let _ = events
                                    .send(SourceEvent::Pairing {
                                        source: SourceKind::Tandem,
                                        progress: PairingProgress::Cancelled,
                                    })
                                    .await;
                            }
                        }
                        SourceCommand::RefreshInfo => force_refresh_info = true,
                        _ => {}
                    }
                    continue 'outer;
                }
                r = ctx.adapter.wait_for_device(ctx.scan_timeout, move |addr, uuids, name, _paired| {
                    if let Some(ref wa) = want_addr {
                        return addr.eq_ignore_ascii_case(wa);
                    }
                    if let Some(ref wn) = want_name {
                        if !name.is_empty() && name == wn {
                            return true;
                        }
                    }
                    is_tandem_adv(name, uuids)
                }) => match r {
                    Ok(d) => d,
                    Err(err) => {
                        warn!("Tandem scan ended: {}", err);
                        if ctx.once && !ctx.retry_on_error {
                            return Err(SourceError::Timeout(err.to_string()));
                        }
                        tokio::select! {
                            _ = shutdown.cancelled() => break 'outer,
                            Some(cmd) = commands.recv() => {
                                if let SourceCommand::PairPump { code, .. } = cmd {
                                    pending_pair_code = Some(code);
                                    pair_active = true;
                                    force_fresh = true;
                                    force_refresh_info = true;
                                } else if let SourceCommand::CancelPair = cmd {
                                    if pair_active {
                                        pending_pair_code = None;
                                        pair_active = false;
                                        force_fresh = false;
                                    }
                                }
                                continue 'outer;
                            }
                            _ = sleep(Duration::from_secs(if pair_active { 2 } else { 5 })) => continue 'outer,
                        }
                    }
                }
            };

            let _ = events
                .send(SourceEvent::Link {
                    source: SourceKind::Tandem,
                    status: LinkStatus::Connecting,
                })
                .await;

            let pair_guard = ctx.adapter.lock_pair().await;
            let sess_res =
                TandemSession::connect(ctx.adapter.conn(), dev, Duration::from_secs(30)).await;
            drop(pair_guard);

            let mut sess = match sess_res {
                Ok(s) => s,
                Err(err) => {
                    warn!("Tandem connect failed: {}", err);
                    if ctx.once && !ctx.retry_on_error {
                        return Err(SourceError::Transport(err.to_string()));
                    }
                    tokio::select! {
                        _ = shutdown.cancelled() => break 'outer,
                        Some(cmd) = commands.recv() => {
                            if let SourceCommand::PairPump { code, .. } = cmd {
                                pending_pair_code = Some(code);
                                pair_active = true;
                                force_fresh = true;
                                force_refresh_info = true;
                            } else if let SourceCommand::CancelPair = cmd {
                                if pair_active {
                                    pending_pair_code = None;
                                    pair_active = false;
                                    force_fresh = false;
                                }
                            }
                            continue 'outer;
                        }
                        _ = sleep(Duration::from_secs(if pair_active { 2 } else { 5 })) => continue 'outer,
                    }
                }
            };

            let _ = events
                .send(SourceEvent::Link {
                    source: SourceKind::Tandem,
                    status: LinkStatus::Authenticating,
                })
                .await;
            if pair_active {
                let _ = events
                    .send(SourceEvent::Pairing {
                        source: SourceKind::Tandem,
                        progress: PairingProgress::Connecting {
                            message: format!(
                                "Authenticating with {} ({})...",
                                sess.device.name.as_deref().unwrap_or("Tandem pump"),
                                sess.device.address
                            ),
                        },
                    })
                    .await;
            }

            let auth_code = pending_pair_code
                .as_deref()
                .or(ctx.code_override.as_deref());
            if let Err(err) = sess.authenticate(auth_code, &state_path, force_fresh).await {
                error!("Tandem auth failed: {}", err);
                let is_hard_auth = matches!(err, BleError::Auth(_));
                if pair_active && is_hard_auth {
                    let _ = events
                        .send(SourceEvent::Pairing {
                            source: SourceKind::Tandem,
                            progress: PairingProgress::Failed {
                                message: err.to_string(),
                            },
                        })
                        .await;
                    pending_pair_code = None;
                    pair_active = false;
                    force_fresh = false;
                }
                sess.disconnect().await;
                if ctx.once {
                    return Err(SourceError::Auth(err.to_string()));
                }
                let retry_wait = Duration::from_secs(if pair_active { 2 } else { 10 });
                tokio::select! {
                    _ = shutdown.cancelled() => break 'outer,
                    Some(cmd) = commands.recv() => {
                        if let SourceCommand::PairPump { code, .. } = cmd {
                            pending_pair_code = Some(code);
                            pair_active = true;
                            force_fresh = true;
                            force_refresh_info = true;
                        } else if let SourceCommand::CancelPair = cmd {
                            if pair_active {
                                pending_pair_code = None;
                                pair_active = false;
                                force_fresh = false;
                            }
                        }
                        continue 'outer;
                    }
                    _ = sleep(retry_wait) => continue 'outer,
                }
            }
            if pair_active {
                let addr = sess.device.address.to_uppercase();
                let name = sess.device.name.clone();
                let msg = format!(
                    "Paired Tandem pump {} ({addr})",
                    name.as_deref().unwrap_or(&addr)
                );
                let _ = events
                    .send(SourceEvent::Pairing {
                        source: SourceKind::Tandem,
                        progress: PairingProgress::Bonded {
                            address: addr,
                            name,
                            message: msg,
                        },
                    })
                    .await;
                pending_pair_code = None;
                pair_active = false;
            }
            force_fresh = false;

            let need_ver = force_refresh_info
                || ctx
                    .state_store
                    .load_merged()
                    .pump
                    .as_ref()
                    .and_then(|p| p.serial_num)
                    .is_none();
            force_refresh_info = false;

            let snap = match sess.fetch_full_snapshot(need_ver).await {
                Ok(s) => s,
                Err(err) => {
                    warn!("Initial Tandem snapshot failed: {}", err);
                    sess.disconnect().await;
                    if ctx.once && !ctx.retry_on_error {
                        return Err(SourceError::Transport(err.to_string()));
                    }
                    tokio::select! {
                        _ = shutdown.cancelled() => break 'outer,
                        _ = sleep(Duration::from_secs(5)) => continue 'outer,
                    }
                }
            };
            let _ = events.send(SourceEvent::PumpTelemetry(snap.patch)).await;

            let mut pump_time_s = snap.pump_time_s;
            let mut pump_time_utc = snap.pump_time_utc;

            let cached_pump = ctx.state_store.load_merged().pump;
            let mut sched = HistoryScheduler::new(
                ctx.backfill,
                None,
                cached_pump.as_ref().and_then(|p| p.earliest_history_seq),
                cached_pump.as_ref().and_then(|p| p.last_history_seq),
                cached_pump
                    .as_ref()
                    .map(|p| p.pending_history_gaps.clone())
                    .unwrap_or_default(),
                false,
            );
            let mut h_earliest_utc = cached_pump
                .as_ref()
                .and_then(|p| p.earliest_history_utc.clone());

            if ctx.backfill.is_enabled() {
                let _ = events
                    .send(SourceEvent::BackfillBusy {
                        source: SourceKind::Tandem,
                    })
                    .await;
                let mut h_status_last_seq: Option<u32> = None;
                if let Ok(h_status) = sess.query_history_log_status().await {
                    if h_status.num_entries > 0 && h_status.last_seq >= h_status.first_seq {
                        h_status_last_seq = Some(h_status.last_seq);
                        if sched.prune_expired_gaps(h_status.first_seq) {
                            let _ = events
                                .send(SourceEvent::HistoryCursor(HistoryCursorUpdate::Tandem {
                                    last_seq: None,
                                    earliest_seq: None,
                                    earliest_utc: None,
                                    pending_gaps: Some(sched.pending_gaps.clone()),
                                    sensor_kind: None,
                                }))
                                .await;
                        }
                        info!(
                            "Pump HistoryLog holds {} entries (seq {}..={}; backfill={})",
                            h_status.num_entries,
                            h_status.first_seq,
                            h_status.last_seq,
                            ctx.backfill
                        );
                    }
                }

                match sess
                    .backfill_cgm_history(pump_time_s, pump_time_utc, sched.last_history_seq, 4096)
                    .await
                {
                    Ok(sync) => {
                        let added_gaps = sched.record_forward_sync(&sync);
                        if !added_gaps.is_empty() {
                            warn!(
                                "Queued {} interrupted Tandem HistoryLog gap(s): {:?}",
                                added_gaps.len(),
                                added_gaps
                            );
                        }
                        let sync_min_utc = sync.min_pump_ts.map(|ts| {
                            let age = pump_time_s.saturating_sub(ts) as i64;
                            fmt_utc(pump_time_utc - chrono::Duration::seconds(age))
                        });
                        let mut new_earliest_utc = None;
                        if let Some(fs) = sync.first_seq {
                            let prev = sched.hist_earliest_seq;
                            let updated = prev.map_or(fs, |p| p.min(fs));
                            if prev.is_none_or(|p| fs < p) {
                                new_earliest_utc = sync_min_utc;
                                if new_earliest_utc.is_some() {
                                    h_earliest_utc = new_earliest_utc.clone();
                                }
                            }
                            sched.hist_earliest_seq = Some(updated);
                        }
                        if sync.last_seq.is_some()
                            || sync.first_seq.is_some()
                            || sync.sensor_kind.is_some()
                            || !added_gaps.is_empty()
                        {
                            let _ = events
                                .send(SourceEvent::HistoryCursor(HistoryCursorUpdate::Tandem {
                                    last_seq: sched.last_history_seq,
                                    earliest_seq: sched.hist_earliest_seq,
                                    earliest_utc: new_earliest_utc,
                                    pending_gaps: Some(sched.pending_gaps.clone()),
                                    sensor_kind: sync.sensor_kind.map(str::to_string),
                                }))
                                .await;
                        }
                        if !sync.readings.is_empty() {
                            let _ = events
                                .send(SourceEvent::Readings {
                                    source: SourceKind::Tandem,
                                    items: sync.readings,
                                    origin: ReadingOrigin::PumpHistory,
                                })
                                .await;
                        }
                        if !sync.boluses.is_empty() {
                            let _ = events
                                .send(SourceEvent::Boluses {
                                    source: SourceKind::Tandem,
                                    items: sync.boluses,
                                })
                                .await;
                        }
                    }
                    Err(err) => {
                        warn!("Tandem history backfill note: {}", err);
                        if let (Some(prev), Some(last)) = (sched.last_history_seq, h_status_last_seq)
                        {
                            if last > prev && sched.queue_gap(prev + 1, last) {
                                let _ = events
                                    .send(SourceEvent::HistoryCursor(HistoryCursorUpdate::Tandem {
                                        last_seq: None,
                                        earliest_seq: None,
                                        earliest_utc: None,
                                        pending_gaps: Some(sched.pending_gaps.clone()),
                                        sensor_kind: None,
                                    }))
                                    .await;
                            }
                        }
                    }
                }
                if sched.hist_earliest_seq.is_none() {
                    sched.hist_earliest_seq = sched
                        .last_history_seq
                        .or_else(|| h_status_last_seq.map(|s| s.saturating_add(1)));
                }
            }

            if let Some(r) = snap.reading {
                let _ = events
                    .send(SourceEvent::Readings {
                        source: SourceKind::Tandem,
                        items: vec![r],
                        origin: ReadingOrigin::Pump,
                    })
                    .await;
            }
            if let Some(b) = snap.last_bolus {
                let _ = events
                    .send(SourceEvent::Boluses {
                        source: SourceKind::Tandem,
                        items: vec![b],
                    })
                    .await;
            }

            sched.reached_target = match ctx.backfill.tandem_limit_minutes() {
                Some(0) => true,
                Some(mins) => h_earliest_utc
                    .as_deref()
                    .and_then(parse_utc)
                    .map(|dt| dt <= pump_time_utc - chrono::Duration::minutes(mins as i64))
                    .unwrap_or(false),
                None => false,
            };

            if !sched.should_hold_rollover() {
                let _ = events
                    .send(SourceEvent::BackfillIdle {
                        source: SourceKind::Tandem,
                    })
                    .await;
            }

            if ctx.once {
                sess.disconnect().await;
                break 'outer;
            }

            let _ = events
                .send(SourceEvent::Link {
                    source: SourceKind::Tandem,
                    status: LinkStatus::Streaming,
                })
                .await;

            let mut disc_rx = sess.disc_rx.clone();
            let mut last_periodic = Instant::now();
            let mut last_forward_sync = Instant::now();
            let mut pending = PendingBatch::default();

            loop {
                if *disc_rx.borrow() {
                    pending.flush(&events, false).await;
                    warn!("Tandem pump disconnected; reconnecting in 5s...");
                    break;
                }
                let tick_wait = sched.tick_wait(last_periodic.elapsed());

                tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => {
                        pending.flush(&events, false).await;
                        sess.disconnect().await;
                        break 'outer;
                    }
                    Some(cmd) = commands.recv() => {
                        match cmd {
                            SourceCommand::RefreshInfo => {
                                if let Ok(s) = sess.fetch_full_snapshot(true).await {
                                    pump_time_s = s.pump_time_s;
                                    pump_time_utc = s.pump_time_utc;
                                    let _ = events.send(SourceEvent::PumpTelemetry(s.patch)).await;
                                    if let Some(r) = s.reading {
                                        let _ = events.send(SourceEvent::Readings {
                                            source: SourceKind::Tandem,
                                            items: vec![r],
                                            origin: ReadingOrigin::Pump,
                                        }).await;
                                    }
                                    if let Some(b) = s.last_bolus {
                                        let _ = events.send(SourceEvent::Boluses {
                                            source: SourceKind::Tandem,
                                            items: vec![b],
                                        }).await;
                                    }
                                }
                            }
                            SourceCommand::PairPump { code, .. } => {
                                pending.flush(&events, false).await;
                                pending_pair_code = Some(code.clone());
                                pair_active = true;
                                force_fresh = true;
                                force_refresh_info = true;
                                let _ = events
                                    .send(SourceEvent::Pairing {
                                        source: SourceKind::Tandem,
                                        progress: PairingProgress::Scanning {
                                            message: format!(
                                                "Disconnecting to pair Tandem pump with code {code}..."
                                            ),
                                        },
                                    })
                                    .await;
                                break;
                            }
                            SourceCommand::CancelPair => {
                                if pair_active {
                                    pending_pair_code = None;
                                    pair_active = false;
                                    force_fresh = false;
                                    let _ = events
                                        .send(SourceEvent::Pairing {
                                            source: SourceKind::Tandem,
                                            progress: PairingProgress::Cancelled,
                                        })
                                        .await;
                                }
                            }
                            SourceCommand::Wake => {
                                last_periodic = Instant::now() - sched.periodic_interval;
                            }
                            _ => {}
                        }
                    }
                    _ = disc_rx.changed() => {
                        if *disc_rx.borrow() {
                            pending.flush(&events, false).await;
                            warn!("Tandem pump disconnected; reconnecting in 5s...");
                            break;
                        }
                    }
                    maybe_qe = sess.qe_rx.recv() => {
                        let Some(raw_qe) = maybe_qe else {
                            pending.flush(&events, false).await;
                            break;
                        };
                        match sess.handle_qualifying_event(&raw_qe).await {
                            Ok((r_opt, b_opt, patch_opt)) => {
                                if let Some(patch) = patch_opt {
                                    let _ = events.send(SourceEvent::PumpTelemetry(patch)).await;
                                }
                                if let Some(r) = r_opt {
                                    let _ = events.send(SourceEvent::Readings {
                                        source: SourceKind::Tandem,
                                        items: vec![r],
                                        origin: ReadingOrigin::Pump,
                                    }).await;
                                }
                                if let Some(b) = b_opt {
                                    let _ = events.send(SourceEvent::Boluses {
                                        source: SourceKind::Tandem,
                                        items: vec![b],
                                    }).await;
                                }
                            }
                            Err(err) => {
                                pending.flush(&events, false).await;
                                warn!("Tandem QE error: {}; reconnecting...", err);
                                break;
                            }
                        }
                    }
                    _ = sleep(tick_wait) => {
                        match sched.next_action(last_periodic.elapsed()) {
                            HistoryAction::RefreshSnapshot => {
                                last_periodic = Instant::now();
                                match sess.fetch_full_snapshot(false).await {
                                    Ok(s) => {
                                        pump_time_s = s.pump_time_s;
                                        pump_time_utc = s.pump_time_utc;
                                        let _ = events.send(SourceEvent::PumpTelemetry(s.patch)).await;
                                        if let Some(r) = s.reading {
                                            let _ = events.send(SourceEvent::Readings {
                                                source: SourceKind::Tandem,
                                                items: vec![r],
                                                origin: ReadingOrigin::Pump,
                                            }).await;
                                        }
                                        if let Some(b) = s.last_bolus {
                                            let _ = events.send(SourceEvent::Boluses {
                                                source: SourceKind::Tandem,
                                                items: vec![b],
                                            }).await;
                                        }
                                        if sched.should_forward_sync(last_forward_sync.elapsed()) {
                                            last_forward_sync = Instant::now();
                                            if let Ok(sync) = sess
                                                .backfill_cgm_history(
                                                    pump_time_s,
                                                    pump_time_utc,
                                                    sched.last_history_seq,
                                                    1024,
                                                )
                                                .await
                                            {
                                                let added_gaps = sched.record_forward_sync(&sync);
                                                let mut updated_earliest = None;
                                                if let Some(fs) = sync.first_seq {
                                                    if sched.hist_earliest_seq.is_none_or(|p| fs < p) {
                                                        sched.hist_earliest_seq = Some(fs);
                                                        updated_earliest = Some(fs);
                                                    }
                                                }
                                                if sync.last_seq.is_some()
                                                    || updated_earliest.is_some()
                                                    || !added_gaps.is_empty()
                                                {
                                                    let _ = events.send(SourceEvent::HistoryCursor(
                                                        HistoryCursorUpdate::Tandem {
                                                            last_seq: sched.last_history_seq,
                                                            earliest_seq: updated_earliest,
                                                            earliest_utc: None,
                                                            pending_gaps: Some(sched.pending_gaps.clone()),
                                                            sensor_kind: sync.sensor_kind.map(str::to_string),
                                                        },
                                                    )).await;
                                                }
                                                if !sync.readings.is_empty() {
                                                    let _ = events.send(SourceEvent::Readings {
                                                        source: SourceKind::Tandem,
                                                        items: sync.readings,
                                                        origin: ReadingOrigin::PumpHistory,
                                                    }).await;
                                                }
                                                if !sync.boluses.is_empty() {
                                                    let _ = events.send(SourceEvent::Boluses {
                                                        source: SourceKind::Tandem,
                                                        items: sync.boluses,
                                                    }).await;
                                                }
                                            }
                                        }
                                    }
                                    Err(err) => {
                                        pending.flush(&events, false).await;
                                        warn!("Periodic Tandem poll failed ({}); reconnecting...", err);
                                        break;
                                    }
                                }
                            }
                            HistoryAction::FillGap { gap_lo, gap_hi, count } => {
                                let expected_lo = gap_hi.saturating_sub(count as u32 - 1);
                                match sess.fetch_history_log_chunk(pump_time_s, pump_time_utc, gap_hi, count).await {
                                    Ok(part) if part.fetched_count == 0 => {
                                        if let Some(dropped) = sched.record_gap_empty() {
                                            warn!(
                                                "Dropping unfillable empty HistoryLog gap {:?} after repeated empty responses",
                                                dropped
                                            );
                                            pending.pending_gaps = Some(sched.pending_gaps.clone());
                                            pending.flush(&events, !sched.should_hold_rollover()).await;
                                        } else {
                                            warn!(
                                                "Empty HistoryLog gap chunk {}..={} (attempt {}/3)",
                                                expected_lo, gap_hi, sched.gap_empty_retries
                                            );
                                        }
                                    }
                                    Ok(part) => {
                                        let got_lo = part.first_seq.unwrap_or(gap_lo.max(expected_lo));
                                        let got_hi = part.last_seq.unwrap_or(gap_hi);
                                        sched.mark_gap_resolved(got_lo, got_hi);
                                        pending.readings.extend(part.readings);
                                        pending.boluses.extend(part.boluses);
                                        if let Some(kind) = part.sensor_kind {
                                            pending.sensor_kind = Some(kind.to_string());
                                        }
                                        pending.pending_gaps = Some(sched.pending_gaps.clone());
                                        pending.chunks += 1;
                                        let all_done = sched.pending_gaps.is_empty();
                                        if all_done || pending.chunks >= 10 {
                                            info!(
                                                "Tandem HistoryLog gap fill flush: {} CGM + {} bolus records ({} chunks; {} gap range(s) left)",
                                                pending.readings.len(),
                                                pending.boluses.len(),
                                                pending.chunks,
                                                sched.pending_gaps.len()
                                            );
                                            pending.flush(&events, !sched.should_hold_rollover()).await;
                                            if all_done {
                                                info!("Tandem HistoryLog gap fill complete");
                                            }
                                        }
                                    }
                                    Err(err) => {
                                        pending.flush(&events, false).await;
                                        warn!("Tandem gap fill paused: {}; reconnecting...", err);
                                        break;
                                    }
                                }
                            }
                            HistoryAction::DeepBackfill { chunk_hi, count } => {
                                let expected_lo = chunk_hi.saturating_sub(count as u32 - 1);
                                match sess.fetch_history_log_chunk(pump_time_s, pump_time_utc, chunk_hi, count).await {
                                    Ok(part) if part.fetched_count == 0 => {
                                        if sched.record_deep_empty(expected_lo) {
                                            let new_earliest = sched.hist_earliest_seq.unwrap_or(expected_lo);
                                            pending.earliest_seq = Some(new_earliest);
                                            let first = sched.hist_first_seq.unwrap_or(new_earliest);
                                            warn!(
                                                "Skipping empty HistoryLog range {}..={} after repeated empty responses",
                                                expected_lo, chunk_hi
                                            );
                                            if new_earliest <= first {
                                                sched.reached_target = true;
                                                pending.flush(&events, !sched.should_hold_rollover()).await;
                                            } else {
                                                pending.flush(&events, false).await;
                                            }
                                        } else {
                                            warn!(
                                                "Empty HistoryLog chunk {}..={} (attempt {}/3); backing off",
                                                expected_lo, chunk_hi, sched.deep_empty_retries
                                            );
                                        }
                                    }
                                    Ok(part) => {
                                        sched.deep_empty_retries = 0;
                                        if let Some(got_hi) = part.last_seq {
                                            if got_hi < chunk_hi && sched.queue_gap(got_hi + 1, chunk_hi) {
                                                warn!(
                                                    "Queued skipped upper HistoryLog range {}..={} from deep backfill chunk",
                                                    got_hi + 1, chunk_hi
                                                );
                                                let _ = events.send(SourceEvent::HistoryCursor(
                                                    HistoryCursorUpdate::Tandem {
                                                        last_seq: None,
                                                        earliest_seq: None,
                                                        earliest_utc: None,
                                                        pending_gaps: Some(sched.pending_gaps.clone()),
                                                        sensor_kind: None,
                                                    },
                                                )).await;
                                            }
                                        }
                                        let new_earliest = part.first_seq.unwrap_or(expected_lo);
                                        pending.readings.extend(part.readings);
                                        pending.boluses.extend(part.boluses);
                                        if let Some(kind) = part.sensor_kind {
                                            pending.sensor_kind = Some(kind.to_string());
                                        }
                                        if let Some(min_ts) = part.min_pump_ts {
                                            let age = pump_time_s.saturating_sub(min_ts) as i64;
                                            pending.earliest_utc = Some(fmt_utc(
                                                pump_time_utc - chrono::Duration::seconds(age),
                                            ));
                                        }
                                        sched.hist_earliest_seq = Some(new_earliest);
                                        pending.earliest_seq = Some(new_earliest);
                                        pending.chunks += 1;

                                        let first = sched.hist_first_seq.unwrap_or(new_earliest);
                                        let done = new_earliest <= first
                                            || sched.check_reached_cutoff(pump_time_s, part.min_pump_ts);
                                        if done {
                                            sched.reached_target = true;
                                            pending.flush(&events, !sched.should_hold_rollover()).await;
                                            info!("Tandem HistoryLog backfill reached seq {}", new_earliest);
                                        } else if pending.chunks >= 10 {
                                            pending.flush(&events, false).await;
                                        }
                                    }
                                    Err(err) => {
                                        pending.flush(&events, false).await;
                                        warn!("Tandem deep backfill paused ({}); reconnecting...", err);
                                        break;
                                    }
                                }
                            }
                            HistoryAction::Idle => {}
                        }
                    }
                }
            }

            sess.disconnect().await;
            let wait_dur = Duration::from_secs(if pair_active { 1 } else { 5 });
            tokio::select! {
                _ = shutdown.cancelled() => break 'outer,
                Some(cmd) = commands.recv() => {
                    if let SourceCommand::PairPump { code, .. } = cmd {
                        pending_pair_code = Some(code);
                        pair_active = true;
                        force_fresh = true;
                        force_refresh_info = true;
                    } else if let SourceCommand::CancelPair = cmd {
                        if pair_active {
                            pending_pair_code = None;
                            pair_active = false;
                            force_fresh = false;
                        }
                    }
                }
                _ = sleep(wait_dur) => {}
            }
        }

        let _ = events
            .send(SourceEvent::Link {
                source: SourceKind::Tandem,
                status: LinkStatus::Stopped,
            })
            .await;
        Ok(())
    }
}
