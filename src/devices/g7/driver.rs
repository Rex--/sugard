//! Direct Dexcom G7 `Source` driver using `AdapterCoordinator`, `WakeScheduler`, and `PairingController`.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use chrono::Utc;
use tokio::sync::mpsc;
use tokio::time::sleep;
use tracing::{debug, error, info, warn};

use crate::ble::{
    disconnect_bluez_device, is_dexcom_adv, lookup_paired_bluez_device, read_once_from_device,
    remove_bluez_device, BleError, ReadSessionOptions,
};
use crate::devices::g7::pairing::{PairingController, SavedTarget};
use crate::devices::g7::wake::sleep_seconds_until_next_wake;
use crate::devices::{
    CancelToken, LinkStatus, PairingProgress, Source, SourceCommand, SourceCtx, SourceError,
    SourceEvent,
};
use crate::domain::source::{ReadingOrigin, SourceKind};
use crate::keks::KeksCertBundle;
use crate::storage::{is_health_stale, resolve_saved_sensor, G7State, HEALTH_REFRESH_SECONDS};

pub struct G7Driver {
    pub certs: KeksCertBundle,
}

impl G7Driver {
    pub fn new(certs: KeksCertBundle) -> Self {
        Self { certs }
    }
}

impl Source for G7Driver {
    fn kind(&self) -> SourceKind {
        SourceKind::G7
    }

    async fn run(
        self,
        ctx: SourceCtx,
        events: mpsc::Sender<SourceEvent>,
        mut commands: mpsc::Receiver<SourceCommand>,
        shutdown: CancelToken,
    ) -> Result<(), SourceError> {
        let sensors_init = ctx.db.all_sensors().unwrap_or_default();
        let active_init = ctx.db.get_active_sensor().ok().flatten();
        let pr_init = ctx.db.load_pair_request().ok().flatten();
        let st_init = G7State {
            sensors: sensors_init,
            active_sensor: active_init,
            pair_request: pr_init,
            ..Default::default()
        };
        let creds_init = ctx.credentials.load();
        let code_override_eff = ctx.code_override.clone().or_else(|| {
            st_init
                .active_sensor
                .as_deref()
                .and_then(|a| creds_init.sensors.get(&a.to_uppercase()))
                .and_then(|c| c.code.clone())
        });
        let (code_opt, mut target_name, mut target_addr) = resolve_saved_sensor(
            &st_init,
            code_override_eff.as_deref(),
            ctx.name_override.as_deref(),
            ctx.addr_override.as_deref(),
        );
        let Some(mut code) = code_opt.or_else(|| {
            st_init
                .pair_request
                .as_ref()
                .filter(|pr| pr.is_active())
                .map(|pr| pr.code.clone())
        }) else {
            return Err(SourceError::Config(
                "Dexcom G7 requires --code <4-digit> (or run `sugard pair <CODE>`)".into(),
            ));
        };

        let mut force_fresh = ctx.force_fresh;
        let mut refresh_ver = ctx.refresh_info;
        let mut unfillable_gaps: HashSet<(u32, u32)> = HashSet::new();
        let mut pairing = PairingController::default();

        'main: loop {
            if shutdown.is_cancelled() {
                break;
            }

            // Drain any pending control commands before starting next wake window.
            while let Ok(cmd) = commands.try_recv() {
                match cmd {
                    SourceCommand::PairG7 {
                        code: new_code,
                        exclude_addrs,
                        requested_utc,
                    } => {
                        let prev = SavedTarget {
                            addr: target_addr.clone(),
                            name: target_name.clone(),
                            code: code.clone(),
                        };
                        if pairing.start(prev, requested_utc, exclude_addrs) {
                            code = new_code;
                            target_addr = None;
                            target_name = None;
                            force_fresh = true;
                            refresh_ver = true;
                            let _ = events
                                .send(SourceEvent::Pairing {
                                    source: SourceKind::G7,
                                    progress: PairingProgress::Scanning {
                                        message: format!(
                                            "Scanning for new Dexcom G7 matching code {code}..."
                                        ),
                                    },
                                })
                                .await;
                        }
                    }
                    SourceCommand::CancelPair => {
                        if let Some(old) = pairing.cancel() {
                            target_addr = old.addr;
                            target_name = old.name;
                            code = old.code;
                            force_fresh = false;
                            let _ = events
                                .send(SourceEvent::Pairing {
                                    source: SourceKind::G7,
                                    progress: PairingProgress::Cancelled,
                                })
                                .await;
                        }
                    }
                    SourceCommand::RefreshInfo => {
                        refresh_ver = true;
                    }
                    SourceCommand::Wake | SourceCommand::PairPump { .. } => {}
                }
            }

            let creds_now = ctx.credentials.load();
            let has_saved_key = target_addr
                .as_deref()
                .and_then(|a| creds_now.sensors.get(&a.to_uppercase()))
                .and_then(|c| c.saved_key.as_deref())
                .is_some();
            let sensor_entry = target_addr
                .as_deref()
                .and_then(|a| ctx.db.load_sensor_state(a).ok().flatten())
                .unwrap_or_default();

            let paired_dev = if !pairing.active && !force_fresh && has_saved_key {
                if let Some(ref addr) = target_addr {
                    lookup_paired_bluez_device(ctx.adapter.conn(), addr)
                        .await
                        .ok()
                        .flatten()
                } else {
                    None
                }
            } else {
                None
            };

            let logged_snapshot = ctx.recent_readings.read().unwrap().clone();
            let (device, res) = if let Some(dev) = paired_dev {
                let _ = events
                    .send(SourceEvent::Link {
                        source: SourceKind::G7,
                        status: LinkStatus::Connecting,
                    })
                    .await;
                let need_health = ctx.once
                    || ctx.refresh_info
                    || is_health_stale(&sensor_entry, Utc::now(), HEALTH_REFRESH_SECONDS);
                let deadline = Instant::now() + ctx.scan_timeout;
                let mut slice_res = None;

                while let Some(rem) = deadline.checked_duration_since(Instant::now()) {
                    let opts = ReadSessionOptions {
                        code: &code,
                        certs: &self.certs,
                        db: &ctx.db,
                        credentials: &ctx.credentials,
                        force_fresh: false,
                        backfill_minutes: ctx.backfill.g7_minutes(),
                        logged_readings: &logged_snapshot,
                        skip_backfill_gaps: &unfillable_gaps,
                        query_health: need_health,
                        refresh_version: refresh_ver,
                        connect_timeout: rem.clamp(Duration::from_secs(5), Duration::from_secs(35)),
                    };
                    let step = tokio::select! {
                        _ = shutdown.cancelled() => {
                            disconnect_bluez_device(ctx.adapter.conn(), &dev.object_path).await;
                            break 'main;
                        }
                        Some(cmd) = commands.recv() => {
                            disconnect_bluez_device(ctx.adapter.conn(), &dev.object_path).await;
                            if let SourceCommand::PairG7 { code: new_code, exclude_addrs, requested_utc } = cmd {
                                let prev = SavedTarget { addr: target_addr.clone(), name: target_name.clone(), code: code.clone() };
                                if pairing.start(prev, requested_utc, exclude_addrs) {
                                    code = new_code;
                                    target_addr = None;
                                    target_name = None;
                                    force_fresh = true;
                                    refresh_ver = true;
                                }
                            }
                            continue 'main;
                        }
                        r = read_once_from_device(ctx.adapter.conn(), &dev, &opts) => r,
                    };
                    match step {
                        Ok(r) => {
                            slice_res = Some(r);
                            break;
                        }
                        Err(BleError::Auth(msg)) => {
                            error!("G7 auth error: {}", msg);
                            if ctx.once {
                                return Err(SourceError::Auth(msg));
                            }
                            sleep(Duration::from_secs(5)).await;
                            break;
                        }
                        Err(err) => {
                            debug!("G7 direct connect slice ended ({}); re-arming...", err);
                            sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
                let Some(r) = slice_res else {
                    if ctx.once && !ctx.retry_on_error {
                        return Err(SourceError::Timeout("G7 direct connect timed out".into()));
                    }
                    continue 'main;
                };
                (dev, r)
            } else {
                let _ = events
                    .send(SourceEvent::Link {
                        source: SourceKind::G7,
                        status: LinkStatus::Scanning,
                    })
                    .await;
                let want_addr = target_addr.clone();
                let want_name = target_name.clone();
                let rejected = pairing.rejected_addrs.clone();
                let dev = tokio::select! {
                    _ = shutdown.cancelled() => break 'main,
                    Some(cmd) = commands.recv() => {
                        match cmd {
                            SourceCommand::PairG7 { code: new_code, exclude_addrs, requested_utc } => {
                                let prev = SavedTarget { addr: target_addr.clone(), name: target_name.clone(), code: code.clone() };
                                if pairing.start(prev, requested_utc, exclude_addrs) {
                                    code = new_code;
                                    target_addr = None;
                                    target_name = None;
                                    force_fresh = true;
                                    refresh_ver = true;
                                }
                            }
                            SourceCommand::CancelPair => {
                                if let Some(old) = pairing.cancel() {
                                    target_addr = old.addr;
                                    target_name = old.name;
                                    code = old.code;
                                    force_fresh = false;
                                }
                            }
                            _ => {}
                        }
                        continue 'main;
                    }
                    r = ctx.adapter.wait_for_device(ctx.scan_timeout, move |addr, uuids, name, _paired| {
                        if rejected.contains(&addr.to_uppercase()) {
                            return false;
                        }
                        if let Some(ref wa) = want_addr {
                            return addr.eq_ignore_ascii_case(wa);
                        }
                        if let Some(ref wn) = want_name {
                            if !name.is_empty() && name == wn {
                                return true;
                            }
                        }
                        is_dexcom_adv(name, uuids)
                    }) => match r {
                        Ok(d) => d,
                        Err(err) => {
                            warn!("G7 scan ended: {}", err);
                            if ctx.once && !ctx.retry_on_error {
                                return Err(SourceError::Timeout(err.to_string()));
                            }
                            sleep(Duration::from_secs(1)).await;
                            continue 'main;
                        }
                    }
                };

                if pairing.active {
                    let _ = events
                        .send(SourceEvent::Pairing {
                            source: SourceKind::G7,
                            progress: PairingProgress::Connecting {
                                message: format!("Found {}; authenticating...", dev.address),
                            },
                        })
                        .await;
                }

                let need_health = ctx.once
                    || ctx.refresh_info
                    || pairing.active
                    || is_health_stale(&sensor_entry, Utc::now(), HEALTH_REFRESH_SECONDS);
                let opts = ReadSessionOptions {
                    code: &code,
                    certs: &self.certs,
                    db: &ctx.db,
                    credentials: &ctx.credentials,
                    force_fresh,
                    backfill_minutes: ctx.backfill.g7_minutes(),
                    logged_readings: &logged_snapshot,
                    skip_backfill_gaps: &unfillable_gaps,
                    query_health: need_health,
                    refresh_version: refresh_ver,
                    connect_timeout: Duration::from_secs(30),
                };

                let pair_guard = ctx.adapter.lock_pair().await;
                let step = tokio::select! {
                    _ = shutdown.cancelled() => {
                        disconnect_bluez_device(ctx.adapter.conn(), &dev.object_path).await;
                        drop(pair_guard);
                        break 'main;
                    }
                    r = read_once_from_device(ctx.adapter.conn(), &dev, &opts) => r,
                };
                drop(pair_guard);

                match step {
                    Ok(r) => {
                        force_fresh = false;
                        (dev, r)
                    }
                    Err(BleError::Auth(msg)) => {
                        error!("G7 auth error: {}", msg);
                        if ctx.once {
                            return Err(SourceError::Auth(msg));
                        }
                        sleep(Duration::from_secs(5)).await;
                        continue 'main;
                    }
                    Err(err) => {
                        warn!("G7 session ended ({}); waiting for next wake-up...", err);
                        if ctx.once && !ctx.retry_on_error {
                            return Err(SourceError::Transport(err.to_string()));
                        }
                        sleep(Duration::from_millis(500)).await;
                        continue 'main;
                    }
                }
            };

            let dev_addr = device.address.to_uppercase();
            if res.wrong_code_device {
                pairing.reject_wrong_code(&dev_addr);
                sleep(Duration::from_secs(1)).await;
                continue 'main;
            }

            target_addr = Some(dev_addr.clone());
            if let Some(ref nm) = device.name {
                target_name = Some(nm.clone());
            }
            refresh_ver = false;

            if (res.reading.is_some() || res.just_bonded) && pairing.active {
                if let Some(old_mac) = pairing.finish_bonded() {
                    if !old_mac.eq_ignore_ascii_case(&dev_addr) {
                        let _ = remove_bluez_device(
                            ctx.adapter.conn(),
                            ctx.adapter.adapter_path(),
                            &old_mac,
                        )
                        .await;
                    }
                }
                unfillable_gaps.clear();
                let _ = events
                    .send(SourceEvent::Pairing {
                        source: SourceKind::G7,
                        progress: PairingProgress::Bonded {
                            address: dev_addr.clone(),
                            name: device.name.clone(),
                            message: format!("Paired {} ({dev_addr})", device.name.as_deref().unwrap_or(&dev_addr)),
                        },
                    })
                    .await;
            }

            if let Some(ref reading) = res.reading {
                if let (Some(win), Some(summary)) =
                    (res.backfill_window, res.backfill_summary.as_ref())
                {
                    if summary.result_code == 0 && res.backfill_readings.is_empty() {
                        unfillable_gaps.insert(win);
                    }
                }
                if !res.backfill_readings.is_empty() {
                    let _ = events
                        .send(SourceEvent::Readings {
                            source: SourceKind::G7,
                            items: res.backfill_readings.clone(),
                            origin: ReadingOrigin::Backfill,
                        })
                        .await;
                }
                let _ = events
                    .send(SourceEvent::Readings {
                        source: SourceKind::G7,
                        items: vec![reading.clone()],
                        origin: ReadingOrigin::Live,
                    })
                    .await;
                if let Some(v) = res.version {
                    let _ = events
                        .send(SourceEvent::StatusNote {
                            source: SourceKind::G7,
                            message: v.format_line(),
                        })
                        .await;
                }
                if let Some(ve) = res.version_ext {
                    let _ = events
                        .send(SourceEvent::StatusNote {
                            source: SourceKind::G7,
                            message: ve.format_line(),
                        })
                        .await;
                }
                if let Some(b) = res.battery {
                    let _ = events
                        .send(SourceEvent::StatusNote {
                            source: SourceKind::G7,
                            message: b.format_line(),
                        })
                        .await;
                }
                if let Some(c) = res.calibration {
                    let _ = events
                        .send(SourceEvent::StatusNote {
                            source: SourceKind::G7,
                            message: c.format_line(),
                        })
                        .await;
                }

                if ctx.once {
                    break 'main;
                }

                let sleep_s = sleep_seconds_until_next_wake(reading.age_s);
                if sleep_s > 0 {
                    let _ = events
                        .send(SourceEvent::Link {
                            source: SourceKind::G7,
                            status: LinkStatus::Sleeping {
                                seconds: sleep_s,
                                note: "Reading OK".into(),
                            },
                        })
                        .await;
                    info!("G7 sleeping {}s before next wake-up...", sleep_s);
                    tokio::select! {
                        _ = shutdown.cancelled() => break 'main,
                        _ = sleep(Duration::from_secs(sleep_s)) => {}
                        Some(cmd) = commands.recv() => {
                            if let SourceCommand::PairG7 { code: new_code, exclude_addrs, requested_utc } = cmd {
                                let prev = SavedTarget { addr: target_addr.clone(), name: target_name.clone(), code: code.clone() };
                                if pairing.start(prev, requested_utc, exclude_addrs) {
                                    code = new_code;
                                    target_addr = None;
                                    target_name = None;
                                    force_fresh = true;
                                    refresh_ver = true;
                                }
                            }
                        }
                    }
                }
            } else {
                if ctx.once && !res.just_bonded {
                    return Err(SourceError::Protocol("No 0x4E packet received".into()));
                }
                tokio::select! {
                    _ = shutdown.cancelled() => break 'main,
                    _ = sleep(Duration::from_secs(5)) => {}
                }
            }
        }

        let _ = events
            .send(SourceEvent::Link {
                source: SourceKind::G7,
                status: LinkStatus::Stopped,
            })
            .await;
        Ok(())
    }
}
