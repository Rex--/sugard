//! Pure-Rust BlueZ D-Bus BLE client for Tandem t:slim X2 / Mobi insulin pumps.
//!
//! Strictly read-only:
//! - Only interacts with `AUTHORIZATION` (`7B83FFF9`), `CURRENT_STATUS` (`7B83FFF6`),
//!   `QUALIFYING_EVENTS` (`7B83FFF7`), and `HISTORY_LOG` (`7B83FFF8`).
//! - Never opens or writes to `CONTROL` (`7B83FFFC`) or `CONTROL_STREAM` (`7B83FFFD`).

use std::collections::HashMap;
use std::path::Path;
use std::time::{Duration, Instant};

use chrono::{Duration as ChronoDuration, Utc};
use futures_util::StreamExt;
use tokio::sync::{mpsc, watch};
use tokio::time::{sleep, timeout};
use tracing::{debug, info, warn};
use zbus::message::Type as MessageType;
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};
use zbus::{Connection, MatchRule, MessageStream, Proxy};

use crate::ble::{
    get_managed_objects, resolve_gatt_chars, start_char_notify_channel, val_as_bool, val_as_i16,
    val_as_str, val_as_vec_str, wait_for_services_resolved, write_gatt_char, AbortTasksGuard,
    BleError, BluezDeviceInfo,
};
use crate::protocol::{fmt_utc, G7GlucoseReading};
use crate::domain::pump::{BolusEvent, PumpTelemetryPatch};
use crate::store::StateStore;
use crate::protocol::tandem::framing::{
    packetize_unsigned, PacketAssembler, RawTandemMessage, DEFAULT_MAX_CHUNK_SIZE,
    ERROR_RESPONSE_OPCODE,
};
use crate::protocol::tandem::jpake::TandemJpakeAuth;
use crate::protocol::tandem::messages::{
    build_history_log_request_cargo, parse_bolus_history_log_record, parse_cgm_history_log_record,
    parse_history_log_stream_raw, parse_qualifying_events, ApiVersion, CgmStatus, CgmStatusC,
    ControlIqInfoV2, ControlIqIob, CurrentBasalStatus, CurrentEgvGuiData, HistoryLogStatus,
    HomeScreenMirror, InsulinStatus, LastBolusStatusV2, PumpBatteryV2, PumpVersionInfo,
    TimeSinceReset, OP_API_VERSION_REQ, OP_API_VERSION_RES, OP_CGM_STATUS_C_REQ,
    OP_CGM_STATUS_C_RES, OP_CGM_STATUS_REQ, OP_CGM_STATUS_RES, OP_CONTROL_IQ_INFO_V2_REQ,
    OP_CONTROL_IQ_INFO_V2_RES, OP_CONTROL_IQ_IOB_REQ, OP_CONTROL_IQ_IOB_RES,
    OP_CURRENT_BASAL_STATUS_REQ, OP_CURRENT_BASAL_STATUS_RES, OP_CURRENT_BATTERY_V2_REQ,
    OP_CURRENT_BATTERY_V2_RES, OP_CURRENT_EGV_REQ, OP_CURRENT_EGV_RES, OP_HISTORY_LOG_REQ,
    OP_HISTORY_LOG_RES, OP_HISTORY_LOG_STATUS_REQ, OP_HISTORY_LOG_STATUS_RES,
    OP_HISTORY_LOG_STREAM_RES, OP_HOME_SCREEN_MIRROR_REQ, OP_HOME_SCREEN_MIRROR_RES,
    OP_INSULIN_STATUS_REQ, OP_INSULIN_STATUS_RES, OP_LAST_BOLUS_STATUS_V2_REQ,
    OP_LAST_BOLUS_STATUS_V2_RES, OP_PUMP_VERSION_REQ, OP_PUMP_VERSION_RES,
    OP_TIME_SINCE_RESET_REQ, OP_TIME_SINCE_RESET_RES, QE_BASAL_CHANGE, QE_BATTERY,
    QE_BOLUS_CHANGE, QE_CGM_CHANGE, QE_CONTROL_IQ_INFO, QE_HOME_SCREEN_CHANGE, QE_IOB_CHANGE,
    QE_PUMP_RESUME, QE_PUMP_SUSPEND, QE_REMAINING_INSULIN, QE_TIME_CHANGE,
};

pub use crate::protocol::tandem::{
    AUTHORIZATION_CHAR_UUID, CURRENT_STATUS_CHAR_UUID, HISTORY_LOG_CHAR_UUID,
    QUALIFYING_EVENTS_CHAR_UUID, TANDEM_SERVICE_UUID,
};

const CLEAR_QUALIFYING_EVENTS_VALUE: [u8; 4] = [0, 0, 0, 0];
const TANDEM_NAME_PREFIXES: &[&str] = &["tslim X2", "Tandem Mobi"];

pub(crate) fn is_tandem_adv(dev_name: &str, uuids: &[String]) -> bool {
    if TANDEM_NAME_PREFIXES.iter().any(|p| dev_name.starts_with(p)) {
        return true;
    }
    uuids
        .iter()
        .any(|u| u.eq_ignore_ascii_case(TANDEM_SERVICE_UUID))
}

/// Scan via `Adapter1.StartDiscovery` until a Tandem t:slim X2 / Mobi pump is found.
pub async fn wait_for_tandem_pump(
    conn: &Connection,
    adapter_path: &str,
    target_addr: Option<&str>,
    target_name: Option<&str>,
    timeout_dur: Duration,
) -> Result<BluezDeviceInfo, BleError> {
    let want_addr = target_addr
        .map(|s| s.trim().to_uppercase())
        .filter(|s| !s.is_empty());
    let want_name = target_name
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    // Fast path: check already-known BlueZ devices first (paired or recently seen)
    if let Ok(objects) = get_managed_objects(conn).await {
        for (obj_path, ifaces) in objects {
            let Some(dev) = ifaces.get("org.bluez.Device1") else {
                continue;
            };
            let Some(addr) = dev
                .get("Address")
                .and_then(val_as_str)
                .map(|s| s.to_uppercase())
            else {
                continue;
            };
            let name = dev
                .get("Name")
                .and_then(val_as_str)
                .or_else(|| dev.get("Alias").and_then(val_as_str))
                .unwrap_or_default();
            let paired = dev.get("Paired").and_then(val_as_bool).unwrap_or(false);
            let rssi = dev.get("RSSI").and_then(val_as_i16).unwrap_or(0);
            let uuids = dev.get("UUIDs").map(val_as_vec_str).unwrap_or_default();

            let matched = if let Some(ref wa) = want_addr {
                &addr == wa && paired
            } else if let Some(ref wn) = want_name {
                &name == wn && paired
            } else {
                paired && is_tandem_adv(&name, &uuids)
            };
            if matched {
                info!(
                    "Found already-paired Tandem pump {} ({}) in BlueZ",
                    if name.is_empty() { "<unnamed>" } else { &name },
                    addr
                );
                return Ok(BluezDeviceInfo {
                    object_path: obj_path,
                    address: addr,
                    name: if name.is_empty() { None } else { Some(name) },
                    paired: true,
                    rssi,
                });
            }
        }
    }

    info!(
        "Scanning for Tandem pump (timeout {:.0}s; ensure Mobile Connection is enabled on pump)...",
        timeout_dur.as_secs_f64()
    );

    let om = Proxy::new(conn, "org.bluez", "/", "org.freedesktop.DBus.ObjectManager").await?;
    let mut added_stream = om.receive_signal("InterfacesAdded").await?;

    let prop_rule = MatchRule::builder()
        .msg_type(MessageType::Signal)
        .interface("org.freedesktop.DBus.Properties")
        .map_err(|e| BleError::Transport(e.to_string()))?
        .member("PropertiesChanged")
        .map_err(|e| BleError::Transport(e.to_string()))?
        .path_namespace(adapter_path)
        .map_err(|e| BleError::Transport(e.to_string()))?
        .build();
    let mut prop_stream = MessageStream::for_match_rule(prop_rule, conn, None).await?;

    let adapter = Proxy::new(conn, "org.bluez", adapter_path, "org.bluez.Adapter1").await?;
    let mut filter: HashMap<&str, Value<'_>> = HashMap::new();
    filter.insert("Transport", Value::from("le"));
    let _ = adapter.call_method("SetDiscoveryFilter", &(filter,)).await;
    if let Err(err) = adapter.call_method("StartDiscovery", &()).await {
        if !err.to_string().contains("InProgress") {
            return Err(err.into());
        }
    }

    let deadline = Instant::now() + timeout_dur;
    let result = loop {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            break Err(BleError::Timeout(format!(
                "Did not find Tandem pump within {:.0}s",
                timeout_dur.as_secs_f64()
            )));
        };

        let candidate_path: Option<OwnedObjectPath> = tokio::select! {
            _ = sleep(rem) => None,
            maybe_msg = added_stream.next() => {
                if let Some(msg) = maybe_msg {
                    if let Ok((obj_path, ifaces)) = msg.body().deserialize::<(OwnedObjectPath, HashMap<String, HashMap<String, OwnedValue>>)>() {
                        if ifaces.contains_key("org.bluez.Device1") {
                            Some(obj_path)
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
            maybe_prop = prop_stream.next() => {
                if let Some(Ok(msg)) = maybe_prop {
                    let obj_path = msg.header().path().map(|p| OwnedObjectPath::from(p.to_owned()));
                    if let Ok((iface, changed, _)) = msg.body().deserialize::<(String, HashMap<String, OwnedValue>, Vec<String>)>() {
                        if iface == "org.bluez.Device1" && (changed.contains_key("RSSI") || changed.contains_key("Name") || changed.contains_key("UUIDs")) {
                            obj_path
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
        };

        let Some(obj_path) = candidate_path else {
            continue;
        };

        let Ok(props_proxy) = Proxy::new(
            conn,
            "org.bluez",
            obj_path.as_str(),
            "org.freedesktop.DBus.Properties",
        )
        .await
        else {
            continue;
        };
        let Ok(props) = props_proxy
            .call::<_, _, HashMap<String, OwnedValue>>("GetAll", &("org.bluez.Device1",))
            .await
        else {
            continue;
        };

        let Some(dev_addr) = props
            .get("Address")
            .and_then(val_as_str)
            .map(|s| s.to_uppercase())
        else {
            continue;
        };
        let dev_name = props
            .get("Name")
            .and_then(val_as_str)
            .or_else(|| props.get("Alias").and_then(val_as_str))
            .unwrap_or_default();
        let rssi = props.get("RSSI").and_then(val_as_i16).unwrap_or(0);
        let paired = props.get("Paired").and_then(val_as_bool).unwrap_or(false);
        let uuids = props.get("UUIDs").map(val_as_vec_str).unwrap_or_default();

        let matched = if let Some(ref wa) = want_addr {
            &dev_addr == wa
        } else if let Some(ref wn) = want_name {
            &dev_name == wn
        } else {
            is_tandem_adv(&dev_name, &uuids)
        };

        if matched {
            info!(
                "Matched Tandem pump {} ({}) RSSI={} dBm paired={}",
                if dev_name.is_empty() {
                    "<unnamed>"
                } else {
                    &dev_name
                },
                dev_addr,
                rssi,
                paired
            );
            break Ok(BluezDeviceInfo {
                object_path: obj_path,
                address: dev_addr,
                name: if dev_name.is_empty() {
                    None
                } else {
                    Some(dev_name)
                },
                paired,
                rssi,
            });
        }
    };

    let _ = adapter.call_method("StopDiscovery", &()).await;
    result
}

/// Result of a Tandem `HistoryLog` sync containing both CGM glucose readings and completed boluses.
#[derive(Debug, Clone, Default)]
pub struct TandemHistorySync {
    pub readings: Vec<G7GlucoseReading>,
    pub boluses: Vec<BolusEvent>,
    pub first_seq: Option<u32>,
    pub last_seq: Option<u32>,
    /// Inclusive sequence range that this forward sync intended to cover (used to record
    /// un-fetched gaps if a BLE disconnect or `max_entries` cap cuts the sync short).
    pub requested_lo_seq: Option<u32>,
    pub requested_hi_seq: Option<u32>,
    pub min_pump_ts: Option<u32>,
    pub fetched_count: usize,
    pub sensor_kind: Option<&'static str>,
}

/// Result of a Tandem live snapshot query.
#[derive(Debug, Clone)]
pub struct TandemSnapshot {
    pub reading: Option<G7GlucoseReading>,
    pub last_bolus: Option<BolusEvent>,
    pub patch: PumpTelemetryPatch,
    pub pump_time_s: u32,
    pub pump_time_utc: chrono::DateTime<Utc>,
}

/// Active read-only BLE session with a Tandem t:slim X2 / Mobi pump.
pub struct TandemSession<'a> {
    conn: &'a Connection,
    pub device: BluezDeviceInfo,
    device_proxy: Proxy<'a>,
    auth_path: OwnedObjectPath,
    status_path: OwnedObjectPath,
    qe_path: OwnedObjectPath,
    auth_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    status_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    pub qe_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    history_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    pub disc_rx: watch::Receiver<bool>,
    _tasks: AbortTasksGuard,
    tx_id: u8,
}

impl<'a> TandemSession<'a> {
    pub async fn connect(
        conn: &'a Connection,
        device: BluezDeviceInfo,
        connect_timeout: Duration,
    ) -> Result<Self, BleError> {
        let dev_addr = device.address.to_uppercase();
        info!(
            "Connecting to Tandem pump {} ({}) paired={}...",
            device.name.as_deref().unwrap_or("<unnamed>"),
            dev_addr,
            device.paired
        );

        let device_proxy = Proxy::new(
            conn,
            "org.bluez",
            device.object_path.clone(),
            "org.bluez.Device1",
        )
        .await?;

        match timeout(connect_timeout, device_proxy.call_method("Connect", &())).await {
            Ok(Ok(_)) => {}
            Ok(Err(err)) => {
                return Err(BleError::Transport(format!(
                    "Tandem Device1.Connect failed: {err}"
                )));
            }
            Err(_) => {
                let _ = device_proxy.call_method("Disconnect", &()).await;
                return Err(BleError::Timeout(format!(
                    "Tandem Device1.Connect timed out after {:.0}s",
                    connect_timeout.as_secs_f64()
                )));
            }
        }

        // Tandem requires BLE bonding before JPAKE authentication!
        let dev_props_proxy = Proxy::new(
            conn,
            "org.bluez",
            device.object_path.as_str(),
            "org.freedesktop.DBus.Properties",
        )
        .await?;
        let is_paired = dev_props_proxy
            .call::<_, _, OwnedValue>("Get", &("org.bluez.Device1", "Paired"))
            .await
            .ok()
            .and_then(|v| val_as_bool(&v))
            .unwrap_or(device.paired);

        if !is_paired {
            info!(
                "Tandem pump {} not yet BLE-bonded — initiating BlueZ Pair()...",
                dev_addr
            );
            match timeout(Duration::from_secs(30), device_proxy.call_method("Pair", &())).await {
                Ok(Ok(_)) => info!("BlueZ BLE bonding with Tandem pump succeeded!"),
                Ok(Err(err)) if err.to_string().contains("AlreadyExists") => {
                    info!("BlueZ reports Tandem pump already bonded");
                }
                Ok(Err(err)) => {
                    let _ = device_proxy.call_method("Disconnect", &()).await;
                    return Err(BleError::Transport(format!("Tandem Pair() failed: {err}")));
                }
                Err(_) => {
                    let _ = device_proxy.call_method("Disconnect", &()).await;
                    return Err(BleError::Timeout("Tandem Pair() timed out".into()));
                }
            }
        }

        let (disc_tx, disc_rx) = watch::channel(false);
        let mut dev_prop_stream = dev_props_proxy.receive_signal("PropertiesChanged").await?;
        let disc_task = tokio::spawn(async move {
            while let Some(msg) = dev_prop_stream.next().await {
                if let Ok((iface, changed, _)) = msg
                    .body()
                    .deserialize::<(String, HashMap<String, OwnedValue>, Vec<String>)>()
                {
                    if iface == "org.bluez.Device1"
                        && changed.get("Connected").and_then(val_as_bool) == Some(false)
                    {
                        info!("Tandem pump disconnected");
                        let _ = disc_tx.send(true);
                        break;
                    }
                }
            }
        });
        let mut tasks = AbortTasksGuard::new(vec![disc_task]);

        wait_for_services_resolved(conn, &device.object_path, Duration::from_secs(15)).await?;
        let chars = resolve_gatt_chars(conn, &device.object_path).await?;

        let auth_path = chars
            .get(AUTHORIZATION_CHAR_UUID)
            .ok_or_else(|| BleError::Transport("Missing Tandem AUTHORIZATION char 7B83FFF9".into()))?
            .clone();
        let status_path = chars
            .get(CURRENT_STATUS_CHAR_UUID)
            .ok_or_else(|| BleError::Transport("Missing Tandem CURRENT_STATUS char 7B83FFF6".into()))?
            .clone();
        let qe_path = chars
            .get(QUALIFYING_EVENTS_CHAR_UUID)
            .ok_or_else(|| {
                BleError::Transport("Missing Tandem QUALIFYING_EVENTS char 7B83FFF7".into())
            })?
            .clone();
        let history_path = chars
            .get(HISTORY_LOG_CHAR_UUID)
            .ok_or_else(|| BleError::Transport("Missing Tandem HISTORY_LOG char 7B83FFF8".into()))?
            .clone();

        let (auth_tx, auth_rx) = mpsc::unbounded_channel();
        let (status_tx, status_rx) = mpsc::unbounded_channel();
        let (qe_tx, qe_rx) = mpsc::unbounded_channel();
        let (history_tx, history_rx) = mpsc::unbounded_channel();

        for (label, path, tx) in [
            ("AUTH", &auth_path, auth_tx),
            ("STATUS", &status_path, status_tx),
            ("QE", &qe_path, qe_tx),
            ("HISTORY", &history_path, history_tx),
        ] {
            if *disc_rx.borrow() {
                return Err(BleError::Transport(format!(
                    "Tandem pump disconnected before subscribing to {label}"
                )));
            }
            tasks.push(start_char_notify_channel(conn, path, tx).await?);
        }

        if *disc_rx.borrow() {
            return Err(BleError::Transport(
                "Tandem pump disconnected during GATT subscription".into(),
            ));
        }

        // Brief settle after CCCD subscriptions so the pump's BLE stack is ready for AUTH writes
        sleep(Duration::from_millis(250)).await;

        debug!("Subscribed to Tandem read-only characteristics (AUTH, STATUS, QE, HISTORY)");

        Ok(Self {
            conn,
            device,
            device_proxy,
            auth_path,
            status_path,
            qe_path,
            auth_rx,
            status_rx,
            qe_rx,
            history_rx,
            disc_rx,
            _tasks: tasks,
            tx_id: 0,
        })
    }

    fn next_tx_id(&mut self) -> u8 {
        let id = self.tx_id;
        self.tx_id = self.tx_id.wrapping_add(1);
        id
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_and_recv_on(
        conn: &Connection,
        char_path: &OwnedObjectPath,
        rx: &mut mpsc::UnboundedReceiver<Vec<u8>>,
        disc_rx: &watch::Receiver<bool>,
        opcode: u8,
        tx_id: u8,
        cargo: &[u8],
        resp_timeout: Duration,
    ) -> Result<RawTandemMessage, BleError> {
        // Drain any stale notifications before writing
        while rx.try_recv().is_ok() {}

        let packets = packetize_unsigned(opcode, tx_id, cargo, DEFAULT_MAX_CHUNK_SIZE);
        for pkt in packets {
            if *disc_rx.borrow() {
                return Err(BleError::Transport("Pump disconnected before write".into()));
            }
            debug!("TX Tandem op={opcode} tx={tx_id}: {}", hex::encode(&pkt));
            write_gatt_char(conn, char_path, &pkt, true).await?;
        }

        let mut asm = PacketAssembler::new();
        let deadline = Instant::now() + resp_timeout;
        while let Some(rem) = deadline.checked_duration_since(Instant::now()) {
            if *disc_rx.borrow() {
                return Err(BleError::Transport("Pump disconnected waiting for reply".into()));
            }
            match timeout(rem.min(Duration::from_millis(500)), rx.recv()).await {
                Ok(Some(raw)) => {
                    debug!("RX Tandem raw: {}", hex::encode(&raw));
                    match asm.feed(&raw) {
                        Ok(Some(msg)) => {
                            if msg.tx_id != tx_id {
                                debug!("Ignoring mismatched tx_id {} (want {})", msg.tx_id, tx_id);
                                continue;
                            }
                            if msg.opcode == ERROR_RESPONSE_OPCODE {
                                return Err(BleError::Transport(format!(
                                    "Pump returned ErrorResponse (cargo={})",
                                    hex::encode(&msg.cargo)
                                )));
                            }
                            return Ok(msg);
                        }
                        Ok(None) => continue,
                        Err(err) => {
                            warn!("Tandem framing error ({}); resetting assembler", err);
                            asm.reset();
                        }
                    }
                }
                Ok(None) => {
                    return Err(BleError::Transport("Notification channel closed".into()));
                }
                Err(_) => continue,
            }
        }
        Err(BleError::Timeout(format!(
            "Timed out waiting for Tandem response to opcode {opcode}"
        )))
    }

    async fn send_auth(
        &mut self,
        opcode: u8,
        cargo: &[u8],
    ) -> Result<RawTandemMessage, BleError> {
        let tx = self.next_tx_id();
        Self::send_and_recv_on(
            self.conn,
            &self.auth_path,
            &mut self.auth_rx,
            &self.disc_rx,
            opcode,
            tx,
            cargo,
            Duration::from_secs(10),
        )
        .await
    }

    pub async fn send_status(
        &mut self,
        opcode: u8,
        cargo: &[u8],
    ) -> Result<RawTandemMessage, BleError> {
        let tx = self.next_tx_id();
        Self::send_and_recv_on(
            self.conn,
            &self.status_path,
            &mut self.status_rx,
            &self.disc_rx,
            opcode,
            tx,
            cargo,
            Duration::from_secs(6),
        )
        .await
    }

    /// Authenticate with the Tandem pump via 6-digit EC-JPAKE (or instant cached-secret confirm).
    pub async fn authenticate(
        &mut self,
        pairing_code: Option<&str>,
        state_path: &Path,
        force_fresh: bool,
    ) -> Result<[u8; 32], BleError> {
        let store = StateStore::from_state_path(state_path);
        let creds = store.load_credentials();
        let cached_secret: Option<[u8; 32]> = if force_fresh {
            None
        } else {
            creds
                .pump_derived_secret
                .as_deref()
                .and_then(|h| hex::decode(h).ok())
                .and_then(|b| b.try_into().ok())
        };

        let code_str = pairing_code
            .map(String::from)
            .or(creds.pump_pairing_code)
            .unwrap_or_default();

        if let Some(secret) = cached_secret {
            info!("Attempting fast Tandem JPAKE key confirmation with cached derived secret...");
            match self.run_jpake_exchange(&code_str, Some(secret)).await {
                Ok(sec) => {
                    self.persist_auth(&store, &code_str, sec);
                    return Ok(sec);
                }
                Err(BleError::Auth(msg)) if pairing_code.is_some() => {
                    warn!(
                        "Cached Tandem derived secret rejected ({}); retrying full 6-digit EC-JPAKE with supplied code...",
                        msg
                    );
                    let _ = store.update_credentials(|c| {
                        c.pump_derived_secret = None;
                    });
                }
                Err(err) => {
                    // Never wipe cached derived_secret on transient BLE disconnects/timeouts/ATT errors!
                    return Err(err);
                }
            }
        }

        if code_str.len() != 6 || !code_str.chars().all(|c| c.is_ascii_digit()) {
            return Err(BleError::Auth(
                "Tandem v7.7+ requires a 6-digit pairing code from the pump (Options -> Device Settings -> Bluetooth -> Pair Device)".into(),
            ));
        }

        info!("Running full Tandem 6-digit EC-JPAKE handshake...");
        let sec = self.run_jpake_exchange(&code_str, None).await?;
        self.persist_auth(&store, &code_str, sec);
        Ok(sec)
    }

    async fn run_jpake_exchange(
        &mut self,
        code: &str,
        cached_secret: Option<[u8; 32]>,
    ) -> Result<[u8; 32], BleError> {
        let mut auth = TandemJpakeAuth::new(code, cached_secret);
        loop {
            let next = auth
                .next_request()
                .map_err(|e| BleError::Auth(e.to_string()))?;
            let Some((opcode, cargo)) = next else {
                if auth.is_done() {
                    info!("Tandem EC-JPAKE authentication succeeded!");
                    return auth.derived_secret.ok_or_else(|| {
                        BleError::Auth("JPAKE finished without derived secret".into())
                    });
                }
                return Err(BleError::Auth(format!(
                    "Tandem JPAKE ended in state {:?}",
                    auth.step
                )));
            };
            let resp = self.send_auth(opcode, &cargo).await?;
            auth.process_response(resp.opcode, &resp.cargo)
                .map_err(|e| BleError::Auth(e.to_string()))?;
        }
    }

    fn persist_auth(&self, store: &StateStore, code: &str, secret: [u8; 32]) {
        let addr = self.device.address.to_uppercase();
        let name = self.device.name.clone();
        if let Err(err) = store.update_credentials(|c| {
            if !code.is_empty() {
                c.pump_pairing_code = Some(code.to_string());
            }
            c.pump_derived_secret = Some(hex::encode(secret));
        }) {
            warn!("Failed to persist Tandem credentials: {}", err);
        }
        if let Err(err) = store.update_devices(|d| {
            d.active_sources
                .insert(crate::domain::source::SourceKind::Tandem);
            d.pump_address = Some(addr);
            if name.is_some() {
                d.pump_name = name;
            }
        }) {
            warn!("Failed to persist Tandem device metadata: {}", err);
        }
    }

    pub async fn clear_qualifying_events(&self) {
        if let Err(err) =
            write_gatt_char(self.conn, &self.qe_path, &CLEAR_QUALIFYING_EVENTS_VALUE, true).await
        {
            debug!("clear_qualifying_events note: {}", err);
        }
    }

    pub async fn query_time_since_reset(&mut self) -> Result<TimeSinceReset, BleError> {
        let resp = self.send_status(OP_TIME_SINCE_RESET_REQ, &[]).await?;
        if resp.opcode != OP_TIME_SINCE_RESET_RES {
            return Err(BleError::Transport(format!(
                "expected TimeSinceResetResponse (55), got {}",
                resp.opcode
            )));
        }
        TimeSinceReset::parse(&resp.cargo).map_err(|e| BleError::Transport(e.to_string()))
    }

    pub async fn query_api_version(&mut self) -> Result<ApiVersion, BleError> {
        let resp = self.send_status(OP_API_VERSION_REQ, &[]).await?;
        if resp.opcode != OP_API_VERSION_RES {
            return Err(BleError::Transport(format!(
                "expected ApiVersionResponse (33), got {}",
                resp.opcode
            )));
        }
        ApiVersion::parse(&resp.cargo).map_err(|e| BleError::Transport(e.to_string()))
    }

    pub async fn query_pump_version(&mut self) -> Result<PumpVersionInfo, BleError> {
        let resp = self.send_status(OP_PUMP_VERSION_REQ, &[]).await?;
        if resp.opcode != OP_PUMP_VERSION_RES {
            return Err(BleError::Transport(format!(
                "expected PumpVersionResponse (85), got {}",
                resp.opcode
            )));
        }
        PumpVersionInfo::parse(&resp.cargo).map_err(|e| BleError::Transport(e.to_string()))
    }

    pub async fn query_current_egv(&mut self) -> Result<CurrentEgvGuiData, BleError> {
        let resp = self.send_status(OP_CURRENT_EGV_REQ, &[]).await?;
        if resp.opcode != OP_CURRENT_EGV_RES {
            return Err(BleError::Transport(format!(
                "expected CurrentEGVGuiDataResponse (35), got {}",
                resp.opcode
            )));
        }
        CurrentEgvGuiData::parse(&resp.cargo).map_err(|e| BleError::Transport(e.to_string()))
    }

    pub async fn query_home_screen_mirror(&mut self) -> Result<HomeScreenMirror, BleError> {
        let resp = self.send_status(OP_HOME_SCREEN_MIRROR_REQ, &[]).await?;
        if resp.opcode != OP_HOME_SCREEN_MIRROR_RES {
            return Err(BleError::Transport(format!(
                "expected HomeScreenMirrorResponse (57), got {}",
                resp.opcode
            )));
        }
        HomeScreenMirror::parse(&resp.cargo).map_err(|e| BleError::Transport(e.to_string()))
    }

    pub async fn query_cgm_status(&mut self) -> Result<CgmStatus, BleError> {
        let resp = self.send_status(OP_CGM_STATUS_REQ, &[]).await?;
        if resp.opcode != OP_CGM_STATUS_RES {
            return Err(BleError::Transport(format!(
                "expected CGMStatusResponse (81), got {}",
                resp.opcode
            )));
        }
        CgmStatus::parse(&resp.cargo).map_err(|e| BleError::Transport(e.to_string()))
    }

    pub async fn query_cgm_status_c(&mut self) -> Result<CgmStatusC, BleError> {
        let resp = self.send_status(OP_CGM_STATUS_C_REQ, &[]).await?;
        if resp.opcode != OP_CGM_STATUS_C_RES {
            return Err(BleError::Transport(format!(
                "expected CGMStatusCResponse (205), got {}",
                resp.opcode
            )));
        }
        CgmStatusC::parse(&resp.cargo).map_err(|e| BleError::Transport(e.to_string()))
    }

    async fn query_cgm_status_best(&mut self) -> (Option<CgmStatus>, Option<CgmStatusC>) {
        match self.query_cgm_status_c().await {
            Ok(c) => (Some(c.to_basic()), Some(c)),
            Err(err) => {
                debug!("CGMStatusC unavailable ({}); falling back to CGMStatus", err);
                (self.query_cgm_status().await.ok(), None)
            }
        }
    }

    pub async fn query_iob(&mut self) -> Result<ControlIqIob, BleError> {
        let resp = self.send_status(OP_CONTROL_IQ_IOB_REQ, &[]).await?;
        if resp.opcode != OP_CONTROL_IQ_IOB_RES {
            return Err(BleError::Transport(format!(
                "expected ControlIQIOBResponse (109), got {}",
                resp.opcode
            )));
        }
        ControlIqIob::parse(&resp.cargo).map_err(|e| BleError::Transport(e.to_string()))
    }

    pub async fn query_battery(&mut self) -> Result<PumpBatteryV2, BleError> {
        let resp = self.send_status(OP_CURRENT_BATTERY_V2_REQ, &[]).await?;
        if resp.opcode != OP_CURRENT_BATTERY_V2_RES {
            return Err(BleError::Transport(format!(
                "expected CurrentBatteryV2Response (145), got {}",
                resp.opcode
            )));
        }
        PumpBatteryV2::parse(&resp.cargo).map_err(|e| BleError::Transport(e.to_string()))
    }

    pub async fn query_insulin(&mut self) -> Result<InsulinStatus, BleError> {
        let resp = self.send_status(OP_INSULIN_STATUS_REQ, &[]).await?;
        if resp.opcode != OP_INSULIN_STATUS_RES {
            return Err(BleError::Transport(format!(
                "expected InsulinStatusResponse (37), got {}",
                resp.opcode
            )));
        }
        InsulinStatus::parse(&resp.cargo).map_err(|e| BleError::Transport(e.to_string()))
    }

    pub async fn query_current_basal(&mut self) -> Result<CurrentBasalStatus, BleError> {
        let resp = self.send_status(OP_CURRENT_BASAL_STATUS_REQ, &[]).await?;
        if resp.opcode != OP_CURRENT_BASAL_STATUS_RES {
            return Err(BleError::Transport(format!(
                "expected CurrentBasalStatusResponse (41), got {}",
                resp.opcode
            )));
        }
        CurrentBasalStatus::parse(&resp.cargo).map_err(|e| BleError::Transport(e.to_string()))
    }

    pub async fn query_last_bolus(&mut self) -> Result<LastBolusStatusV2, BleError> {
        let resp = self.send_status(OP_LAST_BOLUS_STATUS_V2_REQ, &[]).await?;
        if resp.opcode != OP_LAST_BOLUS_STATUS_V2_RES {
            return Err(BleError::Transport(format!(
                "expected LastBolusStatusV2Response (165), got {}",
                resp.opcode
            )));
        }
        LastBolusStatusV2::parse(&resp.cargo).map_err(|e| BleError::Transport(e.to_string()))
    }

    pub async fn query_control_iq_info(&mut self) -> Result<ControlIqInfoV2, BleError> {
        let resp = self.send_status(OP_CONTROL_IQ_INFO_V2_REQ, &[]).await?;
        if resp.opcode != OP_CONTROL_IQ_INFO_V2_RES {
            return Err(BleError::Transport(format!(
                "expected ControlIQInfoV2Response (179), got {}",
                resp.opcode
            )));
        }
        ControlIqInfoV2::parse(&resp.cargo).map_err(|e| BleError::Transport(e.to_string()))
    }

    pub async fn query_history_log_status(&mut self) -> Result<HistoryLogStatus, BleError> {
        let resp = self.send_status(OP_HISTORY_LOG_STATUS_REQ, &[]).await?;
        if resp.opcode != OP_HISTORY_LOG_STATUS_RES {
            return Err(BleError::Transport(format!(
                "expected HistoryLogStatusResponse (59), got {}",
                resp.opcode
            )));
        }
        HistoryLogStatus::parse(&resp.cargo).map_err(|e| BleError::Transport(e.to_string()))
    }

    /// Fetch a single chunk (up to 128 records) of pump `HistoryLog` entries streaming **descending**
    /// from `newest_seq` down to `newest_seq - count + 1` (Tandem's `HistoryLogRequest` streams
    /// newest-to-oldest starting at the requested sequence number), extracting all CGM readings
    /// and completed boluses.
    ///
    /// `pump_time_utc` must be the exact wall-clock UTC time captured when `pump_current_time_s` was read
    /// so historical timestamps never drift between periodic clock syncs.
    pub async fn fetch_history_log_chunk(
        &mut self,
        pump_current_time_s: u32,
        pump_time_utc: chrono::DateTime<Utc>,
        newest_seq: u32,
        count: u8,
    ) -> Result<TandemHistorySync, BleError> {
        if count == 0 {
            return Ok(TandemHistorySync::default());
        }
        while self.history_rx.try_recv().is_ok() {}
        let cargo = build_history_log_request_cargo(newest_seq, count);
        let ack = self.send_status(OP_HISTORY_LOG_REQ, &cargo).await?;
        if ack.opcode != OP_HISTORY_LOG_RES || ack.cargo.first().copied() != Some(0) {
            return Err(BleError::Transport(format!(
                "HistoryLogRequest ACK returned error: {:?}",
                ack.cargo
            )));
        }

        let pump_addr = self.device.address.to_uppercase();
        let mut readings = Vec::new();
        let mut boluses = Vec::new();
        let mut sensor_kind: Option<&'static str> = None;
        let mut min_seq: Option<u32> = None;
        let mut max_seq: Option<u32> = None;
        let mut min_pump_ts: Option<u32> = None;
        let mut asm = PacketAssembler::new();
        let mut got_records = 0usize;
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut idle_polls = 0u32;

        while got_records < count as usize {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            if *self.disc_rx.borrow() {
                break;
            }
            match timeout(rem.min(Duration::from_millis(500)), self.history_rx.recv()).await {
                Ok(Some(raw)) => {
                    idle_polls = 0;
                    match asm.feed(&raw) {
                        Ok(Some(msg)) if msg.opcode == OP_HISTORY_LOG_STREAM_RES => {
                            if let Ok((_sid, recs)) = parse_history_log_stream_raw(&msg.cargo) {
                                got_records += recs.len();
                                for r in recs {
                                    let rec_type = u16::from_le_bytes([r[0], r[1]]) & 0x0FFF;
                                    let rec_ts = u32::from_le_bytes([r[2], r[3], r[4], r[5]]);
                                    let rec_seq = u32::from_le_bytes([r[6], r[7], r[8], r[9]]);
                                    min_seq = Some(min_seq.map_or(rec_seq, |m| m.min(rec_seq)));
                                    max_seq = Some(max_seq.map_or(rec_seq, |m| m.max(rec_seq)));
                                    if rec_ts > 0 {
                                        min_pump_ts = Some(min_pump_ts.map_or(rec_ts, |m| m.min(rec_ts)));
                                    }
                                    debug!(
                                        "HL seq={} type={} ts={} raw={}",
                                        rec_seq,
                                        rec_type,
                                        rec_ts,
                                        hex::encode(r)
                                    );
                                    if let Some(entry) = parse_cgm_history_log_record(&r) {
                                        sensor_kind = Some(entry.sensor_kind);
                                        readings.push(entry.to_glucose_reading(
                                            pump_current_time_s,
                                            &pump_addr,
                                            pump_time_utc,
                                        ));
                                    } else if let Some(bol) = parse_bolus_history_log_record(&r) {
                                        boluses.push(bol.to_bolus_event(
                                            pump_current_time_s,
                                            pump_time_utc,
                                        ));
                                    }
                                }
                            }
                        }
                        Ok(Some(_)) | Ok(None) => {}
                        Err(err) => {
                            debug!("HistoryLog stream framing note: {}", err);
                            asm.reset();
                        }
                    }
                }
                Ok(None) => break,
                Err(_) => {
                    idle_polls += 1;
                    // Stop once stream has been quiet for 1.5s after receiving records
                    if got_records > 0 && idle_polls >= 3 {
                        break;
                    }
                }
            }
        }

        Ok(TandemHistorySync {
            readings,
            boluses,
            first_seq: min_seq,
            last_seq: max_seq,
            requested_lo_seq: Some(newest_seq.saturating_sub(count as u32 - 1)),
            requested_hi_seq: Some(newest_seq),
            min_pump_ts,
            fetched_count: got_records,
            sensor_kind,
        })
    }

    /// Fetch up to `max_entries` recent pump `HistoryLog` entries strictly newer than `since_seq`
    /// (`lo..=status.last_seq`), streaming descending in 128-entry chunks to match Tandem's protocol.
    pub async fn backfill_cgm_history(
        &mut self,
        pump_current_time_s: u32,
        pump_time_utc: chrono::DateTime<Utc>,
        since_seq: Option<u32>,
        max_entries: u32,
    ) -> Result<TandemHistorySync, BleError> {
        let status = self.query_history_log_status().await?;
        if status.num_entries == 0 || status.last_seq < status.first_seq {
            return Ok(TandemHistorySync::default());
        }
        let hi_seq = status.last_seq;
        let min_bound = hi_seq
            .saturating_sub(max_entries.saturating_sub(1))
            .max(status.first_seq);
        let needed_lo = match since_seq {
            Some(prev) if prev >= hi_seq => {
                return Ok(TandemHistorySync {
                    first_seq: Some(hi_seq),
                    last_seq: Some(hi_seq),
                    requested_lo_seq: Some(hi_seq),
                    requested_hi_seq: Some(hi_seq),
                    ..Default::default()
                });
            }
            Some(prev) => (prev + 1).max(status.first_seq),
            None => min_bound,
        };
        let lo_seq = needed_lo.max(min_bound);
        if lo_seq > hi_seq {
            return Ok(TandemHistorySync {
                first_seq: Some(hi_seq),
                last_seq: Some(hi_seq),
                requested_lo_seq: Some(hi_seq),
                requested_hi_seq: Some(hi_seq),
                ..Default::default()
            });
        }
        let total = hi_seq - lo_seq + 1;

        info!(
            "Requesting {} Tandem HistoryLog entries (seq {}..={})...",
            total, lo_seq, hi_seq
        );

        let mut readings = Vec::new();
        let mut boluses = Vec::new();
        let mut sensor_kind: Option<&'static str> = None;
        let mut fetched_total = 0usize;
        let mut cursor_hi = hi_seq;
        let mut lowest_fetched: Option<u32> = None;
        let mut highest_fetched: Option<u32> = None;
        let mut min_pump_ts: Option<u32> = None;

        while cursor_hi >= lo_seq && !*self.disc_rx.borrow() {
            let chunk = ((cursor_hi - lo_seq + 1).min(128)) as u8;
            match self
                .fetch_history_log_chunk(pump_current_time_s, pump_time_utc, cursor_hi, chunk)
                .await
            {
                Ok(part) => {
                    if part.fetched_count == 0 {
                        break;
                    }
                    fetched_total += part.fetched_count;
                    if part.sensor_kind.is_some() {
                        sensor_kind = part.sensor_kind;
                    }
                    readings.extend(part.readings);
                    boluses.extend(part.boluses);
                    if let Some(pmin) = part.first_seq {
                        lowest_fetched = Some(lowest_fetched.map_or(pmin, |m| m.min(pmin)));
                    }
                    if let Some(pmax) = part.last_seq {
                        highest_fetched = Some(highest_fetched.map_or(pmax, |m| m.max(pmax)));
                    }
                    if let Some(pts) = part.min_pump_ts {
                        min_pump_ts = Some(min_pump_ts.map_or(pts, |m| m.min(pts)));
                    }
                    let next_hi = match part.first_seq {
                        Some(pmin) if pmin > lo_seq => pmin - 1,
                        _ => break,
                    };
                    if next_hi >= cursor_hi {
                        break;
                    }
                    cursor_hi = next_hi;
                }
                Err(err) => {
                    warn!("Tandem HistoryLog chunk at seq {} ended: {}", cursor_hi, err);
                    break;
                }
            }
        }

        info!(
            "Tandem HistoryLog sync complete: {} CGM + {} bolus records extracted ({} entries, seq {:?}..={:?})",
            readings.len(),
            boluses.len(),
            fetched_total,
            lowest_fetched,
            highest_fetched
        );
        Ok(TandemHistorySync {
            readings,
            boluses,
            first_seq: lowest_fetched,
            last_seq: highest_fetched,
            requested_lo_seq: Some(needed_lo),
            requested_hi_seq: Some(hi_seq),
            min_pump_ts,
            fetched_count: fetched_total,
            sensor_kind,
        })
    }

    /// Query a complete read-only snapshot of live CGM + pump telemetry.
    pub async fn fetch_full_snapshot(
        &mut self,
        fetch_version: bool,
    ) -> Result<TandemSnapshot, BleError> {
        let tsr = self.query_time_since_reset().await?;
        let now = Utc::now();

        let api_ver = if fetch_version {
            self.query_api_version().await.ok()
        } else {
            None
        };
        let pump_ver = if fetch_version {
            self.query_pump_version().await.ok()
        } else {
            None
        };

        let egv = self.query_current_egv().await.ok();
        let mirror = self.query_home_screen_mirror().await.ok();
        let (cgm_st, cgm_st_c) = self.query_cgm_status_best().await;
        let iob = self.query_iob().await.ok();
        let bat = self.query_battery().await.ok();
        let ins = self.query_insulin().await.ok();
        let basal = self.query_current_basal().await.ok();
        let bolus = self.query_last_bolus().await.ok();
        let ciq = self.query_control_iq_info().await.ok();

        let reading = egv.as_ref().and_then(|e| {
            e.to_glucose_reading(
                tsr.current_time_s,
                mirror.as_ref(),
                cgm_st.as_ref(),
                &self.device.address,
                now,
            )
        });

        let last_bolus_utc = bolus.as_ref().and_then(|b| {
            if b.status != 0 && b.timestamp_s > 0 && tsr.current_time_s >= b.timestamp_s {
                let age = (tsr.current_time_s - b.timestamp_s) as i64;
                Some(fmt_utc(now - ChronoDuration::seconds(age)))
            } else {
                None
            }
        });
        let last_bolus_event = match (bolus.as_ref(), last_bolus_utc.as_ref()) {
            (Some(bl), Some(ts)) if bl.status != 0 && bl.delivered_milliunits > 0 => {
                Some(BolusEvent {
                    timestamp_utc: ts.clone(),
                    bolus_id: bl.bolus_id,
                    units: bl.delivered_units(),
                    is_auto_bolus: bl.is_auto_bolus(),
                    source: Some(if bl.is_auto_bolus() {
                        "auto".into()
                    } else {
                        "manual".into()
                    }),
                })
            }
            _ => None,
        };
        let sensor_started_utc = cgm_st.as_ref().and_then(|cs| {
            if cs.sensor_started_ts_s > 0 && tsr.current_time_s >= cs.sensor_started_ts_s {
                let age = (tsr.current_time_s - cs.sensor_started_ts_s) as i64;
                Some(fmt_utc(now - ChronoDuration::seconds(age)))
            } else {
                None
            }
        });

        let now_str = fmt_utc(now);
        let patch = PumpTelemetryPatch {
            address: Some(self.device.address.to_uppercase()),
            name: self.device.name.clone(),
            api_version: api_ver.as_ref().map(|av| format!("{}.{}", av.major, av.minor)),
            serial_num: pump_ver.as_ref().map(|pv| pv.serial_num),
            pump_rev: pump_ver.as_ref().map(|pv| pv.pump_rev.clone()),
            battery_pct: bat.as_ref().map(|b| b.battery_pct),
            charging: bat.as_ref().map(|b| b.charging),
            iob_units: iob.as_ref().map(|i| i.displayed_iob_units()),
            iob_time_remaining_s: iob.as_ref().map(|i| i.time_remaining_s),
            iob_updated_utc: iob.as_ref().map(|_| now_str.clone()),
            remaining_insulin_units: ins.as_ref().map(|r| r.remaining_units),
            current_basal_rate: basal.as_ref().map(|bs| bs.current_rate_u_hr()),
            profile_basal_rate: basal.as_ref().map(|bs| bs.profile_rate_u_hr()),
            last_bolus_units: bolus
                .as_ref()
                .filter(|bl| bl.status != 0 && bl.delivered_milliunits > 0)
                .map(|bl| bl.delivered_units()),
            last_bolus_utc: bolus
                .as_ref()
                .filter(|bl| bl.status != 0 && bl.delivered_milliunits > 0)
                .and(last_bolus_utc.clone()),
            control_iq_mode: ciq.as_ref().map(|c| c.mode_label().to_string()),
            ap_control_state: mirror.as_ref().map(|m| m.ap_control_state_name().to_string()),
            cgm_session_state: cgm_st.as_ref().map(|cs| cs.session_state_name().to_string()),
            cgm_sensor_type: cgm_st_c
                .as_ref()
                .and_then(|csc| csc.sensor_type_name().map(str::to_string)),
            cgm_session_duration_s: cgm_st_c
                .as_ref()
                .filter(|csc| csc.session_duration_s > 0)
                .map(|csc| csc.session_duration_s),
            cgm_session_remaining_s: cgm_st_c.as_ref().map(|csc| csc.session_time_remaining_s),
            cgm_grace_period: cgm_st_c.as_ref().map(|csc| csc.grace_period),
            cgm_status_updated_utc: cgm_st_c.as_ref().map(|_| now_str.clone()),
            sensor_started_utc,
            updated_utc: Some(now_str),
        };
        Ok(TandemSnapshot {
            reading,
            last_bolus: last_bolus_event,
            patch,
            pump_time_s: tsr.current_time_s,
            pump_time_utc: now,
        })
    }

    /// React to a raw `QUALIFYING_EVENTS` notification payload, clearing it and querying only affected fields.
    pub async fn handle_qualifying_event(
        &mut self,
        raw_qe: &[u8],
    ) -> Result<(Option<G7GlucoseReading>, Option<BolusEvent>, Option<PumpTelemetryPatch>), BleError> {
        let mask = parse_qualifying_events(raw_qe);
        if mask == 0 {
            return Ok((None, None, None));
        }
        debug!("Tandem QualifyingEvent bitmask=0x{:08x}", mask);
        self.clear_qualifying_events().await;

        let want_cgm = (mask & (QE_CGM_CHANGE | QE_HOME_SCREEN_CHANGE | QE_PUMP_RESUME | QE_TIME_CHANGE)) != 0;
        let want_iob = (mask & (QE_IOB_CHANGE | QE_CONTROL_IQ_INFO | QE_BASAL_CHANGE | QE_BOLUS_CHANGE | QE_PUMP_SUSPEND | QE_PUMP_RESUME)) != 0;
        let want_basal = (mask & (QE_BASAL_CHANGE | QE_HOME_SCREEN_CHANGE | QE_PUMP_SUSPEND | QE_PUMP_RESUME)) != 0;
        let want_bolus = (mask & QE_BOLUS_CHANGE) != 0;
        let want_bat = (mask & QE_BATTERY) != 0;
        let want_ins = (mask & (QE_REMAINING_INSULIN | QE_BOLUS_CHANGE)) != 0;

        let now = Utc::now();
        let mut reading = None;
        let mut mirror = None;
        let mut cgm_st = None;
        let mut cgm_st_c = None;
        let mut pump_time_s = None;

        if want_cgm || want_bolus {
            let tsr = self.query_time_since_reset().await?;
            pump_time_s = Some(tsr.current_time_s);
            if want_cgm {
                let egv = self.query_current_egv().await.ok();
                mirror = self.query_home_screen_mirror().await.ok();
                let (basic, ext_c) = self.query_cgm_status_best().await;
                cgm_st = basic;
                cgm_st_c = ext_c;
                reading = egv.as_ref().and_then(|e| {
                    e.to_glucose_reading(
                        tsr.current_time_s,
                        mirror.as_ref(),
                        cgm_st.as_ref(),
                        &self.device.address,
                        now,
                    )
                });
            }
        }

        let iob = if want_iob {
            self.query_iob().await.ok()
        } else {
            None
        };
        let basal = if want_basal {
            self.query_current_basal().await.ok()
        } else {
            None
        };
        let bolus = if want_bolus {
            self.query_last_bolus().await.ok()
        } else {
            None
        };
        let ciq = if (mask & QE_CONTROL_IQ_INFO) != 0 {
            self.query_control_iq_info().await.ok()
        } else {
            None
        };
        let bat = if want_bat {
            self.query_battery().await.ok()
        } else {
            None
        };
        let ins = if want_ins {
            self.query_insulin().await.ok()
        } else {
            None
        };

        let last_bolus_utc = bolus.as_ref().and_then(|b| {
            let pt = pump_time_s?;
            if b.status != 0 && b.timestamp_s > 0 && pt >= b.timestamp_s {
                Some(fmt_utc(now - ChronoDuration::seconds((pt - b.timestamp_s) as i64)))
            } else {
                None
            }
        });
        let last_bolus_event = match (bolus.as_ref(), last_bolus_utc.as_ref()) {
            (Some(bl), Some(ts)) if bl.status != 0 && bl.delivered_milliunits > 0 => {
                Some(BolusEvent {
                    timestamp_utc: ts.clone(),
                    bolus_id: bl.bolus_id,
                    units: bl.delivered_units(),
                    is_auto_bolus: bl.is_auto_bolus(),
                    source: Some(if bl.is_auto_bolus() {
                        "auto".into()
                    } else {
                        "manual".into()
                    }),
                })
            }
            _ => None,
        };
        let sensor_started_utc = cgm_st.as_ref().and_then(|cs| {
            let pt = pump_time_s?;
            if cs.sensor_started_ts_s > 0 && pt >= cs.sensor_started_ts_s {
                Some(fmt_utc(now - ChronoDuration::seconds((pt - cs.sensor_started_ts_s) as i64)))
            } else {
                None
            }
        });

        let now_str = fmt_utc(now);
        let patch = PumpTelemetryPatch {
            battery_pct: bat.as_ref().map(|b| b.battery_pct),
            charging: bat.as_ref().map(|b| b.charging),
            iob_units: iob.as_ref().map(|i| i.displayed_iob_units()),
            iob_time_remaining_s: iob.as_ref().map(|i| i.time_remaining_s),
            iob_updated_utc: iob.as_ref().map(|_| now_str.clone()),
            remaining_insulin_units: ins.as_ref().map(|r| r.remaining_units),
            current_basal_rate: basal.as_ref().map(|bs| bs.current_rate_u_hr()),
            profile_basal_rate: basal.as_ref().map(|bs| bs.profile_rate_u_hr()),
            last_bolus_units: bolus
                .as_ref()
                .filter(|bl| bl.status != 0 && bl.delivered_milliunits > 0)
                .map(|bl| bl.delivered_units()),
            last_bolus_utc: bolus
                .as_ref()
                .filter(|bl| bl.status != 0 && bl.delivered_milliunits > 0)
                .and(last_bolus_utc.clone()),
            control_iq_mode: ciq.as_ref().map(|c| c.mode_label().to_string()),
            ap_control_state: mirror.as_ref().map(|m| m.ap_control_state_name().to_string()),
            cgm_session_state: cgm_st.as_ref().map(|cs| cs.session_state_name().to_string()),
            cgm_sensor_type: cgm_st_c
                .as_ref()
                .and_then(|csc| csc.sensor_type_name().map(str::to_string)),
            cgm_session_duration_s: cgm_st_c
                .as_ref()
                .filter(|csc| csc.session_duration_s > 0)
                .map(|csc| csc.session_duration_s),
            cgm_session_remaining_s: cgm_st_c.as_ref().map(|csc| csc.session_time_remaining_s),
            cgm_grace_period: cgm_st_c.as_ref().map(|csc| csc.grace_period),
            cgm_status_updated_utc: cgm_st_c.as_ref().map(|_| now_str.clone()),
            sensor_started_utc,
            updated_utc: Some(now_str),
            ..Default::default()
        };
        let patch_opt = (!patch.is_empty()).then_some(patch);

        Ok((reading, last_bolus_event, patch_opt))
    }

    pub async fn disconnect(self) {
        let _ = timeout(
            Duration::from_secs(3),
            self.device_proxy.call_method("Disconnect", &()),
        )
        .await;
    }
}

/// Send a CRC-framed Tandem message over any `Link` (live `GattLink` or test `FakeLink`),
/// enforcing the `LinkSpec.writable` allowlist on every packet written.
pub async fn send_and_recv_on_link<L: crate::transport::Link>(
    link: &L,
    char_uuid: &str,
    rx: &mut mpsc::UnboundedReceiver<Vec<u8>>,
    opcode: u8,
    tx_id: u8,
    cargo: &[u8],
    resp_timeout: Duration,
) -> Result<RawTandemMessage, crate::transport::TransportError> {
    while rx.try_recv().is_ok() {}
    let disc_rx = link.disconnected();
    for pkt in packetize_unsigned(opcode, tx_id, cargo, DEFAULT_MAX_CHUNK_SIZE) {
        if *disc_rx.borrow() {
            return Err(crate::transport::TransportError::Disconnected(
                "disconnected before write".into(),
            ));
        }
        link.write(char_uuid, &pkt, true).await?;
    }

    let mut asm = PacketAssembler::new();
    let deadline = Instant::now() + resp_timeout;
    while let Some(rem) = deadline.checked_duration_since(Instant::now()) {
        if *disc_rx.borrow() {
            return Err(crate::transport::TransportError::Disconnected(
                "disconnected waiting for reply".into(),
            ));
        }
        match timeout(rem.min(Duration::from_millis(250)), rx.recv()).await {
            Ok(Some(raw)) => match asm.feed(&raw) {
                Ok(Some(msg)) if msg.tx_id == tx_id => {
                    if msg.opcode == ERROR_RESPONSE_OPCODE {
                        return Err(crate::transport::TransportError::Other(format!(
                            "ErrorResponse cargo={}",
                            hex::encode(&msg.cargo)
                        )));
                    }
                    return Ok(msg);
                }
                Ok(_) => continue,
                Err(_) => asm.reset(),
            },
            Ok(None) => {
                return Err(crate::transport::TransportError::Disconnected(
                    "notification channel closed".into(),
                ));
            }
            Err(_) => continue,
        }
    }
    Err(crate::transport::TransportError::Timeout(format!(
        "timed out waiting for Tandem opcode {opcode}"
    )))
}
