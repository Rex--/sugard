//! Pure-Rust Linux BlueZ D-Bus client (zero `libdbus` C linkage) via `zbus`.
//!
//! Implements:
//! - `org.bluez.Agent1` (`NoInputNoOutput`) at `/org/sugard/agent`
//! - Direct BlueZ Accept-List `Device1.Connect()` for paired sensors (zero 227ms StopDiscovery blind gap)
//! - `Adapter1.StartDiscovery` fallback for code-only discovery of new sensors
//! - Strictly read-only Dexcom G7 GATT commands (`0x4E`, `0x59`, `0x4A`, `0x52`, `0x22`, `0x32`) on Smartphone slot `0x02`

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::{Duration, Instant};

use chrono::{Duration as ChronoDuration, Utc};
use futures_util::StreamExt;
use thiserror::Error;
use tokio::sync::{mpsc, watch};
use tokio::time::{sleep, timeout};
use tracing::{debug, error, info, warn};
use zbus::message::Type as MessageType;
use zbus::zvariant::{ObjectPath, OwnedObjectPath, OwnedValue, Value};
use zbus::{Connection, MatchRule, MessageStream, Proxy};

use crate::keks::{KeksCertBundle, KeksError, KeksSession};
use crate::protocol::{
    build_backfill_request, fmt_utc, parse_backfill_stream, parse_backfill_summary_59,
    parse_battery_22, parse_calibration_bounds_32, parse_glucose_4e, parse_version_4a,
    parse_version_ext_52, G7BackfillSummary, G7BatteryStatus, G7CalibrationBounds,
    G7ExtendedVersionInfo, G7GlucoseReading, G7VersionInfo, BACKFILL_OPCODE, BATTERY_OPCODE,
    CAL_BOUNDS_OPCODE, GLUCOSE_OPCODE, VERSION_EXT_OPCODE, VERSION_OPCODE,
};
use crate::storage::{find_backfill_gap, logged_timestamps_for_sensor};
use crate::store::StateStore;

pub const AGENT_PATH: &str = "/org/sugard/agent";
pub const DEFAULT_ADAPTER_PATH: &str = "/org/bluez/hci0";

pub const ADV_SERVICE_UUID: &str = "0000febc-0000-1000-8000-00805f9b34fb";
pub const CGM_SERVICE_UUID: &str = "f8083532-849e-531c-c594-30f1f86a4ea5";
pub const CONTROL_CHAR_UUID: &str = "f8083534-849e-531c-c594-30f1f86a4ea5";
pub const AUTH_CHAR_UUID: &str = "f8083535-849e-531c-c594-30f1f86a4ea5";
pub const BACKFILL_CHAR_UUID: &str = "f8083536-849e-531c-c594-30f1f86a4ea5";
pub const EXTRA_DATA_CHAR_UUID: &str = "f8083538-849e-531c-c594-30f1f86a4ea5";

pub const DEXCOM_PREFIXES: &[&str] = &["DXCM", "DX01", "DX02"];

type ManagedObjects = HashMap<OwnedObjectPath, HashMap<String, HashMap<String, OwnedValue>>>;

#[derive(Debug, Error)]
pub enum BleError {
    #[error("D-Bus error: {0}")]
    Dbus(#[from] zbus::Error),
    #[error("authentication error: {0}")]
    Auth(String),
    #[error("BLE connection/GATT error: {0}")]
    Transport(String),
    #[error("BLE operation timed out: {0}")]
    Timeout(String),
    #[error("KEKS protocol error: {0}")]
    Keks(#[from] KeksError),
}

#[derive(Debug, Clone)]
pub struct BluezDeviceInfo {
    pub object_path: OwnedObjectPath,
    pub address: String,
    pub name: Option<String>,
    pub paired: bool,
    pub rssi: i16,
}

#[derive(Debug, Default)]
pub struct SessionResult {
    pub reading: Option<G7GlucoseReading>,
    pub backfill_readings: Vec<G7GlucoseReading>,
    pub backfill_summary: Option<G7BackfillSummary>,
    pub backfill_window: Option<(u32, u32)>,
    pub battery: Option<G7BatteryStatus>,
    pub version: Option<G7VersionInfo>,
    pub version_ext: Option<G7ExtendedVersionInfo>,
    pub calibration: Option<G7CalibrationBounds>,
    pub just_bonded: bool,
    pub wrong_code_device: bool,
}

pub struct ReadSessionOptions<'a> {
    pub code: &'a str,
    pub certs: &'a KeksCertBundle,
    pub state_path: &'a Path,
    pub force_fresh: bool,
    pub backfill_minutes: u32,
    pub logged_readings: &'a [G7GlucoseReading],
    pub skip_backfill_gaps: &'a HashSet<(u32, u32)>,
    pub query_health: bool,
    pub refresh_version: bool,
    pub connect_timeout: Duration,
}

pub(crate) struct AbortTasksGuard(Vec<tokio::task::JoinHandle<()>>);

impl AbortTasksGuard {
    pub(crate) fn new(tasks: Vec<tokio::task::JoinHandle<()>>) -> Self {
        Self(tasks)
    }
    pub(crate) fn push(&mut self, h: tokio::task::JoinHandle<()>) {
        self.0.push(h);
    }
}

impl Drop for AbortTasksGuard {
    fn drop(&mut self) {
        for h in &self.0 {
            h.abort();
        }
    }
}

struct SugardAgent;

#[zbus::interface(name = "org.bluez.Agent1")]
impl SugardAgent {
    async fn release(&self) {
        debug!("BlueZ agent released");
    }

    async fn request_confirmation(&self, device: OwnedObjectPath, passkey: u32) {
        info!(
            "BlueZ agent auto-confirming pairing for {} (passkey={:06})",
            device, passkey
        );
    }

    async fn request_authorization(&self, device: OwnedObjectPath) {
        info!("BlueZ agent auto-authorizing {}", device);
    }

    async fn authorize_service(&self, device: OwnedObjectPath, uuid: String) {
        debug!("BlueZ agent auto-authorizing service {} on {}", uuid, device);
    }

    async fn cancel(&self) {
        debug!("BlueZ agent request cancelled");
    }
}

/// Registers a `NoInputNoOutput` `org.bluez.Agent1` and ensures `hci0` is `Pairable`.
pub struct BluezPairingAgent {
    conn: Connection,
    registered: bool,
}

impl BluezPairingAgent {
    pub async fn register(conn: Connection, adapter_path: &str) -> Result<Self, BleError> {
        conn.object_server().at(AGENT_PATH, SugardAgent).await?;

        // Best-effort: set Adapter1.Pairable = true
        if let Ok(props_proxy) = Proxy::new(
            &conn,
            "org.bluez",
            adapter_path,
            "org.freedesktop.DBus.Properties",
        )
        .await
        {
            if let Err(err) = props_proxy
                .call_method("Set", &("org.bluez.Adapter1", "Pairable", Value::Bool(true)))
                .await
            {
                warn!("Could not set Pairable=true on {}: {}", adapter_path, err);
            }
        }

        let mut registered = false;
        let mgr = Proxy::new(&conn, "org.bluez", "/org/bluez", "org.bluez.AgentManager1").await?;
        let agent_obj = ObjectPath::try_from(AGENT_PATH)
            .map_err(|e| BleError::Transport(format!("invalid agent path: {e}")))?;

        match mgr
            .call_method("RegisterAgent", &(&agent_obj, "NoInputNoOutput"))
            .await
        {
            Ok(_) => {
                registered = true;
                if let Err(err) = mgr.call_method("RequestDefaultAgent", &(&agent_obj,)).await {
                    warn!("RequestDefaultAgent failed: {}", err);
                } else {
                    info!("Registered BlueZ NoInputNoOutput pairing agent at {}", AGENT_PATH);
                }
            }
            Err(err) => {
                warn!("RegisterAgent failed: {}", err);
            }
        }

        Ok(Self { conn, registered })
    }

    pub async fn unregister(mut self) {
        if self.registered {
            if let Ok(mgr) =
                Proxy::new(&self.conn, "org.bluez", "/org/bluez", "org.bluez.AgentManager1").await
            {
                if let Ok(agent_obj) = ObjectPath::try_from(AGENT_PATH) {
                    let _ = mgr.call_method("UnregisterAgent", &(&agent_obj,)).await;
                }
            }
            self.registered = false;
        }
    }
}

pub(crate) fn val_as_str(v: &OwnedValue) -> Option<String> {
    String::try_from(v.try_clone().ok()?).ok()
}

pub(crate) fn val_as_bool(v: &OwnedValue) -> Option<bool> {
    bool::try_from(v).ok()
}

pub(crate) fn val_as_i16(v: &OwnedValue) -> Option<i16> {
    i16::try_from(v).ok()
}

pub(crate) fn val_as_vec_str(v: &OwnedValue) -> Vec<String> {
    v.try_clone()
        .ok()
        .and_then(|c| Vec::<String>::try_from(c).ok())
        .unwrap_or_default()
}

pub(crate) fn val_as_bytes(v: &OwnedValue) -> Option<Vec<u8>> {
    Vec::<u8>::try_from(v.try_clone().ok()?).ok()
}

pub(crate) async fn get_managed_objects(conn: &Connection) -> Result<ManagedObjects, BleError> {
    let om = Proxy::new(conn, "org.bluez", "/", "org.freedesktop.DBus.ObjectManager").await?;
    let objects: ManagedObjects = om.call("GetManagedObjects", &()).await?;
    Ok(objects)
}

/// Return a `BluezDeviceInfo` directly from BlueZ D-Bus if already paired (skips scanning!).
pub async fn lookup_paired_bluez_device(
    conn: &Connection,
    address: &str,
) -> Result<Option<BluezDeviceInfo>, BleError> {
    let target = address.trim().to_uppercase();
    let objects = get_managed_objects(conn).await?;
    for (obj_path, ifaces) in objects {
        let Some(dev) = ifaces.get("org.bluez.Device1") else {
            continue;
        };
        let addr = dev
            .get("Address")
            .and_then(val_as_str)
            .map(|s| s.to_uppercase());
        let paired = dev.get("Paired").and_then(val_as_bool).unwrap_or(false);
        if addr.as_deref() == Some(target.as_str()) && paired {
            let name = dev
                .get("Name")
                .and_then(val_as_str)
                .or_else(|| dev.get("Alias").and_then(val_as_str));
            let rssi = dev.get("RSSI").and_then(val_as_i16).unwrap_or(0);
            return Ok(Some(BluezDeviceInfo {
                object_path: obj_path,
                address: target,
                name,
                paired: true,
                rssi,
            }));
        }
    }
    Ok(None)
}

/// Best-effort `Device1.Disconnect()` (used to cancel an in-flight Accept-List `Connect()`).
pub async fn disconnect_bluez_device(conn: &Connection, object_path: &OwnedObjectPath) {
    if let Ok(dev_proxy) = Proxy::new(conn, "org.bluez", object_path.as_str(), "org.bluez.Device1").await {
        let _ = timeout(Duration::from_secs(2), dev_proxy.call_method("Disconnect", &())).await;
    }
}

/// Best-effort `Adapter1.StopDiscovery()` when cancelling an active BLE scan.
pub async fn stop_discovery(conn: &Connection, adapter_path: &str) {
    if let Ok(adapter) = Proxy::new(conn, "org.bluez", adapter_path, "org.bluez.Adapter1").await {
        let _ = timeout(Duration::from_secs(2), adapter.call_method("StopDiscovery", &())).await;
    }
}

/// Remove a paired/cached BLE device from BlueZ (`Adapter1.RemoveDevice`) by MAC address.
///
/// Returns `Ok(true)` if the device existed and was removed, `Ok(false)` if not found in BlueZ.
pub async fn remove_bluez_device(
    conn: &Connection,
    adapter_path: &str,
    address: &str,
) -> Result<bool, BleError> {
    let target = address.trim().to_uppercase();
    let objects = get_managed_objects(conn).await?;
    let mut found_path: Option<OwnedObjectPath> = None;
    for (obj_path, ifaces) in objects {
        let Some(dev) = ifaces.get("org.bluez.Device1") else {
            continue;
        };
        let addr = dev
            .get("Address")
            .and_then(val_as_str)
            .map(|s| s.to_uppercase());
        if addr.as_deref() == Some(target.as_str()) {
            found_path = Some(obj_path);
            break;
        }
    }
    let Some(obj_path) = found_path else {
        return Ok(false);
    };
    let adapter = Proxy::new(conn, "org.bluez", adapter_path, "org.bluez.Adapter1").await?;
    adapter
        .call_method("RemoveDevice", &(obj_path.as_ref(),))
        .await?;
    info!("Removed old sensor {} from BlueZ ({})", target, obj_path);
    Ok(true)
}

pub(crate) fn is_dexcom_adv(dev_name: &str, uuids: &[String]) -> bool {
    if DEXCOM_PREFIXES.iter().any(|p| dev_name.starts_with(p)) {
        return true;
    }
    uuids
        .iter()
        .any(|u| u.eq_ignore_ascii_case(ADV_SERVICE_UUID))
}

/// Scan via `Adapter1.StartDiscovery` until a matching Dexcom G7 advertises or `timeout_s` elapses.
pub async fn wait_for_sensor(
    conn: &Connection,
    adapter_path: &str,
    name: Option<&str>,
    address: Option<&str>,
    timeout_dur: Duration,
    excluded_addrs: &HashSet<String>,
) -> Result<BluezDeviceInfo, BleError> {
    let target_name = name.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let target_addr = address
        .map(|s| s.trim().to_uppercase())
        .filter(|s| !s.is_empty());
    let any_dexcom = target_name.is_none() && target_addr.is_none();
    let excluded: HashSet<String> = excluded_addrs.iter().map(|a| a.to_uppercase()).collect();

    let desc = target_name
        .clone()
        .or_else(|| target_addr.clone())
        .unwrap_or_else(|| "any Dexcom G7 (code-only discovery)".into());
    info!(
        "Scanning for {} (timeout {:.0}s; Dexcom G7 wakes up once every 5 minutes)...",
        desc,
        timeout_dur.as_secs_f64()
    );

    // Subscribe to both InterfacesAdded (new devices) and Device1 PropertiesChanged (RSSI/name updates)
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
        // Ignore "InProgress" if another client already started discovery
        if !err.to_string().contains("InProgress") {
            return Err(err.into());
        }
    }

    let mut seen_dxcm: HashSet<String> = HashSet::new();
    let deadline = Instant::now() + timeout_dur;

    let result = loop {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            let mut seen_sorted: Vec<_> = seen_dxcm.into_iter().collect();
            seen_sorted.sort();
            break Err(BleError::Timeout(format!(
                "Did not see {} within {:.0}s (saw Dexcom addrs: {:?})",
                desc,
                timeout_dur.as_secs_f64(),
                seen_sorted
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
                    if let Ok((iface, changed, _inv)) = msg.body().deserialize::<(String, HashMap<String, OwnedValue>, Vec<String>)>() {
                        if iface == "org.bluez.Device1" && (changed.contains_key("RSSI") || changed.contains_key("Name") || changed.contains_key("UUIDs") || changed.contains_key("ManufacturerData")) {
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

        // Read current Device1 properties for this object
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
        let uuids = props
            .get("UUIDs")
            .map(val_as_vec_str)
            .unwrap_or_default();

        let is_dxcm = is_dexcom_adv(&dev_name, &uuids);
        if is_dxcm && seen_dxcm.insert(dev_addr.clone()) {
            info!(
                "Saw Dexcom advertisement: {} ({}) RSSI={} dBm",
                if dev_name.is_empty() {
                    "<unnamed>"
                } else {
                    &dev_name
                },
                dev_addr,
                rssi
            );
        }

        if excluded.contains(&dev_addr) {
            continue;
        }

        let matched = if let Some(ref ta) = target_addr {
            &dev_addr == ta
        } else if let Some(ref tn) = target_name {
            &dev_name == tn
        } else {
            any_dexcom && is_dxcm
        };

        if matched {
            info!(
                "Matched target sensor {} ({}) RSSI={} dBm",
                if dev_name.is_empty() {
                    "<unnamed>"
                } else {
                    &dev_name
                },
                dev_addr,
                rssi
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

pub(crate) async fn write_gatt_char(
    conn: &Connection,
    char_path: &OwnedObjectPath,
    data: &[u8],
    with_response: bool,
) -> Result<(), BleError> {
    let proxy = Proxy::new(
        conn,
        "org.bluez",
        char_path.as_str(),
        "org.bluez.GattCharacteristic1",
    )
    .await?;
    let mut opts: HashMap<&str, Value<'_>> = HashMap::new();
    opts.insert(
        "type",
        Value::from(if with_response { "request" } else { "command" }),
    );
    timeout(
        Duration::from_secs(10),
        proxy.call_method("WriteValue", &(data.to_vec(), opts)),
    )
    .await
    .map_err(|_| BleError::Timeout(format!("WriteValue timed out on {}", char_path)))?
    .map_err(|e| BleError::Transport(format!("WriteValue failed: {e}")))?;
    Ok(())
}

async fn write_keks_step(
    conn: &Connection,
    auth_path: &OwnedObjectPath,
    extra_path: &OwnedObjectPath,
    auth_cmd: Option<&[u8]>,
    extra_data: Option<&[u8]>,
) -> Result<(), BleError> {
    if let Some(extra) = extra_data {
        for (i, chunk) in extra.chunks(20).enumerate() {
            let offset = i * 20;
            debug!(
                "TX ExtraData [{}:{}]: {}",
                offset,
                offset + chunk.len(),
                hex::encode(chunk)
            );
            write_gatt_char(conn, extra_path, chunk, false).await?;
            sleep(Duration::from_millis(40)).await;
        }
        sleep(Duration::from_millis(350)).await;
    }

    if let Some(cmd) = auth_cmd {
        debug!("TX Auth ({} bytes): {}", cmd.len(), hex::encode(cmd));
        write_gatt_char(conn, auth_path, cmd, true).await?;
    }
    Ok(())
}

pub(crate) async fn resolve_gatt_chars(
    conn: &Connection,
    device_path: &OwnedObjectPath,
) -> Result<HashMap<String, OwnedObjectPath>, BleError> {
    let prefix = format!("{}/", device_path.as_str());
    let objects = get_managed_objects(conn).await?;
    let mut map = HashMap::new();
    for (obj_path, ifaces) in objects {
        if !obj_path.as_str().starts_with(&prefix) {
            continue;
        }
        let Some(ch) = ifaces.get("org.bluez.GattCharacteristic1") else {
            continue;
        };
        if let Some(uuid) = ch.get("UUID").and_then(val_as_str) {
            map.insert(uuid.to_lowercase(), obj_path);
        }
    }
    Ok(map)
}

pub(crate) async fn wait_for_services_resolved(
    conn: &Connection,
    device_path: &OwnedObjectPath,
    timeout_dur: Duration,
) -> Result<(), BleError> {
    let props_proxy = Proxy::new(
        conn,
        "org.bluez",
        device_path.as_str(),
        "org.freedesktop.DBus.Properties",
    )
    .await?;

    let mut stream = props_proxy.receive_signal("PropertiesChanged").await?;

    // Check current state right after subscribing so we cannot race with the signal
    if let Ok(val) = props_proxy
        .call::<_, _, OwnedValue>("Get", &("org.bluez.Device1", "ServicesResolved"))
        .await
    {
        if val_as_bool(&val) == Some(true) {
            return Ok(());
        }
    }

    let deadline = Instant::now() + timeout_dur;
    while let Some(rem) = deadline.checked_duration_since(Instant::now()) {
        match timeout(rem, stream.next()).await {
            Ok(Some(msg)) => {
                if let Ok((iface, changed, _)) = msg
                    .body()
                    .deserialize::<(String, HashMap<String, OwnedValue>, Vec<String>)>()
                {
                    if iface == "org.bluez.Device1" {
                        if changed.get("Connected").and_then(val_as_bool) == Some(false) {
                            return Err(BleError::Transport(
                                "Sensor disconnected before services resolved".into(),
                            ));
                        }
                        if changed.get("ServicesResolved").and_then(val_as_bool) == Some(true) {
                            return Ok(());
                        }
                    }
                }
            }
            Ok(None) => break,
            Err(_) => break,
        }
    }
    Err(BleError::Timeout("Timed out waiting for ServicesResolved".into()))
}

pub(crate) async fn start_char_notify_channel(
    conn: &Connection,
    char_path: &OwnedObjectPath,
    tx: mpsc::UnboundedSender<Vec<u8>>,
) -> Result<tokio::task::JoinHandle<()>, BleError> {
    let props_proxy = Proxy::new(
        conn,
        "org.bluez",
        char_path.as_str(),
        "org.freedesktop.DBus.Properties",
    )
    .await?;
    let mut stream = props_proxy.receive_signal("PropertiesChanged").await?;

    let char_proxy = Proxy::new(
        conn,
        "org.bluez",
        char_path.as_str(),
        "org.bluez.GattCharacteristic1",
    )
    .await?;
    timeout(
        Duration::from_secs(10),
        char_proxy.call_method("StartNotify", &()),
    )
    .await
    .map_err(|_| BleError::Timeout(format!("StartNotify timed out on {}", char_path)))?
    .map_err(|e| BleError::Transport(format!("StartNotify failed on {}: {e}", char_path)))?;

    let handle = tokio::spawn(async move {
        while let Some(msg) = stream.next().await {
            if let Ok((iface, changed, _)) = msg
                .body()
                .deserialize::<(String, HashMap<String, OwnedValue>, Vec<String>)>()
            {
                if iface == "org.bluez.GattCharacteristic1" {
                    if let Some(bytes) = changed.get("Value").and_then(val_as_bytes) {
                        if tx.send(bytes).is_err() {
                            break;
                        }
                    }
                }
            }
        }
    });
    Ok(handle)
}

async fn send_control_cmd(
    conn: &Connection,
    control_path: &OwnedObjectPath,
    control_rx: &mut mpsc::UnboundedReceiver<Vec<u8>>,
    disc_rx: &watch::Receiver<bool>,
    cmd: &[u8],
    expected_opcode: u8,
    timeout_dur: Duration,
) -> Result<Option<Vec<u8>>, BleError> {
    if *disc_rx.borrow() {
        return Ok(None);
    }
    debug!("TX Control: {}", hex::encode(cmd));
    write_gatt_char(conn, control_path, cmd, true).await?;

    let deadline = Instant::now() + timeout_dur;
    while let Some(rem) = deadline.checked_duration_since(Instant::now()) {
        if let Ok(pkt) = control_rx.try_recv() {
            debug!("RX Control ({} bytes): {}", pkt.len(), hex::encode(&pkt));
            if pkt.len() >= 2 && pkt[0] == expected_opcode {
                return Ok(Some(pkt));
            }
            continue;
        }
        if *disc_rx.borrow() {
            return Ok(None);
        }
        let step = rem.min(Duration::from_millis(400));
        match timeout(step, control_rx.recv()).await {
            Ok(Some(pkt)) => {
                debug!("RX Control ({} bytes): {}", pkt.len(), hex::encode(&pkt));
                if pkt.len() >= 2 && pkt[0] == expected_opcode {
                    return Ok(Some(pkt));
                }
            }
            Ok(None) => return Ok(None),
            Err(_) => continue,
        }
    }
    Ok(None)
}

/// Connect, authenticate/bond, read `0x4E` glucose, and query optional backfill & telemetry.
///
/// Always disconnects cleanly before returning.
pub async fn read_once_from_device(
    conn: &Connection,
    device: &BluezDeviceInfo,
    opts: &ReadSessionOptions<'_>,
) -> Result<SessionResult, BleError> {
    let dev_addr = device.address.to_uppercase();
    let store = StateStore::from_state_path(opts.state_path);
    let state = store.load_merged();
    let sensor_entry = state.sensors.get(&dev_addr).cloned().unwrap_or_default();

    let saved_key: Option<[u8; 16]> = if opts.force_fresh {
        None
    } else {
        sensor_entry
            .saved_key
            .as_deref()
            .and_then(|h| hex::decode(h).ok())
            .and_then(|b| b.try_into().ok())
    };

    info!(
        "Connecting to {} ({}) | BlueZ paired={} | cached KEKS key={}",
        device.name.as_deref().unwrap_or("<unnamed>"),
        dev_addr,
        device.paired,
        if saved_key.is_some() { "yes" } else { "no" }
    );

    let device_proxy = Proxy::new(
        conn,
        "org.bluez",
        device.object_path.as_str(),
        "org.bluez.Device1",
    )
    .await?;

    // Connect with timeout; on timeout send Disconnect to cancel pending kernel LE connect
    match timeout(opts.connect_timeout, device_proxy.call_method("Connect", &())).await {
        Ok(Ok(_)) => {}
        Ok(Err(err)) => {
            return Err(BleError::Transport(format!("Device1.Connect failed: {err}")));
        }
        Err(_) => {
            let _ = device_proxy.call_method("Disconnect", &()).await;
            return Err(BleError::Timeout(format!(
                "Device1.Connect timed out after {:.0}s",
                opts.connect_timeout.as_secs_f64()
            )));
        }
    }

    info!("Connected to {}", dev_addr);

    // Watch Device1.Connected property to detect disconnects immediately
    let (disc_tx, disc_rx) = watch::channel(false);
    let dev_props_proxy = Proxy::new(
        conn,
        "org.bluez",
        device.object_path.as_str(),
        "org.freedesktop.DBus.Properties",
    )
    .await?;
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
                    info!("Sensor disconnected");
                    let _ = disc_tx.send(true);
                    break;
                }
            }
        }
    });

    let mut tasks = AbortTasksGuard::new(vec![disc_task]);

    let outcome = async {
        wait_for_services_resolved(conn, &device.object_path, Duration::from_secs(10)).await?;
        let chars = resolve_gatt_chars(conn, &device.object_path).await?;

        let extra_path = chars
            .get(EXTRA_DATA_CHAR_UUID)
            .ok_or_else(|| BleError::Transport("Missing ExtraData characteristic F8083538".into()))?
            .clone();
        let auth_path = chars
            .get(AUTH_CHAR_UUID)
            .ok_or_else(|| BleError::Transport("Missing Auth characteristic F8083535".into()))?
            .clone();
        let control_path = chars
            .get(CONTROL_CHAR_UUID)
            .ok_or_else(|| BleError::Transport("Missing Control characteristic F8083534".into()))?
            .clone();
        let backfill_path = chars.get(BACKFILL_CHAR_UUID).cloned();

        let mut res = SessionResult::default();
        let mut session = KeksSession::new(
            opts.code,
            Some(opts.certs.clone()),
            saved_key,
            device.paired,
        );
        let mut active_saved_key = saved_key;

        // Subscribe to ExtraData and Authentication
        let (rx_tx, mut rx_rx) = mpsc::unbounded_channel::<(&'static str, Vec<u8>)>();
        {
            let (etx, mut erx) = mpsc::unbounded_channel::<Vec<u8>>();
            tasks.push(start_char_notify_channel(conn, &extra_path, etx).await?);
            let fwd = rx_tx.clone();
            tasks.push(tokio::spawn(async move {
                while let Some(v) = erx.recv().await {
                    if fwd.send(("extra", v)).is_err() {
                        break;
                    }
                }
            }));
        }
        {
            let (atx, mut arx) = mpsc::unbounded_channel::<Vec<u8>>();
            tasks.push(start_char_notify_channel(conn, &auth_path, atx).await?);
            let fwd = rx_tx.clone();
            tasks.push(tokio::spawn(async move {
                while let Some(v) = arx.recv().await {
                    if fwd.send(("auth", v)).is_err() {
                        break;
                    }
                }
            }));
        }
        debug!("Subscribed to ExtraData and Authentication");

        session.on_connected();
        if let Some((auth_cmd, extra_data)) = session.next_action()? {
            write_keks_step(
                conn,
                &auth_path,
                &extra_path,
                auth_cmd.as_deref(),
                extra_data.as_deref(),
            )
            .await?;
        }

        let persist_sensor = |session_key: Option<[u8; 16]>,
                              ver: Option<&G7VersionInfo>,
                              ext: Option<&G7ExtendedVersionInfo>,
                              bat: Option<&G7BatteryStatus>,
                              cal: Option<&G7CalibrationBounds>| {
            if let Err(err) = store.update_credentials(|c| {
                let cred = c.sensors.entry(dev_addr.clone()).or_default();
                cred.code = Some(opts.code.to_string());
                if let Some(k) = session_key {
                    cred.saved_key = Some(hex::encode(k));
                }
            }) {
                warn!("Failed to save sensor credentials: {}", err);
            }
            if let Err(err) = store.update_devices(|d| {
                d.active_sources
                    .insert(crate::domain::source::SourceKind::G7);
                let entry = d.sensors.entry(dev_addr.clone()).or_default();
                if let Some(ref nm) = device.name {
                    entry.name = Some(nm.clone());
                }
                entry.code = Some(opts.code.to_string());
                if let Some(v) = ver {
                    entry.version = Some(v.clone());
                }
                if let Some(v) = ext {
                    entry.version_ext = Some(v.clone());
                }
                if let Some(v) = bat {
                    entry.battery = Some(v.clone());
                }
                if let Some(v) = cal {
                    entry.calibration = Some(v.clone());
                }
                entry.updated_utc = Some(fmt_utc(Utc::now()));
            }) {
                warn!("Failed to save sensor metadata: {}", err);
            }
        };

        let clear_persisted_key = || {
            let mut cleared = false;
            let _ = store.update_credentials(|c| {
                if let Some(cred) = c.sensors.get_mut(&dev_addr) {
                    if cred.saved_key.take().is_some() {
                        cleared = true;
                    }
                }
            });
            if cleared {
                info!("Cleared cached KEKS key for {}", dev_addr);
            }
        };

        let auth_deadline = Instant::now() + Duration::from_secs(30);
        while !session.ready_for_data && !session.bond_failed {
            if *disc_rx.borrow() {
                if res.just_bonded {
                    info!("Sensor disconnected right after bonding (normal on first pairing).");
                    return Ok(res);
                }
                return Err(BleError::Transport(
                    "Sensor disconnected during authentication".into(),
                ));
            }
            let Some(rem) = auth_deadline.checked_duration_since(Instant::now()) else {
                return Err(BleError::Timeout(format!(
                    "Timed out during authentication in state {:?}",
                    session.state
                )));
            };

            let (source, payload) = match timeout(rem.min(Duration::from_secs(1)), rx_rx.recv()).await
            {
                Ok(Some(item)) => item,
                Ok(None) => {
                    return Err(BleError::Transport("Notification channel closed".into()));
                }
                Err(_) => continue,
            };

            let advance = if source == "extra" {
                session.received_extra_data(&payload)
            } else if KeksSession::bond_now(&payload) {
                info!(
                    "Sensor acknowledged KeepAlive ({})! Saving KEKS key, sending 0x07 BondRequest, and pairing...",
                    hex::encode(&payload)
                );
                persist_sensor(session.saved_key, None, None, None, None);
                if let Err(err) = write_gatt_char(conn, &auth_path, &[0x07], true).await {
                    debug!("BondRequest 0x07 write note: {}", err);
                } else {
                    sleep(Duration::from_millis(200)).await;
                }
                match device_proxy.call_method("Pair", &()).await {
                    Ok(_) => {
                        info!(
                            "BlueZ BLE bonding succeeded! LTK saved under /var/lib/bluetooth/*/{}/info",
                            dev_addr
                        );
                    }
                    Err(err) => {
                        if err.to_string().contains("AlreadyExists") {
                            info!("BlueZ reports device already bonded");
                        } else {
                            error!("BlueZ Pair() failed: {}", err);
                            return Err(BleError::Transport(format!("BlueZ Pair() failed: {err}")));
                        }
                    }
                }
                res.just_bonded = true;
                session.ready_for_data = true;
                break;
            } else {
                match session.received_auth_response(&payload) {
                    Ok(adv) => adv,
                    Err(KeksError::WrongPairingCode) => {
                        clear_persisted_key();
                        res.wrong_code_device = true;
                        return Ok(res);
                    }
                    Err(e) => return Err(e.into()),
                }
            };

            if advance {
                if session.bond_failed && active_saved_key.is_some() {
                    info!("Cached KEKS key rejected by sensor; clearing cache and falling back to fresh J-PAKE...");
                    clear_persisted_key();
                    active_saved_key = None;
                    session.bond_failed = false;
                    session.on_connected();
                }
                if session.saved_key.is_some() && active_saved_key.is_none() {
                    persist_sensor(session.saved_key, None, None, None, None);
                }
                if let Some((auth_cmd, extra_data)) = session.next_action()? {
                    write_keks_step(
                        conn,
                        &auth_path,
                        &extra_path,
                        auth_cmd.as_deref(),
                        extra_data.as_deref(),
                    )
                    .await?;
                }
            }
        }

        if session.bond_failed {
            clear_persisted_key();
            return Err(BleError::Auth(
                "Authentication failed (AuthStatus authenticated=0); cleared cached key".into(),
            ));
        }

        persist_sensor(session.saved_key, None, None, None, None);
        if *disc_rx.borrow() {
            return Ok(res);
        }

        // 1. Subscribe to Control (F8083534) and read 0x4E glucose FIRST
        info!("Authenticated! Requesting 0x4E glucose reading on Control characteristic...");
        let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let egv_pkt = match start_char_notify_channel(conn, &control_path, ctrl_tx).await {
            Ok(h) => {
                tasks.push(h);
                match send_control_cmd(
                    conn,
                    &control_path,
                    &mut ctrl_rx,
                    &disc_rx,
                    &[GLUCOSE_OPCODE],
                    GLUCOSE_OPCODE,
                    Duration::from_secs(8),
                )
                .await
                {
                    Ok(pkt) => pkt,
                    Err(err) if res.just_bonded => {
                        info!(
                            "Control write interrupted right after initial bond ({}); will read on next wake-up.",
                            err
                        );
                        return Ok(res);
                    }
                    Err(err) => return Err(err),
                }
            }
            Err(err) if res.just_bonded => {
                info!(
                    "Control notify interrupted right after initial bond ({}); will read on next wake-up.",
                    err
                );
                return Ok(res);
            }
            Err(err) => return Err(err),
        };

        let Some(egv_bytes) = egv_pkt.filter(|b| b.len() >= 19) else {
            return Ok(res);
        };

        let now_dt = Utc::now();
        let mut reading = parse_glucose_4e(&egv_bytes, Some(now_dt))
            .map_err(|e| BleError::Transport(e.to_string()))?;
        reading.sensor_address = Some(dev_addr.clone());
        let activation_utc = now_dt - ChronoDuration::seconds(reading.timestamp_s as i64);
        let reading_ts = reading.reading_ts_s.unwrap_or(reading.timestamp_s);
        let sensor_logged_ts = logged_timestamps_for_sensor(opts.logged_readings, &dev_addr, activation_utc);
        res.reading = Some(reading);

        // 2. Secondary commands (never fail the session if the sensor sleeps early):
        //    Run 0x59 Backfill BEFORE optional health/version telemetry so an early disconnect never skips missing readings.
        let secondary: Result<(), BleError> = async {
            if opts.backfill_minutes > 0 && !*disc_rx.borrow() {
                if let Some(ref bf_path) = backfill_path {
                    let end_s = reading_ts.saturating_sub(60);
                    let min_start_s = end_s.saturating_sub(opts.backfill_minutes.saturating_mul(60));
                    if let Some(gap) = find_backfill_gap(
                        &sensor_logged_ts,
                        min_start_s,
                        end_s,
                        360 * 60,
                        opts.skip_backfill_gaps,
                    ) {
                        let (start_s, gap_end_s) = gap;
                        res.backfill_window = Some(gap);
                        info!(
                            "Requesting backfill from {}s to {}s (~{} min)...",
                            start_s,
                            gap_end_s,
                            (gap_end_s - start_s) / 60
                        );
                        let (bf_tx, mut bf_rx) = mpsc::unbounded_channel::<Vec<u8>>();
                        tasks.push(start_char_notify_channel(conn, bf_path, bf_tx).await?);

                        let bf_req = build_backfill_request(start_s, gap_end_s);
                        if let Some(bf_pkt) = send_control_cmd(
                            conn,
                            &control_path,
                            &mut ctrl_rx,
                            &disc_rx,
                            &bf_req,
                            BACKFILL_OPCODE,
                            Duration::from_secs(15),
                        )
                        .await?
                        {
                            if bf_pkt.len() >= 19 {
                                if let Ok(summary) = parse_backfill_summary_59(&bf_pkt) {
                                    // Brief settle for trailing notification chunks
                                    sleep(Duration::from_millis(150)).await;
                                    let mut bf_buf = Vec::new();
                                    while let Ok(chunk) = bf_rx.try_recv() {
                                        bf_buf.extend_from_slice(&chunk);
                                    }
                                    let mut records = parse_backfill_stream(
                                        &bf_buf,
                                        activation_utc,
                                        Some(summary.first_sequence as u32),
                                        Some(now_dt),
                                    );
                                    for r in &mut records {
                                        r.sensor_address = Some(dev_addr.clone());
                                    }
                                    info!(
                                        "Backfill {}: {} records ({}/{} bytes)",
                                        summary.result_name,
                                        records.len(),
                                        bf_buf.len(),
                                        summary.buffer_length
                                    );
                                    res.backfill_summary = Some(summary);
                                    res.backfill_readings = records;
                                }
                            }
                        }
                    } else {
                        debug!(
                            "Skipping backfill (no missing gaps within {} min)",
                            opts.backfill_minutes
                        );
                    }
                }
            }

            // Static Version (0x4A) & Extended Version (0x52)
            if !*disc_rx.borrow() && (opts.refresh_version || sensor_entry.version.is_none()) {
                if let Some(v_pkt) = send_control_cmd(
                    conn,
                    &control_path,
                    &mut ctrl_rx,
                    &disc_rx,
                    &[VERSION_OPCODE],
                    VERSION_OPCODE,
                    Duration::from_millis(2500),
                )
                .await?
                {
                    if let Ok(ver) = parse_version_4a(&v_pkt, Some(now_dt)) {
                        info!("{}", ver.format_line());
                        res.version = Some(ver);
                    }
                }
            }

            if !*disc_rx.borrow() && (opts.refresh_version || sensor_entry.version_ext.is_none()) {
                if let Some(ve_pkt) = send_control_cmd(
                    conn,
                    &control_path,
                    &mut ctrl_rx,
                    &disc_rx,
                    &[VERSION_EXT_OPCODE],
                    VERSION_EXT_OPCODE,
                    Duration::from_millis(2500),
                )
                .await?
                {
                    if let Ok(ext) = parse_version_ext_52(&ve_pkt, Some(now_dt)) {
                        info!("{}", ext.format_line());
                        res.version_ext = Some(ext);
                    }
                }
            }

            // Battery (0x22) & Calibration Bounds (0x32)
            if opts.query_health && !*disc_rx.borrow() {
                if let Some(b_pkt) = send_control_cmd(
                    conn,
                    &control_path,
                    &mut ctrl_rx,
                    &disc_rx,
                    &[BATTERY_OPCODE],
                    BATTERY_OPCODE,
                    Duration::from_millis(2500),
                )
                .await?
                {
                    if let Ok(bat) = parse_battery_22(&b_pkt, Some(now_dt)) {
                        info!("{}", bat.format_line());
                        res.battery = Some(bat);
                    }
                }

                if let Some(c_pkt) = send_control_cmd(
                    conn,
                    &control_path,
                    &mut ctrl_rx,
                    &disc_rx,
                    &[CAL_BOUNDS_OPCODE],
                    CAL_BOUNDS_OPCODE,
                    Duration::from_millis(2500),
                )
                .await?
                {
                    if let Ok(cal) = parse_calibration_bounds_32(&c_pkt, Some(now_dt)) {
                        info!("{}", cal.format_line());
                        res.calibration = Some(cal);
                    }
                }
            }

            Ok(())
        }
        .await;

        if let Err(err) = secondary {
            info!(
                "Secondary telemetry/backfill ended early ({}); live 0x4E reading preserved.",
                err
            );
        }

        if res.version.is_some()
            || res.version_ext.is_some()
            || res.battery.is_some()
            || res.calibration.is_some()
        {
            persist_sensor(
                session.saved_key,
                res.version.as_ref(),
                res.version_ext.as_ref(),
                res.battery.as_ref(),
                res.calibration.as_ref(),
            );
        }

        Ok(res)
    }
    .await;

    drop(tasks);
    let _ = timeout(Duration::from_secs(3), device_proxy.call_method("Disconnect", &())).await;

    outcome
}
