//! BlueZ `GattLink` enforcing declarative `LinkSpec` writable characteristic allowlists.

use std::collections::HashMap;
use std::time::Duration;

use futures_util::StreamExt;
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;
use tracing::info;
use zbus::zvariant::{OwnedObjectPath, OwnedValue};
use zbus::{Connection, Proxy};

use crate::ble::{
    resolve_gatt_chars, start_char_notify_channel, val_as_bool, wait_for_services_resolved,
    write_gatt_char, AbortTasksGuard, BluezDeviceInfo, AUTH_CHAR_UUID, CONTROL_CHAR_UUID,
    EXTRA_DATA_CHAR_UUID,
};
use crate::protocol::tandem::{
    AUTHORIZATION_CHAR_UUID, CURRENT_STATUS_CHAR_UUID, HISTORY_LOG_CHAR_UUID,
    QUALIFYING_EVENTS_CHAR_UUID,
};
use crate::transport::{BondPolicy, Link, LinkSpec, TransportError};

/// Strictly read-only Tandem link specification.
///
/// `CONTROL` and `CONTROL_STREAM` are intentionally omitted so writes are rejected by construction.
pub const TANDEM_LINK_SPEC: LinkSpec = LinkSpec {
    name: "tandem-readonly",
    required: &[
        AUTHORIZATION_CHAR_UUID,
        CURRENT_STATUS_CHAR_UUID,
        QUALIFYING_EVENTS_CHAR_UUID,
        HISTORY_LOG_CHAR_UUID,
    ],
    writable: &[
        AUTHORIZATION_CHAR_UUID,
        CURRENT_STATUS_CHAR_UUID,
        QUALIFYING_EVENTS_CHAR_UUID,
        HISTORY_LOG_CHAR_UUID,
    ],
    bond: BondPolicy::RequiredBeforeAuth,
};

/// Dexcom G7 Smartphone-slot (`0x02`) link specification.
pub const G7_LINK_SPEC: LinkSpec = LinkSpec {
    name: "dexcom-g7",
    required: &[AUTH_CHAR_UUID, CONTROL_CHAR_UUID, EXTRA_DATA_CHAR_UUID],
    writable: &[AUTH_CHAR_UUID, CONTROL_CHAR_UUID, EXTRA_DATA_CHAR_UUID],
    bond: BondPolicy::OnDemand,
};

/// Live BlueZ GATT connection enforcing `LinkSpec.writable` on every write.
pub struct GattLink {
    conn: Connection,
    pub device: BluezDeviceInfo,
    spec: &'static LinkSpec,
    device_proxy: Proxy<'static>,
    chars: HashMap<String, OwnedObjectPath>,
    disc_rx: watch::Receiver<bool>,
    tasks: AbortTasksGuard,
}

impl GattLink {
    pub async fn connect(
        conn: Connection,
        device: BluezDeviceInfo,
        spec: &'static LinkSpec,
        connect_timeout: Duration,
    ) -> Result<Self, TransportError> {
        let device_proxy = Proxy::new(
            &conn,
            "org.bluez",
            device.object_path.clone(),
            "org.bluez.Device1",
        )
        .await
        .map_err(|e| TransportError::Other(e.to_string()))?;

        match timeout(connect_timeout, device_proxy.call_method("Connect", &())).await {
            Ok(Ok(_)) => {}
            Ok(Err(err)) => {
                return Err(TransportError::Other(format!("Device1.Connect failed: {err}")));
            }
            Err(_) => {
                let _ = device_proxy.call_method("Disconnect", &()).await;
                return Err(TransportError::Timeout(format!(
                    "Device1.Connect timed out after {:.0}s",
                    connect_timeout.as_secs_f64()
                )));
            }
        }

        let dev_props_proxy = Proxy::new(
            &conn,
            "org.bluez",
            device.object_path.clone(),
            "org.freedesktop.DBus.Properties",
        )
        .await
        .map_err(|e| TransportError::Other(e.to_string()))?;

        if spec.bond == BondPolicy::RequiredBeforeAuth {
            let is_paired = dev_props_proxy
                .call::<_, _, OwnedValue>("Get", &("org.bluez.Device1", "Paired"))
                .await
                .ok()
                .and_then(|v| val_as_bool(&v))
                .unwrap_or(device.paired);
            if !is_paired {
                match timeout(Duration::from_secs(30), device_proxy.call_method("Pair", &())).await
                {
                    Ok(Ok(_)) => info!("BlueZ BLE bonding succeeded for {}", device.address),
                    Ok(Err(err)) if err.to_string().contains("AlreadyExists") => {}
                    Ok(Err(err)) => {
                        let _ = device_proxy.call_method("Disconnect", &()).await;
                        return Err(TransportError::Other(format!("Pair() failed: {err}")));
                    }
                    Err(_) => {
                        let _ = device_proxy.call_method("Disconnect", &()).await;
                        return Err(TransportError::Timeout("Pair() timed out".into()));
                    }
                }
            }
        }

        let (disc_tx, disc_rx) = watch::channel(false);
        let mut dev_prop_stream = dev_props_proxy
            .receive_signal("PropertiesChanged")
            .await
            .map_err(|e| TransportError::Other(e.to_string()))?;
        let disc_task = tokio::spawn(async move {
            while let Some(msg) = dev_prop_stream.next().await {
                if let Ok((iface, changed, _)) = msg
                    .body()
                    .deserialize::<(String, HashMap<String, OwnedValue>, Vec<String>)>()
                {
                    if iface == "org.bluez.Device1"
                        && changed.get("Connected").and_then(val_as_bool) == Some(false)
                    {
                        let _ = disc_tx.send(true);
                        break;
                    }
                }
            }
        });
        let tasks = AbortTasksGuard::new(vec![disc_task]);

        wait_for_services_resolved(&conn, &device.object_path, Duration::from_secs(15))
            .await
            .map_err(|e| TransportError::Other(e.to_string()))?;
        let chars_raw = resolve_gatt_chars(&conn, &device.object_path)
            .await
            .map_err(|e| TransportError::Other(e.to_string()))?;
        let chars: HashMap<String, OwnedObjectPath> = chars_raw
            .into_iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v))
            .collect();

        for &req in spec.required {
            if !chars.contains_key(&req.to_ascii_lowercase()) {
                return Err(TransportError::MissingCharacteristic {
                    spec: spec.name,
                    uuid: req.to_string(),
                });
            }
        }

        Ok(Self {
            conn,
            device,
            spec,
            device_proxy,
            chars,
            disc_rx,
            tasks,
        })
    }
}

impl Link for GattLink {
    fn spec(&self) -> &LinkSpec {
        self.spec
    }

    fn disconnected(&self) -> watch::Receiver<bool> {
        self.disc_rx.clone()
    }

    async fn write(
        &self,
        uuid: &str,
        data: &[u8],
        with_response: bool,
    ) -> Result<(), TransportError> {
        if !self.spec.is_write_allowed(uuid) {
            return Err(TransportError::WriteDenied {
                spec: self.spec.name,
                uuid: uuid.to_string(),
            });
        }
        if *self.disc_rx.borrow() {
            return Err(TransportError::Disconnected("device disconnected".into()));
        }
        let path = self
            .chars
            .get(&uuid.to_ascii_lowercase())
            .ok_or_else(|| TransportError::MissingCharacteristic {
                spec: self.spec.name,
                uuid: uuid.to_string(),
            })?;
        write_gatt_char(&self.conn, path, data, with_response)
            .await
            .map_err(|e| TransportError::Other(e.to_string()))
    }

    async fn subscribe(
        &mut self,
        uuid: &str,
    ) -> Result<mpsc::UnboundedReceiver<Vec<u8>>, TransportError> {
        let path = self
            .chars
            .get(&uuid.to_ascii_lowercase())
            .ok_or_else(|| TransportError::MissingCharacteristic {
                spec: self.spec.name,
                uuid: uuid.to_string(),
            })?
            .clone();
        let (tx, rx) = mpsc::unbounded_channel();
        let handle = start_char_notify_channel(&self.conn, &path, tx)
            .await
            .map_err(|e| TransportError::Other(e.to_string()))?;
        self.tasks.push(handle);
        Ok(rx)
    }

    async fn disconnect(self) {
        drop(self.tasks);
        let _ = timeout(
            Duration::from_secs(3),
            self.device_proxy.call_method("Disconnect", &()),
        )
        .await;
    }
}
