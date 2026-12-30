//! Shared BlueZ adapter coordinator and refcounted discovery hub for multi-source daemons.
//!
//! Ensures concurrent Tandem and Dexcom G7 drivers share:
//! - one `BluezPairingAgent` registered on `/org/sugard/agent`
//! - one refcounted `Adapter1.StartDiscovery` / `StopDiscovery` lifecycle
//! - one serialized `Pair()` gate so bonding requests never fight over the adapter.

use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use tokio::sync::Mutex;
use tokio::time::timeout;
use tracing::{debug, info, warn};
use zbus::zvariant::OwnedValue;
use zbus::{Connection, Proxy};

use crate::ble::{
    get_managed_objects, val_as_bool, val_as_i16, val_as_str, val_as_vec_str, BleError,
    BluezDeviceInfo, BluezPairingAgent, DEFAULT_ADAPTER_PATH,
};

/// Pure refcounted discovery transition state (unit-testable without D-Bus).
#[derive(Debug, Default)]
pub struct DiscoveryRefCounter {
    active: usize,
}

impl DiscoveryRefCounter {
    pub fn new() -> Self {
        Self { active: 0 }
    }

    /// Register a subscriber. Returns `true` if the caller should issue `StartDiscovery`.
    pub fn acquire(&mut self) -> bool {
        let should_start = self.active == 0;
        self.active += 1;
        should_start
    }

    /// Unregister a subscriber. Returns `true` if the caller should issue `StopDiscovery`.
    pub fn release(&mut self) -> bool {
        if self.active == 0 {
            return false;
        }
        self.active -= 1;
        self.active == 0
    }

    pub fn active_count(&self) -> usize {
        self.active
    }
}

/// Shared coordinator for a single BlueZ adapter (default `/org/bluez/hci0`).
pub struct AdapterCoordinator {
    conn: Connection,
    adapter_path: String,
    agent: Mutex<Option<BluezPairingAgent>>,
    discovery_refs: Arc<Mutex<DiscoveryRefCounter>>,
    pair_gate: Arc<Mutex<()>>,
}

impl AdapterCoordinator {
    /// Connect to the system bus and register the single shared `BluezPairingAgent`.
    pub async fn init(conn: Connection, adapter_path: impl Into<String>) -> Result<Arc<Self>, BleError> {
        let adapter_path = adapter_path.into();
        let agent = BluezPairingAgent::register(conn.clone(), &adapter_path).await?;
        Ok(Arc::new(Self {
            conn,
            adapter_path,
            agent: Mutex::new(Some(agent)),
            discovery_refs: Arc::new(Mutex::new(DiscoveryRefCounter::new())),
            pair_gate: Arc::new(Mutex::new(())),
        }))
    }

    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    pub fn adapter_path(&self) -> &str {
        &self.adapter_path
    }

    pub fn default_adapter_path() -> &'static str {
        DEFAULT_ADAPTER_PATH
    }

    /// Acquire exclusive permission to initiate `Device1.Pair()`.
    pub async fn lock_pair(&self) -> tokio::sync::OwnedMutexGuard<()> {
        Arc::clone(&self.pair_gate).lock_owned().await
    }

    /// Wait for a matching BlueZ advertisement using the refcounted shared discovery hub.
    ///
    /// Unlike calling `SetDiscoveryFilter` + `StartDiscovery` + `StopDiscovery` directly,
    /// multiple concurrent callers (e.g. Tandem + Dexcom G7) keep discovery alive until the
    /// last waiter exits and never clobber each other's filter.
    pub async fn wait_for_device<F>(
        self: &Arc<Self>,
        timeout_dur: Duration,
        matcher: F,
    ) -> Result<BluezDeviceInfo, BleError>
    where
        F: Fn(&str, &[String], &str, bool) -> bool + Send + Sync,
    {
        // 1. Check already-known objects before starting discovery.
        if let Ok(objects) = get_managed_objects(&self.conn).await {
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
                let name = dev.get("Name").and_then(val_as_str).unwrap_or_default();
                let uuids = dev
                    .get("UUIDs")
                    .map(val_as_vec_str)
                    .unwrap_or_default();
                let paired = dev.get("Paired").and_then(val_as_bool).unwrap_or(false);
                if matcher(&addr, &uuids, &name, paired) {
                    let rssi = dev.get("RSSI").and_then(val_as_i16).unwrap_or(0);
                    info!("Found cached BlueZ device {} ({})", name, addr);
                    return Ok(BluezDeviceInfo {
                        object_path: obj_path,
                        address: addr,
                        name: (!name.is_empty()).then_some(name),
                        paired,
                        rssi,
                    });
                }
            }
        }

        // 2. Join shared discovery session (refcounted).
        let adapter = Proxy::new(
            &self.conn,
            "org.bluez",
            self.adapter_path.as_str(),
            "org.bluez.Adapter1",
        )
        .await?;
        let should_start = self.discovery_refs.lock().await.acquire();
        if should_start {
            let mut filter = std::collections::HashMap::<&str, zbus::zvariant::Value<'_>>::new();
            filter.insert("Transport", zbus::zvariant::Value::from("le"));
            let _ = adapter.call_method("SetDiscoveryFilter", &(filter,)).await;
            if let Err(err) = adapter.call_method("StartDiscovery", &()).await {
                if !err.to_string().contains("InProgress") {
                    warn!("Shared StartDiscovery note: {}", err);
                }
            }
            debug!("DiscoveryHub started LE discovery on {}", self.adapter_path);
        } else {
            debug!("DiscoveryHub joined existing LE discovery on {}", self.adapter_path);
        }

        let om = Proxy::new(
            &self.conn,
            "org.bluez",
            "/",
            "org.freedesktop.DBus.ObjectManager",
        )
        .await?;
        let mut added = om.receive_signal("InterfacesAdded").await?;
        let deadline = tokio::time::Instant::now() + timeout_dur;

        let res = loop {
            let Some(rem) = deadline.checked_duration_since(tokio::time::Instant::now()) else {
                break Err(BleError::Timeout(format!(
                    "Timed out waiting for matching BLE device after {:.0}s",
                    timeout_dur.as_secs_f64()
                )));
            };
            match timeout(rem.min(Duration::from_secs(2)), added.next()).await {
                Ok(Some(msg)) => {
                    if let Ok((obj_path, ifaces)) = msg.body().deserialize::<(
                        zbus::zvariant::OwnedObjectPath,
                        std::collections::HashMap<
                            String,
                            std::collections::HashMap<String, OwnedValue>,
                        >,
                    )>() {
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
                        let name = dev.get("Name").and_then(val_as_str).unwrap_or_default();
                        let uuids = dev
                            .get("UUIDs")
                            .map(val_as_vec_str)
                            .unwrap_or_default();
                        let paired = dev.get("Paired").and_then(val_as_bool).unwrap_or(false);
                        if matcher(&addr, &uuids, &name, paired) {
                            let rssi = dev.get("RSSI").and_then(val_as_i16).unwrap_or(0);
                            break Ok(BluezDeviceInfo {
                                object_path: obj_path,
                                address: addr,
                                name: (!name.is_empty()).then_some(name),
                                paired,
                                rssi,
                            });
                        }
                    }
                }
                Ok(None) => {
                    break Err(BleError::Transport(
                        "BlueZ InterfacesAdded stream closed".into(),
                    ));
                }
                Err(_) => {
                    // Periodic re-check handles devices whose advertisement updated PropertiesChanged.
                    if let Ok(objects) = get_managed_objects(&self.conn).await {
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
                            let name = dev.get("Name").and_then(val_as_str).unwrap_or_default();
                            let uuids = dev
                                .get("UUIDs")
                                .map(val_as_vec_str)
                                .unwrap_or_default();
                            let paired = dev.get("Paired").and_then(val_as_bool).unwrap_or(false);
                            if matcher(&addr, &uuids, &name, paired) {
                                let rssi = dev.get("RSSI").and_then(val_as_i16).unwrap_or(0);
                                return {
                                    self.release_discovery(&adapter).await;
                                    Ok(BluezDeviceInfo {
                                        object_path: obj_path,
                                        address: addr,
                                        name: (!name.is_empty()).then_some(name),
                                        paired,
                                        rssi,
                                    })
                                };
                            }
                        }
                    }
                }
            }
        };

        self.release_discovery(&adapter).await;
        res
    }

    async fn release_discovery(&self, adapter: &Proxy<'_>) {
        let should_stop = self.discovery_refs.lock().await.release();
        if should_stop {
            let _ = timeout(Duration::from_secs(2), adapter.call_method("StopDiscovery", &())).await;
            debug!("DiscoveryHub stopped LE discovery on {}", self.adapter_path);
        }
    }

    /// Cleanly unregister the shared pairing agent during daemon shutdown.
    pub async fn shutdown(&self) {
        if let Some(agent) = self.agent.lock().await.take() {
            agent.unregister().await;
        }
    }
}

