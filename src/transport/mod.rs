//! Transport layer abstractions: `LinkSpec` writable allowlist, `Link` trait, and `FakeLink`.

pub mod bluez;

use std::collections::{HashMap, VecDeque};

use thiserror::Error;
use tokio::sync::{mpsc, watch};

/// BLE bonding policy enforced when establishing a `GattLink`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BondPolicy {
    /// Pair only when explicitly triggered by the protocol handshake (Dexcom G7).
    OnDemand,
    /// Ensure BlueZ `Paired=true` before returning the link (Tandem pumps).
    RequiredBeforeAuth,
}

/// Declarative GATT specification enforcing a strict writable characteristic allowlist.
#[derive(Debug, Clone, Copy)]
pub struct LinkSpec {
    pub name: &'static str,
    pub required: &'static [&'static str],
    pub writable: &'static [&'static str],
    pub bond: BondPolicy,
}

impl LinkSpec {
    pub fn is_write_allowed(&self, uuid: &str) -> bool {
        self.writable
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(uuid))
    }
}

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("write denied to characteristic {uuid} on {spec} (not in read-only allowlist)")]
    WriteDenied { spec: &'static str, uuid: String },
    #[error("missing required GATT characteristic {uuid} on {spec}")]
    MissingCharacteristic { spec: &'static str, uuid: String },
    #[error("BLE timeout: {0}")]
    Timeout(String),
    #[error("BLE disconnected: {0}")]
    Disconnected(String),
    #[error("BLE transport error: {0}")]
    Other(String),
}

/// Generic GATT link trait enabling hardware-free protocol/session tests via `FakeLink`.
#[allow(async_fn_in_trait)]
pub trait Link: Send {
    fn spec(&self) -> &LinkSpec;
    fn disconnected(&self) -> watch::Receiver<bool>;
    async fn write(&self, uuid: &str, data: &[u8], with_response: bool)
        -> Result<(), TransportError>;
    async fn subscribe(&mut self, uuid: &str) -> Result<mpsc::UnboundedReceiver<Vec<u8>>, TransportError>;
    async fn disconnect(self);
}

/// Scripted in-memory `Link` enforcing the exact same `LinkSpec.writable` allowlist as `GattLink`.
pub struct FakeLink {
    spec: &'static LinkSpec,
    disc_tx: watch::Sender<bool>,
    disc_rx: watch::Receiver<bool>,
    pub writes: std::sync::Mutex<Vec<(String, Vec<u8>, bool)>>,
    notify_txs: HashMap<String, mpsc::UnboundedSender<Vec<u8>>>,
    pending_notifies: HashMap<String, VecDeque<Vec<u8>>>,
    reply_on_write: std::sync::Mutex<HashMap<String, VecDeque<Vec<u8>>>>,
}

impl FakeLink {
    pub fn new(spec: &'static LinkSpec) -> Self {
        let (disc_tx, disc_rx) = watch::channel(false);
        Self {
            spec,
            disc_tx,
            disc_rx,
            writes: std::sync::Mutex::new(Vec::new()),
            notify_txs: HashMap::new(),
            pending_notifies: HashMap::new(),
            reply_on_write: std::sync::Mutex::new(HashMap::new()),
        }
    }

    /// Queue a notification payload delivered automatically after the next `write()` to `uuid`.
    pub fn queue_reply_on_write(&self, uuid: &str, payload: Vec<u8>) {
        self.reply_on_write
            .lock()
            .unwrap()
            .entry(uuid.to_ascii_lowercase())
            .or_default()
            .push_back(payload);
    }

    /// Pre-queue a notification payload that will be delivered once the caller subscribes.
    pub fn enqueue_notification(&mut self, uuid: &str, payload: Vec<u8>) {
        let key = uuid.to_ascii_lowercase();
        if let Some(tx) = self.notify_txs.get(&key) {
            let _ = tx.send(payload);
        } else {
            self.pending_notifies
                .entry(key)
                .or_default()
                .push_back(payload);
        }
    }

    pub fn trigger_disconnect(&self) {
        let _ = self.disc_tx.send(true);
    }
}

impl Link for FakeLink {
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
            return Err(TransportError::Disconnected("FakeLink disconnected".into()));
        }
        self.writes
            .lock()
            .unwrap()
            .push((uuid.to_string(), data.to_vec(), with_response));
        let key = uuid.to_ascii_lowercase();
        let replies: Vec<Vec<u8>> = self
            .reply_on_write
            .lock()
            .unwrap()
            .remove(&key)
            .map(|q| q.into_iter().collect())
            .unwrap_or_default();
        if !replies.is_empty() {
            if let Some(tx) = self.notify_txs.get(&key) {
                for pkt in replies {
                    let _ = tx.send(pkt);
                }
            }
        }
        Ok(())
    }

    async fn subscribe(
        &mut self,
        uuid: &str,
    ) -> Result<mpsc::UnboundedReceiver<Vec<u8>>, TransportError> {
        let key = uuid.to_ascii_lowercase();
        let (tx, rx) = mpsc::unbounded_channel();
        if let Some(mut queue) = self.pending_notifies.remove(&key) {
            while let Some(msg) = queue.pop_front() {
                let _ = tx.send(msg);
            }
        }
        self.notify_txs.insert(key, tx);
        Ok(rx)
    }

    async fn disconnect(self) {
        let _ = self.disc_tx.send(true);
    }
}
