//! Device driver layer: `Source` trait, events, commands, cancellation token, and errors.

pub mod g7;
pub mod tandem;

use std::sync::{Arc, RwLock};
use std::time::Duration;

use thiserror::Error;
use tokio::sync::{mpsc, watch};

use crate::domain::pump::{BolusEvent, PumpTelemetryPatch};
use crate::domain::sensor::SensorInfoPatch;
use crate::domain::source::{ReadingOrigin, SourceKind};
use crate::protocol::G7GlucoseReading;
use crate::storage::BackfillMode;
use crate::store::{CredentialsStore, SugarDb};
use crate::transport::bluez::AdapterCoordinator;

/// Lightweight cancellation token built on `tokio::sync::watch` (zero extra dependencies).
#[derive(Debug, Clone)]
pub struct CancelToken {
    tx: Arc<watch::Sender<bool>>,
    rx: watch::Receiver<bool>,
}

impl Default for CancelToken {
    fn default() -> Self {
        Self::new()
    }
}

impl CancelToken {
    pub fn new() -> Self {
        let (tx, rx) = watch::channel(false);
        Self {
            tx: Arc::new(tx),
            rx,
        }
    }

    pub fn cancel(&self) {
        let _ = self.tx.send(true);
    }

    pub fn is_cancelled(&self) -> bool {
        *self.rx.borrow()
    }

    pub async fn cancelled(&self) {
        let mut rx = self.rx.clone();
        if *rx.borrow() {
            return;
        }
        while rx.changed().await.is_ok() {
            if *rx.borrow() {
                return;
            }
        }
    }
}

#[derive(Debug, Error)]
pub enum SourceError {
    #[error("transport error: {0}")]
    Transport(String),
    #[error("authentication error: {0}")]
    Auth(String),
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("timeout: {0}")]
    Timeout(String),
    #[error("configuration error: {0}")]
    Config(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkStatus {
    Starting,
    Scanning,
    Connecting,
    Authenticating,
    Streaming,
    Sleeping { seconds: u64, note: String },
    Stopped,
    Error(String),
}

impl LinkStatus {
    pub fn short_label(&self) -> String {
        match self {
            Self::Starting => "starting".into(),
            Self::Scanning => "scanning".into(),
            Self::Connecting => "connecting".into(),
            Self::Authenticating => "authenticating".into(),
            Self::Streaming => "streaming".into(),
            Self::Sleeping { seconds, note } => {
                if note.is_empty() {
                    format!("sleeping ({seconds}s)")
                } else {
                    format!("{note}; sleeping {seconds}s")
                }
            }
            Self::Stopped => "stopped".into(),
            Self::Error(msg) => format!("error: {msg}"),
        }
    }
}

#[derive(Debug, Clone)]
pub enum PairingProgress {
    Scanning {
        message: String,
    },
    Connecting {
        message: String,
    },
    Bonded {
        address: String,
        name: Option<String>,
        message: String,
    },
    Failed {
        message: String,
    },
    Cancelled,
}

#[derive(Debug, Clone)]
pub enum HistoryCursorUpdate {
    Tandem {
        fetched_ranges: Vec<(u32, u32)>,
        pending_gaps: Option<Vec<(u32, u32)>>,
        sensor_kind: Option<String>,
    },
}

/// Event stream emitted by all device drivers and consumed by `app::Runtime`.
#[derive(Debug, Clone)]
pub enum SourceEvent {
    Readings {
        source: SourceKind,
        items: Vec<G7GlucoseReading>,
        origin: ReadingOrigin,
    },
    Boluses {
        source: SourceKind,
        items: Vec<BolusEvent>,
    },
    PumpTelemetry(PumpTelemetryPatch),
    SensorInfo {
        source: SourceKind,
        address: String,
        patch: SensorInfoPatch,
    },
    /// Atomic batch commit for Tandem `HistoryLog` chunks (readings + boluses + ranges + gaps).
    HistoryBatch {
        source: SourceKind,
        readings: Vec<G7GlucoseReading>,
        boluses: Vec<BolusEvent>,
        fetched_ranges: Vec<(u32, u32)>,
        pending_gaps: Option<Vec<(u32, u32)>>,
        sensor_kind: Option<String>,
    },
    HistoryCursor(HistoryCursorUpdate),
    Link {
        source: SourceKind,
        status: LinkStatus,
    },
    Pairing {
        source: SourceKind,
        progress: PairingProgress,
    },
    /// Informational message intended for operator logs/status line.
    StatusNote {
        source: SourceKind,
        message: String,
    },
    /// Request runtime to lift any active rollover hold after deep backfill finishes.
    BackfillIdle {
        source: SourceKind,
    },
    /// Request runtime to hold log rollover while deep backfill is active.
    BackfillBusy {
        source: SourceKind,
    },
}

/// Control commands routed from `app::Runtime` to a specific `Source`.
#[derive(Debug, Clone)]
pub enum SourceCommand {
    PairG7 {
        code: String,
        exclude_addrs: Vec<String>,
        requested_utc: String,
    },
    PairPump {
        code: String,
        requested_utc: String,
    },
    CancelPair,
    RefreshInfo,
    Wake,
}

/// Shared runtime context provided to every `Source` driver.
#[derive(Clone)]
pub struct SourceCtx {
    pub adapter: Arc<AdapterCoordinator>,
    pub db: SugarDb,
    pub credentials: CredentialsStore,
    pub backfill: BackfillMode,
    pub scan_timeout: Duration,
    pub force_fresh: bool,
    pub refresh_info: bool,
    pub once: bool,
    pub retry_on_error: bool,
    pub code_override: Option<String>,
    pub name_override: Option<String>,
    pub addr_override: Option<String>,
    /// Shared read-only view of recently logged readings so G7 backfill gap finding works
    /// without drivers opening JSONL files directly.
    pub recent_readings: Arc<RwLock<Vec<G7GlucoseReading>>>,
}

/// Unified async driver interface implemented by Tandem, Dexcom G7, and future sources.
#[allow(async_fn_in_trait)]
pub trait Source: Send + 'static {
    fn kind(&self) -> SourceKind;

    async fn run(
        self,
        ctx: SourceCtx,
        events: mpsc::Sender<SourceEvent>,
        commands: mpsc::Receiver<SourceCommand>,
        shutdown: CancelToken,
    ) -> Result<(), SourceError>;
}
