//! Unix-domain socket JSON-lines IPC server and client (`$XDG_RUNTIME_DIR/sugard.sock`).
//!
//! Supported requests (one JSON object per line):
//! - `{"cmd":"status"}` — returns live telemetry snapshot and active sources
//! - `{"cmd":"pair_g7","code":"1234","exclude_addrs":[]}` — routes a live G7 pair command
//! - `{"cmd":"cancel_pair","source":"g7"}` — cancels active pairing
//! - `{"cmd":"refresh_info","source":null}` — refreshes device metadata
//! - `{"cmd":"subscribe"}` — switches connection into a streaming JSON-lines event feed

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{broadcast, mpsc};
use tracing::{debug, info, warn};

use crate::app::control::ControlCommand;
use crate::app::sinks::DomainEvent;
use crate::devices::CancelToken;
use crate::domain::pump::BolusEvent;
use crate::domain::source::SourceKind;
use crate::protocol::G7GlucoseReading;
use crate::store::SugarDb;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum IpcRequest {
    Status,
    Subscribe,
    PairG7 {
        code: String,
        #[serde(default)]
        exclude_addrs: Vec<String>,
        #[serde(default)]
        requested_utc: Option<String>,
    },
    PairPump {
        code: String,
        #[serde(default)]
        requested_utc: Option<String>,
    },
    CancelPair {
        #[serde(default)]
        source: Option<SourceKind>,
    },
    RefreshInfo {
        #[serde(default)]
        source: Option<SourceKind>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcStatusSnapshot {
    pub active_sources: BTreeSet<SourceKind>,
    pub link_statuses: BTreeMap<String, String>,
    pub iob_units: Option<f64>,
    pub battery_pct: Option<u8>,
    pub updated_utc: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcResponse {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<IpcStatusSnapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum IpcEvent {
    NewReadings {
        source: SourceKind,
        items: Vec<G7GlucoseReading>,
    },
    NewBoluses {
        source: SourceKind,
        items: Vec<BolusEvent>,
    },
    LinkChanged {
        source: SourceKind,
        status: String,
    },
    PairingChanged {
        source: SourceKind,
        status: String,
        message: String,
    },
    StatusNote {
        source: SourceKind,
        message: String,
    },
    StateUpdated,
}

impl From<&DomainEvent> for IpcEvent {
    fn from(ev: &DomainEvent) -> Self {
        match ev {
            DomainEvent::NewReadings { source, items } => Self::NewReadings {
                source: source.clone(),
                items: items.clone(),
            },
            DomainEvent::NewBoluses { source, items } => Self::NewBoluses {
                source: source.clone(),
                items: items.clone(),
            },
            DomainEvent::LinkChanged { source, status } => Self::LinkChanged {
                source: source.clone(),
                status: status.short_label(),
            },
            DomainEvent::PairingChanged { source, progress } => {
                use crate::devices::PairingProgress;
                let (st, msg) = match progress {
                    PairingProgress::Scanning { message } => ("scanning", message.clone()),
                    PairingProgress::Connecting { message } => ("connecting", message.clone()),
                    PairingProgress::Bonded { message, .. } => ("bonded", message.clone()),
                    PairingProgress::Failed { message } => ("failed", message.clone()),
                    PairingProgress::Cancelled => ("cancelled", "cancelled".into()),
                };
                Self::PairingChanged {
                    source: source.clone(),
                    status: st.into(),
                    message: msg,
                }
            }
            DomainEvent::StatusNote { source, message } => Self::StatusNote {
                source: source.clone(),
                message: message.clone(),
            },
            DomainEvent::StateUpdated => Self::StateUpdated,
        }
    }
}

/// Handle returned by `IpcServer::bind` for clean socket cleanup on drop.
pub struct IpcServer {
    path: PathBuf,
    event_tx: broadcast::Sender<IpcEvent>,
}

impl IpcServer {
    pub fn bind_and_spawn(
        socket_path: PathBuf,
        db: SugarDb,
        cmd_tx: mpsc::Sender<ControlCommand>,
        shutdown: CancelToken,
    ) -> io::Result<Self> {
        if let Some(parent) = socket_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        if socket_path.exists() {
            let _ = fs::remove_file(&socket_path);
        }
        let listener = UnixListener::bind(&socket_path)?;
        let _ = fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600));
        info!("IPC Unix socket listening on {}", socket_path.display());

        let (event_tx, _) = broadcast::channel::<IpcEvent>(128);
        let tx_clone = event_tx.clone();
        let sock_clone = socket_path.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => {
                        let _ = fs::remove_file(&sock_clone);
                        break;
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _)) => {
                                let st = db.clone();
                                let ctx = cmd_tx.clone();
                                let rx = tx_clone.subscribe();
                                let tok = shutdown.clone();
                                tokio::spawn(async move {
                                    if let Err(err) = handle_client(stream, st, ctx, rx, tok).await {
                                        debug!("IPC client disconnected: {}", err);
                                    }
                                });
                            }
                            Err(err) => {
                                warn!("IPC accept error: {}", err);
                                break;
                            }
                        }
                    }
                }
            }
        });

        Ok(Self {
            path: socket_path,
            event_tx,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn sender(&self) -> broadcast::Sender<IpcEvent> {
        self.event_tx.clone()
    }
}

impl Drop for IpcServer {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

async fn handle_client(
    stream: UnixStream,
    db: SugarDb,
    cmd_tx: mpsc::Sender<ControlCommand>,
    mut event_rx: broadcast::Receiver<IpcEvent>,
    shutdown: CancelToken,
) -> io::Result<()> {
    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader).lines();

    let Some(line) = lines.next_line().await? else {
        return Ok(());
    };
    let req: IpcRequest = match serde_json::from_str(&line) {
        Ok(r) => r,
        Err(err) => {
            let resp = IpcResponse {
                ok: false,
                message: Some(format!("invalid JSON request: {err}")),
                status: None,
            };
            write_json_line(&mut writer, &resp).await?;
            return Ok(());
        }
    };

    match req {
        IpcRequest::Status => {
            let active_sources = db.active_sources().unwrap_or_default();
            let link_statuses = db.link_statuses().unwrap_or_default();
            let pump = db.latest_pump_state(None).ok().flatten();
            let resp = IpcResponse {
                ok: true,
                message: None,
                status: Some(IpcStatusSnapshot {
                    active_sources,
                    link_statuses,
                    iob_units: pump.as_ref().and_then(|p| p.iob_units),
                    battery_pct: pump.as_ref().and_then(|p| p.battery_pct),
                    updated_utc: pump.and_then(|p| p.updated_utc),
                }),
            };
            write_json_line(&mut writer, &resp).await?;
        }
        IpcRequest::PairG7 {
            code,
            exclude_addrs,
            requested_utc,
        } => {
            let ts = requested_utc.unwrap_or_else(|| crate::domain::time::fmt_utc(chrono::Utc::now()));
            let ok = cmd_tx
                .send(ControlCommand::PairG7 {
                    code,
                    exclude_addrs,
                    requested_utc: ts,
                })
                .await
                .is_ok();
            let resp = IpcResponse {
                ok,
                message: Some(if ok {
                    "pair_g7 queued".into()
                } else {
                    "daemon command channel closed".into()
                }),
                status: None,
            };
            write_json_line(&mut writer, &resp).await?;
        }
        IpcRequest::PairPump {
            code,
            requested_utc,
        } => {
            let ts =
                requested_utc.unwrap_or_else(|| crate::domain::time::fmt_utc(chrono::Utc::now()));
            let ok = cmd_tx
                .send(ControlCommand::PairPump {
                    code,
                    requested_utc: ts,
                })
                .await
                .is_ok();
            write_json_line(
                &mut writer,
                &IpcResponse {
                    ok,
                    message: Some(if ok {
                        "pair_pump queued".into()
                    } else {
                        "daemon command channel closed".into()
                    }),
                    status: None,
                },
            )
            .await?;
        }
        IpcRequest::CancelPair { source } => {
            let ok = cmd_tx
                .send(ControlCommand::CancelPair { source })
                .await
                .is_ok();
            write_json_line(
                &mut writer,
                &IpcResponse {
                    ok,
                    message: Some(if ok {
                        "cancel_pair queued".into()
                    } else {
                        "daemon command channel closed".into()
                    }),
                    status: None,
                },
            )
            .await?;
        }
        IpcRequest::RefreshInfo { source } => {
            let ok = cmd_tx
                .send(ControlCommand::RefreshInfo { source })
                .await
                .is_ok();
            write_json_line(
                &mut writer,
                &IpcResponse {
                    ok,
                    message: Some(if ok {
                        "refresh_info queued".into()
                    } else {
                        "daemon command channel closed".into()
                    }),
                    status: None,
                },
            )
            .await?;
        }
        IpcRequest::Subscribe => {
            write_json_line(
                &mut writer,
                &IpcResponse {
                    ok: true,
                    message: Some("subscribed".into()),
                    status: None,
                },
            )
            .await?;
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    ev = event_rx.recv() => {
                        match ev {
                            Ok(event) => {
                                if write_json_line(&mut writer, &event).await.is_err() {
                                    break;
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                }
            }
        }
    }

    Ok(())
}

async fn write_json_line<W: AsyncWriteExt + Unpin, T: Serialize>(
    writer: &mut W,
    val: &T,
) -> io::Result<()> {
    let mut line = serde_json::to_string(val)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    line.push('\n');
    writer.write_all(line.as_bytes()).await?;
    writer.flush().await
}

/// Send a single JSON-lines request to a running daemon's Unix socket.
pub async fn send_ipc_request(socket_path: &Path, req: &IpcRequest) -> io::Result<IpcResponse> {
    let stream = UnixStream::connect(socket_path).await?;
    let (reader, mut writer) = stream.into_split();
    write_json_line(&mut writer, req).await?;
    let mut lines = BufReader::new(reader).lines();
    let Some(line) = lines.next_line().await? else {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "IPC server closed connection without responding",
        ));
    };
    serde_json::from_str(&line).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}
