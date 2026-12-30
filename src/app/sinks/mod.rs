//! Output sink trait and built-in sinks (`LinePrinterSink`, `LiveDashboardSink`, `IpcBroadcastSink`, `AlertEngineSink`, `NightscoutSink`).

pub mod alerts;
pub mod nightscout;

use std::collections::BTreeMap;
use std::io::Write;

use tokio::sync::broadcast;

use crate::app::ipc::IpcEvent;

use crate::dashboard::{
    format_live_frame_sized, is_stdout_tty, render_dashboard, terminal_size, DashboardMeta,
    DashboardOptions,
};
use crate::devices::{LinkStatus, PairingProgress};
use crate::domain::pump::BolusEvent;
use crate::domain::source::SourceKind;
use crate::protocol::G7GlucoseReading;
use crate::storage::{resolve_saved_sensor, G7State};
use crate::store::SugarDb;

const DASH_MAX_READINGS: usize = 10_080;
const DASH_MAX_BOLUSES: usize = 5_000;

/// Events fanned out from `app::Runtime` after persistence & deduplication.
#[derive(Debug, Clone)]
pub enum DomainEvent {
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
        status: LinkStatus,
    },
    PairingChanged {
        source: SourceKind,
        progress: PairingProgress,
    },
    StatusNote {
        source: SourceKind,
        message: String,
    },
    StateUpdated,
}

#[allow(async_fn_in_trait)]
pub trait Sink: Send {
    async fn handle(&mut self, event: &DomainEvent) -> anyhow::Result<()>;
}

/// Prints newly recorded glucose readings and health notes to stdout.
pub struct LinePrinterSink {
    use_mmol: bool,
}

impl LinePrinterSink {
    pub fn new(use_mmol: bool) -> Self {
        Self { use_mmol }
    }
}

impl Sink for LinePrinterSink {
    async fn handle(&mut self, event: &DomainEvent) -> anyhow::Result<()> {
        match event {
            DomainEvent::NewReadings { items, .. } => {
                let mut out = std::io::stdout().lock();
                for r in items {
                    writeln!(out, "{}", r.format_line(self.use_mmol))?;
                }
                out.flush()?;
            }
            DomainEvent::StatusNote { message, .. } => {
                let mut out = std::io::stdout().lock();
                writeln!(out, "{message}")?;
                out.flush()?;
            }
            _ => {}
        }
        Ok(())
    }
}

/// Live terminal dashboard sink backed by `SugarDb`.
pub struct LiveDashboardSink {
    db: SugarDb,
    use_mmol: bool,
    use_color: bool,
    use_alt_screen: bool,
    readings: Vec<G7GlucoseReading>,
    boluses: Vec<BolusEvent>,
    statuses: BTreeMap<SourceKind, String>,
    last_frame: String,
}

impl LiveDashboardSink {
    pub fn new(
        db: SugarDb,
        use_mmol: bool,
        readings: Vec<G7GlucoseReading>,
        boluses: Vec<BolusEvent>,
    ) -> Self {
        let is_tty = is_stdout_tty();
        Self {
            db,
            use_mmol,
            use_color: is_tty,
            use_alt_screen: is_tty,
            readings,
            boluses,
            statuses: BTreeMap::new(),
            last_frame: String::new(),
        }
    }

    fn render(&mut self) -> anyhow::Result<()> {
        let pump = self.db.latest_pump_state(None).ok().flatten();
        let active_sources = self.db.active_sources().unwrap_or_default();
        let active_source = if active_sources.contains(&SourceKind::Tandem) && pump.is_some() {
            Some("tandem".to_string())
        } else if active_sources.contains(&SourceKind::G7) {
            Some("g7".to_string())
        } else {
            active_sources.iter().next().map(|s| s.to_string())
        };
        let st = G7State {
            sensors: self.db.all_sensors().unwrap_or_default(),
            active_sensor: self.db.get_active_sensor().ok().flatten(),
            active_source,
            pump,
            daemon_pid: self.db.get_daemon_pid().ok().flatten(),
            pair_request: self.db.load_pair_request().ok().flatten(),
            extra: BTreeMap::new(),
        };
        let (code, target_name, target_addr) = resolve_saved_sensor(&st, None, None, None);
        let sensor = target_addr
            .as_deref()
            .and_then(|a| st.sensors.get(a).cloned());
        let meta = DashboardMeta::from_state(sensor, target_name, target_addr, code)
            .with_pair_request(st.pair_request.clone())
            .with_pump(st.pump.clone())
            .with_active_source(st.active_source.clone());

        let status_summary = if self.statuses.is_empty() {
            None
        } else {
            Some(
                self.statuses
                    .iter()
                    .map(|(k, v)| format!("{k}: {v}"))
                    .collect::<Vec<_>>()
                    .join(" | "),
            )
        };
        let (_, term_r) = terminal_size();
        let frame = render_dashboard(
            &self.readings,
            &meta,
            &DashboardOptions {
                status_line: status_summary.as_deref(),
                now: None,
                use_color: self.use_color,
                use_mmol: self.use_mmol,
                cols: None,
                rows: Some(term_r),
                boluses: &self.boluses,
            },
        );
        if frame == self.last_frame {
            return Ok(());
        }
        self.last_frame = frame.clone();
        let mut out = std::io::stdout().lock();
        if self.use_alt_screen {
            out.write_all(format_live_frame_sized(&frame, Some(term_r)).as_bytes())?;
        } else {
            writeln!(out, "{frame}")?;
        }
        out.flush()?;
        Ok(())
    }
}

impl Sink for LiveDashboardSink {
    async fn handle(&mut self, event: &DomainEvent) -> anyhow::Result<()> {
        match event {
            DomainEvent::NewReadings { items, .. } => {
                self.readings.extend(items.iter().cloned());
                crate::domain::sort_readings(&mut self.readings);
                if self.readings.len() > DASH_MAX_READINGS {
                    let drop_n = self.readings.len() - DASH_MAX_READINGS;
                    self.readings.drain(..drop_n);
                }
            }
            DomainEvent::NewBoluses { items, .. } => {
                self.boluses.extend(items.iter().cloned());
                self.boluses
                    .sort_by(|a, b| a.timestamp_utc.cmp(&b.timestamp_utc));
                if self.boluses.len() > DASH_MAX_BOLUSES {
                    let drop_n = self.boluses.len() - DASH_MAX_BOLUSES;
                    self.boluses.drain(..drop_n);
                }
            }
            DomainEvent::LinkChanged { source, status } => {
                self.statuses.insert(source.clone(), status.short_label());
            }
            DomainEvent::PairingChanged { source, progress } => {
                let msg = match progress {
                    PairingProgress::Scanning { message }
                    | PairingProgress::Connecting { message }
                    | PairingProgress::Bonded { message, .. }
                    | PairingProgress::Failed { message } => message.clone(),
                    PairingProgress::Cancelled => "pairing cancelled".into(),
                };
                self.statuses.insert(source.clone(), msg);
            }
            DomainEvent::StateUpdated | DomainEvent::StatusNote { .. } => {}
        }
        self.render()
    }
}

/// Broadcasts `DomainEvent`s as `IpcEvent`s to all connected Unix-socket subscribers.
pub struct IpcBroadcastSink {
    tx: broadcast::Sender<IpcEvent>,
}

impl IpcBroadcastSink {
    pub fn new(tx: broadcast::Sender<IpcEvent>) -> Self {
        Self { tx }
    }
}

impl Sink for IpcBroadcastSink {
    async fn handle(&mut self, event: &DomainEvent) -> anyhow::Result<()> {
        let _ = self.tx.send(IpcEvent::from(event));
        Ok(())
    }
}

/// Composes two sinks sequentially so `Runtime` fans out to UI + IPC / alerts / Nightscout.
pub struct CompositeSink<A, B> {
    pub primary: A,
    pub secondary: B,
}

impl<A, B> CompositeSink<A, B> {
    pub fn new(primary: A, secondary: B) -> Self {
        Self { primary, secondary }
    }
}

impl<A: Sink, B: Sink> Sink for CompositeSink<A, B> {
    async fn handle(&mut self, event: &DomainEvent) -> anyhow::Result<()> {
        let _ = self.primary.handle(event).await;
        let _ = self.secondary.handle(event).await;
        Ok(())
    }
}
