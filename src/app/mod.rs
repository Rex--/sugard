//! Application orchestration layer: config, control plane, Unix-socket IPC, sinks, and multi-source runtime.

pub mod config;
pub mod control;
pub mod ipc;
pub mod runtime;
pub mod sinks;

pub use config::{parse_sources, RuntimeConfig};
pub use control::{
    drain_commands, enqueue_command, new_pair_g7_command, new_pair_pump_command, ControlCommand,
};
pub use ipc::{send_ipc_request, IpcEvent, IpcRequest, IpcResponse, IpcServer, IpcStatusSnapshot};
pub use runtime::{run_event_loop, run_runtime};
pub use sinks::alerts::{AlertConfig, AlertEngineSink, AlertEvent, AlertKind};
pub use sinks::nightscout::{NightscoutCursor, NightscoutEntry, NightscoutSink, NightscoutTreatment};
pub use sinks::{
    CompositeSink, DomainEvent, IpcBroadcastSink, LinePrinterSink, LiveDashboardSink, Sink,
};
