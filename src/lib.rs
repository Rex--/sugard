//! `sugard` — Pure-Rust Linux Dexcom G7 BLE reader, live terminal dashboard, and bar widget.

pub mod app;
pub mod ble;
pub mod devices;
pub mod storage;
pub mod store;
pub mod transport;
pub mod ui;

pub use sugar_domain as domain;
pub use sugar_protocol as protocol;
pub use sugar_protocol::g7::keks;
pub use ui::{bar, dashboard};
