//! Pure-Rust read-only Tandem t:slim X2 / Mobi BLE protocol (ported from `jwoglom/pumpX2`).
//!
//! Strictly read-only: only declares `AUTHORIZATION`, `CURRENT_STATUS`,
//! `QUALIFYING_EVENTS`, and `HISTORY_LOG` characteristics. Never touches `CONTROL`.

pub mod framing;
pub mod jpake;
pub mod messages;

pub const TANDEM_SERVICE_UUID: &str = "0000fdfb-0000-1000-8000-00805f9b34fb";
pub const CURRENT_STATUS_CHAR_UUID: &str = "7b83fff6-9f77-4e5c-8064-aae2c24838b9";
pub const QUALIFYING_EVENTS_CHAR_UUID: &str = "7b83fff7-9f77-4e5c-8064-aae2c24838b9";
pub const HISTORY_LOG_CHAR_UUID: &str = "7b83fff8-9f77-4e5c-8064-aae2c24838b9";
pub const AUTHORIZATION_CHAR_UUID: &str = "7b83fff9-9f77-4e5c-8064-aae2c24838b9";
