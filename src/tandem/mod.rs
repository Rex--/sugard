//! Pure-Rust read-only Tandem t:slim X2 / Mobi BLE protocol (ported from `jwoglom/pumpX2`).
//!
//! Strictly read-only: only interacts with `AUTHORIZATION`, `CURRENT_STATUS`,
//! `QUALIFYING_EVENTS`, and `HISTORY_LOG` characteristics. Never writes to `CONTROL`.

pub mod ble;
pub mod framing;
pub mod jpake;
pub mod messages;
