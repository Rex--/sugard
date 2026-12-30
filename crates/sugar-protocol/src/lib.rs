//! Pure sans-IO protocol layer: shared crypto, Dexcom G7 codecs, and read-only Tandem codecs.
//!
//! Zero dependencies on `tokio`, `zbus`, or BlueZ.

pub mod crypto;
pub mod g7;
pub mod tandem;

pub use g7::*;
