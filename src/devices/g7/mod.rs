//! Dexcom G7 device driver and pure wake/pairing controllers.

pub mod driver;
pub mod pairing;
pub mod wake;

pub use driver::G7Driver;
pub use pairing::{PairingController, SavedTarget};
pub use wake::sleep_seconds_until_next_wake;
