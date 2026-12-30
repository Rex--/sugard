//! BlueZ D-Bus transport adapter.

pub mod coordinator;
pub mod link;

pub use coordinator::{AdapterCoordinator, DiscoveryRefCounter};
pub use link::{GattLink, G7_LINK_SPEC, TANDEM_LINK_SPEC};
