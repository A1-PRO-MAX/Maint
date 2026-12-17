//! Canonical clustered `RING0_*` / `PCI_SPEC_*` SSOT constants for ABI v2.
//!
//! All cross-ring magics, boot handoff addresses, telemetry tags, domain/operation IDs,
//! open bus/driver-class IDs, loop quanta, and PCI-SIG specification constants live here.

pub mod boot;
pub mod crypto_domains;
pub mod device;
pub mod domains;
pub mod firmware;
pub mod kernel;
pub mod magic;
pub mod pci_spec;
pub mod telemetry;

/// Strict ABI version (single canonical wire version, no legacy aliases).
pub const RING0_ABI_VERSION: u16 = 2;

pub use boot::*;
pub use crypto_domains::*;
pub use device::*;
pub use domains::*;
pub use firmware::*;
pub use kernel::*;
pub use magic::*;
pub use pci_spec::*;
pub use telemetry::*;
