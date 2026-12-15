//! Zero-JSON Ring 0 <-> Ring 1 binary governance gate and Plan 9 `kern.gov` synthetic domain provider.

pub mod gov_domain;
pub mod gov_gate;
mod gov_gate_compat;
mod gov_specs;

pub use gov_domain::GovernanceControlDomainProvider;
pub use gov_gate::Ring0GovernanceGate;
