//! `os-svc-governance`: CPL3 Ring 1 Governance Kernel service (`#![no_std]` + `alloc`,
//! `#![forbid(unsafe_code)]`, strictly architecture-neutral).
//!
//! Reuses the production OS-agnostic governance core crates (`maint-primitives`,
//! `maint-data-core`, `maint-governance-core`) strictly one-way and read-only as the new OS's
//! Ring 1 Governance Kernel:
//! - Policy compilation & monotonic anti-downgrade lowering (`GovernanceKernelProfileV1` ->
//!   sealed `os_abi::StaticPolicyDescV2`)
//! - Content-addressed object metadata bridge (`maint_data_core::ObjectMetaV1` <->
//!   `os_abi::ZnsObjectZoneHintV2`)
//! - 7-step durable-commit-before-ACK RFC 6962 Merkle audit sealer backed by
//!   `maint_governance_core::merkle::IncrementalMerkleAcc`

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

extern crate alloc;

pub mod audit_merkle;
pub mod audit_seal;
pub mod meta_bridge;
pub mod policy_bridge;

pub use audit_merkle::{
    AuditAckReceipt, AuditCommitOutcome, DurableAuditSinkPort, Ring1AuditMerkleBridge,
};
pub use meta_bridge::{
    apply_zns_hint_to_meta, object_meta_to_zns_hint, verify_meta_hint_consistency,
};
pub use policy_bridge::{
    GovernanceBridgeError, compile_profile_to_ring0, verify_anti_downgrade_dual,
};
