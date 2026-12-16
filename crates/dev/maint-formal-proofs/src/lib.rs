//! Dedicated non-production Kani symbolic verification harnesses and property/DST test suites.
//!
//! Keeps all 17 production crates' `src/` trees 100% free of `#[cfg(kani)]` and formal-proof code.
//! Run symbolically via `cargo kani -p maint-formal-proofs` (sharded in CI by module prefix).

#![forbid(unsafe_code)]

#[cfg(kani)]
pub mod kani_primitives_data;

#[cfg(kani)]
pub mod kani_gov_wire;

#[cfg(kani)]
pub mod kani_dedup_plan9;

#[cfg(kani)]
pub mod kani_ring0_tcb;

#[cfg(kani)]
pub mod kani_ring1_services;

/// Anchor references so `cargo clippy` does not flag Kani-only library dependencies on host builds.
#[must_use]
pub const fn verified_surface_anchors() -> usize {
    core::mem::size_of::<maint_remediate::dedup::EdgeCacheRecord>()
        + core::mem::size_of::<maint_ring0_tcb::cspace::CapEntry>()
        + core::mem::size_of::<maint_ring0_wire_proto::JsonValue>()
        + core::mem::size_of::<maint_ring0_mcp_bridge::McpSession>()
        + core::mem::size_of::<maint_ring1_services::storage_contract::StoragePurposeCap>()
        + core::mem::size_of::<maint_primitives::ring_cursor::SpscCursorModel<8>>()
        + core::mem::size_of::<maint_data_core::object_meta::ObjectMetaV1>()
        + core::mem::size_of::<maint_ring0_abi::ZnsObjectZoneHintV2>()
        + core::mem::size_of::<maint_protocol::LimitedStringWriter>()
        + core::mem::size_of::<maint_governance_core::BlastRadiusBudget>()
        + core::mem::size_of::<maint_governance::GovernanceKernel>()
        + core::mem::size_of::<maint_core::logging::storm_guard::LogStormGuard>()
}
