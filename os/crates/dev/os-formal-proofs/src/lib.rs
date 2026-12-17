//! Dedicated Kani symbolic verification harnesses for the independent `os/` workspace.

#![forbid(unsafe_code)]

#[cfg(kani)]
pub mod kani_ring0_tcb;

#[cfg(kani)]
pub mod kani_ring1_services;

/// Anchor references so `cargo clippy` keeps Kani-only crate dependencies live on host builds.
#[must_use]
pub const fn verified_os_surface_anchors() -> usize {
    core::mem::size_of::<os_abi::ZnsObjectZoneHintV2>()
        + core::mem::size_of::<os_tcb::cspace::CapEntry>()
        + core::mem::size_of::<os_ring1_services::storage_contract::StoragePurposeCap>()
        + core::mem::size_of::<os_wire_proto::JsonValue>()
        + core::mem::size_of::<os_mcp_bridge::McpSession>()
}
