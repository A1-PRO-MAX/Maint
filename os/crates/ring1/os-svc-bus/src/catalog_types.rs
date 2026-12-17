//! Data-Oriented Hot/Cold SoA descriptor types for `ServiceCatalog`.

use os_abi::native_bus::NativeOperationSpec;

/// Lifecycle state of a registered Ring 1 native service domain.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatalogRouteState {
    Starting = 0,
    Ready = 1,
    Draining = 2,
    Stopped = 3,
    Revoked = 4,
}

/// Cursor bound strictly to `(catalog_epoch, session_badge, offset)` so stale or cross-session
/// pagination fails closed immediately.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiscoveryCursor {
    pub catalog_epoch: u64,
    pub session_badge: u64,
    pub offset: u16,
}

pub const MAX_OPS_PER_SERVICE: usize = 8;

/// Hot service routing header (`16 B`, L1-cache-dense AoS/SoA slice).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceHotEntry {
    pub generation: u64,
    pub domain_id: u16,
    pub op_count: u8,
    pub state: CatalogRouteState,
    pub occupied: bool,
    pub reserved: [u8; 3],
}

/// Hot operation capability filter entry (`16 B`: filters route/discover without touching cold specs).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpHotEntry {
    pub operation_id: u32,
    pub required_cap_rights: u32,
    pub domain_id: u16,
    pub max_args_bytes: u16,
    pub required_tier: u8,
    pub supports_preview: bool,
    pub active: bool,
    pub reserved: u8,
}

const _: () = {
    assert!(core::mem::size_of::<ServiceHotEntry>() <= 16);
    assert!(core::mem::size_of::<OpHotEntry>() <= 16);
};

impl ServiceHotEntry {
    pub(crate) const fn empty() -> Self {
        Self {
            generation: 0,
            domain_id: 0,
            op_count: 0,
            state: CatalogRouteState::Stopped,
            occupied: false,
            reserved: [0u8; 3],
        }
    }
}

impl OpHotEntry {
    pub(crate) const fn empty() -> Self {
        Self {
            operation_id: 0,
            required_cap_rights: 0,
            domain_id: 0,
            max_args_bytes: 0,
            required_tier: 0,
            supports_preview: false,
            active: false,
            reserved: 0,
        }
    }

    pub(crate) const fn from_spec(spec: &NativeOperationSpec) -> Self {
        Self {
            operation_id: spec.operation_id,
            required_cap_rights: spec.required_cap_rights,
            domain_id: spec.domain_id,
            max_args_bytes: spec.max_args_bytes,
            required_tier: spec.required_tier,
            supports_preview: spec.supports_preview,
            active: true,
            reserved: 0,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ServiceColdSlot {
    pub(crate) owner_domain_id: u32,
    pub(crate) ops: [NativeOperationSpec; MAX_OPS_PER_SERVICE],
}

pub(crate) const fn blank_op() -> NativeOperationSpec {
    NativeOperationSpec {
        domain_id: 0,
        operation_id: 0,
        required_tier: 0,
        manifest_flags: 0,
        required_cap_rights: 0,
        required_cap_kind: 0,
        supports_preview: false,
        idempotent: false,
        max_args_bytes: 0,
        schema_sha256: [0u8; 32],
        name: [0u8; 48],
        name_len: 0,
    }
}

impl ServiceColdSlot {
    pub(crate) const fn empty() -> Self {
        Self {
            owner_domain_id: 0,
            ops: [const { blank_op() }; MAX_OPS_PER_SERVICE],
        }
    }
}
