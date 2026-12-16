//! Capability entry, slot state, and 64-epoch bitmap primitives (zero-alloc).

use maint_ring0_abi::cap_obj::rights_mask_allowed_for_kind;
use maint_ring0_abi::constants::{RING0_CAP_FLAG_LIVE, RING0_OBJ_KIND_MAX};
use maint_ring0_abi::error::KernelErrorCode;

/// Sentinel cap id meaning "no capability" / null slot reference.
pub const NO_CAP: u32 = 0;

/// Sentinel cap id value that permanently retires a slot (zero-ABA guarantee).
pub const CAP_ID_RETIRED: u32 = u32::MAX;

/// Maximum number of distinct revocation epochs tracked per slot before fail-closed abort.
pub const MAX_EPOCH_WINDOW: u64 = 64;

/// Lifecycle state of a capability slot (retired slots never become allocatable again).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotState {
    Empty,
    Live,
    Retired,
}

/// One live kernel capability descriptor stored in a [`super::CNode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapEntry {
    pub cap_id: u32,
    pub generation: u32,
    pub kind: u16,
    pub owner_domain_id: u32,
    pub rights: u32,
    pub flags: u16,
    pub badge: u64,
    pub object_ref: u64,
    pub parent_cap_id: u32,
    pub parent_generation: u32,
    pub revocation_epoch: u64,
    pub uri_sha256_prefix: u64,
}

impl CapEntry {
    /// Construct a zeroed default entry (not live).
    #[must_use]
    pub const fn zeroed() -> Self {
        Self {
            cap_id: NO_CAP,
            generation: 0,
            kind: 0,
            owner_domain_id: 0,
            rights: 0,
            flags: 0,
            badge: 0,
            object_ref: 0,
            parent_cap_id: NO_CAP,
            parent_generation: 0,
            revocation_epoch: 0,
            uri_sha256_prefix: 0,
        }
    }

    /// Structural validation against the canonical ABI kind/rights matrix.
    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.cap_id == NO_CAP || self.cap_id == CAP_ID_RETIRED {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.kind == 0 || self.kind > RING0_OBJ_KIND_MAX {
            return Err(KernelErrorCode::InvalidObjectKind);
        }
        let Some(allowed) = rights_mask_allowed_for_kind(self.kind) else {
            return Err(KernelErrorCode::InvalidObjectKind);
        };
        if self.rights == 0 || (self.rights & !allowed) != 0 {
            return Err(KernelErrorCode::InvalidRights);
        }
        if (self.flags & !RING0_CAP_FLAG_LIVE) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        Ok(())
    }

    #[must_use]
    pub const fn is_live_flag(&self) -> bool {
        (self.flags & RING0_CAP_FLAG_LIVE) != 0
    }
}

/// Fixed 64-epoch revocation bitmap: marks up to 64 distinct epochs, then fails closed
/// with [`KernelErrorCode::EpochBitmapFull`] (no silent wraparound / ABA).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EpochBitmap {
    base: u64,
    bits: u64,
    initialized: bool,
}

impl EpochBitmap {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            base: 0,
            bits: 0,
            initialized: false,
        }
    }

    #[must_use]
    pub const fn saturated(&self) -> bool {
        self.initialized && self.bits == u64::MAX
    }

    #[must_use]
    pub const fn window_len() -> u64 {
        MAX_EPOCH_WINDOW
    }

    /// Record `epoch` in the bitmap. Epochs outside the 64-wide window fail closed.
    pub fn mark(&mut self, epoch: u64) -> Result<(), KernelErrorCode> {
        if !self.initialized {
            self.base = epoch;
            self.bits = 1;
            self.initialized = true;
            return Ok(());
        }
        if epoch < self.base {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        let delta = epoch - self.base;
        if delta >= MAX_EPOCH_WINDOW {
            return Err(KernelErrorCode::EpochBitmapFull);
        }
        self.bits |= 1u64 << delta;
        Ok(())
    }

    #[must_use]
    pub const fn contains(&self, epoch: u64) -> bool {
        if !self.initialized || epoch < self.base {
            return false;
        }
        let delta = epoch - self.base;
        delta < MAX_EPOCH_WINDOW && (self.bits & (1u64 << delta)) != 0
    }
}
