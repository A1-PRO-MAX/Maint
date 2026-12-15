//! Capability slot entry, error types, and 1:1 `CapSlotDescV1` ABI export helpers.

use alloc::string::String;
use core::fmt;
use maint_ring0_abi::{CAP_FLAG_LIVE, CAP_FLAG_RETIRED_EXHAUSTED, CAP_FLAG_REVOKED, CapSlotDescV1};

/// Default bounded capacity of a kernel domain capability table.
pub const DEFAULT_CAP_TABLE_CAPACITY: usize = 256;

/// Bounded ring capacity for out-of-order revoked epochs (zero heap allocation in Ring 0).
pub(super) const MAX_TRACKED_REVOKED_EPOCHS: usize = 64;

pub(super) const NONE_IDX: u32 = u32::MAX;

/// Typed errors returned by [`super::CapTable`] operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapTableError {
    TableFull,
    InvalidCapId,
    StaleGeneration,
    Revoked,
    RetiredExhausted,
    EpochRevoked,
    InsufficientRights,
}

impl fmt::Display for CapTableError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TableFull => write!(f, "kernel capability table full"),
            Self::InvalidCapId => write!(f, "invalid capability slot id"),
            Self::StaleGeneration => write!(f, "stale capability handle generation"),
            Self::Revoked => write!(f, "capability handle has been revoked"),
            Self::RetiredExhausted => {
                write!(
                    f,
                    "capability slot generation exhausted (permanently retired)"
                )
            }
            Self::EpochRevoked => write!(f, "capability revocation epoch has been invalidated"),
            Self::InsufficientRights => write!(f, "capability handle lacks required rights"),
        }
    }
}

/// In-kernel capability table entry mirroring [`CapSlotDescV1`] with intrusive seL4 CDT links.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapSlotEntry {
    pub cap_id: u64,
    pub parent_cap_id: u64,
    pub parent_generation: u32,
    pub object_ref: u64,
    pub len_bytes: u64,
    pub generation: u32,
    pub rights_mask: u32,
    pub owner_domain_id: u32,
    pub revocation_epoch: u32,
    pub cap_kind: u16,
    pub flags: u16,
    pub mime_type: String,
    // Intrusive CDT & O(1) free-list index links (`NONE_IDX == u32::MAX`).
    pub(super) parent_idx: u32,
    pub(super) first_child: u32,
    pub(super) next_sibling: u32,
    pub(super) prev_sibling: u32,
    pub(super) next_free: u32,
}

impl CapSlotEntry {
    #[inline]
    #[must_use]
    pub const fn is_live(&self) -> bool {
        (self.flags & CAP_FLAG_LIVE) != 0
            && (self.flags & (CAP_FLAG_REVOKED | CAP_FLAG_RETIRED_EXHAUSTED)) == 0
    }

    #[inline]
    #[must_use]
    pub const fn is_retired_exhausted(&self) -> bool {
        (self.flags & CAP_FLAG_RETIRED_EXHAUSTED) != 0
    }

    /// Export a sealed 64-byte `#[repr(C)]` [`CapSlotDescV1`] for Ring 0/1 ABI inspection.
    #[must_use]
    pub fn to_abi_desc(&self) -> CapSlotDescV1 {
        let mut desc = CapSlotDescV1 {
            cap_id: self.cap_id,
            parent_cap_id: self.parent_cap_id,
            object_ref: self.object_ref,
            len_bytes: self.len_bytes,
            generation: self.generation,
            rights_mask: self.rights_mask,
            owner_domain_id: self.owner_domain_id,
            revocation_epoch: self.revocation_epoch,
            cap_kind: self.cap_kind,
            flags: self.flags,
            parent_generation: self.parent_generation,
            slot_crc32c: 0,
            pad: 0,
        };
        desc.seal();
        desc
    }
}
