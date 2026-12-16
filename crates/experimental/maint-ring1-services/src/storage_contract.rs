//! Storage Contract First (`StoragePurposeCap`): mandatory purpose classification,
//! redundancy ceiling enforcement, quota checks, TTL expiration policy, and NVMe FDP
//! Reclaim Unit Handle (RUH) lifetime segregation (`#![no_std]`, zero alloc).

use maint_ring0_abi::error::KernelErrorCode;

use crate::storage_types::StorageClass;

/// Explicit purpose classification required for every managed Ring 1 storage write.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoragePurpose {
    /// Rebuildable caches (strictly `R1Single`, reclaimable under pressure).
    Cache = 1,
    /// Ephemeral scratch / staging buffers (strictly `R1Single`, reclaimable).
    Scratch = 2,
    /// Critical persistent system/service state (strictly `R2Dual`, never auto-reclaimed).
    State = 3,
    /// User documents and durable personal datasets (strictly `R2Dual`, never auto-reclaimed).
    UserData = 4,
    /// Structured append-only operational logs (class chosen per capability).
    Log = 5,
    /// Rebuildable build/CI artifacts (strictly `R1Single`, reclaimable).
    Artifact = 6,
    /// Large read-mostly AI model weights (strictly `R1Single`, reclaimable).
    Model = 7,
    /// Tamper-evident governance/audit ledger (strictly `R2Dual`, never auto-reclaimed).
    Ledger = 8,
    /// Device configuration/firmware calibration records (strictly `R2Dual`, never auto-reclaimed).
    Device = 9,
}

impl StoragePurpose {
    /// Default NVMe FDP Reclaim Unit Handle segregating data with distinct write/GC lifetimes.
    #[must_use]
    pub const fn default_fdp_ruh_id(self) -> u16 {
        self as u16
    }

    /// True for rebuildable purposes that MUST NOT consume critical `R2Dual` capacity.
    #[must_use]
    pub const fn requires_r1_single(self) -> bool {
        matches!(
            self,
            Self::Cache | Self::Scratch | Self::Artifact | Self::Model
        )
    }

    /// True for critical durable purposes that MUST reside on `R2Dual` across fault domains.
    #[must_use]
    pub const fn requires_r2_dual(self) -> bool {
        matches!(
            self,
            Self::State | Self::UserData | Self::Ledger | Self::Device
        )
    }
}

/// Validated placement metadata produced by [`StoragePurposeCap::validate_write`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidatedWritePlacement {
    pub storage_class: StorageClass,
    pub ttl_expires_tick: u64,
    pub reclaimable: bool,
    pub fdp_ruh_id: u16,
}

/// Capability binding a caller's storage writes to one explicit purpose, redundancy class,
/// quota ceiling, TTL expiration policy, and FDP RUH lifetime group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoragePurposeCap {
    pub purpose: StoragePurpose,
    pub allowed_class: StorageClass,
    pub max_quota_blocks: u64,
    pub default_ttl_ticks: u64,
    pub reclaimable_on_pressure: bool,
    pub fdp_ruh_id: u16,
}

impl StoragePurposeCap {
    /// Construct and validate a purpose capability; misclassified combinations fail closed.
    pub const fn new(
        purpose: StoragePurpose,
        allowed_class: StorageClass,
        max_quota_blocks: u64,
        default_ttl_ticks: u64,
        reclaimable_on_pressure: bool,
        fdp_ruh_id: u16,
    ) -> Result<Self, KernelErrorCode> {
        if max_quota_blocks == 0 || fdp_ruh_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if purpose.requires_r1_single() && !matches!(allowed_class, StorageClass::R1Single) {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if purpose.requires_r2_dual()
            && (!matches!(allowed_class, StorageClass::R2Dual) || reclaimable_on_pressure)
        {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if matches!(allowed_class, StorageClass::R2Dual) && reclaimable_on_pressure {
            return Err(KernelErrorCode::PermissionDenied);
        }
        Ok(Self {
            purpose,
            allowed_class,
            max_quota_blocks,
            default_ttl_ticks,
            reclaimable_on_pressure,
            fdp_ruh_id,
        })
    }

    #[must_use]
    pub const fn cache_cap(max_quota_blocks: u64, default_ttl_ticks: u64) -> Self {
        Self {
            purpose: StoragePurpose::Cache,
            allowed_class: StorageClass::R1Single,
            max_quota_blocks,
            default_ttl_ticks,
            reclaimable_on_pressure: true,
            fdp_ruh_id: StoragePurpose::Cache.default_fdp_ruh_id(),
        }
    }

    #[must_use]
    pub const fn scratch_cap(max_quota_blocks: u64, default_ttl_ticks: u64) -> Self {
        Self {
            purpose: StoragePurpose::Scratch,
            allowed_class: StorageClass::R1Single,
            max_quota_blocks,
            default_ttl_ticks,
            reclaimable_on_pressure: true,
            fdp_ruh_id: StoragePurpose::Scratch.default_fdp_ruh_id(),
        }
    }

    #[must_use]
    pub const fn artifact_cap(max_quota_blocks: u64, default_ttl_ticks: u64) -> Self {
        Self {
            purpose: StoragePurpose::Artifact,
            allowed_class: StorageClass::R1Single,
            max_quota_blocks,
            default_ttl_ticks,
            reclaimable_on_pressure: true,
            fdp_ruh_id: StoragePurpose::Artifact.default_fdp_ruh_id(),
        }
    }

    #[must_use]
    pub const fn state_cap(max_quota_blocks: u64) -> Self {
        Self {
            purpose: StoragePurpose::State,
            allowed_class: StorageClass::R2Dual,
            max_quota_blocks,
            default_ttl_ticks: 0,
            reclaimable_on_pressure: false,
            fdp_ruh_id: StoragePurpose::State.default_fdp_ruh_id(),
        }
    }

    #[must_use]
    pub const fn ledger_cap(max_quota_blocks: u64) -> Self {
        Self {
            purpose: StoragePurpose::Ledger,
            allowed_class: StorageClass::R2Dual,
            max_quota_blocks,
            default_ttl_ticks: 0,
            reclaimable_on_pressure: false,
            fdp_ruh_id: StoragePurpose::Ledger.default_fdp_ruh_id(),
        }
    }

    /// Validate an incoming storage write against purpose classification, redundancy class,
    /// quota ceiling, and trusted monotonic clock TTL calculation.
    pub fn validate_write(
        &self,
        requested_class: StorageClass,
        size_blocks: u64,
        current_used_blocks: u64,
        trusted_now_tick: Option<u64>,
    ) -> Result<ValidatedWritePlacement, KernelErrorCode> {
        // Re-validate capability invariants so forged struct literals cannot bypass policy.
        let _ = Self::new(
            self.purpose,
            self.allowed_class,
            self.max_quota_blocks,
            self.default_ttl_ticks,
            self.reclaimable_on_pressure,
            self.fdp_ruh_id,
        )?;
        if size_blocks == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if requested_class != self.allowed_class {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let next_used = current_used_blocks
            .checked_add(size_blocks)
            .ok_or(KernelErrorCode::QuotaExceeded)?;
        if next_used > self.max_quota_blocks {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let ttl_expires_tick = if self.default_ttl_ticks == 0 {
            0
        } else if let Some(now) = trusted_now_tick {
            now.saturating_add(self.default_ttl_ticks)
        } else {
            0
        };
        Ok(ValidatedWritePlacement {
            storage_class: self.allowed_class,
            ttl_expires_tick,
            reclaimable: self.reclaimable_on_pressure,
            fdp_ruh_id: self.fdp_ruh_id,
        })
    }
}
