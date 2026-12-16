//! Strict V2 policy commit and budget context descriptors (CRC32C sealed).

use crate::codec::{crc32c_abi, read_u16_le, read_u32_le, read_u64_le, write_bytes};
use crate::constants::{
    RING0_ABI_VERSION, RING0_BUDGET_CTX_MAGIC, RING0_GOV_POLICY_MAGIC, RING0_POLICY_COMMIT_APPLY,
    RING0_POLICY_COMMIT_BREAK_GLASS, RING0_POLICY_COMMIT_ROLLBACK,
};
use crate::error::KernelErrorCode;

/// 224 B policy commit descriptor (apply/rollback/break-glass audit binding).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GovPolicyCommitDescV2 {
    pub magic: u32,
    pub abi_version: u16,
    pub commit_kind: u8,
    pub enforce_zero_pty: u8,
    pub fail_closed_ledger: u8,
    pub reserved0: [u8; 3],
    pub reserved_pad0: u32,
    pub policy_epoch: u64,
    pub prev_epoch: u64,
    pub actor_badge: u64,
    pub admin_cap_id: u32,
    pub admin_cap_generation: u32,
    pub approval_id: u64,
    pub profile_sha256: [u8; 32],
    pub prev_policy_sha256: [u8; 32],
    pub args_sha256: [u8; 32],
    pub issued_tick: u64,
    pub expires_tick: u64,
    pub receipt_seq: u64,
    pub reserved1: u64,
    pub reserved2: [u8; 36],
    pub crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<GovPolicyCommitDescV2>() == 224);
    assert!(core::mem::align_of::<GovPolicyCommitDescV2>() == 8);
    assert!(core::mem::offset_of!(GovPolicyCommitDescV2, policy_epoch) == 16);
    assert!(core::mem::offset_of!(GovPolicyCommitDescV2, crc32c) == 220);
};

impl GovPolicyCommitDescV2 {
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 224] {
        let mut out = [0u8; 224];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(
            &mut out,
            6,
            &[
                self.commit_kind,
                self.enforce_zero_pty,
                self.fail_closed_ledger,
            ],
        );
        let _ = write_bytes(&mut out, 9, &self.reserved0);
        let _ = write_bytes(&mut out, 12, &self.reserved_pad0.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.policy_epoch.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.prev_epoch.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.actor_badge.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.admin_cap_id.to_le_bytes());
        let _ = write_bytes(&mut out, 44, &self.admin_cap_generation.to_le_bytes());
        let _ = write_bytes(&mut out, 48, &self.approval_id.to_le_bytes());
        let _ = write_bytes(&mut out, 56, &self.profile_sha256);
        let _ = write_bytes(&mut out, 88, &self.prev_policy_sha256);
        let _ = write_bytes(&mut out, 120, &self.args_sha256);
        let _ = write_bytes(&mut out, 152, &self.issued_tick.to_le_bytes());
        let _ = write_bytes(&mut out, 160, &self.expires_tick.to_le_bytes());
        let _ = write_bytes(&mut out, 168, &self.receipt_seq.to_le_bytes());
        let _ = write_bytes(&mut out, 176, &self.reserved1.to_le_bytes());
        let _ = write_bytes(&mut out, 184, &self.reserved2);
        let crc = crc32c_abi(&out[..220]);
        let _ = write_bytes(&mut out, 220, &crc.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 224]) -> Self {
        let mut reserved0 = [0u8; 3];
        let _ = write_bytes(&mut reserved0, 0, &buf[9..12]);
        let mut profile_sha256 = [0u8; 32];
        let mut prev_policy_sha256 = [0u8; 32];
        let mut args_sha256 = [0u8; 32];
        let mut reserved2 = [0u8; 36];
        let _ = write_bytes(&mut profile_sha256, 0, &buf[56..88]);
        let _ = write_bytes(&mut prev_policy_sha256, 0, &buf[88..120]);
        let _ = write_bytes(&mut args_sha256, 0, &buf[120..152]);
        let _ = write_bytes(&mut reserved2, 0, &buf[184..220]);
        Self {
            magic: read_u32_le(buf, 0),
            abi_version: read_u16_le(buf, 4),
            commit_kind: *buf.get(6).unwrap_or(&0),
            enforce_zero_pty: *buf.get(7).unwrap_or(&0),
            fail_closed_ledger: *buf.get(8).unwrap_or(&0),
            reserved0,
            reserved_pad0: read_u32_le(buf, 12),
            policy_epoch: read_u64_le(buf, 16),
            prev_epoch: read_u64_le(buf, 24),
            actor_badge: read_u64_le(buf, 32),
            admin_cap_id: read_u32_le(buf, 40),
            admin_cap_generation: read_u32_le(buf, 44),
            approval_id: read_u64_le(buf, 48),
            profile_sha256,
            prev_policy_sha256,
            args_sha256,
            issued_tick: read_u64_le(buf, 152),
            expires_tick: read_u64_le(buf, 160),
            receipt_seq: read_u64_le(buf, 168),
            reserved1: read_u64_le(buf, 176),
            reserved2,
            crc32c: read_u32_le(buf, 220),
        }
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != RING0_GOV_POLICY_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != RING0_ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if !matches!(
            self.commit_kind,
            RING0_POLICY_COMMIT_APPLY
                | RING0_POLICY_COMMIT_ROLLBACK
                | RING0_POLICY_COMMIT_BREAK_GLASS
        ) {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.enforce_zero_pty != 1 || self.fail_closed_ledger != 1 {
            return Err(KernelErrorCode::InvalidPolicy);
        }
        if is_all_zero(&self.profile_sha256) || is_all_zero(&self.args_sha256) {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.reserved0.iter().any(|b| *b != 0)
            || self.reserved_pad0 != 0
            || self.reserved1 != 0
            || self.reserved2.iter().any(|b| *b != 0)
        {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        let bytes = self.to_le_bytes();
        if crc32c_abi(&bytes[..220]) != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}

/// 128 B budget context descriptor.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetContextDescV2 {
    pub magic: u32,
    pub abi_version: u16,
    pub flags: u16,
    pub id: u32,
    pub generation: u32,
    pub owner_domain_id: u32,
    pub parent_id: u32,
    pub parent_generation: u32,
    pub reserved0: u32,
    pub epoch: u64,
    pub max_targets: u64,
    pub max_bytes: u64,
    pub max_deletes: u64,
    pub max_subprocesses: u32,
    pub reserved1: u32,
    pub time_quota_ticks: u64,
    pub consumed_targets: u64,
    pub consumed_bytes: u64,
    pub consumed_deletes: u64,
    pub consumed_subprocesses: u32,
    pub reserved2: u32,
    pub reserved3: u64,
    pub crc32c: u32,
    pub reserved4: u32,
}

const _: () = {
    assert!(core::mem::size_of::<BudgetContextDescV2>() == 128);
    assert!(core::mem::align_of::<BudgetContextDescV2>() == 8);
    assert!(core::mem::offset_of!(BudgetContextDescV2, crc32c) == 120);
};

impl BudgetContextDescV2 {
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 128] {
        let mut out = [0u8; 128];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.flags.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.id.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.generation.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.owner_domain_id.to_le_bytes());
        let _ = write_bytes(&mut out, 20, &self.parent_id.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.parent_generation.to_le_bytes());
        let _ = write_bytes(&mut out, 28, &self.reserved0.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.epoch.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.max_targets.to_le_bytes());
        let _ = write_bytes(&mut out, 48, &self.max_bytes.to_le_bytes());
        let _ = write_bytes(&mut out, 56, &self.max_deletes.to_le_bytes());
        let _ = write_bytes(&mut out, 64, &self.max_subprocesses.to_le_bytes());
        let _ = write_bytes(&mut out, 68, &self.reserved1.to_le_bytes());
        let _ = write_bytes(&mut out, 72, &self.time_quota_ticks.to_le_bytes());
        let _ = write_bytes(&mut out, 80, &self.consumed_targets.to_le_bytes());
        let _ = write_bytes(&mut out, 88, &self.consumed_bytes.to_le_bytes());
        let _ = write_bytes(&mut out, 96, &self.consumed_deletes.to_le_bytes());
        let _ = write_bytes(&mut out, 104, &self.consumed_subprocesses.to_le_bytes());
        let _ = write_bytes(&mut out, 108, &self.reserved2.to_le_bytes());
        let _ = write_bytes(&mut out, 112, &self.reserved3.to_le_bytes());
        let _ = write_bytes(&mut out, 124, &self.reserved4.to_le_bytes());
        let crc = crc32c_abi(&out[..120]);
        let _ = write_bytes(&mut out, 120, &crc.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 128]) -> Self {
        Self {
            magic: read_u32_le(buf, 0),
            abi_version: read_u16_le(buf, 4),
            flags: read_u16_le(buf, 6),
            id: read_u32_le(buf, 8),
            generation: read_u32_le(buf, 12),
            owner_domain_id: read_u32_le(buf, 16),
            parent_id: read_u32_le(buf, 20),
            parent_generation: read_u32_le(buf, 24),
            reserved0: read_u32_le(buf, 28),
            epoch: read_u64_le(buf, 32),
            max_targets: read_u64_le(buf, 40),
            max_bytes: read_u64_le(buf, 48),
            max_deletes: read_u64_le(buf, 56),
            max_subprocesses: read_u32_le(buf, 64),
            reserved1: read_u32_le(buf, 68),
            time_quota_ticks: read_u64_le(buf, 72),
            consumed_targets: read_u64_le(buf, 80),
            consumed_bytes: read_u64_le(buf, 88),
            consumed_deletes: read_u64_le(buf, 96),
            consumed_subprocesses: read_u32_le(buf, 104),
            reserved2: read_u32_le(buf, 108),
            reserved3: read_u64_le(buf, 112),
            crc32c: read_u32_le(buf, 120),
            reserved4: read_u32_le(buf, 124),
        }
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != RING0_BUDGET_CTX_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != RING0_ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if self.id == 0 || self.generation == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.flags != 0
            || self.reserved0 != 0
            || self.reserved1 != 0
            || self.reserved2 != 0
            || self.reserved3 != 0
            || self.reserved4 != 0
        {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if self.parent_id != 0 && self.parent_generation == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.consumed_targets > self.max_targets
            || self.consumed_bytes > self.max_bytes
            || self.consumed_deletes > self.max_deletes
            || self.consumed_subprocesses > self.max_subprocesses
        {
            return Err(KernelErrorCode::BudgetExhausted);
        }
        let bytes = self.to_le_bytes();
        if crc32c_abi(&bytes[..120]) != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}

#[inline]
#[must_use]
fn is_all_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|b| *b == 0)
}
