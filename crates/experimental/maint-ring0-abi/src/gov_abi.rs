//! Zero-JSON cross-ring governance descriptors (`BlastRadiusBudgetV1`, `GovRequestDescV1`,
//! `GovVerdictDescV1`, `GovPolicyCommitDescV1`) with deterministic CRC32C sealing.

use crate::codec::{crc32c_abi, read_u16_le, read_u32_le, read_u64_le, write_bytes};
use crate::constants::{
    GOV_FLAG_ALL, GOV_POLICY_MAGIC, GOV_REQ_MAGIC, GOV_VERDICT_MAGIC, POLICY_COMMIT_ALL,
    RUSTOS_ABI_VERSION_V1,
};

/// 6. Fixed-width quantitative blast-radius budget embedded in cross-ring governance requests (exact 32 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlastRadiusBudgetV1 {
    pub max_targets: u64,
    pub max_bytes: u64,
    pub max_deletes: u64,
    pub max_subprocesses: u32,
    pub flags: u32,
}

const _: () = assert!(core::mem::size_of::<BlastRadiusBudgetV1>() == 32);
const _: () = assert!(core::mem::align_of::<BlastRadiusBudgetV1>() == 8);

impl BlastRadiusBudgetV1 {
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        write_bytes(&mut out, 0, &self.max_targets.to_le_bytes());
        write_bytes(&mut out, 8, &self.max_bytes.to_le_bytes());
        write_bytes(&mut out, 16, &self.max_deletes.to_le_bytes());
        write_bytes(&mut out, 24, &self.max_subprocesses.to_le_bytes());
        write_bytes(&mut out, 28, &self.flags.to_le_bytes());
        out
    }

    #[must_use]
    pub const fn from_le_bytes(buf: &[u8; 32]) -> Self {
        Self {
            max_targets: read_u64_le(buf, 0),
            max_bytes: read_u64_le(buf, 8),
            max_deletes: read_u64_le(buf, 16),
            max_subprocesses: read_u32_le(buf, 24),
            flags: read_u32_le(buf, 28),
        }
    }
}

/// 7. Zero-JSON strictly-typed Ring 0 -> Ring 1 governance authorization request (exact 192 bytes, 3 cache lines).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GovRequestDescV1 {
    pub magic: u32,
    pub abi_version: u16,
    pub op_code: u16,
    pub domain_id: u32,
    pub required_tier: u8,
    pub session_max_tier: u8,
    pub principal_kind: u8,
    pub req_flags: u8,
    pub req_seq: u64,
    pub session_id_hash: u64,
    pub principal_id_hash: u64,
    pub target_cap_id: u64,
    pub target_cap_gen: u32,
    pub estimated_targets: u32,
    pub estimated_bytes: u64,
    pub estimated_deletes: u32,
    pub requested_subprocesses: u32,
    pub precondition_etag_hash: u64,
    pub actual_etag_hash: u64,
    pub args_sha256: [u8; 32],
    pub idempotency_key: [u8; 16],
    pub budget: BlastRadiusBudgetV1,
    pub target_uri_hash: u64,
    pub header_crc32c: u32,
    pub reserved: u32,
    pub pad_tail: u64,
}

const _: () = assert!(core::mem::size_of::<GovRequestDescV1>() == 192);
const _: () = assert!(core::mem::align_of::<GovRequestDescV1>() == 8);

impl GovRequestDescV1 {
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 192] {
        let mut out = [0u8; 192];
        write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        write_bytes(&mut out, 6, &self.op_code.to_le_bytes());
        write_bytes(&mut out, 8, &self.domain_id.to_le_bytes());
        out[12] = self.required_tier;
        out[13] = self.session_max_tier;
        out[14] = self.principal_kind;
        out[15] = self.req_flags;
        write_bytes(&mut out, 16, &self.req_seq.to_le_bytes());
        write_bytes(&mut out, 24, &self.session_id_hash.to_le_bytes());
        write_bytes(&mut out, 32, &self.principal_id_hash.to_le_bytes());
        write_bytes(&mut out, 40, &self.target_cap_id.to_le_bytes());
        write_bytes(&mut out, 48, &self.target_cap_gen.to_le_bytes());
        write_bytes(&mut out, 52, &self.estimated_targets.to_le_bytes());
        write_bytes(&mut out, 56, &self.estimated_bytes.to_le_bytes());
        write_bytes(&mut out, 64, &self.estimated_deletes.to_le_bytes());
        write_bytes(&mut out, 68, &self.requested_subprocesses.to_le_bytes());
        write_bytes(&mut out, 72, &self.precondition_etag_hash.to_le_bytes());
        write_bytes(&mut out, 80, &self.actual_etag_hash.to_le_bytes());
        write_bytes(&mut out, 88, &self.args_sha256);
        write_bytes(&mut out, 120, &self.idempotency_key);
        write_bytes(&mut out, 136, &self.budget.to_le_bytes());
        write_bytes(&mut out, 168, &self.target_uri_hash.to_le_bytes());
        write_bytes(&mut out, 176, &self.header_crc32c.to_le_bytes());
        write_bytes(&mut out, 180, &self.reserved.to_le_bytes());
        write_bytes(&mut out, 184, &self.pad_tail.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 192]) -> Self {
        let mut args_sha256 = [0u8; 32];
        args_sha256.copy_from_slice(&buf[88..120]);
        let mut idempotency_key = [0u8; 16];
        idempotency_key.copy_from_slice(&buf[120..136]);
        let mut budget_bytes = [0u8; 32];
        budget_bytes.copy_from_slice(&buf[136..168]);
        Self {
            magic: read_u32_le(buf, 0),
            abi_version: read_u16_le(buf, 4),
            op_code: read_u16_le(buf, 6),
            domain_id: read_u32_le(buf, 8),
            required_tier: buf[12],
            session_max_tier: buf[13],
            principal_kind: buf[14],
            req_flags: buf[15],
            req_seq: read_u64_le(buf, 16),
            session_id_hash: read_u64_le(buf, 24),
            principal_id_hash: read_u64_le(buf, 32),
            target_cap_id: read_u64_le(buf, 40),
            target_cap_gen: read_u32_le(buf, 48),
            estimated_targets: read_u32_le(buf, 52),
            estimated_bytes: read_u64_le(buf, 56),
            estimated_deletes: read_u32_le(buf, 64),
            requested_subprocesses: read_u32_le(buf, 68),
            precondition_etag_hash: read_u64_le(buf, 72),
            actual_etag_hash: read_u64_le(buf, 80),
            args_sha256,
            idempotency_key,
            budget: BlastRadiusBudgetV1::from_le_bytes(&budget_bytes),
            target_uri_hash: read_u64_le(buf, 168),
            header_crc32c: read_u32_le(buf, 176),
            reserved: read_u32_le(buf, 180),
            pad_tail: read_u64_le(buf, 184),
        }
    }

    #[must_use]
    pub fn compute_crc32c(&self) -> u32 {
        let bytes = self.to_le_bytes();
        crc32c_abi(&bytes[..176])
    }

    pub fn seal(&mut self) {
        self.header_crc32c = self.compute_crc32c();
    }

    #[must_use]
    pub fn validate(&self) -> bool {
        self.magic == GOV_REQ_MAGIC
            && self.abi_version == RUSTOS_ABI_VERSION_V1
            && self.required_tier <= 2
            && self.session_max_tier <= 2
            && self.principal_kind <= 4
            && (self.req_flags & !GOV_FLAG_ALL) == 0
            && self.budget.flags == 0
            && self.reserved == 0
            && self.pad_tail == 0
            && self.header_crc32c == self.compute_crc32c()
    }
}

/// 8. Deterministic Ring 1 -> Ring 0 governance verdict descriptor (exact 64 bytes, 1 cache line).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GovVerdictDescV1 {
    pub magic: u32,
    pub abi_version: u16,
    pub error_code: u16,
    pub policy_epoch: u64,
    pub receipt_seq: u64,
    pub permit_cap_id: u64,
    pub permit_expires_tick: u64,
    pub receipt_hash_head: [u8; 16],
    pub verdict_crc32c: u32,
    pub reserved: u32,
}

const _: () = assert!(core::mem::size_of::<GovVerdictDescV1>() == 64);
const _: () = assert!(core::mem::align_of::<GovVerdictDescV1>() == 8);

impl GovVerdictDescV1 {
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        write_bytes(&mut out, 6, &self.error_code.to_le_bytes());
        write_bytes(&mut out, 8, &self.policy_epoch.to_le_bytes());
        write_bytes(&mut out, 16, &self.receipt_seq.to_le_bytes());
        write_bytes(&mut out, 24, &self.permit_cap_id.to_le_bytes());
        write_bytes(&mut out, 32, &self.permit_expires_tick.to_le_bytes());
        write_bytes(&mut out, 40, &self.receipt_hash_head);
        write_bytes(&mut out, 56, &self.verdict_crc32c.to_le_bytes());
        write_bytes(&mut out, 60, &self.reserved.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 64]) -> Self {
        let mut receipt_hash_head = [0u8; 16];
        receipt_hash_head.copy_from_slice(&buf[40..56]);
        Self {
            magic: read_u32_le(buf, 0),
            abi_version: read_u16_le(buf, 4),
            error_code: read_u16_le(buf, 6),
            policy_epoch: read_u64_le(buf, 8),
            receipt_seq: read_u64_le(buf, 16),
            permit_cap_id: read_u64_le(buf, 24),
            permit_expires_tick: read_u64_le(buf, 32),
            receipt_hash_head,
            verdict_crc32c: read_u32_le(buf, 56),
            reserved: read_u32_le(buf, 60),
        }
    }

    #[must_use]
    pub fn compute_crc32c(&self) -> u32 {
        let bytes = self.to_le_bytes();
        crc32c_abi(&bytes[..56])
    }

    pub fn seal(&mut self) {
        self.verdict_crc32c = self.compute_crc32c();
    }

    #[must_use]
    pub fn validate(&self) -> bool {
        self.magic == GOV_VERDICT_MAGIC
            && self.abi_version == RUSTOS_ABI_VERSION_V1
            && self.reserved == 0
            && self.verdict_crc32c == self.compute_crc32c()
    }
}

/// 9. Atomic Ring 1 governance policy activation / rollback descriptor (exact 64 bytes, 1 cache line).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GovPolicyCommitDescV1 {
    pub magic: u32,
    pub abi_version: u16,
    pub flags: u16,
    pub policy_epoch: u64,
    pub activated_tick: u64,
    pub policy_sha256: [u8; 32],
    pub commit_crc32c: u32,
    pub reserved: u32,
}

const _: () = assert!(core::mem::size_of::<GovPolicyCommitDescV1>() == 64);
const _: () = assert!(core::mem::align_of::<GovPolicyCommitDescV1>() == 8);

impl GovPolicyCommitDescV1 {
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        write_bytes(&mut out, 6, &self.flags.to_le_bytes());
        write_bytes(&mut out, 8, &self.policy_epoch.to_le_bytes());
        write_bytes(&mut out, 16, &self.activated_tick.to_le_bytes());
        write_bytes(&mut out, 24, &self.policy_sha256);
        write_bytes(&mut out, 56, &self.commit_crc32c.to_le_bytes());
        write_bytes(&mut out, 60, &self.reserved.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 64]) -> Self {
        let mut policy_sha256 = [0u8; 32];
        policy_sha256.copy_from_slice(&buf[24..56]);
        Self {
            magic: read_u32_le(buf, 0),
            abi_version: read_u16_le(buf, 4),
            flags: read_u16_le(buf, 6),
            policy_epoch: read_u64_le(buf, 8),
            activated_tick: read_u64_le(buf, 16),
            policy_sha256,
            commit_crc32c: read_u32_le(buf, 56),
            reserved: read_u32_le(buf, 60),
        }
    }

    #[must_use]
    pub fn compute_crc32c(&self) -> u32 {
        let bytes = self.to_le_bytes();
        crc32c_abi(&bytes[..56])
    }

    pub fn seal(&mut self) {
        self.commit_crc32c = self.compute_crc32c();
    }

    #[must_use]
    pub fn validate(&self) -> bool {
        self.magic == GOV_POLICY_MAGIC
            && self.abi_version == RUSTOS_ABI_VERSION_V1
            && (self.flags & !POLICY_COMMIT_ALL) == 0
            && self.reserved == 0
            && self.commit_crc32c == self.compute_crc32c()
    }
}
