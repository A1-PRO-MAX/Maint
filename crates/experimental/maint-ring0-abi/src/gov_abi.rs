//! Strict V2 cross-ring governance request/verdict descriptors (CRC32C sealed, no JSON).

use crate::codec::{crc32c_abi, read_u16_le, read_u32_le, read_u64_le, write_bytes};
use crate::constants::{
    RING0_ABI_VERSION, RING0_DECISION_ALLOW, RING0_DECISION_APPROVAL_REQUIRED, RING0_DECISION_DENY,
    RING0_GOV_REQ_FLAG_ALLOWED_MASK, RING0_GOV_REQ_MAGIC, RING0_GOV_VERDICT_MAGIC,
    RING0_PRINCIPAL_MAX, RING0_TIER_MAX,
};
use crate::error::KernelErrorCode;
use crate::mcp_bus::valid_mcp_opcode;

/// 32 B quantitative blast-radius budget.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlastRadiusBudgetV2 {
    pub max_targets: u64,
    pub max_bytes: u64,
    pub max_deletes: u64,
    pub max_subprocesses: u32,
    pub flags: u32,
}

const _: () = {
    assert!(core::mem::size_of::<BlastRadiusBudgetV2>() == 32);
    assert!(core::mem::align_of::<BlastRadiusBudgetV2>() == 8);
};

impl BlastRadiusBudgetV2 {
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        let _ = write_bytes(&mut out, 0, &self.max_targets.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.max_bytes.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.max_deletes.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.max_subprocesses.to_le_bytes());
        let _ = write_bytes(&mut out, 28, &self.flags.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 32]) -> Self {
        Self {
            max_targets: read_u64_le(buf, 0),
            max_bytes: read_u64_le(buf, 8),
            max_deletes: read_u64_le(buf, 16),
            max_subprocesses: read_u32_le(buf, 24),
            flags: read_u32_le(buf, 28),
        }
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.flags != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        Ok(())
    }
}

/// 256 B governance request descriptor (no client-asserted security flags).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GovRequestDescV2 {
    pub magic: u32,
    pub abi_version: u16,
    pub op_code: u16,
    pub principal_kind: u8,
    pub required_tier: u8,
    pub req_flags: u16,
    pub domain_id: u16,
    pub manifest_id: u16,
    pub endpoint_badge: u64,
    pub session_id_hash: [u8; 32],
    pub principal_id_hash: [u8; 32],
    pub target_uri_sha256: [u8; 32],
    pub args_sha256: [u8; 32],
    pub target_cap_id: u32,
    pub target_cap_gen: u32,
    pub budget_ctx_id: u32,
    pub budget_ctx_gen: u32,
    pub policy_epoch: u64,
    pub pre_etag_hash: u64,
    pub reserved0: u64,
    pub reserved1: [u8; 32],
    pub reserved2: [u8; 28],
    pub crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<GovRequestDescV2>() == 256);
    assert!(core::mem::align_of::<GovRequestDescV2>() == 8);
    assert!(core::mem::offset_of!(GovRequestDescV2, endpoint_badge) == 16);
    assert!(core::mem::offset_of!(GovRequestDescV2, reserved2) == 224);
    assert!(core::mem::offset_of!(GovRequestDescV2, crc32c) == 252);
};

impl GovRequestDescV2 {
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 256] {
        let mut out = [0u8; 256];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.op_code.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &[self.principal_kind, self.required_tier]);
        let _ = write_bytes(&mut out, 10, &self.req_flags.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.domain_id.to_le_bytes());
        let _ = write_bytes(&mut out, 14, &self.manifest_id.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.endpoint_badge.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.session_id_hash);
        let _ = write_bytes(&mut out, 56, &self.principal_id_hash);
        let _ = write_bytes(&mut out, 88, &self.target_uri_sha256);
        let _ = write_bytes(&mut out, 120, &self.args_sha256);
        let _ = write_bytes(&mut out, 152, &self.target_cap_id.to_le_bytes());
        let _ = write_bytes(&mut out, 156, &self.target_cap_gen.to_le_bytes());
        let _ = write_bytes(&mut out, 160, &self.budget_ctx_id.to_le_bytes());
        let _ = write_bytes(&mut out, 164, &self.budget_ctx_gen.to_le_bytes());
        let _ = write_bytes(&mut out, 168, &self.policy_epoch.to_le_bytes());
        let _ = write_bytes(&mut out, 176, &self.pre_etag_hash.to_le_bytes());
        let _ = write_bytes(&mut out, 184, &self.reserved0.to_le_bytes());
        let _ = write_bytes(&mut out, 192, &self.reserved1);
        let _ = write_bytes(&mut out, 224, &self.reserved2);
        let crc = crc32c_abi(&out[..252]);
        let _ = write_bytes(&mut out, 252, &crc.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 256]) -> Self {
        let mut session_id_hash = [0u8; 32];
        let mut principal_id_hash = [0u8; 32];
        let mut target_uri_sha256 = [0u8; 32];
        let mut args_sha256 = [0u8; 32];
        let mut reserved1 = [0u8; 32];
        let mut reserved2 = [0u8; 28];
        let _ = write_bytes(&mut session_id_hash, 0, &buf[24..56]);
        let _ = write_bytes(&mut principal_id_hash, 0, &buf[56..88]);
        let _ = write_bytes(&mut target_uri_sha256, 0, &buf[88..120]);
        let _ = write_bytes(&mut args_sha256, 0, &buf[120..152]);
        let _ = write_bytes(&mut reserved1, 0, &buf[192..224]);
        let _ = write_bytes(&mut reserved2, 0, &buf[224..252]);
        Self {
            magic: read_u32_le(buf, 0),
            abi_version: read_u16_le(buf, 4),
            op_code: read_u16_le(buf, 6),
            principal_kind: *buf.get(8).unwrap_or(&0),
            required_tier: *buf.get(9).unwrap_or(&0),
            req_flags: read_u16_le(buf, 10),
            domain_id: read_u16_le(buf, 12),
            manifest_id: read_u16_le(buf, 14),
            endpoint_badge: read_u64_le(buf, 16),
            session_id_hash,
            principal_id_hash,
            target_uri_sha256,
            args_sha256,
            target_cap_id: read_u32_le(buf, 152),
            target_cap_gen: read_u32_le(buf, 156),
            budget_ctx_id: read_u32_le(buf, 160),
            budget_ctx_gen: read_u32_le(buf, 164),
            policy_epoch: read_u64_le(buf, 168),
            pre_etag_hash: read_u64_le(buf, 176),
            reserved0: read_u64_le(buf, 184),
            reserved1,
            reserved2,
            crc32c: read_u32_le(buf, 252),
        }
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != RING0_GOV_REQ_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != RING0_ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if !valid_mcp_opcode(self.op_code) {
            return Err(KernelErrorCode::UnknownOpcode);
        }
        if self.principal_kind > RING0_PRINCIPAL_MAX || self.required_tier > RING0_TIER_MAX {
            return Err(KernelErrorCode::InvalidField);
        }
        if (self.req_flags & !RING0_GOV_REQ_FLAG_ALLOWED_MASK) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        if self.endpoint_badge == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if is_all_zero(&self.target_uri_sha256) || is_all_zero(&self.args_sha256) {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.reserved0 != 0
            || self.reserved1.iter().any(|b| *b != 0)
            || self.reserved2.iter().any(|b| *b != 0)
        {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        let bytes = self.to_le_bytes();
        if crc32c_abi(&bytes[..252]) != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}

/// 128 B governance verdict descriptor (contains `permit_cap_gen`, nonce, binding fields).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GovVerdictDescV2 {
    pub magic: u32,
    pub abi_version: u16,
    pub error_code: u16,
    pub decision: u8,
    pub reserved0: u8,
    pub flags: u16,
    pub domain_id: u16,
    pub manifest_id: u16,
    pub receipt_seq: u64,
    pub policy_epoch: u64,
    pub session_badge: u64,
    pub permit_cap_id: u32,
    pub permit_cap_gen: u32,
    pub ttl_ticks: u64,
    pub permit_token_nonce: [u8; 16],
    pub policy_sha256_prefix: [u8; 16],
    pub args_sha256_prefix: [u8; 16],
    pub uri_sha256_prefix: [u8; 16],
    pub crc32c: u32,
    pub reserved1: u32,
}

const _: () = {
    assert!(core::mem::size_of::<GovVerdictDescV2>() == 128);
    assert!(core::mem::align_of::<GovVerdictDescV2>() == 8);
    assert!(core::mem::offset_of!(GovVerdictDescV2, permit_cap_id) == 40);
    assert!(core::mem::offset_of!(GovVerdictDescV2, crc32c) == 120);
};

impl GovVerdictDescV2 {
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 128] {
        let mut out = [0u8; 128];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.error_code.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &[self.decision, self.reserved0]);
        let _ = write_bytes(&mut out, 10, &self.flags.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.domain_id.to_le_bytes());
        let _ = write_bytes(&mut out, 14, &self.manifest_id.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.receipt_seq.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.policy_epoch.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.session_badge.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.permit_cap_id.to_le_bytes());
        let _ = write_bytes(&mut out, 44, &self.permit_cap_gen.to_le_bytes());
        let _ = write_bytes(&mut out, 48, &self.ttl_ticks.to_le_bytes());
        let _ = write_bytes(&mut out, 56, &self.permit_token_nonce);
        let _ = write_bytes(&mut out, 72, &self.policy_sha256_prefix);
        let _ = write_bytes(&mut out, 88, &self.args_sha256_prefix);
        let _ = write_bytes(&mut out, 104, &self.uri_sha256_prefix);
        let _ = write_bytes(&mut out, 124, &self.reserved1.to_le_bytes());
        let crc = crc32c_abi(&out[..120]);
        let _ = write_bytes(&mut out, 120, &crc.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 128]) -> Self {
        let mut permit_token_nonce = [0u8; 16];
        let mut policy_sha256_prefix = [0u8; 16];
        let mut args_sha256_prefix = [0u8; 16];
        let mut uri_sha256_prefix = [0u8; 16];
        let _ = write_bytes(&mut permit_token_nonce, 0, &buf[56..72]);
        let _ = write_bytes(&mut policy_sha256_prefix, 0, &buf[72..88]);
        let _ = write_bytes(&mut args_sha256_prefix, 0, &buf[88..104]);
        let _ = write_bytes(&mut uri_sha256_prefix, 0, &buf[104..120]);
        Self {
            magic: read_u32_le(buf, 0),
            abi_version: read_u16_le(buf, 4),
            error_code: read_u16_le(buf, 6),
            decision: *buf.get(8).unwrap_or(&0),
            reserved0: *buf.get(9).unwrap_or(&0),
            flags: read_u16_le(buf, 10),
            domain_id: read_u16_le(buf, 12),
            manifest_id: read_u16_le(buf, 14),
            receipt_seq: read_u64_le(buf, 16),
            policy_epoch: read_u64_le(buf, 24),
            session_badge: read_u64_le(buf, 32),
            permit_cap_id: read_u32_le(buf, 40),
            permit_cap_gen: read_u32_le(buf, 44),
            ttl_ticks: read_u64_le(buf, 48),
            permit_token_nonce,
            policy_sha256_prefix,
            args_sha256_prefix,
            uri_sha256_prefix,
            crc32c: read_u32_le(buf, 120),
            reserved1: read_u32_le(buf, 124),
        }
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != RING0_GOV_VERDICT_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != RING0_ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if !matches!(
            self.decision,
            RING0_DECISION_DENY | RING0_DECISION_ALLOW | RING0_DECISION_APPROVAL_REQUIRED
        ) {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.reserved0 != 0 || self.reserved1 != 0 || self.flags != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if self.decision == RING0_DECISION_ALLOW
            && (self.permit_cap_id == 0 || self.permit_cap_gen == 0)
        {
            return Err(KernelErrorCode::InvalidField);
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
