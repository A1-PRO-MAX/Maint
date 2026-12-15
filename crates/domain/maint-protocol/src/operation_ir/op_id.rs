//! Compile-time numeric [`OperationId`] SSOT, FNV-1a 64-bit `const` hashing, and
//! transport-unified [`StructuredBusRequestMeta`] shared across CLI, Stdio MCP, Open Bus, and Ring 0/1.

use maint_core::ExposureTier;
use serde::{Deserialize, Serialize};

/// Domain high-byte prefixes for [`OperationId`] (`op_code >> 8`).
pub const OP_DOMAIN_OBSERVE: u8 = 0x01;
pub const OP_DOMAIN_TELEMETRY: u8 = 0x02;
pub const OP_DOMAIN_REMEDIATE: u8 = 0x03;
pub const OP_DOMAIN_CONTROL: u8 = 0x04;
pub const OP_DOMAIN_GOVERNANCE: u8 = 0x05;
pub const OP_DOMAIN_ADMIN: u8 = 0x06;

/// Stable 16-bit numeric operation opcode bridging `OPERATION_REGISTRY`, MCP, Open Bus,
/// and binary Ring 0/1 governance descriptors (`GovRequestDescV1::op_code`).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct OperationId(pub u16);

impl OperationId {
    pub const UNKNOWN: Self = Self(0);

    #[inline]
    #[must_use]
    pub const fn as_u16(self) -> u16 {
        self.0
    }

    #[inline]
    #[must_use]
    pub const fn domain_prefix(self) -> u8 {
        (self.0 >> 8) as u8
    }

    #[inline]
    #[must_use]
    pub const fn is_known(self) -> bool {
        self.0 != 0
    }
}

/// Deterministic `const` 64-bit FNV-1a hash over UTF-8 bytes for zero-alloc compile-time lookup tables.
#[inline]
#[must_use]
pub const fn fnv1a64_bytes(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut i = 0usize;
    while i < bytes.len() {
        h ^= bytes[i] as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
        i += 1;
    }
    h
}

/// Deterministic `const` 64-bit FNV-1a hash over a string slice.
#[inline]
#[must_use]
pub const fn fnv1a64_str(s: &str) -> u64 {
    fnv1a64_bytes(s.as_bytes())
}

/// Unified transport-neutral request metadata binding numeric [`OperationId`], trace hash,
/// exposure tier, and approval flags across Stdio MCP, Open Bus HTTP `/mcp`, and binary Ring 0/1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StructuredBusRequestMeta {
    pub op_id: OperationId,
    pub domain_id: u32,
    pub trace_id_hash: u64,
    pub required_tier: ExposureTier,
    pub dry_run: bool,
    pub approve: bool,
}

impl StructuredBusRequestMeta {
    #[inline]
    #[must_use]
    pub const fn readonly(op_id: OperationId, trace_id_hash: u64) -> Self {
        Self {
            op_id,
            domain_id: op_id.domain_prefix() as u32,
            trace_id_hash,
            required_tier: ExposureTier::T0ReadOnly,
            dry_run: true,
            approve: false,
        }
    }
}
