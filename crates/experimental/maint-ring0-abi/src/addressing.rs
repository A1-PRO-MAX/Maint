//! Non-POSIX global uniform addressing (`GlobalObjectRefV1`, SASOS/Plan 9) and
//! Zero-PTY structured kernel diagnostics (`StructuredDiagFrameV1`).
//!
//! Replaces legacy POSIX integer file descriptors and unstructured TTY/PTY byte streams
//! with strictly typed, capability-bound, CRC32C-sealed 64-byte cache-line descriptors.

use crate::codec::{crc32c_abi, read_u16_le, read_u32_le, read_u64_le, write_bytes};
use crate::constants::{
    DIAG_SEV_PANIC_TRAP, GLOBAL_OBJ_REF_MAGIC, OBJ_KIND_9P_CTL, OBJ_KIND_NVME_ZONE, OBJ_RIGHT_ALL,
    RUSTOS_ABI_VERSION_V1, STRUCT_DIAG_MAGIC,
};

/// Global uniform object reference binding a Plan 9 synthetic 9P-MCP resource or DMA/NVMe region
/// to a scoped capability handle without POSIX `fd` integers (exact 64 bytes, 1 cache line).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GlobalObjectRefV1 {
    pub magic: u32,
    pub abi_version: u16,
    pub object_kind: u16,
    pub namespace_epoch: u32,
    pub domain_id: u32,
    pub cap_id: u64,
    pub cap_generation: u32,
    pub access_rights: u16,
    pub reserved_0: u16,
    pub object_uri_hash: u64,
    pub byte_offset: u64,
    pub byte_len: u64,
    pub ref_crc32c: u32,
    pub reserved_1: u32,
}

const _: () = assert!(core::mem::size_of::<GlobalObjectRefV1>() == 64);
const _: () = assert!(core::mem::align_of::<GlobalObjectRefV1>() == 8);

impl GlobalObjectRefV1 {
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        write_bytes(&mut out, 6, &self.object_kind.to_le_bytes());
        write_bytes(&mut out, 8, &self.namespace_epoch.to_le_bytes());
        write_bytes(&mut out, 12, &self.domain_id.to_le_bytes());
        write_bytes(&mut out, 16, &self.cap_id.to_le_bytes());
        write_bytes(&mut out, 24, &self.cap_generation.to_le_bytes());
        write_bytes(&mut out, 28, &self.access_rights.to_le_bytes());
        write_bytes(&mut out, 30, &self.reserved_0.to_le_bytes());
        write_bytes(&mut out, 32, &self.object_uri_hash.to_le_bytes());
        write_bytes(&mut out, 40, &self.byte_offset.to_le_bytes());
        write_bytes(&mut out, 48, &self.byte_len.to_le_bytes());
        write_bytes(&mut out, 56, &self.ref_crc32c.to_le_bytes());
        write_bytes(&mut out, 60, &self.reserved_1.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 64]) -> Self {
        Self {
            magic: read_u32_le(buf, 0),
            abi_version: read_u16_le(buf, 4),
            object_kind: read_u16_le(buf, 6),
            namespace_epoch: read_u32_le(buf, 8),
            domain_id: read_u32_le(buf, 12),
            cap_id: read_u64_le(buf, 16),
            cap_generation: read_u32_le(buf, 24),
            access_rights: read_u16_le(buf, 28),
            reserved_0: read_u16_le(buf, 30),
            object_uri_hash: read_u64_le(buf, 32),
            byte_offset: read_u64_le(buf, 40),
            byte_len: read_u64_le(buf, 48),
            ref_crc32c: read_u32_le(buf, 56),
            reserved_1: read_u32_le(buf, 60),
        }
    }

    #[must_use]
    pub fn compute_crc32c(&self) -> u32 {
        let bytes = self.to_le_bytes();
        crc32c_abi(&bytes[..56])
    }

    pub fn seal(&mut self) {
        self.ref_crc32c = self.compute_crc32c();
    }

    /// Validate magic, version, object kind, capability presence, non-overflowing range,
    /// zero reserved words, and CRC32C integrity.
    #[must_use]
    pub fn validate(&self) -> bool {
        self.magic == GLOBAL_OBJ_REF_MAGIC
            && self.abi_version == RUSTOS_ABI_VERSION_V1
            && (OBJ_KIND_9P_CTL..=OBJ_KIND_NVME_ZONE).contains(&self.object_kind)
            && self.cap_id != 0
            && self.object_uri_hash != 0
            && (self.access_rights & !OBJ_RIGHT_ALL) == 0
            && self.access_rights != 0
            && self.reserved_0 == 0
            && self.reserved_1 == 0
            && self.byte_offset.checked_add(self.byte_len).is_some()
            && self.ref_crc32c == self.compute_crc32c()
    }
}

/// Zero-PTY strictly typed kernel diagnostic/event frame replacing unstructured console/TTY byte streams
/// (exact 64 bytes, 1 cache line).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StructuredDiagFrameV1 {
    pub magic: u32,
    pub abi_version: u16,
    pub op_code: u16,
    pub error_code: u16,
    pub severity: u8,
    pub reserved_0: u8,
    pub domain_id: u32,
    pub monotonic_tick: u64,
    pub trace_id_hash: u64,
    pub payload_cap_id: u64,
    pub inline_kv_hash: u64,
    pub seq: u64,
    pub diag_crc32c: u32,
    pub reserved_1: u32,
}

const _: () = assert!(core::mem::size_of::<StructuredDiagFrameV1>() == 64);
const _: () = assert!(core::mem::align_of::<StructuredDiagFrameV1>() == 8);

impl StructuredDiagFrameV1 {
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        write_bytes(&mut out, 6, &self.op_code.to_le_bytes());
        write_bytes(&mut out, 8, &self.error_code.to_le_bytes());
        out[10] = self.severity;
        out[11] = self.reserved_0;
        write_bytes(&mut out, 12, &self.domain_id.to_le_bytes());
        write_bytes(&mut out, 16, &self.monotonic_tick.to_le_bytes());
        write_bytes(&mut out, 24, &self.trace_id_hash.to_le_bytes());
        write_bytes(&mut out, 32, &self.payload_cap_id.to_le_bytes());
        write_bytes(&mut out, 40, &self.inline_kv_hash.to_le_bytes());
        write_bytes(&mut out, 48, &self.seq.to_le_bytes());
        write_bytes(&mut out, 56, &self.diag_crc32c.to_le_bytes());
        write_bytes(&mut out, 60, &self.reserved_1.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 64]) -> Self {
        Self {
            magic: read_u32_le(buf, 0),
            abi_version: read_u16_le(buf, 4),
            op_code: read_u16_le(buf, 6),
            error_code: read_u16_le(buf, 8),
            severity: buf[10],
            reserved_0: buf[11],
            domain_id: read_u32_le(buf, 12),
            monotonic_tick: read_u64_le(buf, 16),
            trace_id_hash: read_u64_le(buf, 24),
            payload_cap_id: read_u64_le(buf, 32),
            inline_kv_hash: read_u64_le(buf, 40),
            seq: read_u64_le(buf, 48),
            diag_crc32c: read_u32_le(buf, 56),
            reserved_1: read_u32_le(buf, 60),
        }
    }

    #[must_use]
    pub fn compute_crc32c(&self) -> u32 {
        let bytes = self.to_le_bytes();
        crc32c_abi(&bytes[..56])
    }

    pub fn seal(&mut self) {
        self.diag_crc32c = self.compute_crc32c();
    }

    #[must_use]
    pub fn validate(&self) -> bool {
        self.magic == STRUCT_DIAG_MAGIC
            && self.abi_version == RUSTOS_ABI_VERSION_V1
            && self.severity <= DIAG_SEV_PANIC_TRAP
            && self.reserved_0 == 0
            && self.reserved_1 == 0
            && self.diag_crc32c == self.compute_crc32c()
    }
}
