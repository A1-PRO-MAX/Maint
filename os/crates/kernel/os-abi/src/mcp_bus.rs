//! Strict V2 MCP Bus headers, opcode white-list, tool manifest, capability transfer, and reply.

use crate::codec::{crc32c_abi, crc32c_update, read_u16_le, read_u32_le, read_u64_le, write_bytes};
use crate::constants::{
    RING0_ABI_VERSION, RING0_MANIFEST_FLAG_ALL, RING0_MAX_CANONICAL_ARGS_BYTES,
    RING0_MAX_CAP_TRANSFER_SLOTS, RING0_MAX_MCP_PAYLOAD_BYTES, RING0_MCP_BUS_FLAG_ALL,
    RING0_MCP_BUS_MAGIC, RING0_MCP_OP_ASID_ASSIGN, RING0_MCP_OP_BUDGET_CHARGE,
    RING0_MCP_OP_CANCEL_NOTIFY, RING0_MCP_OP_CAP_ATTENUATE, RING0_MCP_OP_CAP_CLUNK,
    RING0_MCP_OP_CAP_DELETE, RING0_MCP_OP_CAP_REVOKE, RING0_MCP_OP_CAP_TRANSFER,
    RING0_MCP_OP_CAPABILITIES_QUERY, RING0_MCP_OP_DIAG_EMIT,
    RING0_MCP_OP_ELICITATION_CREATE_REQUEST, RING0_MCP_OP_ELICITATION_RESPOND,
    RING0_MCP_OP_FAULT_REPORT, RING0_MCP_OP_INITIALIZE, RING0_MCP_OP_IOMMU_INVALIDATE,
    RING0_MCP_OP_IOMMU_MAP, RING0_MCP_OP_IOMMU_UNMAP, RING0_MCP_OP_IRQ_ACK, RING0_MCP_OP_IRQ_GET,
    RING0_MCP_OP_LIST_CHANGED_NOTIFY, RING0_MCP_OP_NS_BIND, RING0_MCP_OP_NS_MOUNT,
    RING0_MCP_OP_NS_RFORK, RING0_MCP_OP_NS_STAT, RING0_MCP_OP_NS_UNMOUNT, RING0_MCP_OP_PING,
    RING0_MCP_OP_PLUMB_PUBLISH, RING0_MCP_OP_PLUMB_SUBSCRIBE,
    RING0_MCP_OP_POLICY_ADMIN_BREAK_GLASS, RING0_MCP_OP_POLICY_APPLY, RING0_MCP_OP_POLICY_INSPECT,
    RING0_MCP_OP_POLICY_ROLLBACK, RING0_MCP_OP_PROGRESS_NOTIFY, RING0_MCP_OP_RESOURCES_LIST,
    RING0_MCP_OP_RESOURCES_READ, RING0_MCP_OP_RESOURCES_SUBSCRIBE,
    RING0_MCP_OP_RESOURCES_UNSUBSCRIBE, RING0_MCP_OP_RESOURCES_WRITE_CTL, RING0_MCP_OP_SHM_ALLOC,
    RING0_MCP_OP_TOOLS_CALL, RING0_MCP_OP_TOOLS_LIST, RING0_MCP_OP_UNTYPED_RETYPE,
    RING0_MCP_OP_UNTYPED_REVOKE, RING0_MCP_OP_VSPACE_MAP, RING0_MCP_OP_VSPACE_UNMAP,
    RING0_SCHEMA_ID_NONE, RING0_TIER_MAX,
};
use crate::error::KernelErrorCode;

/// Returns true iff `op` is a defined v2 MCP Bus opcode.
#[must_use]
pub const fn valid_mcp_opcode(op: u16) -> bool {
    matches!(
        op,
        RING0_MCP_OP_PING
            | RING0_MCP_OP_INITIALIZE
            | RING0_MCP_OP_CAPABILITIES_QUERY
            | RING0_MCP_OP_TOOLS_LIST
            | RING0_MCP_OP_RESOURCES_LIST
            | RING0_MCP_OP_CAP_TRANSFER
            | RING0_MCP_OP_CAP_ATTENUATE
            | RING0_MCP_OP_CAP_REVOKE
            | RING0_MCP_OP_CAP_DELETE
            | RING0_MCP_OP_CAP_CLUNK
            | RING0_MCP_OP_UNTYPED_RETYPE
            | RING0_MCP_OP_UNTYPED_REVOKE
            | RING0_MCP_OP_VSPACE_MAP
            | RING0_MCP_OP_VSPACE_UNMAP
            | RING0_MCP_OP_ASID_ASSIGN
            | RING0_MCP_OP_IOMMU_MAP
            | RING0_MCP_OP_IOMMU_UNMAP
            | RING0_MCP_OP_IOMMU_INVALIDATE
            | RING0_MCP_OP_IRQ_GET
            | RING0_MCP_OP_IRQ_ACK
            | RING0_MCP_OP_SHM_ALLOC
            | RING0_MCP_OP_TOOLS_CALL
            | RING0_MCP_OP_RESOURCES_READ
            | RING0_MCP_OP_RESOURCES_WRITE_CTL
            | RING0_MCP_OP_RESOURCES_SUBSCRIBE
            | RING0_MCP_OP_RESOURCES_UNSUBSCRIBE
            | RING0_MCP_OP_PROGRESS_NOTIFY
            | RING0_MCP_OP_LIST_CHANGED_NOTIFY
            | RING0_MCP_OP_ELICITATION_CREATE_REQUEST
            | RING0_MCP_OP_ELICITATION_RESPOND
            | RING0_MCP_OP_POLICY_INSPECT
            | RING0_MCP_OP_POLICY_APPLY
            | RING0_MCP_OP_POLICY_ROLLBACK
            | RING0_MCP_OP_POLICY_ADMIN_BREAK_GLASS
            | RING0_MCP_OP_BUDGET_CHARGE
            | RING0_MCP_OP_NS_STAT
            | RING0_MCP_OP_NS_RFORK
            | RING0_MCP_OP_NS_BIND
            | RING0_MCP_OP_NS_MOUNT
            | RING0_MCP_OP_NS_UNMOUNT
            | RING0_MCP_OP_PLUMB_PUBLISH
            | RING0_MCP_OP_PLUMB_SUBSCRIBE
            | RING0_MCP_OP_DIAG_EMIT
            | RING0_MCP_OP_CANCEL_NOTIFY
            | RING0_MCP_OP_FAULT_REPORT
    )
}

/// 64 B MCP Bus v2 header (CRC32C header seal over bytes[0..60]).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct McpBusHeaderV2 {
    pub magic: u32,
    pub abi_version: u16,
    pub opcode: u16,
    pub flags: u16,
    pub schema_id: u16,
    pub domain_id: u16,
    pub reserved0: u16,
    pub session_badge: u64,
    pub request_id: u64,
    pub policy_epoch: u64,
    pub budget_epoch: u64,
    pub payload_len: u32,
    pub cap_slots_count: u16,
    pub reserved1: u16,
    pub payload_crc32c: u32,
    pub header_crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<McpBusHeaderV2>() == 64);
    assert!(core::mem::align_of::<McpBusHeaderV2>() == 8);
    assert!(core::mem::offset_of!(McpBusHeaderV2, session_badge) == 16);
    assert!(core::mem::offset_of!(McpBusHeaderV2, payload_crc32c) == 56);
    assert!(core::mem::offset_of!(McpBusHeaderV2, header_crc32c) == 60);
};

impl McpBusHeaderV2 {
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.opcode.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.flags.to_le_bytes());
        let _ = write_bytes(&mut out, 10, &self.schema_id.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.domain_id.to_le_bytes());
        let _ = write_bytes(&mut out, 14, &self.reserved0.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.session_badge.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.request_id.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.policy_epoch.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.budget_epoch.to_le_bytes());
        let _ = write_bytes(&mut out, 48, &self.payload_len.to_le_bytes());
        let _ = write_bytes(&mut out, 52, &self.cap_slots_count.to_le_bytes());
        let _ = write_bytes(&mut out, 54, &self.reserved1.to_le_bytes());
        let _ = write_bytes(&mut out, 56, &self.payload_crc32c.to_le_bytes());
        let crc = crc32c_abi(&out[..60]);
        let _ = write_bytes(&mut out, 60, &crc.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 64]) -> Self {
        Self {
            magic: read_u32_le(buf, 0),
            abi_version: read_u16_le(buf, 4),
            opcode: read_u16_le(buf, 6),
            flags: read_u16_le(buf, 8),
            schema_id: read_u16_le(buf, 10),
            domain_id: read_u16_le(buf, 12),
            reserved0: read_u16_le(buf, 14),
            session_badge: read_u64_le(buf, 16),
            request_id: read_u64_le(buf, 24),
            policy_epoch: read_u64_le(buf, 32),
            budget_epoch: read_u64_le(buf, 40),
            payload_len: read_u32_le(buf, 48),
            cap_slots_count: read_u16_le(buf, 52),
            reserved1: read_u16_le(buf, 54),
            payload_crc32c: read_u32_le(buf, 56),
            header_crc32c: read_u32_le(buf, 60),
        }
    }

    /// Validate header fields without CRC computation.
    pub fn validate_header_fields(&self) -> Result<(), KernelErrorCode> {
        if self.magic != RING0_MCP_BUS_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != RING0_ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if !valid_mcp_opcode(self.opcode) {
            return Err(KernelErrorCode::UnknownOpcode);
        }
        if (self.flags & !RING0_MCP_BUS_FLAG_ALL) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        if self.reserved0 != 0 || self.reserved1 != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if self.session_badge == 0 || self.domain_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.payload_len as usize > RING0_MAX_MCP_PAYLOAD_BYTES {
            return Err(KernelErrorCode::InvalidLength);
        }
        if self.cap_slots_count > RING0_MAX_CAP_TRANSFER_SLOTS {
            return Err(KernelErrorCode::InvalidTransfer);
        }
        if self.schema_id != RING0_SCHEMA_ID_NONE && self.schema_id > 0x0FFF {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(())
    }

    /// Validate header-only fields (magic, version, opcode, flags, reserved, CRC).
    pub fn validate_header(&self) -> Result<(), KernelErrorCode> {
        self.validate_header_fields()?;
        let bytes = self.to_le_bytes();
        if read_u32_le(&bytes, 60) != self.header_crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }

    /// Zero-reserialization single-pass frame parser + CRC verifier directly on `bytes`.
    pub fn parse_and_validate_frame(bytes: &[u8]) -> Result<(Self, &[u8], usize), KernelErrorCode> {
        let Some(hdr_slice) = bytes.get(..64) else {
            return Err(KernelErrorCode::InvalidLength);
        };
        let mut hdr_buf = [0u8; 64];
        hdr_buf.copy_from_slice(hdr_slice);
        let header = Self::from_le_bytes(&hdr_buf);
        header.validate_header_fields()?;
        if crc32c_abi(&hdr_buf[..60]) != header.header_crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        let Some(payload_end) = 64usize.checked_add(header.payload_len as usize) else {
            return Err(KernelErrorCode::InvalidLength);
        };
        let caps_len = usize::from(header.cap_slots_count)
            .checked_mul(core::mem::size_of::<crate::mcp_reply::CapTransferDescV2>())
            .ok_or(KernelErrorCode::InvalidLength)?;
        let Some(total) = payload_end.checked_add(caps_len) else {
            return Err(KernelErrorCode::InvalidLength);
        };
        if bytes.len() != total {
            return Err(KernelErrorCode::InvalidLength);
        }
        let payload = bytes
            .get(64..payload_end)
            .ok_or(KernelErrorCode::InvalidLength)?;
        let caps = bytes
            .get(payload_end..total)
            .ok_or(KernelErrorCode::InvalidLength)?;
        let crc = crc32c_update(crc32c_abi(payload), caps);
        if crc != header.payload_crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok((header, payload, payload_end))
    }

    /// Validate full frame `[header(64) | payload | cap descriptors]` at `bytes`.
    pub fn validate_frame(&self, bytes: &[u8]) -> Result<(), KernelErrorCode> {
        self.validate_header()?;
        let Some(payload_end) = 64usize.checked_add(self.payload_len as usize) else {
            return Err(KernelErrorCode::InvalidLength);
        };
        let caps_len = usize::from(self.cap_slots_count)
            .checked_mul(core::mem::size_of::<crate::mcp_reply::CapTransferDescV2>())
            .ok_or(KernelErrorCode::InvalidLength)?;
        let Some(total) = payload_end.checked_add(caps_len) else {
            return Err(KernelErrorCode::InvalidLength);
        };
        if bytes.len() != total {
            return Err(KernelErrorCode::InvalidLength);
        }
        let payload = bytes
            .get(64..payload_end)
            .ok_or(KernelErrorCode::InvalidLength)?;
        let caps = bytes
            .get(payload_end..total)
            .ok_or(KernelErrorCode::InvalidLength)?;
        let crc = crc32c_update(crc32c_abi(payload), caps);
        if crc != self.payload_crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}

/// 64 B static tool manifest (defined only in kernel static tables).
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct McpToolManifestV2 {
    pub tool_id: u32,
    pub domain_id: u16,
    pub required_tier: u8,
    pub reserved0: u8,
    pub manifest_flags: u16,
    pub max_args_bytes: u16,
    pub max_cap_slots: u8,
    pub reserved1: [u8; 3],
    pub schema_sha256: [u8; 32],
    pub name_sha256_prefix: [u8; 8],
    pub reserved2: u32,
    pub manifest_crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<McpToolManifestV2>() == 64);
    assert!(core::mem::align_of::<McpToolManifestV2>() == 8);
    assert!(core::mem::offset_of!(McpToolManifestV2, schema_sha256) == 16);
    assert!(core::mem::offset_of!(McpToolManifestV2, manifest_crc32c) == 60);
};

impl McpToolManifestV2 {
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        let _ = write_bytes(&mut out, 0, &self.tool_id.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.domain_id.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &[self.required_tier, self.reserved0]);
        let _ = write_bytes(&mut out, 8, &self.manifest_flags.to_le_bytes());
        let _ = write_bytes(&mut out, 10, &self.max_args_bytes.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &[self.max_cap_slots]);
        let _ = write_bytes(&mut out, 13, &self.reserved1);
        let _ = write_bytes(&mut out, 16, &self.schema_sha256);
        let _ = write_bytes(&mut out, 48, &self.name_sha256_prefix);
        let _ = write_bytes(&mut out, 56, &self.reserved2.to_le_bytes());
        let crc = crc32c_abi(&out[..60]);
        let _ = write_bytes(&mut out, 60, &crc.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 64]) -> Self {
        let mut schema_sha256 = [0u8; 32];
        let mut name_sha256_prefix = [0u8; 8];
        let mut reserved1 = [0u8; 3];
        let _ = write_bytes(&mut schema_sha256, 0, &buf[16..48]);
        let _ = write_bytes(&mut name_sha256_prefix, 0, &buf[48..56]);
        let _ = write_bytes(&mut reserved1, 0, &buf[13..16]);
        Self {
            tool_id: read_u32_le(buf, 0),
            domain_id: read_u16_le(buf, 4),
            required_tier: *buf.get(6).unwrap_or(&0),
            reserved0: *buf.get(7).unwrap_or(&0),
            manifest_flags: read_u16_le(buf, 8),
            max_args_bytes: read_u16_le(buf, 10),
            max_cap_slots: *buf.get(12).unwrap_or(&0),
            reserved1,
            schema_sha256,
            name_sha256_prefix,
            reserved2: read_u32_le(buf, 56),
            manifest_crc32c: read_u32_le(buf, 60),
        }
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.tool_id == 0 || self.domain_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.required_tier > RING0_TIER_MAX {
            return Err(KernelErrorCode::InvalidField);
        }
        if (self.manifest_flags & !RING0_MANIFEST_FLAG_ALL) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        if usize::from(self.max_args_bytes) > RING0_MAX_CANONICAL_ARGS_BYTES {
            return Err(KernelErrorCode::InvalidField);
        }
        if u16::from(self.max_cap_slots) > RING0_MAX_CAP_TRANSFER_SLOTS {
            return Err(KernelErrorCode::InvalidTransfer);
        }
        if self.reserved0 != 0 || self.reserved1.iter().any(|b| *b != 0) || self.reserved2 != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        let bytes = self.to_le_bytes();
        if read_u32_le(&bytes, 60) != self.manifest_crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}

/// Transport-agnostic request/reply port for Ring 0/Ring 1 adapters and tests.
pub trait Ring0ClientPort {
    /// Submit one encoded request and write the encoded reply into `out_reply`.
    fn invoke(&mut self, request: &[u8], out_reply: &mut [u8]) -> Result<usize, KernelErrorCode>;

    /// Poll the next encoded kernel event frame. Returns `Ok(None)` when empty.
    fn poll_event(&mut self, out_frame: &mut [u8]) -> Result<Option<usize>, KernelErrorCode>;
}
