//! Strict V2 capability slot, untyped, and page grant descriptors (128 B / 64 B / 128 B).

use crate::codec::{crc32c_abi, read_u16_le, read_u32_le, read_u64_le, write_bytes};
use crate::constants::{
    RING0_ABI_VERSION, RING0_CAP_FLAG_ALL, RING0_CAP_FLAG_LIVE, RING0_CAP_RIGHT_ALL,
    RING0_CAP_RIGHT_CONFIGURE, RING0_CAP_RIGHT_COPY, RING0_CAP_RIGHT_DELETE, RING0_CAP_RIGHT_GRANT,
    RING0_CAP_RIGHT_GRANT_REPLY, RING0_CAP_RIGHT_INVOKE, RING0_CAP_RIGHT_MAP, RING0_CAP_RIGHT_READ,
    RING0_CAP_RIGHT_REVOKE, RING0_CAP_RIGHT_SET_BADGE, RING0_CAP_RIGHT_WRITE, RING0_CAP_SLOT_MAGIC,
    RING0_OBJ_APPROVAL_EP, RING0_OBJ_ASID_POOL, RING0_OBJ_AUDIT_RING, RING0_OBJ_BUDGET_CONTEXT,
    RING0_OBJ_CNODE, RING0_OBJ_DEVICE, RING0_OBJ_DISPLAY_SURFACE, RING0_OBJ_ENDPOINT,
    RING0_OBJ_FRAME, RING0_OBJ_GOV_ADMIN, RING0_OBJ_INPUT_QUEUE, RING0_OBJ_IO_PAGE_TABLE,
    RING0_OBJ_IOMMU_DOMAIN, RING0_OBJ_IRQ_CONTROL, RING0_OBJ_IRQ_HANDLER, RING0_OBJ_KIND_MAX,
    RING0_OBJ_NAMESPACE, RING0_OBJ_NOTIFICATION, RING0_OBJ_PAGE_TABLE, RING0_OBJ_PLUMBER,
    RING0_OBJ_REPLY, RING0_OBJ_SHM_RING, RING0_OBJ_TCB, RING0_OBJ_UNTYPED, RING0_OBJ_VSPACE,
};
use crate::error::KernelErrorCode;

const fn build_cap_rights_lut() -> [u32; (RING0_OBJ_KIND_MAX as usize) + 1] {
    let mut lut = [0u32; (RING0_OBJ_KIND_MAX as usize) + 1];
    let common_obj = RING0_CAP_RIGHT_READ
        | RING0_CAP_RIGHT_WRITE
        | RING0_CAP_RIGHT_CONFIGURE
        | RING0_CAP_RIGHT_MAP
        | RING0_CAP_RIGHT_INVOKE
        | RING0_CAP_RIGHT_REVOKE
        | RING0_CAP_RIGHT_DELETE
        | RING0_CAP_RIGHT_COPY;
    lut[RING0_OBJ_UNTYPED as usize] = RING0_CAP_RIGHT_INVOKE
        | RING0_CAP_RIGHT_REVOKE
        | RING0_CAP_RIGHT_DELETE
        | RING0_CAP_RIGHT_COPY;
    lut[RING0_OBJ_CNODE as usize] = RING0_CAP_RIGHT_READ
        | RING0_CAP_RIGHT_WRITE
        | RING0_CAP_RIGHT_INVOKE
        | RING0_CAP_RIGHT_REVOKE
        | RING0_CAP_RIGHT_DELETE
        | RING0_CAP_RIGHT_COPY;
    lut[RING0_OBJ_ENDPOINT as usize] = RING0_CAP_RIGHT_READ
        | RING0_CAP_RIGHT_WRITE
        | RING0_CAP_RIGHT_GRANT
        | RING0_CAP_RIGHT_GRANT_REPLY
        | RING0_CAP_RIGHT_REVOKE
        | RING0_CAP_RIGHT_DELETE
        | RING0_CAP_RIGHT_COPY
        | RING0_CAP_RIGHT_SET_BADGE;
    lut[RING0_OBJ_NOTIFICATION as usize] = RING0_CAP_RIGHT_READ
        | RING0_CAP_RIGHT_WRITE
        | RING0_CAP_RIGHT_REVOKE
        | RING0_CAP_RIGHT_DELETE
        | RING0_CAP_RIGHT_COPY;
    lut[RING0_OBJ_REPLY as usize] = RING0_CAP_RIGHT_WRITE | RING0_CAP_RIGHT_DELETE;
    lut[RING0_OBJ_TCB as usize] = common_obj;
    lut[RING0_OBJ_BUDGET_CONTEXT as usize] = common_obj;
    lut[RING0_OBJ_NAMESPACE as usize] = common_obj;
    lut[RING0_OBJ_VSPACE as usize] = common_obj;
    lut[RING0_OBJ_PAGE_TABLE as usize] = common_obj;
    lut[RING0_OBJ_IOMMU_DOMAIN as usize] = common_obj;
    lut[RING0_OBJ_IO_PAGE_TABLE as usize] = common_obj;
    lut[RING0_OBJ_DEVICE as usize] = common_obj;
    lut[RING0_OBJ_FRAME as usize] = RING0_CAP_RIGHT_READ
        | RING0_CAP_RIGHT_WRITE
        | RING0_CAP_RIGHT_MAP
        | RING0_CAP_RIGHT_GRANT
        | RING0_CAP_RIGHT_REVOKE
        | RING0_CAP_RIGHT_DELETE
        | RING0_CAP_RIGHT_COPY;
    lut[RING0_OBJ_ASID_POOL as usize] = RING0_CAP_RIGHT_CONFIGURE
        | RING0_CAP_RIGHT_INVOKE
        | RING0_CAP_RIGHT_REVOKE
        | RING0_CAP_RIGHT_DELETE
        | RING0_CAP_RIGHT_COPY;
    lut[RING0_OBJ_GOV_ADMIN as usize] =
        RING0_CAP_RIGHT_CONFIGURE | RING0_CAP_RIGHT_INVOKE | RING0_CAP_RIGHT_COPY;
    lut[RING0_OBJ_APPROVAL_EP as usize] = RING0_CAP_RIGHT_READ
        | RING0_CAP_RIGHT_WRITE
        | RING0_CAP_RIGHT_INVOKE
        | RING0_CAP_RIGHT_COPY;
    let irq_rights = RING0_CAP_RIGHT_CONFIGURE
        | RING0_CAP_RIGHT_INVOKE
        | RING0_CAP_RIGHT_WRITE
        | RING0_CAP_RIGHT_READ
        | RING0_CAP_RIGHT_DELETE;
    lut[RING0_OBJ_IRQ_CONTROL as usize] = irq_rights;
    lut[RING0_OBJ_IRQ_HANDLER as usize] = irq_rights;
    lut[RING0_OBJ_PLUMBER as usize] = RING0_CAP_RIGHT_READ
        | RING0_CAP_RIGHT_WRITE
        | RING0_CAP_RIGHT_INVOKE
        | RING0_CAP_RIGHT_CONFIGURE
        | RING0_CAP_RIGHT_DELETE;
    let ring_rights = RING0_CAP_RIGHT_READ
        | RING0_CAP_RIGHT_WRITE
        | RING0_CAP_RIGHT_MAP
        | RING0_CAP_RIGHT_INVOKE
        | RING0_CAP_RIGHT_DELETE;
    lut[RING0_OBJ_AUDIT_RING as usize] = ring_rights;
    lut[RING0_OBJ_SHM_RING as usize] = ring_rights;
    lut[RING0_OBJ_DISPLAY_SURFACE as usize] = RING0_CAP_RIGHT_READ
        | RING0_CAP_RIGHT_WRITE
        | RING0_CAP_RIGHT_MAP
        | RING0_CAP_RIGHT_CONFIGURE
        | RING0_CAP_RIGHT_INVOKE
        | RING0_CAP_RIGHT_REVOKE
        | RING0_CAP_RIGHT_DELETE;
    lut[RING0_OBJ_INPUT_QUEUE as usize] = RING0_CAP_RIGHT_READ
        | RING0_CAP_RIGHT_CONFIGURE
        | RING0_CAP_RIGHT_INVOKE
        | RING0_CAP_RIGHT_REVOKE
        | RING0_CAP_RIGHT_DELETE;
    let mut idx = 0usize;
    while idx < lut.len() {
        lut[idx] &= RING0_CAP_RIGHT_ALL;
        idx += 1;
    }
    lut
}

/// Compile-time O(1) capability rights whitelist indexed by `RING0_OBJ_*` kind.
pub const CAP_RIGHTS_LUT: [u32; (RING0_OBJ_KIND_MAX as usize) + 1] = build_cap_rights_lut();

/// Return the legal rights bitmask for an object kind (branchless O(1) `.rodata` LUT).
#[inline]
#[must_use]
pub const fn rights_mask_allowed_for_kind(kind: u16) -> Option<u32> {
    let idx = kind as usize;
    if idx == 0 || idx >= CAP_RIGHTS_LUT.len() {
        return None;
    }
    let mask = CAP_RIGHTS_LUT[idx];
    if mask == 0 { None } else { Some(mask) }
}

/// 128 B capability slot descriptor.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapSlotDescV2 {
    pub magic: u32,
    pub abi_version: u16,
    pub cap_kind: u16,
    pub cap_id: u32,
    pub generation: u32,
    pub owner_domain_id: u32,
    pub rights_mask: u32,
    pub flags: u16,
    pub reserved0: u16,
    pub parent_cap_id: u32,
    pub parent_generation: u32,
    pub reserved1: u32,
    pub revocation_epoch: u64,
    pub object_ref: u64,
    pub len_bytes: u64,
    pub badge: u64,
    pub uri_sha256_prefix: u64,
    pub reserved2: [u8; 44],
    pub slot_crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<CapSlotDescV2>() == 128);
    assert!(core::mem::align_of::<CapSlotDescV2>() == 8);
    assert!(core::mem::offset_of!(CapSlotDescV2, slot_crc32c) == 124);
};

impl CapSlotDescV2 {
    /// Encode to little-endian bytes and seal CRC.
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 128] {
        let mut out = [0u8; 128];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.cap_kind.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.cap_id.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.generation.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.owner_domain_id.to_le_bytes());
        let _ = write_bytes(&mut out, 20, &self.rights_mask.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.flags.to_le_bytes());
        let _ = write_bytes(&mut out, 26, &self.reserved0.to_le_bytes());
        let _ = write_bytes(&mut out, 28, &self.parent_cap_id.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.parent_generation.to_le_bytes());
        let _ = write_bytes(&mut out, 36, &self.reserved1.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.revocation_epoch.to_le_bytes());
        let _ = write_bytes(&mut out, 48, &self.object_ref.to_le_bytes());
        let _ = write_bytes(&mut out, 56, &self.len_bytes.to_le_bytes());
        let _ = write_bytes(&mut out, 64, &self.badge.to_le_bytes());
        let _ = write_bytes(&mut out, 72, &self.uri_sha256_prefix.to_le_bytes());
        let _ = write_bytes(&mut out, 80, &self.reserved2);
        let crc = crc32c_abi(&out[..124]);
        let _ = write_bytes(&mut out, 124, &crc.to_le_bytes());
        out
    }

    /// Decode from little-endian bytes (does not validate; call [`Self::validate`]).
    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 128]) -> Self {
        let mut reserved2 = [0u8; 44];
        let _ = write_bytes(&mut reserved2, 0, &buf[80..124]);
        Self {
            magic: read_u32_le(buf, 0),
            abi_version: read_u16_le(buf, 4),
            cap_kind: read_u16_le(buf, 6),
            cap_id: read_u32_le(buf, 8),
            generation: read_u32_le(buf, 12),
            owner_domain_id: read_u32_le(buf, 16),
            rights_mask: read_u32_le(buf, 20),
            flags: read_u16_le(buf, 24),
            reserved0: read_u16_le(buf, 26),
            parent_cap_id: read_u32_le(buf, 28),
            parent_generation: read_u32_le(buf, 32),
            reserved1: read_u32_le(buf, 36),
            revocation_epoch: read_u64_le(buf, 40),
            object_ref: read_u64_le(buf, 48),
            len_bytes: read_u64_le(buf, 56),
            badge: read_u64_le(buf, 64),
            uri_sha256_prefix: read_u64_le(buf, 72),
            reserved2,
            slot_crc32c: read_u32_le(buf, 124),
        }
    }

    /// Validate structural invariants and CRC seal.
    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != RING0_CAP_SLOT_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != RING0_ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        let Some(allowed) = rights_mask_allowed_for_kind(self.cap_kind) else {
            return Err(KernelErrorCode::InvalidObjectKind);
        };
        if self.cap_id == 0 || self.generation == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.rights_mask == 0 || (self.rights_mask & !allowed) != 0 {
            return Err(KernelErrorCode::InvalidRights);
        }
        if (self.flags & !RING0_CAP_FLAG_ALL) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        if self.reserved0 != 0 || self.reserved1 != 0 || self.reserved2.iter().any(|b| *b != 0) {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        let bytes = self.to_le_bytes();
        if crc32c_abi(&bytes[..124]) != self.slot_crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }

    /// True if slot is marked live and not revoked/retired.
    #[must_use]
    pub const fn is_live(&self) -> bool {
        (self.flags & RING0_CAP_FLAG_LIVE) != 0 && (self.flags & (1 << 1 | 1 << 2)) == 0
    }
}
