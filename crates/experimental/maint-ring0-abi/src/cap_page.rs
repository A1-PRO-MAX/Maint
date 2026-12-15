//! Kernel capability slots (`CapSlotDescV1`, 64 B) and zero-copy shared page / CXL grants (`PageGrantDescV1`, 64 B).

use crate::codec::{crc32c_abi, read_u16_le, read_u32_le, read_u64_le, write_bytes};
use crate::constants::{
    CAP_FLAG_LIVE, CAP_FLAG_RETIRED_EXHAUSTED, CAP_FLAG_REVOKED, CAP_KIND_KV_PREFIX_POOL,
    CAP_KIND_SHM_BUFFER, MEM_TIER_PMEM, PAGE_PERM_ALL,
};

/// 3. Kernel OCap capability table slot descriptor (exact 64 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapSlotDescV1 {
    pub cap_id: u64,
    pub parent_cap_id: u64,
    pub object_ref: u64,
    pub len_bytes: u64,
    pub generation: u32,
    pub rights_mask: u32,
    pub owner_domain_id: u32,
    pub revocation_epoch: u32,
    pub cap_kind: u16,
    pub flags: u16,
    pub parent_generation: u32,
    pub slot_crc32c: u32,
    pub pad: u32,
}

const _: () = assert!(core::mem::size_of::<CapSlotDescV1>() == 64);
const _: () = assert!(core::mem::align_of::<CapSlotDescV1>() == 8);

impl CapSlotDescV1 {
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        write_bytes(&mut out, 0, &self.cap_id.to_le_bytes());
        write_bytes(&mut out, 8, &self.parent_cap_id.to_le_bytes());
        write_bytes(&mut out, 16, &self.object_ref.to_le_bytes());
        write_bytes(&mut out, 24, &self.len_bytes.to_le_bytes());
        write_bytes(&mut out, 32, &self.generation.to_le_bytes());
        write_bytes(&mut out, 36, &self.rights_mask.to_le_bytes());
        write_bytes(&mut out, 40, &self.owner_domain_id.to_le_bytes());
        write_bytes(&mut out, 44, &self.revocation_epoch.to_le_bytes());
        write_bytes(&mut out, 48, &self.cap_kind.to_le_bytes());
        write_bytes(&mut out, 50, &self.flags.to_le_bytes());
        write_bytes(&mut out, 52, &self.parent_generation.to_le_bytes());
        write_bytes(&mut out, 56, &self.slot_crc32c.to_le_bytes());
        write_bytes(&mut out, 60, &self.pad.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 64]) -> Self {
        Self {
            cap_id: read_u64_le(buf, 0),
            parent_cap_id: read_u64_le(buf, 8),
            object_ref: read_u64_le(buf, 16),
            len_bytes: read_u64_le(buf, 24),
            generation: read_u32_le(buf, 32),
            rights_mask: read_u32_le(buf, 36),
            owner_domain_id: read_u32_le(buf, 40),
            revocation_epoch: read_u32_le(buf, 44),
            cap_kind: read_u16_le(buf, 48),
            flags: read_u16_le(buf, 50),
            parent_generation: read_u32_le(buf, 52),
            slot_crc32c: read_u32_le(buf, 56),
            pad: read_u32_le(buf, 60),
        }
    }

    #[must_use]
    pub fn compute_crc32c(&self) -> u32 {
        let bytes = self.to_le_bytes();
        crc32c_abi(&bytes[..56])
    }

    pub fn seal(&mut self) {
        self.slot_crc32c = self.compute_crc32c();
    }

    #[must_use]
    pub fn verify_crc(&self) -> bool {
        self.slot_crc32c == self.compute_crc32c()
    }

    #[must_use]
    pub fn validate(&self) -> bool {
        self.pad == 0
            && (CAP_KIND_SHM_BUFFER..=CAP_KIND_KV_PREFIX_POOL).contains(&self.cap_kind)
            && self.verify_crc()
    }

    #[inline]
    #[must_use]
    pub const fn is_live(&self) -> bool {
        (self.flags & CAP_FLAG_LIVE) != 0
            && (self.flags & (CAP_FLAG_REVOKED | CAP_FLAG_RETIRED_EXHAUSTED)) == 0
    }
}

/// 4. Zero-copy shared page / DMA-BUF / CXL coherent weight-page grant descriptor (exact 64 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageGrantDescV1 {
    pub grant_id: u64,
    pub cap_id: u64,
    pub phys_or_iova_base: u64,
    pub byte_len: u64,
    pub generation: u32,
    pub perm_flags: u32,
    pub mpk_or_mte_tag: u16,
    pub page_shift: u8,
    pub mem_tier: u8,
    pub owner_domain_id: u32,
    pub expires_epoch_secs: u64,
    pub grant_crc32c: u32,
    pub reserved: u32,
}

const _: () = assert!(core::mem::size_of::<PageGrantDescV1>() == 64);
const _: () = assert!(core::mem::align_of::<PageGrantDescV1>() == 8);

impl PageGrantDescV1 {
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        write_bytes(&mut out, 0, &self.grant_id.to_le_bytes());
        write_bytes(&mut out, 8, &self.cap_id.to_le_bytes());
        write_bytes(&mut out, 16, &self.phys_or_iova_base.to_le_bytes());
        write_bytes(&mut out, 24, &self.byte_len.to_le_bytes());
        write_bytes(&mut out, 32, &self.generation.to_le_bytes());
        write_bytes(&mut out, 36, &self.perm_flags.to_le_bytes());
        write_bytes(&mut out, 40, &self.mpk_or_mte_tag.to_le_bytes());
        out[42] = self.page_shift;
        out[43] = self.mem_tier;
        write_bytes(&mut out, 44, &self.owner_domain_id.to_le_bytes());
        write_bytes(&mut out, 48, &self.expires_epoch_secs.to_le_bytes());
        write_bytes(&mut out, 56, &self.grant_crc32c.to_le_bytes());
        write_bytes(&mut out, 60, &self.reserved.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 64]) -> Self {
        Self {
            grant_id: read_u64_le(buf, 0),
            cap_id: read_u64_le(buf, 8),
            phys_or_iova_base: read_u64_le(buf, 16),
            byte_len: read_u64_le(buf, 24),
            generation: read_u32_le(buf, 32),
            perm_flags: read_u32_le(buf, 36),
            mpk_or_mte_tag: read_u16_le(buf, 40),
            page_shift: buf[42],
            mem_tier: buf[43],
            owner_domain_id: read_u32_le(buf, 44),
            expires_epoch_secs: read_u64_le(buf, 48),
            grant_crc32c: read_u32_le(buf, 56),
            reserved: read_u32_le(buf, 60),
        }
    }

    #[must_use]
    pub fn compute_crc32c(&self) -> u32 {
        let bytes = self.to_le_bytes();
        crc32c_abi(&bytes[..56])
    }

    pub fn seal(&mut self) {
        self.grant_crc32c = self.compute_crc32c();
    }

    #[must_use]
    pub fn validate(&self) -> bool {
        if !matches!(self.page_shift, 12 | 14 | 21)
            || self.mem_tier > MEM_TIER_PMEM
            || self.reserved != 0
            || (self.perm_flags & !PAGE_PERM_ALL) != 0
        {
            return false;
        }
        let page_mask = (1u64 << self.page_shift) - 1;
        (self.phys_or_iova_base & page_mask) == 0
            && self.byte_len > 0
            && (self.byte_len & page_mask) == 0
            && self.phys_or_iova_base.checked_add(self.byte_len).is_some()
            && self.grant_crc32c == self.compute_crc32c()
    }
}
