//! Strict V2 DMA scatter-gather, IOMMU mapping, and NVMe FDP/queue descriptors.

use crate::codec::{crc32c_abi, read_u16_le, read_u32_le, read_u64_le, write_bytes};
use crate::constants::{
    RING0_ABI_VERSION, RING0_DMA_SG_MAGIC, RING0_IOMMU_MAP_MAGIC, RING0_MAX_DMA_XFER_BYTES,
    RING0_PAGE_PERM_ALL, RING0_PAGE_PERM_EXEC, RING0_PAGE_PERM_WRITE, RING0_PAGE_SHIFT_4K,
};
use crate::error::KernelErrorCode;

/// 64 B DMA scatter-gather entry (validated against IOMMU domain capability).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmaSgEntryV2 {
    pub magic: u32,
    pub abi_version: u16,
    pub flags: u16,
    pub iommu_domain_cap_id: u32,
    pub iommu_domain_cap_generation: u32,
    pub frame_cap_id: u32,
    pub frame_cap_generation: u32,
    pub iova: u64,
    pub byte_len: u64,
    pub pcie_bdf: u16,
    pub reserved0: u16,
    pub perms: u8,
    pub direction: u8,
    pub reserved1: [u8; 2],
    pub reserved2: u64,
    pub crc32c: u32,
    pub reserved3: u32,
}

const _: () = {
    assert!(core::mem::size_of::<DmaSgEntryV2>() == 64);
    assert!(core::mem::align_of::<DmaSgEntryV2>() == 8);
    assert!(core::mem::offset_of!(DmaSgEntryV2, crc32c) == 56);
};

impl DmaSgEntryV2 {
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.flags.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.iommu_domain_cap_id.to_le_bytes());
        let _ = write_bytes(
            &mut out,
            12,
            &self.iommu_domain_cap_generation.to_le_bytes(),
        );
        let _ = write_bytes(&mut out, 16, &self.frame_cap_id.to_le_bytes());
        let _ = write_bytes(&mut out, 20, &self.frame_cap_generation.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.iova.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.byte_len.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.pcie_bdf.to_le_bytes());
        let _ = write_bytes(&mut out, 42, &self.reserved0.to_le_bytes());
        let _ = write_bytes(&mut out, 44, &[self.perms, self.direction]);
        let _ = write_bytes(&mut out, 46, &self.reserved1);
        let _ = write_bytes(&mut out, 48, &self.reserved2.to_le_bytes());
        let _ = write_bytes(&mut out, 60, &self.reserved3.to_le_bytes());
        let crc = crc32c_abi(&out[..56]);
        let _ = write_bytes(&mut out, 56, &crc.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 64]) -> Self {
        let mut reserved1 = [0u8; 2];
        let _ = write_bytes(&mut reserved1, 0, &buf[46..48]);
        Self {
            magic: read_u32_le(buf, 0),
            abi_version: read_u16_le(buf, 4),
            flags: read_u16_le(buf, 6),
            iommu_domain_cap_id: read_u32_le(buf, 8),
            iommu_domain_cap_generation: read_u32_le(buf, 12),
            frame_cap_id: read_u32_le(buf, 16),
            frame_cap_generation: read_u32_le(buf, 20),
            iova: read_u64_le(buf, 24),
            byte_len: read_u64_le(buf, 32),
            pcie_bdf: read_u16_le(buf, 40),
            reserved0: read_u16_le(buf, 42),
            perms: *buf.get(44).unwrap_or(&0),
            direction: *buf.get(45).unwrap_or(&0),
            reserved1,
            reserved2: read_u64_le(buf, 48),
            crc32c: read_u32_le(buf, 56),
            reserved3: read_u32_le(buf, 60),
        }
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != RING0_DMA_SG_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != RING0_ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if self.iommu_domain_cap_id == 0
            || self.iommu_domain_cap_generation == 0
            || self.frame_cap_id == 0
            || self.frame_cap_generation == 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.byte_len == 0 || self.byte_len > RING0_MAX_DMA_XFER_BYTES {
            return Err(KernelErrorCode::InvalidLength);
        }
        if !self.iova.is_multiple_of(1u64 << RING0_PAGE_SHIFT_4K)
            || self.iova.checked_add(self.byte_len).is_none()
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.pcie_bdf == 0xFFFF || self.direction > 1 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.perms == 0 || (self.perms & !RING0_PAGE_PERM_ALL) != 0 {
            return Err(KernelErrorCode::InvalidRights);
        }
        if (self.perms & RING0_PAGE_PERM_WRITE) != 0 && (self.perms & RING0_PAGE_PERM_EXEC) != 0 {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if self.flags != 0
            || self.reserved0 != 0
            || self.reserved1.iter().any(|b| *b != 0)
            || self.reserved2 != 0
            || self.reserved3 != 0
        {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        let bytes = self.to_le_bytes();
        if crc32c_abi(&bytes[..56]) != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}

/// 64 B IOMMU map descriptor.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IommuMapDescV2 {
    pub magic: u32,
    pub abi_version: u16,
    pub flags: u16,
    pub domain_cap_id: u32,
    pub domain_cap_generation: u32,
    pub frame_cap_id: u32,
    pub frame_cap_generation: u32,
    pub iova: u64,
    pub len: u64,
    pub pcie_bdf: u16,
    pub reserved0: u16,
    pub perms: u8,
    pub reserved1: [u8; 3],
    pub reserved2: u64,
    pub crc32c: u32,
    pub reserved3: u32,
}

const _: () = {
    assert!(core::mem::size_of::<IommuMapDescV2>() == 64);
    assert!(core::mem::align_of::<IommuMapDescV2>() == 8);
    assert!(core::mem::offset_of!(IommuMapDescV2, crc32c) == 56);
};

impl IommuMapDescV2 {
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.flags.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.domain_cap_id.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.domain_cap_generation.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.frame_cap_id.to_le_bytes());
        let _ = write_bytes(&mut out, 20, &self.frame_cap_generation.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.iova.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.len.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.pcie_bdf.to_le_bytes());
        let _ = write_bytes(&mut out, 42, &self.reserved0.to_le_bytes());
        let _ = write_bytes(&mut out, 44, &[self.perms]);
        let _ = write_bytes(&mut out, 45, &self.reserved1);
        let _ = write_bytes(&mut out, 48, &self.reserved2.to_le_bytes());
        let _ = write_bytes(&mut out, 60, &self.reserved3.to_le_bytes());
        let crc = crc32c_abi(&out[..56]);
        let _ = write_bytes(&mut out, 56, &crc.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 64]) -> Self {
        let mut reserved1 = [0u8; 3];
        let _ = write_bytes(&mut reserved1, 0, &buf[45..48]);
        Self {
            magic: read_u32_le(buf, 0),
            abi_version: read_u16_le(buf, 4),
            flags: read_u16_le(buf, 6),
            domain_cap_id: read_u32_le(buf, 8),
            domain_cap_generation: read_u32_le(buf, 12),
            frame_cap_id: read_u32_le(buf, 16),
            frame_cap_generation: read_u32_le(buf, 20),
            iova: read_u64_le(buf, 24),
            len: read_u64_le(buf, 32),
            pcie_bdf: read_u16_le(buf, 40),
            reserved0: read_u16_le(buf, 42),
            perms: *buf.get(44).unwrap_or(&0),
            reserved1,
            reserved2: read_u64_le(buf, 48),
            crc32c: read_u32_le(buf, 56),
            reserved3: read_u32_le(buf, 60),
        }
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != RING0_IOMMU_MAP_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != RING0_ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if self.domain_cap_id == 0
            || self.domain_cap_generation == 0
            || self.frame_cap_id == 0
            || self.frame_cap_generation == 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.len == 0 || self.len > RING0_MAX_DMA_XFER_BYTES || !self.len.is_power_of_two() {
            return Err(KernelErrorCode::InvalidLength);
        }
        if !self.iova.is_multiple_of(self.len) || self.iova.checked_add(self.len).is_none() {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.pcie_bdf == 0xFFFF || self.perms == 0 || (self.perms & !RING0_PAGE_PERM_ALL) != 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if (self.perms & RING0_PAGE_PERM_WRITE) != 0 && (self.perms & RING0_PAGE_PERM_EXEC) != 0 {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if self.flags != 0
            || self.reserved0 != 0
            || self.reserved1.iter().any(|b| *b != 0)
            || self.reserved2 != 0
            || self.reserved3 != 0
        {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        let bytes = self.to_le_bytes();
        if crc32c_abi(&bytes[..56]) != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}
