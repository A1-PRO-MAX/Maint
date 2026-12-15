//! Hardware-aligned IOMMU DMA scatter-gather descriptors (`DmaSgEntryV1`, 32 B) and
//! NVMe 2.0 TP4146 FDP / ZNS storage placement descriptors (`ZnsObjectZoneHintV1`, `NvmeFdpZoneDescV1`).

use crate::codec::{crc32c_abi, read_u16_le, read_u32_le, read_u64_le, write_bytes};
use crate::constants::{
    DMA_DIR_ALL, MUTABILITY_EPHEMERAL_SCRATCH, NVME_FDP_MAGIC, REPLICA_TIER_R1_SINGLE,
    REPLICA_TIER_R2_DUAL, RUSTOS_ABI_VERSION_V1,
};

/// 5. Write-time asymmetric `R1`/`R2` storage & NVMe `ZNS`/`FDP` stream placement hint (exact 32 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZnsObjectZoneHintV1 {
    pub owner_principal_hash: u64,
    pub ttl_epoch_secs: u64,
    pub gen_epoch: u64,
    pub placement_handle: u16,
    pub replica_tier: u8,
    pub mutability: u8,
    pub schema_id: u32,
}

const _: () = assert!(core::mem::size_of::<ZnsObjectZoneHintV1>() == 32);
const _: () = assert!(core::mem::align_of::<ZnsObjectZoneHintV1>() == 8);

impl ZnsObjectZoneHintV1 {
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        write_bytes(&mut out, 0, &self.owner_principal_hash.to_le_bytes());
        write_bytes(&mut out, 8, &self.ttl_epoch_secs.to_le_bytes());
        write_bytes(&mut out, 16, &self.gen_epoch.to_le_bytes());
        write_bytes(&mut out, 24, &self.placement_handle.to_le_bytes());
        out[26] = self.replica_tier;
        out[27] = self.mutability;
        write_bytes(&mut out, 28, &self.schema_id.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 32]) -> Self {
        Self {
            owner_principal_hash: read_u64_le(buf, 0),
            ttl_epoch_secs: read_u64_le(buf, 8),
            gen_epoch: read_u64_le(buf, 16),
            placement_handle: read_u16_le(buf, 24),
            replica_tier: buf[26],
            mutability: buf[27],
            schema_id: read_u32_le(buf, 28),
        }
    }

    #[inline]
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.owner_principal_hash != 0
            && self.schema_id != 0
            && matches!(
                self.replica_tier,
                REPLICA_TIER_R1_SINGLE | REPLICA_TIER_R2_DUAL
            )
            && self.mutability <= MUTABILITY_EPHEMERAL_SCRATCH
    }
}

/// Hardware-aligned IOMMU DMA scatter-gather segment descriptor bound to an OCap handle (exact 32 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmaSgEntryV1 {
    pub iova_addr: u64,
    pub cap_id: u64,
    pub byte_len: u32,
    pub iommu_domain_id: u32,
    pub pcie_bdf: u16,
    pub page_shift: u8,
    pub dma_dir_flags: u8,
    pub entry_crc32c: u32,
}

const _: () = assert!(core::mem::size_of::<DmaSgEntryV1>() == 32);
const _: () = assert!(core::mem::align_of::<DmaSgEntryV1>() == 8);

impl DmaSgEntryV1 {
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        write_bytes(&mut out, 0, &self.iova_addr.to_le_bytes());
        write_bytes(&mut out, 8, &self.cap_id.to_le_bytes());
        write_bytes(&mut out, 16, &self.byte_len.to_le_bytes());
        write_bytes(&mut out, 20, &self.iommu_domain_id.to_le_bytes());
        write_bytes(&mut out, 24, &self.pcie_bdf.to_le_bytes());
        out[26] = self.page_shift;
        out[27] = self.dma_dir_flags;
        write_bytes(&mut out, 28, &self.entry_crc32c.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 32]) -> Self {
        Self {
            iova_addr: read_u64_le(buf, 0),
            cap_id: read_u64_le(buf, 8),
            byte_len: read_u32_le(buf, 16),
            iommu_domain_id: read_u32_le(buf, 20),
            pcie_bdf: read_u16_le(buf, 24),
            page_shift: buf[26],
            dma_dir_flags: buf[27],
            entry_crc32c: read_u32_le(buf, 28),
        }
    }

    #[must_use]
    pub fn compute_crc32c(&self) -> u32 {
        let bytes = self.to_le_bytes();
        crc32c_abi(&bytes[..28])
    }

    pub fn seal(&mut self) {
        self.entry_crc32c = self.compute_crc32c();
    }

    #[must_use]
    pub fn validate(&self) -> bool {
        if !matches!(self.page_shift, 12 | 14 | 21)
            || self.cap_id == 0
            || self.byte_len == 0
            || self.dma_dir_flags == 0
            || (self.dma_dir_flags & !DMA_DIR_ALL) != 0
        {
            return false;
        }
        let page_mask = (1u64 << self.page_shift) - 1;
        (self.iova_addr & page_mask) == 0
            && (u64::from(self.byte_len) & page_mask) == 0
            && self
                .iova_addr
                .checked_add(u64::from(self.byte_len))
                .is_some()
            && self.entry_crc32c == self.compute_crc32c()
    }
}

/// NVMe 2.0 TP4146 Flexible Data Placement (FDP) & ZNS Zone hardware queue descriptor (exact 64 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeFdpZoneDescV1 {
    pub magic: u32,
    pub abi_version: u16,
    pub placement_handle: u16,
    pub reclaim_group_id: u16,
    pub replica_tier: u8,
    pub mutability: u8,
    pub schema_id: u32,
    pub owner_principal_hash: u64,
    pub zns_zone_slba: u64,
    pub zone_cap_blocks: u64,
    pub ttl_epoch_secs: u64,
    pub gen_epoch: u64,
    pub zone_crc32c: u32,
    pub reserved: u32,
}

const _: () = assert!(core::mem::size_of::<NvmeFdpZoneDescV1>() == 64);
const _: () = assert!(core::mem::align_of::<NvmeFdpZoneDescV1>() == 8);

impl NvmeFdpZoneDescV1 {
    /// Lift a write-time [`ZnsObjectZoneHintV1`] into a sealed NVMe 2.0 FDP/ZNS queue descriptor.
    #[must_use]
    pub fn from_zone_hint(
        hint: ZnsObjectZoneHintV1,
        reclaim_group_id: u16,
        zns_zone_slba: u64,
        zone_cap_blocks: u64,
    ) -> Self {
        let mut d = Self {
            magic: NVME_FDP_MAGIC,
            abi_version: RUSTOS_ABI_VERSION_V1,
            placement_handle: hint.placement_handle,
            reclaim_group_id,
            replica_tier: hint.replica_tier,
            mutability: hint.mutability,
            schema_id: hint.schema_id,
            owner_principal_hash: hint.owner_principal_hash,
            zns_zone_slba,
            zone_cap_blocks,
            ttl_epoch_secs: hint.ttl_epoch_secs,
            gen_epoch: hint.gen_epoch,
            zone_crc32c: 0,
            reserved: 0,
        };
        d.seal();
        d
    }

    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        write_bytes(&mut out, 6, &self.placement_handle.to_le_bytes());
        write_bytes(&mut out, 8, &self.reclaim_group_id.to_le_bytes());
        out[10] = self.replica_tier;
        out[11] = self.mutability;
        write_bytes(&mut out, 12, &self.schema_id.to_le_bytes());
        write_bytes(&mut out, 16, &self.owner_principal_hash.to_le_bytes());
        write_bytes(&mut out, 24, &self.zns_zone_slba.to_le_bytes());
        write_bytes(&mut out, 32, &self.zone_cap_blocks.to_le_bytes());
        write_bytes(&mut out, 40, &self.ttl_epoch_secs.to_le_bytes());
        write_bytes(&mut out, 48, &self.gen_epoch.to_le_bytes());
        write_bytes(&mut out, 56, &self.zone_crc32c.to_le_bytes());
        write_bytes(&mut out, 60, &self.reserved.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 64]) -> Self {
        Self {
            magic: read_u32_le(buf, 0),
            abi_version: read_u16_le(buf, 4),
            placement_handle: read_u16_le(buf, 6),
            reclaim_group_id: read_u16_le(buf, 8),
            replica_tier: buf[10],
            mutability: buf[11],
            schema_id: read_u32_le(buf, 12),
            owner_principal_hash: read_u64_le(buf, 16),
            zns_zone_slba: read_u64_le(buf, 24),
            zone_cap_blocks: read_u64_le(buf, 32),
            ttl_epoch_secs: read_u64_le(buf, 40),
            gen_epoch: read_u64_le(buf, 48),
            zone_crc32c: read_u32_le(buf, 56),
            reserved: read_u32_le(buf, 60),
        }
    }

    #[must_use]
    pub fn compute_crc32c(&self) -> u32 {
        let bytes = self.to_le_bytes();
        crc32c_abi(&bytes[..56])
    }

    pub fn seal(&mut self) {
        self.zone_crc32c = self.compute_crc32c();
    }

    #[must_use]
    pub fn validate(&self) -> bool {
        self.magic == NVME_FDP_MAGIC
            && self.abi_version == RUSTOS_ABI_VERSION_V1
            && self.owner_principal_hash != 0
            && self.schema_id != 0
            && self.zone_cap_blocks > 0
            && self
                .zns_zone_slba
                .checked_add(self.zone_cap_blocks)
                .is_some()
            && matches!(
                self.replica_tier,
                REPLICA_TIER_R1_SINGLE | REPLICA_TIER_R2_DUAL
            )
            && self.mutability <= MUTABILITY_EPHEMERAL_SCRATCH
            && self.reserved == 0
            && self.zone_crc32c == self.compute_crc32c()
    }
}
