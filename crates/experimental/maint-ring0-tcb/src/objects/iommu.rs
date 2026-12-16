//! IOMMU domain isolation: overlap-free DMA mappings bound to validated ABI descriptors
//! with explicit `Empty -> Mapped -> UnmappedPendingFlush -> Empty` IOTLB release state.

use maint_ring0_abi::arch_port::{ArchPort, FrameId, IommuDomainId, PagePerms};
use maint_ring0_abi::dma_nvme::IommuMapDescV2;
use maint_ring0_abi::error::KernelErrorCode;

use super::vspace::{BatchUnmapReport, MapState};

/// Minimum IOMMU DMA page granularity (4 KiB, Thunderclap sub-page DMA defense).
const IOMMU_PAGE_BYTES: u64 = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IommuEntry {
    pub iova: u64,
    pub frame: FrameId,
    pub len: u64,
    pub perms: PagePerms,
    pub device_id: u16,
    pub generation: u32,
    pub state: MapState,
}

impl Default for IommuEntry {
    fn default() -> Self {
        Self::empty()
    }
}

impl IommuEntry {
    const fn empty() -> Self {
        Self {
            iova: 0,
            frame: FrameId(0),
            len: 0,
            perms: PagePerms::NONE,
            device_id: 0,
            generation: 0,
            state: MapState::Empty,
        }
    }

    #[must_use]
    pub const fn is_occupied(&self) -> bool {
        !matches!(self.state, MapState::Empty)
    }
}

#[derive(Debug, Clone)]
pub struct IommuDomain<P: ArchPort, const MAX_MAPS: usize> {
    pub domain_id: IommuDomainId,
    pub owner_domain_id: u32,
    acs_group_id: u16,
    entries: [IommuEntry; MAX_MAPS],
    arch: P,
}

impl<P: ArchPort, const MAX_MAPS: usize> IommuDomain<P, MAX_MAPS> {
    #[must_use]
    pub const fn new(domain_id: IommuDomainId, owner_domain_id: u32, arch: P) -> Self {
        Self {
            domain_id,
            owner_domain_id,
            acs_group_id: 0,
            entries: [const { IommuEntry::empty() }; MAX_MAPS],
            arch,
        }
    }

    #[must_use]
    pub const fn acs_group_id(&self) -> u16 {
        self.acs_group_id
    }

    /// Permanently bind this IOMMU domain to a single PCIe ACS isolation group (0 rejected).
    pub fn bind_acs_group(&mut self, acs_group_id: u16) -> Result<(), KernelErrorCode> {
        if acs_group_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.acs_group_id != 0 && self.acs_group_id != acs_group_id {
            return Err(KernelErrorCode::PermissionDenied);
        }
        self.acs_group_id = acs_group_id;
        Ok(())
    }

    #[must_use]
    pub const fn arch(&self) -> &P {
        &self.arch
    }

    pub fn arch_mut(&mut self) -> &mut P {
        &mut self.arch
    }

    #[must_use]
    pub fn live_mappings(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| e.state == MapState::Mapped)
            .count()
    }

    #[must_use]
    pub fn pending_flush_mappings(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| e.state == MapState::UnmappedPendingFlush)
            .count()
    }

    fn overlaps(&self, iova: u64, len: u64) -> bool {
        let Some(end) = iova.checked_add(len) else {
            return true;
        };
        for entry in &self.entries {
            if !entry.is_occupied() {
                continue;
            }
            let Some(e_end) = entry.iova.checked_add(entry.len) else {
                return true;
            };
            if iova < e_end && entry.iova < end {
                return true;
            }
        }
        false
    }

    fn map_inner(&mut self, desc: &IommuMapDescV2) -> Result<(), KernelErrorCode> {
        desc.validate()?;
        // Thunderclap (NDSS '19): strictly enforce 4 KiB IOVA and length page granularity.
        if desc.iova == 0
            || !desc.iova.is_multiple_of(IOMMU_PAGE_BYTES)
            || desc.len == 0
            || !desc.len.is_multiple_of(IOMMU_PAGE_BYTES)
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let perms = PagePerms(desc.perms);
        if !perms.is_valid() || perms.has_write_exec() || self.overlaps(desc.iova, desc.len) {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let frame = FrameId(u64::from(desc.frame_cap_id));
        let Some(slot) = self.entries.iter_mut().find(|e| e.state == MapState::Empty) else {
            return Err(KernelErrorCode::QuotaExceeded);
        };
        if self
            .arch
            .iommu_map(self.domain_id, desc.iova, frame, desc.len, perms)
            .is_err()
        {
            return Err(KernelErrorCode::InternalCorruption);
        }
        *slot = IommuEntry {
            iova: desc.iova,
            frame,
            len: desc.len,
            perms,
            device_id: desc.pcie_bdf,
            generation: desc.frame_cap_generation,
            state: MapState::Mapped,
        };
        Ok(())
    }

    /// Map a DMA window after validating the ABI descriptor, 4 KiB page alignment, and W^X /
    /// overlap checks. Fails closed if the domain is already locked to an ACS isolation group.
    pub fn map(&mut self, desc: &IommuMapDescV2) -> Result<(), KernelErrorCode> {
        if self.acs_group_id != 0 {
            return Err(KernelErrorCode::PermissionDenied);
        }
        self.map_inner(desc)
    }

    /// Map a DMA window verifying the device belongs to this domain's PCIe ACS isolation group.
    pub fn map_with_acs_group(
        &mut self,
        desc: &IommuMapDescV2,
        device_acs_group_id: u16,
    ) -> Result<(), KernelErrorCode> {
        self.bind_acs_group(device_acs_group_id)?;
        self.map_inner(desc)
    }

    /// Unmap a DMA window and flush IOTLB; retries flush only if already `UnmappedPendingFlush`.
    pub fn unmap(&mut self, iova: u64, len: u64) -> Result<(), KernelErrorCode> {
        let Some(idx) = self
            .entries
            .iter()
            .position(|e| e.is_occupied() && e.iova == iova && e.len == len)
        else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        if self.entries[idx].state == MapState::Mapped {
            if self.arch.iommu_unmap(self.domain_id, iova, len).is_err() {
                return Err(KernelErrorCode::InternalCorruption);
            }
            self.entries[idx].state = MapState::UnmappedPendingFlush;
            self.entries[idx].perms = PagePerms::NONE;
        }
        if self.arch.iommu_invalidate(self.domain_id).is_err() {
            return Err(KernelErrorCode::InternalCorruption);
        }
        self.entries[idx] = IommuEntry::empty();
        Ok(())
    }

    /// Revoke every mapping in this domain with fail-closed IOTLB flush accounting.
    /// Entries remain `UnmappedPendingFlush` (blocking DMA IOVA reuse) if `iommu_invalidate` fails.
    pub fn quarantine_report(&mut self) -> BatchUnmapReport {
        let mut report = BatchUnmapReport::default();
        let mut any_pending = false;
        for idx in 0..MAX_MAPS {
            let entry = self.entries[idx];
            if !entry.is_occupied() {
                continue;
            }
            if entry.state == MapState::Mapped {
                if self
                    .arch
                    .iommu_unmap(self.domain_id, entry.iova, entry.len)
                    .is_err()
                {
                    report.failed_unmap += 1;
                    continue;
                }
                self.entries[idx].state = MapState::UnmappedPendingFlush;
                self.entries[idx].perms = PagePerms::NONE;
            }
            any_pending = true;
        }
        if any_pending {
            if self.arch.iommu_invalidate(self.domain_id).is_ok() {
                for slot in &mut self.entries {
                    if slot.state == MapState::UnmappedPendingFlush {
                        *slot = IommuEntry::empty();
                        report.completed += 1;
                    }
                }
            } else {
                report.pending_flush = self.pending_flush_mappings();
            }
        }
        report
    }

    /// Revoke every mapping in this domain (returns count fully unmapped AND IOTLB-flushed).
    pub fn quarantine(&mut self) -> usize {
        self.quarantine_report().completed
    }
}
