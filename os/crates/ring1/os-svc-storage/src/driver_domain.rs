//! CPL3 IOMMU-isolated block driver domain contracts (`VirtioBlk` & `Nvme`).
//!
//! Drivers run strictly unprivileged in Ring 1: every DMA transfer MUST reference a page-aligned
//! IOVA currently mapped in the driver's own `IommuDomainId` and never exceeds `RING0_MAX_DMA_XFER_BYTES`.

use alloc::vec::Vec;

use os_abi::arch_port::IommuDomainId;
use os_abi::constants::RING0_MAX_DMA_XFER_BYTES;
use os_abi::error::KernelErrorCode;

const PAGE_BYTES: u64 = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverDomainKind {
    VirtioBlk,
    Nvme,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DriverBlockIoReq {
    pub lba: u64,
    pub block_count: u32,
    pub dma_iova: u64,
    pub len_bytes: u64,
    pub is_write: bool,
    pub fua_flush: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MappedDmaWindow {
    iova: u64,
    len_bytes: u64,
    writable: bool,
}

/// CPL3 isolated block driver state verifying IOMMU DMA window bounds before queue submission.
#[derive(Debug, Clone)]
pub struct IsolatedDriverDomain {
    kind: DriverDomainKind,
    iommu_domain: IommuDomainId,
    block_size: u32,
    total_blocks: u64,
    dma_windows: Vec<MappedDmaWindow>,
    submitted_ops: u64,
    fua_flushes: u64,
}

impl IsolatedDriverDomain {
    pub fn new(
        kind: DriverDomainKind,
        iommu_domain: IommuDomainId,
        block_size: u32,
        total_blocks: u64,
    ) -> Result<Self, KernelErrorCode> {
        if iommu_domain.0 == 0
            || block_size < 512
            || !block_size.is_power_of_two()
            || total_blocks == 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(Self {
            kind,
            iommu_domain,
            block_size,
            total_blocks,
            dma_windows: Vec::new(),
            submitted_ops: 0,
            fua_flushes: 0,
        })
    }

    #[must_use]
    pub const fn kind(&self) -> DriverDomainKind {
        self.kind
    }

    #[must_use]
    pub const fn iommu_domain(&self) -> IommuDomainId {
        self.iommu_domain
    }

    /// Register a 4 KiB-aligned IOMMU-backed DMA buffer authorized by Ring 0.
    pub fn grant_dma_window(
        &mut self,
        iova: u64,
        len_bytes: u64,
        writable: bool,
    ) -> Result<(), KernelErrorCode> {
        if iova == 0
            || len_bytes == 0
            || !iova.is_multiple_of(PAGE_BYTES)
            || !len_bytes.is_multiple_of(PAGE_BYTES)
            || len_bytes > RING0_MAX_DMA_XFER_BYTES
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let Some(end) = iova.checked_add(len_bytes) else {
            return Err(KernelErrorCode::InvalidLength);
        };
        if self.dma_windows.iter().any(|w| {
            let w_end = w.iova.saturating_add(w.len_bytes);
            iova < w_end && w.iova < end
        }) {
            return Err(KernelErrorCode::ProviderConflict);
        }
        self.dma_windows.push(MappedDmaWindow {
            iova,
            len_bytes,
            writable,
        });
        Ok(())
    }

    /// Revoke an IOMMU DMA window immediately (fails closed on subsequent I/O attempts).
    pub fn revoke_dma_window(&mut self, iova: u64) -> Result<(), KernelErrorCode> {
        let before = self.dma_windows.len();
        self.dma_windows.retain(|w| w.iova != iova);
        if self.dma_windows.len() == before {
            return Err(KernelErrorCode::ResourceNotFound);
        }
        Ok(())
    }

    /// Validate and enqueue a block I/O request strictly inside an active IOMMU DMA window.
    pub fn submit_block_io(&mut self, req: &DriverBlockIoReq) -> Result<u64, KernelErrorCode> {
        if req.block_count == 0 || req.len_bytes == 0 || req.len_bytes > RING0_MAX_DMA_XFER_BYTES {
            return Err(KernelErrorCode::InvalidField);
        }
        let expected_bytes = u64::from(req.block_count)
            .checked_mul(u64::from(self.block_size))
            .ok_or(KernelErrorCode::InvalidLength)?;
        if req.len_bytes != expected_bytes {
            return Err(KernelErrorCode::InvalidLength);
        }
        let end_lba = req
            .lba
            .checked_add(u64::from(req.block_count))
            .ok_or(KernelErrorCode::InvalidLength)?;
        if end_lba > self.total_blocks {
            return Err(KernelErrorCode::InvalidLength);
        }
        let req_end = req
            .dma_iova
            .checked_add(req.len_bytes)
            .ok_or(KernelErrorCode::InvalidLength)?;
        let covered = self.dma_windows.iter().any(|w| {
            let w_end = w.iova.saturating_add(w.len_bytes);
            // Device READ fills host RAM -> needs writable DMA buffer; device WRITE reads host RAM.
            let perm_ok = if req.is_write { true } else { w.writable };
            perm_ok && req.dma_iova >= w.iova && req_end <= w_end
        });
        if !covered {
            return Err(KernelErrorCode::PermissionDenied);
        }
        self.submitted_ops = self.submitted_ops.saturating_add(1);
        if req.fua_flush {
            self.fua_flushes = self.fua_flushes.saturating_add(1);
        }
        Ok(self.submitted_ops)
    }

    #[must_use]
    pub const fn stats(&self) -> (u64, u64) {
        (self.submitted_ops, self.fua_flushes)
    }
}
