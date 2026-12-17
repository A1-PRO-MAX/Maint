//! Open Block Storage Driver Class Manager (`BlockClassManager`) & Hybrid Poll/IRQ CPL3 Driver
//! Domain Loop (`BlockDriverHost`) (`#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, arch-neutral).
//!
//! Replaces hardcoded device product enums with open `DriverClassId::BLOCK` (`DriverClassManagerPort`)
//! and declarative PCI-SIG / VirtIO match rules (`DriverMatchRuleV2`), running all block I/O inside
//! the unified `os_abi::DriverDomainLoop` skeleton with strict IOMMU DMA window bounds checks.

use alloc::vec::Vec;

use os_abi::arch_port::IommuDomainId;
use os_abi::bitset_pool::GenHandle;
use os_abi::constants::{
    PCI_SPEC_CLASS_MASS_STORAGE, PCI_SPEC_PROGIF_NVME, PCI_SPEC_SUBCLASS_NVME,
    RING0_BUS_KIND_PCIE_ECAM, RING0_BUS_KIND_VIRTIO_MMIO, RING0_DOMAIN_STORAGE,
    RING0_DRIVER_CLASS_BLOCK, RING0_MATCH_BUS, RING0_MATCH_CLASS, RING0_MATCH_COMPAT_HASH,
    RING0_MATCH_PROGIF, RING0_MATCH_REQUIRE_ACS, RING0_MATCH_SUBCLASS,
};
use os_abi::device_abi::{
    DeviceDescV2, DriverBindPlanV2, DriverClassId, DriverClassManagerPort, DriverMatchRuleV2,
};
use os_abi::error::KernelErrorCode;
use os_abi::service_channel::ServiceChannelDescV2;
use os_abi::thread_abi::TaskPlacementClass;

/// Canonical declarative compatibility hash for VirtIO-MMIO block devices (data, not enum).
pub const VIRTIO_BLK_COMPAT_HASH: u64 = 0x7669_7274_696F_626C;

/// Declarative match rules registered by `BlockClassManager` into `os-svc-devmgr::DriverMatchTable`.
#[must_use]
pub fn default_block_match_rules(image_hash_prefix: u64) -> [DriverMatchRuleV2; 2] {
    [
        DriverMatchRuleV2 {
            rule_id: 1001,
            class_id: RING0_DRIVER_CLASS_BLOCK,
            bus_kind: RING0_BUS_KIND_PCIE_ECAM,
            match_mask: RING0_MATCH_BUS
                | RING0_MATCH_CLASS
                | RING0_MATCH_SUBCLASS
                | RING0_MATCH_PROGIF
                | RING0_MATCH_REQUIRE_ACS,
            class_code: PCI_SPEC_CLASS_MASS_STORAGE,
            subclass: PCI_SPEC_SUBCLASS_NVME,
            prog_if: PCI_SPEC_PROGIF_NVME,
            driver_image_hash_prefix: image_hash_prefix,
            priority: 120,
            max_dma_budget_mb: 64,
            service_id_hint: 500,
            ..DriverMatchRuleV2::default()
        }
        .seal(),
        DriverMatchRuleV2 {
            rule_id: 1002,
            class_id: RING0_DRIVER_CLASS_BLOCK,
            bus_kind: RING0_BUS_KIND_VIRTIO_MMIO,
            match_mask: RING0_MATCH_BUS | RING0_MATCH_COMPAT_HASH,
            compat_hash: VIRTIO_BLK_COMPAT_HASH,
            driver_image_hash_prefix: image_hash_prefix,
            priority: 100,
            max_dma_budget_mb: 32,
            service_id_hint: 501,
            ..DriverMatchRuleV2::default()
        }
        .seal(),
    ]
}

/// Bounded block I/O submission request validated against IOMMU DMA grants.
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

/// Isolated CPL3 block driver domain enforcing IOMMU DMA window bounds and open `DriverClassId`.
#[derive(Debug)]
pub struct IsolatedDriverDomain {
    class_id: DriverClassId,
    device_uid: u32,
    iommu_domain: IommuDomainId,
    block_size: u32,
    total_blocks: u64,
    dma_windows: Vec<MappedDmaWindow>,
    submitted_ops: u64,
    flushed_ops: u64,
}

impl IsolatedDriverDomain {
    pub fn new(
        class_id: DriverClassId,
        device_uid: u32,
        iommu_domain: IommuDomainId,
        block_size: u32,
        total_blocks: u64,
    ) -> Result<Self, KernelErrorCode> {
        if !class_id.is_valid()
            || device_uid == 0
            || block_size < 512
            || !block_size.is_power_of_two()
            || total_blocks == 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(Self {
            class_id,
            device_uid,
            iommu_domain,
            block_size,
            total_blocks,
            dma_windows: Vec::new(),
            submitted_ops: 0,
            flushed_ops: 0,
        })
    }

    #[must_use]
    pub const fn class_id(&self) -> DriverClassId {
        self.class_id
    }

    #[must_use]
    pub const fn device_uid(&self) -> u32 {
        self.device_uid
    }

    #[must_use]
    pub const fn iommu_domain(&self) -> IommuDomainId {
        self.iommu_domain
    }

    #[must_use]
    pub const fn stats(&self) -> (u64, u64) {
        (self.submitted_ops, self.flushed_ops)
    }

    pub fn grant_dma_window(
        &mut self,
        iova: u64,
        len_bytes: u64,
        writable: bool,
    ) -> Result<(), KernelErrorCode> {
        if iova == 0
            || len_bytes == 0
            || !iova.is_multiple_of(4096)
            || !len_bytes.is_multiple_of(4096)
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let end = iova
            .checked_add(len_bytes)
            .ok_or(KernelErrorCode::InvalidField)?;
        for w in &self.dma_windows {
            let w_end = w.iova.saturating_add(w.len_bytes);
            if iova < w_end && w.iova < end {
                return Err(KernelErrorCode::ProviderConflict);
            }
        }
        self.dma_windows.push(MappedDmaWindow {
            iova,
            len_bytes,
            writable,
        });
        Ok(())
    }

    pub fn revoke_dma_window(&mut self, iova: u64) -> Result<(), KernelErrorCode> {
        let prev = self.dma_windows.len();
        self.dma_windows.retain(|w| w.iova != iova);
        if self.dma_windows.len() == prev {
            return Err(KernelErrorCode::ResourceNotFound);
        }
        Ok(())
    }

    pub fn revoke_all_dma_windows(&mut self) {
        self.dma_windows.clear();
    }

    /// Submit one block I/O strictly inside an authorized IOMMU DMA window; unmapped targets fail closed.
    pub fn submit_block_io(&mut self, req: &DriverBlockIoReq) -> Result<u64, KernelErrorCode> {
        if req.block_count == 0 || req.len_bytes == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let needed = u64::from(req.block_count)
            .checked_mul(u64::from(self.block_size))
            .ok_or(KernelErrorCode::InvalidField)?;
        if req.len_bytes < needed {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        let end_lba = req
            .lba
            .checked_add(u64::from(req.block_count))
            .ok_or(KernelErrorCode::InvalidField)?;
        if end_lba > self.total_blocks {
            return Err(KernelErrorCode::InvalidField);
        }
        let dma_end = req
            .dma_iova
            .checked_add(req.len_bytes)
            .ok_or(KernelErrorCode::InvalidField)?;
        let authorized = self.dma_windows.iter().any(|w| {
            let w_end = w.iova.saturating_add(w.len_bytes);
            req.dma_iova >= w.iova && dma_end <= w_end && (req.is_write || w.writable)
        });
        if !authorized {
            return Err(KernelErrorCode::PermissionDenied);
        }
        self.submitted_ops = self.submitted_ops.saturating_add(1);
        if req.fua_flush {
            self.flushed_ops = self.flushed_ops.saturating_add(1);
        }
        Ok(self.submitted_ops)
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct BoundBlockSlot {
    active: bool,
    device_uid: u32,
    proc_handle: GenHandle,
    channel: ServiceChannelDescV2,
}

/// Reference Open Driver Class Manager #1: Block Storage (`DriverClassId::BLOCK`).
#[derive(Debug, Clone)]
pub struct BlockClassManager<const MAX_DEVS: usize = 8> {
    bound: [BoundBlockSlot; MAX_DEVS],
    fault_events: u32,
}

impl<const MAX_DEVS: usize> Default for BlockClassManager<MAX_DEVS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_DEVS: usize> BlockClassManager<MAX_DEVS> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            bound: [const {
                BoundBlockSlot {
                    active: false,
                    device_uid: 0,
                    proc_handle: GenHandle::new(0, 0),
                    channel: ServiceChannelDescV2 {
                        magic: 0,
                        abi_version: 0,
                        flags: 0,
                        service_id: 0,
                        domain_id: 0,
                        generation: 0,
                        endpoint_gen: 0,
                        preauth_lane_gen: 0,
                        sq_shm_region_id: 0,
                        cq_shm_region_id: 0,
                        endpoint_slot: 0,
                        preauth_lane_id: 0,
                        fixed_buf_base_slot: 0,
                        fixed_buf_count: 0,
                        placement_class: 0,
                        state: 0,
                        reserved0: 0,
                        reserved1: [0; 3],
                        crc32c: 0,
                    },
                }
            }; MAX_DEVS],
            fault_events: 0,
        }
    }

    #[must_use]
    pub fn bound_count(&self) -> usize {
        self.bound.iter().filter(|b| b.active).count()
    }

    #[must_use]
    pub const fn fault_events(&self) -> u32 {
        self.fault_events
    }

    #[must_use]
    pub fn channel_for(&self, device_uid: u32) -> Option<(GenHandle, ServiceChannelDescV2)> {
        self.bound
            .iter()
            .find(|b| b.active && b.device_uid == device_uid)
            .map(|b| (b.proc_handle, b.channel))
    }
}

impl<const MAX_DEVS: usize> DriverClassManagerPort for BlockClassManager<MAX_DEVS> {
    fn class_id(&self) -> DriverClassId {
        DriverClassId::BLOCK
    }

    fn build_bind_plan(
        &self,
        dev: &DeviceDescV2,
        rule: &DriverMatchRuleV2,
    ) -> Result<DriverBindPlanV2, KernelErrorCode> {
        let dma_bytes = u64::from(rule.max_dma_budget_mb.max(4)).saturating_mul(1024 * 1024);
        Ok(DriverBindPlanV2 {
            device_uid: dev.device_uid,
            rule_id: rule.rule_id,
            class_id: DriverClassId::BLOCK.0,
            placement_class: TaskPlacementClass::RtLatencyPinned as u8,
            requested_pasid_flag: 0,
            domain_id: u32::from(RING0_DOMAIN_STORAGE)
                .saturating_mul(100)
                .saturating_add(dev.device_uid & 0x3F),
            service_id: rule
                .service_id_hint
                .max(500)
                .saturating_add(dev.device_uid & 0x3F),
            irq_line: dev.irq_hint,
            requested_dma_bytes: dma_bytes,
            bar0_phys: dev.bar0_phys,
            bar0_len: dev.bar0_len.max(4096),
            requested_pasid: 0,
            ..DriverBindPlanV2::default()
        }
        .seal())
    }

    fn on_bound(
        &mut self,
        device_uid: u32,
        proc_handle: GenHandle,
        channel: ServiceChannelDescV2,
    ) -> Result<(), KernelErrorCode> {
        for slot in &mut self.bound {
            if !slot.active || slot.device_uid == device_uid {
                *slot = BoundBlockSlot {
                    active: true,
                    device_uid,
                    proc_handle,
                    channel,
                };
                return Ok(());
            }
        }
        Err(KernelErrorCode::QuotaExceeded)
    }

    fn on_fault_or_unplug(&mut self, device_uid: u32, _reason: u16) -> Result<(), KernelErrorCode> {
        self.fault_events = self.fault_events.saturating_add(1);
        for slot in &mut self.bound {
            if slot.active && slot.device_uid == device_uid {
                slot.active = false;
                return Ok(());
            }
        }
        Ok(())
    }
}
