//! Open Block Storage Driver Class Manager (`BlockClassManager`, `DriverClassId::BLOCK`)
//! backed by `os_abi::BoundDeviceTable` and declarative PCI-SIG / VirtIO match rules.

use os_abi::bitset_pool::GenHandle;
use os_abi::constants::{
    PCI_SPEC_CLASS_MASS_STORAGE, PCI_SPEC_PROGIF_NVME, PCI_SPEC_SUBCLASS_NVME,
    RING0_BUS_KIND_PCIE_ECAM, RING0_BUS_KIND_VIRTIO_MMIO, RING0_COMPAT_VIRTIO_BLK,
    RING0_DOMAIN_STORAGE, RING0_DRIVER_CLASS_BLOCK, RING0_MATCH_BUS, RING0_MATCH_CLASS,
    RING0_MATCH_COMPAT_HASH, RING0_MATCH_PROGIF, RING0_MATCH_REQUIRE_ACS, RING0_MATCH_SUBCLASS,
};
use os_abi::device_abi::{
    DeviceDescV2, DriverBindPlanV2, DriverClassId, DriverClassManagerPort, DriverMatchRuleV2,
};
use os_abi::driver_ports::BoundDeviceTable;
use os_abi::error::KernelErrorCode;
use os_abi::service_channel::ServiceChannelDescV2;
use os_abi::thread_abi::TaskPlacementClass;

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
            ..DriverMatchRuleV2::empty()
        }
        .seal(),
        DriverMatchRuleV2 {
            rule_id: 1002,
            class_id: RING0_DRIVER_CLASS_BLOCK,
            bus_kind: RING0_BUS_KIND_VIRTIO_MMIO,
            match_mask: RING0_MATCH_BUS | RING0_MATCH_COMPAT_HASH,
            compat_hash: RING0_COMPAT_VIRTIO_BLK,
            driver_image_hash_prefix: image_hash_prefix,
            priority: 100,
            max_dma_budget_mb: 32,
            service_id_hint: 501,
            ..DriverMatchRuleV2::empty()
        }
        .seal(),
    ]
}

/// Reference Open Driver Class Manager #1: Block Storage (`DriverClassId::BLOCK`).
#[derive(Debug, Clone)]
pub struct BlockClassManager<const MAX_DEVS: usize = 8> {
    bound: BoundDeviceTable<(), MAX_DEVS>,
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
            bound: BoundDeviceTable::new(()),
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn bound_count(&self) -> usize {
        self.bound.bound_count()
    }

    #[inline(always)]
    #[must_use]
    pub const fn fault_events(&self) -> u32 {
        self.bound.fault_events()
    }

    #[must_use]
    pub fn channel_for(&self, device_uid: u32) -> Option<(GenHandle, ServiceChannelDescV2)> {
        let (_, handle, ch) = self.bound.get(device_uid)?;
        Some((handle, ch))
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
            ..DriverBindPlanV2::empty()
        }
        .seal())
    }

    fn on_bound(
        &mut self,
        device_uid: u32,
        proc_handle: GenHandle,
        channel: ServiceChannelDescV2,
    ) -> Result<(), KernelErrorCode> {
        let _ = self.bound.bind(device_uid, proc_handle, channel, ())?;
        Ok(())
    }

    fn on_fault_or_unplug(&mut self, device_uid: u32, _reason: u16) -> Result<(), KernelErrorCode> {
        self.bound.unbind_on_fault(device_uid);
        Ok(())
    }
}
