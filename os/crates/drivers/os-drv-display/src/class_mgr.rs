//! Open Display Driver Class Manager (`DisplayClassManager`, `DriverClassId::DISPLAY`).

use os_abi::bitset_pool::GenHandle;
use os_abi::constants::{
    PCI_SPEC_CLASS_DISPLAY, RING0_BUS_KIND_FIRMWARE_TABLE, RING0_BUS_KIND_PCIE_ECAM,
    RING0_DOMAIN_DISPLAY, RING0_DRIVER_CLASS_DISPLAY, RING0_MATCH_BUS, RING0_MATCH_CLASS,
    RING0_MATCH_DEVICE, RING0_MATCH_VENDOR, VIRTIO_SPEC_DEV_GPU, VIRTIO_SPEC_PCI_VENDOR_ID,
};
use os_abi::device_abi::{
    DeviceDescV2, DriverBindPlanV2, DriverClassId, DriverClassManagerPort, DriverMatchRuleV2,
};
use os_abi::driver_ports::BoundDeviceTable;
use os_abi::error::KernelErrorCode;
use os_abi::service_channel::ServiceChannelDescV2;
use os_abi::thread_abi::TaskPlacementClass;

/// Declarative match rules for UEFI GOP linear framebuffers and PCIe VirtIO-GPU devices.
#[must_use]
pub fn default_display_match_rules(image_hash_prefix: u64) -> [DriverMatchRuleV2; 2] {
    [
        DriverMatchRuleV2 {
            rule_id: 4001,
            class_id: RING0_DRIVER_CLASS_DISPLAY,
            bus_kind: RING0_BUS_KIND_PCIE_ECAM,
            match_mask: RING0_MATCH_BUS | RING0_MATCH_VENDOR | RING0_MATCH_DEVICE,
            vendor_id: VIRTIO_SPEC_PCI_VENDOR_ID,
            device_id: VIRTIO_SPEC_DEV_GPU,
            driver_image_hash_prefix: image_hash_prefix,
            priority: 120,
            max_dma_budget_mb: 32,
            service_id_hint: 1100,
            ..DriverMatchRuleV2::empty()
        }
        .seal(),
        DriverMatchRuleV2 {
            rule_id: 4002,
            class_id: RING0_DRIVER_CLASS_DISPLAY,
            bus_kind: RING0_BUS_KIND_FIRMWARE_TABLE,
            match_mask: RING0_MATCH_BUS | RING0_MATCH_CLASS,
            class_code: PCI_SPEC_CLASS_DISPLAY,
            driver_image_hash_prefix: image_hash_prefix,
            priority: 100,
            max_dma_budget_mb: 32,
            service_id_hint: 1101,
            ..DriverMatchRuleV2::empty()
        }
        .seal(),
    ]
}

/// Reference Open Driver Class Manager #4: Display & Compositor Scanout (`DISPLAY`).
#[derive(Debug, Clone)]
pub struct DisplayClassManager<const MAX_DEVS: usize = 4> {
    bound: BoundDeviceTable<u16, MAX_DEVS>,
}

impl<const MAX_DEVS: usize> Default for DisplayClassManager<MAX_DEVS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_DEVS: usize> DisplayClassManager<MAX_DEVS> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            bound: BoundDeviceTable::new(0),
        }
    }

    #[must_use]
    pub const fn bound_count(&self) -> usize {
        self.bound.bound_count()
    }

    #[must_use]
    pub fn channel_for(&self, device_uid: u32) -> Option<(u16, GenHandle, ServiceChannelDescV2)> {
        self.bound.get(device_uid)
    }
}

impl<const MAX_DEVS: usize> DriverClassManagerPort for DisplayClassManager<MAX_DEVS> {
    fn class_id(&self) -> DriverClassId {
        DriverClassId::DISPLAY
    }

    fn build_bind_plan(
        &self,
        dev: &DeviceDescV2,
        rule: &DriverMatchRuleV2,
    ) -> Result<DriverBindPlanV2, KernelErrorCode> {
        Ok(DriverBindPlanV2 {
            device_uid: dev.device_uid,
            rule_id: rule.rule_id,
            class_id: DriverClassId::DISPLAY.0,
            placement_class: TaskPlacementClass::InteractiveForeground as u8,
            requested_pasid_flag: 0,
            domain_id: u32::from(RING0_DOMAIN_DISPLAY)
                .saturating_mul(100)
                .saturating_add(dev.device_uid & 0x3F),
            service_id: rule
                .service_id_hint
                .max(1100)
                .saturating_add(dev.device_uid & 0x3F),
            irq_line: dev.irq_hint,
            requested_dma_bytes: u64::from(rule.max_dma_budget_mb).saturating_mul(1024 * 1024),
            bar0_phys: dev.bar0_phys,
            bar0_len: dev.bar0_len,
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
        let _ = self.bound.bind(device_uid, proc_handle, channel, 1)?;
        Ok(())
    }

    fn on_fault_or_unplug(&mut self, device_uid: u32, _reason: u16) -> Result<(), KernelErrorCode> {
        self.bound.unbind_on_fault(device_uid);
        Ok(())
    }
}
