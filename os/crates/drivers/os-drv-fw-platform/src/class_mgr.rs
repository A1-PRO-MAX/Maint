//! Open Non-TCB Firmware/Platform Driver Class Manager (`FirmwareClassManager`,
//! `DriverClassId::FIRMWARE_PLATFORM`) backed by `os_abi::BoundDeviceTable`.

use os_abi::bitset_pool::GenHandle;
use os_abi::constants::{
    RING0_BUS_KIND_FIRMWARE_TABLE, RING0_COMPAT_ACPI_THERMAL, RING0_COMPAT_TPM2_TIS,
    RING0_DOMAIN_FIRMWARE, RING0_DRIVER_CLASS_FIRMWARE_PLATFORM, RING0_MATCH_BUS,
    RING0_MATCH_COMPAT_HASH,
};
use os_abi::device_abi::{
    DeviceDescV2, DriverBindPlanV2, DriverClassId, DriverClassManagerPort, DriverMatchRuleV2,
};
use os_abi::driver_ports::BoundDeviceTable;
use os_abi::error::KernelErrorCode;
use os_abi::service_channel::ServiceChannelDescV2;
use os_abi::thread_abi::TaskPlacementClass;

/// Declarative match rules for non-TCB firmware nodes projected onto `BusKind::FIRMWARE_TABLE`.
#[must_use]
pub fn default_fw_platform_match_rules(image_hash_prefix: u64) -> [DriverMatchRuleV2; 3] {
    [
        DriverMatchRuleV2 {
            rule_id: 3001,
            class_id: RING0_DRIVER_CLASS_FIRMWARE_PLATFORM,
            bus_kind: RING0_BUS_KIND_FIRMWARE_TABLE,
            match_mask: RING0_MATCH_BUS | RING0_MATCH_COMPAT_HASH,
            compat_hash: RING0_COMPAT_TPM2_TIS,
            driver_image_hash_prefix: image_hash_prefix,
            priority: 120,
            max_dma_budget_mb: 0,
            service_id_hint: 1000,
            ..DriverMatchRuleV2::empty()
        }
        .seal(),
        DriverMatchRuleV2 {
            rule_id: 3002,
            class_id: RING0_DRIVER_CLASS_FIRMWARE_PLATFORM,
            bus_kind: RING0_BUS_KIND_FIRMWARE_TABLE,
            match_mask: RING0_MATCH_BUS | RING0_MATCH_COMPAT_HASH,
            compat_hash: RING0_COMPAT_ACPI_THERMAL,
            driver_image_hash_prefix: image_hash_prefix,
            priority: 110,
            max_dma_budget_mb: 0,
            service_id_hint: 1001,
            ..DriverMatchRuleV2::empty()
        }
        .seal(),
        DriverMatchRuleV2 {
            rule_id: 3003,
            class_id: RING0_DRIVER_CLASS_FIRMWARE_PLATFORM,
            bus_kind: RING0_BUS_KIND_FIRMWARE_TABLE,
            match_mask: RING0_MATCH_BUS,
            driver_image_hash_prefix: image_hash_prefix,
            priority: 60,
            max_dma_budget_mb: 0,
            service_id_hint: 1002,
            ..DriverMatchRuleV2::empty()
        }
        .seal(),
    ]
}

/// Reference Open Driver Class Manager #3: Non-TCB Firmware & Platform (`FIRMWARE_PLATFORM`).
#[derive(Debug, Clone)]
pub struct FirmwareClassManager<const MAX_DEVS: usize = 8> {
    bound: BoundDeviceTable<u16, MAX_DEVS>,
}

impl<const MAX_DEVS: usize> Default for FirmwareClassManager<MAX_DEVS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_DEVS: usize> FirmwareClassManager<MAX_DEVS> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            bound: BoundDeviceTable::new(0),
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
    pub fn channel_for(&self, device_uid: u32) -> Option<(u16, GenHandle, ServiceChannelDescV2)> {
        self.bound.get(device_uid)
    }
}

impl<const MAX_DEVS: usize> DriverClassManagerPort for FirmwareClassManager<MAX_DEVS> {
    fn class_id(&self) -> DriverClassId {
        DriverClassId::FIRMWARE_PLATFORM
    }

    fn build_bind_plan(
        &self,
        dev: &DeviceDescV2,
        rule: &DriverMatchRuleV2,
    ) -> Result<DriverBindPlanV2, KernelErrorCode> {
        // Least privilege: firmware/platform drivers run on E-cores with ZERO DMA & ZERO PASID.
        Ok(DriverBindPlanV2 {
            device_uid: dev.device_uid,
            rule_id: rule.rule_id,
            class_id: DriverClassId::FIRMWARE_PLATFORM.0,
            placement_class: TaskPlacementClass::BackgroundMaintenance as u8,
            requested_pasid_flag: 0,
            domain_id: u32::from(RING0_DOMAIN_FIRMWARE)
                .saturating_mul(100)
                .saturating_add(dev.device_uid & 0x3F),
            service_id: rule
                .service_id_hint
                .max(1000)
                .saturating_add(dev.device_uid & 0x3F),
            irq_line: dev.irq_hint,
            requested_dma_bytes: 0,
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
        let kind_hint = (device_uid & 0xFFFF) as u16;
        let _ = self
            .bound
            .bind(device_uid, proc_handle, channel, kind_hint)?;
        Ok(())
    }

    fn on_fault_or_unplug(&mut self, device_uid: u32, _reason: u16) -> Result<(), KernelErrorCode> {
        self.bound.unbind_on_fault(device_uid);
        Ok(())
    }
}
