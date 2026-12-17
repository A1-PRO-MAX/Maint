//! Open Accelerator/GPU PASID Class Manager (`AccelClassManager`, `DriverClassId::ACCEL`)
//! backed by `os_abi::BoundDeviceTable` and PCI-SIG declarative rules.

use os_abi::bitset_pool::GenHandle;
use os_abi::constants::{
    PCI_SPEC_CLASS_DISPLAY, PCI_SPEC_CLASS_PROCESSING_ACCEL, RING0_BUS_KIND_PCIE_ECAM,
    RING0_DOMAIN_ACCEL, RING0_DRIVER_CLASS_ACCEL, RING0_MATCH_BUS, RING0_MATCH_CLASS,
    RING0_MATCH_REQUIRE_ACS, RING0_MAX_PASID,
};
use os_abi::device_abi::{
    DeviceDescV2, DriverBindPlanV2, DriverClassId, DriverClassManagerPort, DriverMatchRuleV2,
};
use os_abi::driver_ports::BoundDeviceTable;
use os_abi::error::KernelErrorCode;
use os_abi::service_channel::ServiceChannelDescV2;
use os_abi::thread_abi::TaskPlacementClass;

/// Standard declarative match rules for PCI-SIG Processing Accelerator & Display classes.
#[must_use]
pub fn default_accel_match_rules(image_hash_prefix: u64) -> [DriverMatchRuleV2; 2] {
    [
        DriverMatchRuleV2 {
            rule_id: 2001,
            class_id: RING0_DRIVER_CLASS_ACCEL,
            bus_kind: RING0_BUS_KIND_PCIE_ECAM,
            match_mask: RING0_MATCH_BUS | RING0_MATCH_CLASS | RING0_MATCH_REQUIRE_ACS,
            class_code: PCI_SPEC_CLASS_PROCESSING_ACCEL,
            driver_image_hash_prefix: image_hash_prefix,
            priority: 120,
            max_dma_budget_mb: 512,
            service_id_hint: 800,
            ..DriverMatchRuleV2::empty()
        }
        .seal(),
        DriverMatchRuleV2 {
            rule_id: 2002,
            class_id: RING0_DRIVER_CLASS_ACCEL,
            bus_kind: RING0_BUS_KIND_PCIE_ECAM,
            match_mask: RING0_MATCH_BUS | RING0_MATCH_CLASS | RING0_MATCH_REQUIRE_ACS,
            class_code: PCI_SPEC_CLASS_DISPLAY,
            driver_image_hash_prefix: image_hash_prefix,
            priority: 110,
            max_dma_budget_mb: 512,
            service_id_hint: 801,
            ..DriverMatchRuleV2::empty()
        }
        .seal(),
    ]
}

/// Reference Open Driver Class Manager #2: Accelerator/GPU PASID (`DriverClassId::ACCEL`).
#[derive(Debug, Clone)]
pub struct AccelClassManager<const MAX_DEVS: usize = 8> {
    next_pasid: u32,
    bound: BoundDeviceTable<u32, MAX_DEVS>,
}

impl<const MAX_DEVS: usize> Default for AccelClassManager<MAX_DEVS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_DEVS: usize> AccelClassManager<MAX_DEVS> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            next_pasid: 1,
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
    pub fn channel_for(&self, device_uid: u32) -> Option<(u32, GenHandle, ServiceChannelDescV2)> {
        self.bound.get(device_uid)
    }
}

impl<const MAX_DEVS: usize> DriverClassManagerPort for AccelClassManager<MAX_DEVS> {
    fn class_id(&self) -> DriverClassId {
        DriverClassId::ACCEL
    }

    fn build_bind_plan(
        &self,
        dev: &DeviceDescV2,
        rule: &DriverMatchRuleV2,
    ) -> Result<DriverBindPlanV2, KernelErrorCode> {
        let dma_bytes = u64::from(rule.max_dma_budget_mb.max(16)).saturating_mul(1024 * 1024);
        let pasid = if self.next_pasid == 0 || self.next_pasid > RING0_MAX_PASID {
            1
        } else {
            self.next_pasid
        };
        Ok(DriverBindPlanV2 {
            device_uid: dev.device_uid,
            rule_id: rule.rule_id,
            class_id: DriverClassId::ACCEL.0,
            placement_class: TaskPlacementClass::ThroughputCompute as u8,
            requested_pasid_flag: 1,
            domain_id: u32::from(RING0_DOMAIN_ACCEL)
                .saturating_mul(100)
                .saturating_add(dev.device_uid & 0x3F),
            service_id: rule
                .service_id_hint
                .max(800)
                .saturating_add(dev.device_uid & 0x3F),
            irq_line: dev.irq_hint,
            requested_dma_bytes: dma_bytes,
            bar0_phys: dev.bar0_phys,
            bar0_len: dev.bar0_len.max(4096),
            requested_pasid: pasid,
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
        let pasid = if self.next_pasid == 0 || self.next_pasid > RING0_MAX_PASID {
            1
        } else {
            self.next_pasid
        };
        self.next_pasid = if pasid >= RING0_MAX_PASID {
            1
        } else {
            pasid + 1
        };
        let _ = self.bound.bind(device_uid, proc_handle, channel, pasid)?;
        Ok(())
    }

    fn on_fault_or_unplug(&mut self, device_uid: u32, _reason: u16) -> Result<(), KernelErrorCode> {
        self.bound.unbind_on_fault(device_uid);
        Ok(())
    }
}
