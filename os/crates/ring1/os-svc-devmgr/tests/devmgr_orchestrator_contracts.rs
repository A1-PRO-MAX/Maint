//! Contracts for Ring 1 `DriverOrchestrator` SoA bitmasks, power states (`D0Active`/`D3Suspended`),
//! parent-child cascade hot-unplug, and `ClassManagerRegistry`.

use os_abi::bitset_pool::GenHandle;
use os_abi::constants::{
    RING0_BUS_KIND_PCIE_ECAM, RING0_DRIVER_CLASS_BLOCK, RING0_DRIVER_CLASS_EXT_BASE,
    RING0_MATCH_BUS, RING0_MATCH_VENDOR,
};
use os_abi::device_abi::{
    DeviceAdmissionPort, DeviceDescV2, DeviceLifecycleState, DriverBindPlanV2, DriverClassId,
    DriverClassManagerPort, DriverMatchRuleV2,
};
use os_abi::driver_ports::DeviceAdmissionVerdictV2;
use os_abi::error::KernelErrorCode;
use os_abi::procmgr_abi::{
    DeviceAdmissionReqV2, ProcControlPort, ProcExitNotifyV2, ProcSpawnRequestV2,
};
use os_abi::service_channel::ServiceChannelDescV2;
use os_svc_devmgr::{
    ClassManagerMeta, ClassManagerRegistry, DevicePowerState, DriverMatchTable, DriverOrchestrator,
};

struct AllowGov;
impl DeviceAdmissionPort for AllowGov {
    fn evaluate_device_admission(
        &mut self,
        req: &DeviceAdmissionReqV2,
    ) -> Result<DeviceAdmissionVerdictV2, KernelErrorCode> {
        Ok(DeviceAdmissionVerdictV2 {
            admitted: 1,
            policy_epoch: req.policy_epoch,
            device_uid: req.device_uid,
            approved_dma_mb: 16,
            ..DeviceAdmissionVerdictV2::empty()
        }
        .seal())
    }
}

struct StubProcCtrl {
    next_slot: u16,
    teardowns: usize,
}
impl ProcControlPort for StubProcCtrl {
    fn spawn_process(&mut self, _req: &ProcSpawnRequestV2) -> Result<GenHandle, KernelErrorCode> {
        self.next_slot += 1;
        Ok(GenHandle::new(self.next_slot, 1))
    }
    fn bind_channel(
        &mut self,
        _handle: GenHandle,
        _channel: &ServiceChannelDescV2,
    ) -> Result<(), KernelErrorCode> {
        Ok(())
    }
    fn teardown_cascade(
        &mut self,
        _handle: GenHandle,
        exit_code: i32,
    ) -> Result<ProcExitNotifyV2, KernelErrorCode> {
        self.teardowns += 1;
        Ok(ProcExitNotifyV2 {
            exit_code,
            ..ProcExitNotifyV2::default()
        })
    }
}

struct StubBlockMgr {
    unplug_events: usize,
}
impl DriverClassManagerPort for StubBlockMgr {
    fn class_id(&self) -> DriverClassId {
        DriverClassId::BLOCK
    }
    fn build_bind_plan(
        &self,
        dev: &DeviceDescV2,
        rule: &DriverMatchRuleV2,
    ) -> Result<DriverBindPlanV2, KernelErrorCode> {
        Ok(DriverBindPlanV2 {
            device_uid: dev.device_uid,
            rule_id: rule.rule_id,
            class_id: rule.class_id,
            domain_id: 20,
            service_id: 200 + dev.device_uid,
            requested_dma_bytes: 4096,
            ..DriverBindPlanV2::empty()
        }
        .seal())
    }
    fn on_bound(
        &mut self,
        _device_uid: u32,
        _proc_handle: GenHandle,
        _channel: ServiceChannelDescV2,
    ) -> Result<(), KernelErrorCode> {
        Ok(())
    }
    fn on_fault_or_unplug(
        &mut self,
        _device_uid: u32,
        _reason_code: u16,
    ) -> Result<(), KernelErrorCode> {
        self.unplug_events += 1;
        Ok(())
    }
}

#[test]
fn devmgr_power_states_parent_child_cascade_unplug_and_class_registry() {
    let mut reg = ClassManagerRegistry::<8>::new();
    assert!(
        reg.register(ClassManagerMeta {
            class_id: DriverClassId(RING0_DRIVER_CLASS_EXT_BASE + 1),
            owner_domain_id: 30,
            service_id: 300,
            flags: 0,
            bound_devices: 0,
        })
        .is_ok()
    );
    assert_eq!(
        reg.register(ClassManagerMeta {
            class_id: DriverClassId(RING0_DRIVER_CLASS_EXT_BASE + 1),
            owner_domain_id: 31,
            service_id: 301,
            flags: 0,
            bound_devices: 0,
        }),
        Err(KernelErrorCode::ProviderConflict)
    );
    assert_eq!(reg.len(), 1);

    let mut rules = DriverMatchTable::<8>::new();
    let rule = DriverMatchRuleV2 {
        rule_id: 1,
        class_id: RING0_DRIVER_CLASS_BLOCK,
        bus_kind: RING0_BUS_KIND_PCIE_ECAM,
        match_mask: RING0_MATCH_BUS | RING0_MATCH_VENDOR,
        vendor_id: 0x1AF4,
        driver_image_hash_prefix: 7,
        priority: 10,
        ..DriverMatchRuleV2::empty()
    }
    .seal();
    assert!(rules.register_rule(rule).is_ok());

    let mut orch = DriverOrchestrator::<16>::new(1);
    let parent = DeviceDescV2 {
        device_uid: 100,
        bus_kind: RING0_BUS_KIND_PCIE_ECAM,
        vendor_id: 0x1AF4,
        ..DeviceDescV2::empty()
    }
    .seal();
    let child_a = DeviceDescV2 {
        device_uid: 101,
        bus_kind: RING0_BUS_KIND_PCIE_ECAM,
        vendor_id: 0x1AF4,
        ..DeviceDescV2::empty()
    }
    .seal();
    let child_b = DeviceDescV2 {
        device_uid: 102,
        bus_kind: RING0_BUS_KIND_PCIE_ECAM,
        vendor_id: 0x1AF4,
        ..DeviceDescV2::empty()
    }
    .seal();

    let s0 = orch.on_discovered(parent).ok().unwrap_or(99);
    let s1 = orch
        .on_discovered_with_parent(child_a, 100)
        .ok()
        .unwrap_or(99);
    let s2 = orch
        .on_discovered_with_parent(child_b, 101)
        .ok()
        .unwrap_or(99);

    let mut gov = AllowGov;
    let mut pc = StubProcCtrl {
        next_slot: 0,
        teardowns: 0,
    };
    let mut blk = StubBlockMgr { unplug_events: 0 };
    for slot in [s0, s1, s2] {
        let mut mgrs: [&mut dyn DriverClassManagerPort; 1] = [&mut blk];
        assert_eq!(
            orch.drive_slot_toward_online(slot, &rules, &mut gov, &mut mgrs, &mut pc),
            Ok(DeviceLifecycleState::Online)
        );
    }
    assert_eq!(orch.stats().online, 3);

    // Power suspend & resume on child_a.
    assert_eq!(orch.suspend_device(101), Ok(DevicePowerState::D3Suspended));
    assert_eq!(orch.stats().suspended, 1);
    assert_eq!(orch.power_state(101), Some(DevicePowerState::D3Suspended));
    assert_eq!(orch.resume_device(101), Ok(DevicePowerState::D0Active));
    assert_eq!(orch.stats().suspended, 0);

    // Hot-unplug parent (100) cascades leaves-first to child_b (102) -> child_a (101) -> parent (100).
    let mut mgrs: [&mut dyn DriverClassManagerPort; 1] = [&mut blk];
    assert_eq!(orch.on_hot_unplug_cascade(100, &mut mgrs, &mut pc), Ok(3));
    assert_eq!(orch.live_count(), 0);
    assert_eq!(orch.stats().online, 0);
    assert_eq!(pc.teardowns, 3);
    assert_eq!(blk.unplug_events, 3);
}
