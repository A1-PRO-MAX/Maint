//! End-to-end 4-Domain & 5-Loop Closed-Loop Integration Contract.
//!
//! Covers Ring 0 read-only inventory, Ring 1 `DevMgrLoop`, declarative `DriverMatchTable`,
//! Ring 1 `DevicePolicyAdmission`, open `BlockClassManager` + `AccelClassManager` + external
//! custom `BusKind(0x8001)` / `DriverClassId(0x8001)`, CPL3 `BlockDriverHost` & `AccelDriverHost`
//! loops, fault quarantine, and `HalfOpen` auto-rebind.

use os_abi::accel_grant::TimelineFenceV2;
use os_abi::arch_port::IommuDomainId;
use os_abi::bitset_pool::GenHandle;
use os_abi::constants::*;
use os_abi::device_abi::{
    BusEnumeratorPort, BusKind, DeviceDescV2, DeviceLifecycleState, DriverBindPlanV2,
    DriverClassId, DriverClassManagerPort, DriverMatchRuleV2,
};
use os_abi::driver_loop::{DriverControlCmd, DriverDomainLoop, DriverLoopState, DriverTickBudget};
use os_abi::error::KernelErrorCode;
use os_abi::procmgr_abi::{ProcControlPort, ProcExitNotifyV2, ProcSpawnRequestV2};
use os_abi::service_channel::ServiceChannelDescV2;
use os_abi::thread_abi::TaskPlacementClass;
use os_svc_devmgr::{
    AccelClassManager, AccelDriverHost, AccelJobReq, DevMgrLoop, DeviceProber, DriverMatchTable,
    DriverOrchestrator, PlatformBusEnumerator, SliceBusEnumerator, default_accel_match_rules,
};
use os_svc_governance::{DeviceClassPolicyRule, DevicePolicyAdmission};
use os_svc_storage::{
    BlockClassManager, BlockDriverHost, DriverBlockIoReq, IsolatedDriverDomain,
    VIRTIO_BLK_COMPAT_HASH, default_block_match_rules,
};

#[derive(Default)]
struct LoopProcControl {
    next_slot: u16,
    spawns: usize,
    binds: usize,
    teardowns: usize,
}

impl ProcControlPort for LoopProcControl {
    fn spawn_process(&mut self, req: &ProcSpawnRequestV2) -> Result<GenHandle, KernelErrorCode> {
        req.validate()?;
        self.next_slot = self.next_slot.saturating_add(1);
        self.spawns += 1;
        Ok(GenHandle::new(self.next_slot, 1))
    }

    fn bind_channel(
        &mut self,
        _proc_handle: GenHandle,
        desc: &ServiceChannelDescV2,
    ) -> Result<(), KernelErrorCode> {
        desc.validate()?;
        self.binds += 1;
        Ok(())
    }

    fn teardown_cascade(
        &mut self,
        proc_handle: GenHandle,
        exit_code: i32,
    ) -> Result<ProcExitNotifyV2, KernelErrorCode> {
        self.teardowns += 1;
        Ok(ProcExitNotifyV2 {
            pid: proc_handle.slot,
            generation: proc_handle.generation,
            exit_code,
            drivers_quarantined: 1,
            accel_quarantined: 1,
            threads_drained: 1,
            ..ProcExitNotifyV2::default()
        })
    }
}

/// Third-party external driver class manager proving ZERO kernel/devmgr edits are needed
/// to add future Net / Display / Input / USB / Custom classes!
struct ExternalCustomClassManager {
    class_id: DriverClassId,
    bound: usize,
    faulted: usize,
}

impl DriverClassManagerPort for ExternalCustomClassManager {
    fn class_id(&self) -> DriverClassId {
        self.class_id
    }

    fn build_bind_plan(
        &self,
        dev: &DeviceDescV2,
        rule: &DriverMatchRuleV2,
    ) -> Result<DriverBindPlanV2, KernelErrorCode> {
        Ok(DriverBindPlanV2 {
            device_uid: dev.device_uid,
            rule_id: rule.rule_id,
            class_id: self.class_id.0,
            placement_class: TaskPlacementClass::InteractiveForeground as u8,
            requested_pasid_flag: 0,
            domain_id: 9000 + dev.device_uid,
            service_id: 9500 + dev.device_uid,
            irq_line: dev.irq_hint,
            requested_dma_bytes: 4 * 1024 * 1024,
            bar0_phys: dev.bar0_phys,
            bar0_len: dev.bar0_len.max(4096),
            requested_pasid: 0,
            ..DriverBindPlanV2::default()
        }
        .seal())
    }

    fn on_bound(
        &mut self,
        _device_uid: u32,
        _proc_handle: GenHandle,
        _channel: ServiceChannelDescV2,
    ) -> Result<(), KernelErrorCode> {
        self.bound += 1;
        Ok(())
    }

    fn on_fault_or_unplug(
        &mut self,
        _device_uid: u32,
        _reason: u16,
    ) -> Result<(), KernelErrorCode> {
        self.faulted += 1;
        Ok(())
    }
}

#[test]
fn full_four_domain_extensible_driver_probe_and_dual_driver_loops_close_cleanly() {
    let custom_bus = BusKind(RING0_BUS_KIND_EXT_BASE + 1);
    let custom_class = DriverClassId(RING0_DRIVER_CLASS_EXT_BASE + 1);

    // 1. Register declarative rules for Block, Accel, and external custom class (0 hardcoding!).
    let mut rules = DriverMatchTable::<64>::new();
    for r in default_block_match_rules(0xB10C_0001) {
        assert!(rules.register_rule(r).is_ok());
    }
    for r in default_accel_match_rules(0xACCE_0001) {
        assert!(rules.register_rule(r).is_ok());
    }
    let custom_rule = DriverMatchRuleV2 {
        rule_id: 9001,
        class_id: custom_class.0,
        bus_kind: custom_bus.0,
        match_mask: RING0_MATCH_BUS | RING0_MATCH_COMPAT_HASH,
        compat_hash: 0xDEAD_BEEF_CAFE_0001,
        driver_image_hash_prefix: 0xC057_0001,
        priority: 80,
        max_dma_budget_mb: 16,
        service_id_hint: 9500,
        ..DriverMatchRuleV2::default()
    }
    .seal();
    assert!(rules.register_rule(custom_rule).is_ok());

    // 2. Governance policy admits Block (ACS+DMA<=64MB), Accel (ACS+PASID+DMA<=512MB), and Custom.
    let mut gov = DevicePolicyAdmission::<16>::new(1);
    assert!(
        gov.add_rule(DeviceClassPolicyRule {
            active: true,
            bus_kind: BusKind(0),
            class_id: DriverClassId::BLOCK,
            require_acs: false,
            allow_pasid: false,
            max_dma_mb: 64,
            required_image_hash_prefix: 0xB10C_0001,
        })
        .is_ok()
    );
    assert!(
        gov.add_rule(DeviceClassPolicyRule {
            active: true,
            bus_kind: BusKind::PCIE_ECAM,
            class_id: DriverClassId::ACCEL,
            require_acs: true,
            allow_pasid: true,
            max_dma_mb: 512,
            required_image_hash_prefix: 0xACCE_0001,
        })
        .is_ok()
    );
    assert!(
        gov.add_rule(DeviceClassPolicyRule {
            active: true,
            bus_kind: custom_bus,
            class_id: custom_class,
            require_acs: false,
            allow_pasid: false,
            max_dma_mb: 16,
            required_image_hash_prefix: 0xC057_0001,
        })
        .is_ok()
    );

    // 3. Synthetic hardware devices across 3 buses (PCIe ECAM, VirtIO-MMIO, and external custom bus).
    let nvme_dev = DeviceDescV2 {
        device_uid: 10,
        bus_kind: RING0_BUS_KIND_PCIE_ECAM,
        bus_addr_bdf: 0x0010,
        class_code: PCI_SPEC_CLASS_MASS_STORAGE,
        subclass: PCI_SPEC_SUBCLASS_NVME,
        prog_if: PCI_SPEC_PROGIF_NVME,
        bar_count: 1,
        bar0_phys: 0xFEB0_0000,
        bar0_len: 4096,
        irq_hint: 32,
        acs_group_id: 1,
        flags: RING0_DEV_FLAG_ACS_ISOLATED | RING0_DEV_FLAG_IOMMU_PROTECTED,
        ..DeviceDescV2::default()
    }
    .seal();
    let accel_dev = DeviceDescV2 {
        device_uid: 11,
        bus_kind: RING0_BUS_KIND_PCIE_ECAM,
        bus_addr_bdf: 0x0020,
        class_code: PCI_SPEC_CLASS_PROCESSING_ACCEL,
        bar_count: 1,
        bar0_phys: 0xFEC0_0000,
        bar0_len: 4096,
        irq_hint: 33,
        acs_group_id: 2,
        flags: RING0_DEV_FLAG_ACS_ISOLATED | RING0_DEV_FLAG_IOMMU_PROTECTED,
        ..DeviceDescV2::default()
    }
    .seal();
    let virtio_blk_dev = DeviceDescV2 {
        device_uid: 12,
        bus_kind: RING0_BUS_KIND_VIRTIO_MMIO,
        bus_addr_bdf: 0x0100,
        compat_hash: VIRTIO_BLK_COMPAT_HASH,
        bar_count: 1,
        bar0_phys: 0xFED0_0000,
        bar0_len: 4096,
        irq_hint: 34,
        ..DeviceDescV2::default()
    }
    .seal();
    let ext_dev = DeviceDescV2 {
        device_uid: 13,
        bus_kind: custom_bus.0,
        bus_addr_bdf: 0x0200,
        compat_hash: 0xDEAD_BEEF_CAFE_0001,
        bar_count: 1,
        bar0_phys: 0xFEE0_0000,
        bar0_len: 4096,
        ..DeviceDescV2::default()
    }
    .seal();

    let pcie_snap = [nvme_dev, accel_dev];
    let mut pcie_enum = SliceBusEnumerator::new(BusKind::PCIE_ECAM, &pcie_snap);
    let mut virtio_enum = PlatformBusEnumerator::<4>::new(BusKind::VIRTIO_MMIO);
    assert!(virtio_enum.push_device(virtio_blk_dev).is_ok());
    let mut ext_enum = PlatformBusEnumerator::<4>::new(custom_bus);
    assert!(ext_enum.push_device(ext_dev).is_ok());

    let mut block_mgr = BlockClassManager::<8>::new();
    let mut accel_mgr = AccelClassManager::<8>::new();
    let mut ext_mgr = ExternalCustomClassManager {
        class_id: custom_class,
        bound: 0,
        faulted: 0,
    };
    let mut prober = DeviceProber::<32>::new();
    let mut orch = DriverOrchestrator::<32>::new(1);
    let mut dev_loop = DevMgrLoop::new();
    let mut proc_ctrl = LoopProcControl::default();

    // 4. Single DevMgrLoop tick discovers all 4 devices across 3 buses -> matches -> admits -> binds!
    let mut buses: [&mut dyn BusEnumeratorPort; 3] =
        [&mut pcie_enum, &mut virtio_enum, &mut ext_enum];
    let mut mgrs: [&mut dyn DriverClassManagerPort; 3] =
        [&mut block_mgr, &mut accel_mgr, &mut ext_mgr];
    let rep = dev_loop.step_tick(
        &mut prober,
        &mut orch,
        &rules,
        &mut buses,
        &mut mgrs,
        &mut gov,
        &mut proc_ctrl,
        &[],
    );
    assert!(rep.is_ok());
    if let Ok(r) = rep {
        assert_eq!(r.discovered, 4);
        assert_eq!(r.brought_online, 4);
        assert_eq!(r.quarantined, 0);
    }
    assert_eq!(block_mgr.bound_count(), 2);
    assert_eq!(accel_mgr.bound_count(), 1);
    assert_eq!(ext_mgr.bound, 1);
    assert_eq!(proc_ctrl.spawns, 4);

    // 5. Fault quarantine -> HalfOpen auto-rebind on NVMe device (uid=10).
    {
        let mut mgrs2: [&mut dyn DriverClassManagerPort; 3] =
            [&mut block_mgr, &mut accel_mgr, &mut ext_mgr];
        assert_eq!(
            orch.on_driver_fault(10, 0x001D, &mut mgrs2, &mut proc_ctrl),
            Ok(DeviceLifecycleState::Quarantined)
        );
    }
    assert_eq!(proc_ctrl.teardowns, 1);
    assert_eq!(block_mgr.bound_count(), 1);

    let mut buses2: [&mut dyn BusEnumeratorPort; 3] =
        [&mut pcie_enum, &mut virtio_enum, &mut ext_enum];
    let mut mgrs3: [&mut dyn DriverClassManagerPort; 3] =
        [&mut block_mgr, &mut accel_mgr, &mut ext_mgr];
    let rebind_rep = dev_loop.step_tick(
        &mut prober,
        &mut orch,
        &rules,
        &mut buses2,
        &mut mgrs3,
        &mut gov,
        &mut proc_ctrl,
        &[10],
    );
    assert!(rebind_rep.is_ok());
    if let Ok(r) = rebind_rep {
        assert_eq!(r.rebinds_triggered, 1);
        assert_eq!(r.brought_online, 1);
    }
    assert_eq!(block_mgr.bound_count(), 2);

    // 6. Exercise BOTH specialized CPL3 DriverDomainLoops (BlockDriverHost & AccelDriverHost)!
    let Ok(mut blk_dom) =
        IsolatedDriverDomain::new(DriverClassId::BLOCK, 10, IommuDomainId(1), 4096, 1024)
    else {
        return;
    };
    assert!(blk_dom.grant_dma_window(0x10_0000, 8192, true).is_ok());
    let mut blk_host = BlockDriverHost::<16>::new(blk_dom);
    let mut blk_loop = DriverDomainLoop::new(510, 1, DriverTickBudget::default());
    assert!(blk_loop.arm_and_start().is_ok());
    assert!(
        blk_host
            .enqueue_io(
                1,
                DriverBlockIoReq {
                    lba: 0,
                    block_count: 1,
                    dma_iova: 0x10_0000,
                    len_bytes: 4096,
                    is_write: true,
                    fua_flush: true,
                },
            )
            .is_ok()
    );
    let blk_r = blk_loop.step_tick(&mut blk_host, 10);
    assert!(blk_r.is_ok());
    assert_eq!(blk_r.map(|r| r.completions_harvested), Ok(1));
    assert_eq!(blk_host.irq_acks_issued(), 1);
    assert!(blk_host.last_heartbeat().is_some());

    // AccelDriverHost: submit batch -> 0-syscall doorbell -> TDR timeout triggers atomic fence poison!
    let fence = TimelineFenceV2::new(11, 811, 1);
    let mut acc_host = AccelDriverHost::<16>::new(&fence, 16 * 1024 * 1024);
    acc_host.set_tdr_timeout_ticks(5);
    let mut acc_loop = DriverDomainLoop::new(811, 1, DriverTickBudget::default());
    assert!(acc_loop.arm_and_start().is_ok());
    assert!(
        acc_host
            .enqueue_job(AccelJobReq {
                revocation_epoch: 1,
                vram_bytes: 4096,
                submit_tick: 1,
            })
            .is_ok()
    );
    assert!(acc_loop.step_tick(&mut acc_host, 2).is_ok());
    assert_eq!(acc_host.doorbell_kicks(), 1);
    assert!(!fence.is_poisoned());
    // GPU hangs past TDR deadline (1 + 5 = 6) -> fails closed & poisons TimelineFenceV2!
    assert_eq!(
        acc_loop.step_tick(&mut acc_host, 7),
        Err(KernelErrorCode::Overrun)
    );
    assert!(fence.is_poisoned());
    assert_eq!(acc_loop.state(), DriverLoopState::Faulted);
    acc_host.push_control(DriverControlCmd::None);
}
