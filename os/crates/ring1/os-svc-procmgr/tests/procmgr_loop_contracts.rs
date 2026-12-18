//! Contracts for Ring 1 `os-svc-procmgr`: `BitDependencyDag`, `ZeroAllocCircuitBreaker`,
//! `ProcessManager`, and 6-stage `ProcMgrLoop` fault/timeout/recovery reconciliation.

use os_abi::bitset_pool::GenHandle;
use os_abi::constants::*;
use os_abi::error::KernelErrorCode;
use os_abi::ipc::FaultFrameV2;
use os_abi::procmgr_abi::{
    HeartbeatFrameV2, ManagedUnitKind, ProcControlPort, ProcExitNotifyV2, ProcSpawnRequestV2,
};
use os_abi::service_channel::ServiceChannelDescV2;
use os_abi::thread_abi::TaskPlacementClass;
use os_svc_procmgr::{
    BitDependencyDag, CircuitBreakerPolicy, CircuitState, ManagedUnitSpec, ProcMgrLoop,
    ProcMgrTickInput, ReconcileDirective, SystemProcManager,
};

#[derive(Default)]
struct MockProcCtrl {
    next_slot: u16,
    spawns: usize,
    teardowns: usize,
}

impl ProcControlPort for MockProcCtrl {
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
        desc.validate()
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
            accel_quarantined: 0,
            threads_drained: 1,
            ..ProcExitNotifyV2::default()
        })
    }
}

fn make_unit(unit_id: u32, domain_id: u32, service_id: u32, dep_mask: u64) -> ManagedUnitSpec {
    ManagedUnitSpec {
        unit_id,
        unit_kind: ManagedUnitKind::DRIVER,
        domain_id,
        service_id,
        dep_mask,
        heartbeat_timeout_ticks: 10,
        spec_fingerprint: u64::from(unit_id) * 17,
        spawn_req: ProcSpawnRequestV2 {
            unit_kind: RING0_UNIT_KIND_DRIVER,
            unit_id,
            domain_id,
            service_id,
            vspace_id: u64::from(domain_id),
            page_table_root_phys: 0x0010_0000 + u64::from(domain_id) * 4096,
            affinity_mask: 0xF,
            asid: domain_id as u16,
            home_cpu: 0,
            prio: 4,
            placement_class: TaskPlacementClass::RtLatencyPinned as u8,
            policy_epoch: 1,
            ..ProcSpawnRequestV2::default()
        }
        .seal(),
        circuit_policy: CircuitBreakerPolicy {
            failure_threshold: 2,
            cooldown_base_ticks: 8,
            cooldown_max_ticks: 64,
            backoff_shift_max: 3,
            jitter_pct: 0,
            half_open_success_threshold: 1,
            success_reset_ticks: 32,
        },
    }
}

#[test]
fn bit_dependency_dag_rejects_cycles_and_computes_o1_readiness() {
    let mut dag = BitDependencyDag::<16>::new();
    assert_eq!(dag.set_node(0, 0), Ok(()));
    assert_eq!(dag.set_node(1, 1 << 0), Ok(()));
    assert_eq!(dag.set_node(2, 1 << 1), Ok(()));
    // Cycle 0 -> 2 -> 1 -> 0 MUST fail closed and preserve DAG!
    assert_eq!(
        dag.set_node(0, 1 << 2),
        Err(KernelErrorCode::InvalidRequest)
    );
    assert!(!dag.has_cycle());
    assert_eq!(dag.runnable_mask(0), 1 << 0);
    assert_eq!(dag.runnable_mask(1 << 0), 1 << 1);
    assert!(dag.is_ready(2, (1 << 0) | (1 << 1)));
}

#[test]
fn procmgr_loop_reconciles_dag_order_fault_circuit_open_and_half_open_recovery() {
    let mut mgr = SystemProcManager::<16>::new();
    let mut loop_eng = ProcMgrLoop::new();
    let mut ctrl = MockProcCtrl::default();

    // Unit 1 (slot 0: govsvc) -> Unit 2 (slot 1: block driver depends on slot 0).
    let s0 = mgr.register_unit(&make_unit(1, u32::from(RING0_DOMAIN_GOV), 10, 0));
    assert_eq!(s0, Ok(0));
    let s1 = mgr.register_unit(&make_unit(2, u32::from(RING0_DOMAIN_STORAGE), 20, 1 << 0));
    assert_eq!(s1, Ok(1));

    // Tick 1: spawns slot 0, then slot 1 becomes ready and spawns in deterministic order.
    let rep1 = loop_eng.step_tick(
        &mut mgr,
        &mut ctrl,
        &ProcMgrTickInput {
            now_tick: 1,
            heartbeats: &[],
            faults: &[],
        },
    );
    assert!(rep1.is_ok());
    assert_eq!(rep1.map(|r| r.spawns_dispatched), Ok(2));
    assert_eq!(mgr.ready_mask(), 0b11);
    let epoch_before = mgr.revocation_epoch();

    // Inject 2 consecutive faults on storage domain -> trips CircuitState::Open!
    let mut fault = FaultFrameV2 {
        magic: RING0_FAULT_MAGIC,
        abi_version: RING0_ABI_VERSION,
        fault_code: KernelErrorCode::PermissionDenied.as_u16(),
        faulting_tcb_id: 2,
        reserved0: 0,
        flags: 0,
        faulting_badge: u64::from(RING0_DOMAIN_STORAGE),
        addr_or_detail_hash: 0x4000,
        policy_epoch: 1,
        reserved1: [0; 20],
        crc32c: 0,
    };
    let wire = fault.to_le_bytes();
    fault.crc32c = os_abi::codec::read_u32_le(&wire, 60);
    assert!(
        mgr.handle_fault(u32::from(RING0_DOMAIN_STORAGE), &fault, &mut ctrl, 5)
            .is_ok()
    );
    let r2 = mgr.handle_fault(u32::from(RING0_DOMAIN_STORAGE), &fault, &mut ctrl, 6);
    assert!(r2.is_ok());
    assert_eq!(r2.map(|(_, _, cs)| cs), Ok(CircuitState::Open));
    assert!(mgr.revocation_epoch() > epoch_before);
    assert_eq!(mgr.evaluate_slot(1, 10), ReconcileDirective::CircuitOpen);

    // After cooldown (6 + 8 = 14): circuit enters HalfOpen -> ProcMgrLoop restarts unit 1!
    let hb0 = HeartbeatFrameV2::new(
        u32::from(RING0_DOMAIN_GOV),
        mgr.revocation_epoch() as u32,
        RING0_DRIVER_LOOP_RUNNING,
        10,
        0,
        0,
        15,
    );
    let rep2 = loop_eng.step_tick(
        &mut mgr,
        &mut ctrl,
        &ProcMgrTickInput {
            now_tick: 15,
            heartbeats: &[hb0],
            faults: &[],
        },
    );
    assert_eq!(rep2.map(|r| r.spawns_dispatched), Ok(1));

    // Healthy heartbeat closes HalfOpen -> Closed!
    let hb1 = HeartbeatFrameV2::new(
        u32::from(RING0_DOMAIN_STORAGE),
        mgr.revocation_epoch() as u32,
        RING0_DRIVER_LOOP_RUNNING,
        1,
        0,
        0,
        16,
    );
    assert_eq!(mgr.ingest_heartbeat(&hb1), Ok(1));
    assert_eq!(
        mgr.unit(1).map(|u| u.circuit.state()),
        Some(CircuitState::Closed)
    );
}
