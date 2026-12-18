//! Standardized 6-stage Ring 1 Process Manager Execution Loop (`ProcMgrLoop`, `#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap, bounded per-tick work quanta).

use os_abi::codec::read_u32_le;
use os_abi::constants::{RING0_ABI_VERSION, RING0_FAULT_MAGIC, RING0_MAX_PROCMGR_ACTIONS};
use os_abi::error::KernelErrorCode;
use os_abi::ipc::FaultFrameV2;
use os_abi::procmgr_abi::{HeartbeatFrameV2, ProcControlPort};

use crate::circuit::CircuitState;
use crate::manager::{ReconcileDirective, SystemProcManager};

/// Non-blocking inputs drained at the start of one `ProcMgrLoop::step_tick` pass.
#[derive(Debug, Clone, Copy)]
pub struct ProcMgrTickInput<'a> {
    pub now_tick: u64,
    pub heartbeats: &'a [HeartbeatFrameV2],
    pub faults: &'a [(u32, FaultFrameV2)],
}

/// Telemetry summary produced by one bounded `ProcMgrLoop` reconciliation tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProcMgrLoopStats {
    pub ticks_executed: u64,
    pub heartbeats_ingested: usize,
    pub faults_processed: usize,
    pub liveness_timeouts_faulted: usize,
    pub spawns_dispatched: usize,
    pub circuits_tripped_open: usize,
    pub ready_units: usize,
    pub should_park: bool,
}

/// Ring 1 Process Manager level-triggered reconciliation loop (`P0..=P5`).
#[derive(Debug, Clone, Copy, Default)]
pub struct ProcMgrLoop {
    ticks_executed: u64,
}

impl ProcMgrLoop {
    #[must_use]
    pub const fn new() -> Self {
        Self { ticks_executed: 0 }
    }

    /// Execute bounded Stages `P0..=P5` without blocking on any peer CPL3 domain.
    pub fn step_tick<const N: usize, C: ProcControlPort>(
        &mut self,
        mgr: &mut SystemProcManager<N>,
        ctrl: &mut C,
        input: &ProcMgrTickInput<'_>,
    ) -> Result<ProcMgrLoopStats, KernelErrorCode> {
        self.ticks_executed = self.ticks_executed.saturating_add(1);
        let mut stats = ProcMgrLoopStats {
            ticks_executed: self.ticks_executed,
            ..ProcMgrLoopStats::default()
        };

        // P0: Drain non-blocking HeartbeatFrameV2 & FaultFrameV2 events (bounded by quanta).
        for hb in input.heartbeats.iter().take(RING0_MAX_PROCMGR_ACTIONS) {
            if mgr.ingest_heartbeat(hb).is_ok() {
                stats.heartbeats_ingested += 1;
            }
        }
        for &(domain_id, ref fault) in input.faults.iter().take(RING0_MAX_PROCMGR_ACTIONS) {
            if let Ok((_, _, cstate)) = mgr.handle_fault(domain_id, fault, ctrl, input.now_tick) {
                stats.faults_processed += 1;
                if cstate == CircuitState::Open {
                    stats.circuits_tripped_open += 1;
                }
            }
        }

        // P1: Convert heartbeat liveness timeouts into synthetic fault teardown + circuit advance.
        let mut timed_out = mgr.scan_liveness_timeouts(input.now_tick);
        let mut budget = RING0_MAX_PROCMGR_ACTIONS;
        while timed_out != 0 && budget > 0 {
            let slot = timed_out.trailing_zeros() as usize;
            timed_out &= timed_out - 1;
            budget -= 1;
            if let Some(u) = mgr.unit(slot) {
                let dom_id = u.domain_id;
                let mut timeout_fault = FaultFrameV2 {
                    magic: RING0_FAULT_MAGIC,
                    abi_version: RING0_ABI_VERSION,
                    fault_code: KernelErrorCode::Overrun.as_u16(),
                    faulting_tcb_id: u.unit_id,
                    reserved0: 0,
                    flags: 0,
                    faulting_badge: u64::from(dom_id),
                    addr_or_detail_hash: input.now_tick,
                    policy_epoch: u64::from(u.spawn_req.policy_epoch),
                    reserved1: [0; 20],
                    crc32c: 0,
                };
                let wire = timeout_fault.to_le_bytes();
                timeout_fault.crc32c = read_u32_le(&wire, 60);
                if let Ok((_, _, cstate)) =
                    mgr.handle_fault(dom_id, &timeout_fault, ctrl, input.now_tick)
                {
                    stats.liveness_timeouts_faulted += 1;
                    if cstate == CircuitState::Open {
                        stats.circuits_tripped_open += 1;
                    }
                }
            }
        }

        // P2..P4: Evaluate O(1) BitDependencyDag readiness & circuit breaker; dispatch bounded spawns.
        let mut scan = mgr.occupied_mask();
        let mut spawn_budget = RING0_MAX_PROCMGR_ACTIONS;
        while scan != 0 && spawn_budget > 0 {
            let slot = scan.trailing_zeros() as usize;
            scan &= scan - 1;
            match mgr.evaluate_slot(slot, input.now_tick) {
                ReconcileDirective::Spawn | ReconcileDirective::Restart
                    if mgr
                        .reconcile_spawn(slot, ctrl, None, input.now_tick)
                        .is_ok() =>
                {
                    stats.spawns_dispatched += 1;
                    spawn_budget -= 1;
                }
                _ => {}
            }
        }

        // P5: Publish ready count and idle park advisory.
        stats.ready_units = mgr.ready_mask().count_ones() as usize;
        stats.should_park = stats.faults_processed == 0
            && stats.liveness_timeouts_faulted == 0
            && stats.spawns_dispatched == 0;
        Ok(stats)
    }
}
