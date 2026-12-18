//! Zero-allocation Ring 1 System Process & Service Manager (`SystemProcManager<N>`, `#![no_std]`,
//! `#![forbid(unsafe_code)]`, hot/cold SoA split, zero duplicate supervisor state).
//!
//! Strictly governs Ring 1 system services and isolated CPL3 driver domains via `BitDependencyDag`,
//! `ZeroAllocCircuitBreaker`, `SERVICE_FSM`, Ring 0 `ProcControlPort`, and `UpcallRingV2`.
//! Ring 2 user sessions and interactive jobs live strictly in `os-user-procmgr`.

use os_abi::bitset_pool::{GenHandle, valid_mask_u64};
use os_abi::codec::read_u32_le;
use os_abi::constants::{
    ABI_FAULT_MAGIC, ABI_VERSION, DOMAIN_PROCMGR, SVC_DEFAULT_HEARTBEAT_TIMEOUT_TICKS,
};
use os_abi::error::KernelErrorCode;
use os_abi::ipc::FaultFrameV2;
use os_abi::operation_abi::ProcessRealm;
use os_abi::procmgr_abi::{HeartbeatFrameV2, ProcControlPort, ProcExitNotifyV2};
use os_abi::service_channel::{ServiceChannelDescV2, ServiceStateV2};
use os_abi::state_machine::SERVICE_FSM;
use os_abi::upcall_abi::{KernelUpcallEventV2, KernelUpcallKind, UpcallRingV2};

use crate::circuit::{CircuitState, ZeroAllocCircuitBreaker};
use crate::dag::BitDependencyDag;
pub use crate::unit_types::{ManagedUnitSpec, ManagedUnitState, ReconcileDirective};

/// Fixed-capacity hot/cold SoA Ring 1 System Process & Service Manager (`1 <= N <= 64`, 0 heap).
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct SystemProcManager<const N: usize = 64> {
    occupied_mask: u64,
    ready_mask: u64,
    revocation_epoch: u64,
    // Hot SoA scan arrays (minimizes cache-line touches during lookup & heartbeat watchdogs).
    hot_unit_ids: [u32; N],
    hot_domain_ids: [u32; N],
    hot_states: [ServiceStateV2; N],
    hot_last_hb: [u64; N],
    hot_hb_timeout: [u64; N],
    dag: BitDependencyDag<N>,
    units: [ManagedUnitState; N],
}

impl<const N: usize> Default for SystemProcManager<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> SystemProcManager<N> {
    const VALID_MASK: u64 = {
        assert!(N > 0 && N <= 64);
        valid_mask_u64(N)
    };

    #[must_use]
    pub const fn new() -> Self {
        let _ = Self::VALID_MASK;
        Self {
            occupied_mask: 0,
            ready_mask: 0,
            revocation_epoch: 1,
            hot_unit_ids: [0u32; N],
            hot_domain_ids: [0u32; N],
            hot_states: [ServiceStateV2::Unregistered; N],
            hot_last_hb: [0u64; N],
            hot_hb_timeout: [SVC_DEFAULT_HEARTBEAT_TIMEOUT_TICKS; N],
            dag: BitDependencyDag::new(),
            units: [const { ManagedUnitState::empty() }; N],
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn occupied_mask(&self) -> u64 {
        self.occupied_mask
    }

    #[inline(always)]
    #[must_use]
    pub const fn ready_mask(&self) -> u64 {
        self.ready_mask
    }

    #[inline(always)]
    #[must_use]
    pub const fn live_unit_count(&self) -> usize {
        self.occupied_mask.count_ones() as usize
    }

    #[inline(always)]
    #[must_use]
    pub const fn revocation_epoch(&self) -> u64 {
        self.revocation_epoch
    }

    #[inline(always)]
    #[must_use]
    pub const fn dag(&self) -> &BitDependencyDag<N> {
        &self.dag
    }

    #[inline]
    #[must_use]
    pub fn find_slot_by_domain(&self, domain_id: u32) -> Option<usize> {
        let mut mask = self.occupied_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.hot_domain_ids[idx] == domain_id {
                return Some(idx);
            }
        }
        None
    }

    #[inline]
    #[must_use]
    pub fn find_slot_by_unit_id(&self, unit_id: u32) -> Option<usize> {
        let mut mask = self.occupied_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.hot_unit_ids[idx] == unit_id {
                return Some(idx);
            }
        }
        None
    }

    #[must_use]
    pub fn unit(&self, slot: usize) -> Option<&ManagedUnitState> {
        if slot < N && (self.occupied_mask & (1u64 << slot)) != 0 {
            Some(&self.units[slot])
        } else {
            None
        }
    }

    #[inline]
    fn set_slot_state(&mut self, slot: usize, next: ServiceStateV2) {
        let cur = self.hot_states[slot];
        if cur != next {
            let _ = SERVICE_FSM.transition(cur as u8, next as u8);
            self.hot_states[slot] = next;
            self.units[slot].service_state = next;
        }
    }

    /// Register a Ring 1 managed unit with explicit [`ProcessRealm`] enforcement:
    /// strictly accepts Ring 1 realms (`GovernanceControl`, `SystemDaemon`, `DriverHost`) and
    /// rejects Ring 0 (`KernelCore`) or Ring 2 (`UserSession`, `UserApplication`) with `PermissionDenied`.
    pub fn register_unit_in_realm(
        &mut self,
        realm: ProcessRealm,
        spec: &ManagedUnitSpec,
    ) -> Result<usize, KernelErrorCode> {
        if !realm.is_ring1_managed() {
            return Err(KernelErrorCode::PermissionDenied);
        }
        self.register_unit(spec)
    }

    /// Register or update a managed system unit specification (rejects DAG cycles & invalid specs).
    pub fn register_unit(&mut self, spec: &ManagedUnitSpec) -> Result<usize, KernelErrorCode> {
        spec.spawn_req.validate()?;
        spec.circuit_policy.validate()?;
        if !spec.unit_kind.is_valid()
            || spec.unit_id == 0
            || spec.domain_id == 0
            || spec.service_id == 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let hb_timeout = spec.heartbeat_timeout_ticks.max(1);
        if let Some(existing) = self.find_slot_by_unit_id(spec.unit_id) {
            if self.hot_domain_ids[existing] != spec.domain_id {
                return Err(KernelErrorCode::IdentityMismatch);
            }
            self.dag.set_node(existing, spec.dep_mask)?;
            let u = &mut self.units[existing];
            if u.last_spec_fingerprint != spec.spec_fingerprint {
                u.last_spec_fingerprint = spec.spec_fingerprint;
                u.spec_generation = u.spec_generation.saturating_add(1);
                u.spawn_req = spec.spawn_req;
                u.circuit_policy = spec.circuit_policy;
                u.heartbeat_timeout_ticks = hb_timeout;
                self.hot_hb_timeout[existing] = hb_timeout;
            }
            return Ok(existing);
        }
        if self.find_slot_by_domain(spec.domain_id).is_some() {
            return Err(KernelErrorCode::ProviderConflict);
        }
        let free = (!self.occupied_mask) & Self::VALID_MASK;
        if free == 0 {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let slot = free.trailing_zeros() as usize;
        self.dag.set_node(slot, spec.dep_mask)?;
        self.occupied_mask |= 1u64 << slot;
        self.hot_unit_ids[slot] = spec.unit_id;
        self.hot_domain_ids[slot] = spec.domain_id;
        self.hot_states[slot] = ServiceStateV2::Unregistered;
        self.hot_last_hb[slot] = 0;
        self.hot_hb_timeout[slot] = hb_timeout;
        self.units[slot] = ManagedUnitState {
            occupied: true,
            unit_id: spec.unit_id,
            unit_kind: spec.unit_kind,
            domain_id: spec.domain_id,
            service_id: spec.service_id,
            spec_generation: 1,
            observed_generation: 0,
            last_spec_fingerprint: spec.spec_fingerprint,
            proc_handle: None,
            bound_channel: None,
            service_state: ServiceStateV2::Unregistered,
            circuit: ZeroAllocCircuitBreaker::new(),
            circuit_policy: spec.circuit_policy,
            heartbeat_timeout_ticks: hb_timeout,
            last_heartbeat_tick: 0,
            spawn_req: spec.spawn_req,
            restart_count: 0,
            last_fault_code: 0,
        };
        Ok(slot)
    }

    /// Evaluate level-triggered reconciliation directive for `slot` at `now_tick`.
    pub fn evaluate_slot(&mut self, slot: usize, now_tick: u64) -> ReconcileDirective {
        if slot >= N || (self.occupied_mask & (1u64 << slot)) == 0 {
            return ReconcileDirective::None;
        }
        let pol = self.units[slot].circuit_policy;
        let cstate = self.units[slot].circuit.poll_tick(now_tick, &pol);
        if cstate == CircuitState::Open {
            return ReconcileDirective::CircuitOpen;
        }
        if self.hot_states[slot] == ServiceStateV2::Quarantined && cstate != CircuitState::HalfOpen
        {
            return ReconcileDirective::Quarantined;
        }
        if !self.dag.is_ready(slot, self.ready_mask) {
            return ReconcileDirective::WaitingDeps;
        }
        let u = &self.units[slot];
        if u.proc_handle.is_none() {
            if u.restart_count == 0 {
                ReconcileDirective::Spawn
            } else {
                ReconcileDirective::Restart
            }
        } else if u.observed_generation != u.spec_generation {
            ReconcileDirective::Restart
        } else {
            ReconcileDirective::None
        }
    }

    /// Spawn or restart `slot` via Ring 0 `ProcControlPort` (single authoritative state transition).
    pub fn reconcile_spawn<C: ProcControlPort>(
        &mut self,
        slot: usize,
        ctrl: &mut C,
        channel: Option<ServiceChannelDescV2>,
        now_tick: u64,
    ) -> Result<GenHandle, KernelErrorCode> {
        if slot >= N || (self.occupied_mask & (1u64 << slot)) == 0 {
            return Err(KernelErrorCode::ResourceNotFound);
        }
        if !self.dag.is_ready(slot, self.ready_mask) || !self.units[slot].circuit.allows_execution()
        {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if let Some(old) = self.units[slot].proc_handle.take() {
            let _ = ctrl.teardown_cascade(old, 0);
            self.ready_mask &= !(1u64 << slot);
        }
        let req = self.units[slot].spawn_req;
        let handle = ctrl.spawn_process(&req)?;
        if let Some(desc) = channel {
            ctrl.bind_channel(handle, &desc)?;
            self.units[slot].bound_channel = Some(desc);
        }
        self.set_slot_state(slot, ServiceStateV2::Starting);
        self.set_slot_state(slot, ServiceStateV2::Running);
        let u = &mut self.units[slot];
        u.proc_handle = Some(handle);
        u.observed_generation = u.spec_generation;
        u.last_heartbeat_tick = now_tick;
        self.hot_last_hb[slot] = now_tick;
        self.ready_mask |= 1u64 << slot;
        Ok(handle)
    }

    /// Record a validated `HeartbeatFrameV2`, advancing healthy circuit breaker state.
    pub fn ingest_heartbeat(&mut self, hb: &HeartbeatFrameV2) -> Result<usize, KernelErrorCode> {
        hb.validate()?;
        let slot = self
            .find_slot_by_domain(hb.domain_id)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        let pol = self.units[slot].circuit_policy;
        self.units[slot].last_heartbeat_tick = hb.tick;
        self.hot_last_hb[slot] = hb.tick;
        if hb.error_streak == 0 {
            let _ = self.units[slot].circuit.record_success(hb.tick, &pol);
        }
        Ok(slot)
    }

    /// Handle a verified Ring 0 `FaultFrameV2`: trigger Ring 0 cascade teardown (incl. DMA/PASID),
    /// bump monotonic `revocation_epoch`, advance circuit breaker, and clear `ready_mask`.
    pub fn handle_fault<C: ProcControlPort>(
        &mut self,
        domain_id: u32,
        fault: &FaultFrameV2,
        ctrl: &mut C,
        now_tick: u64,
    ) -> Result<(usize, Option<ProcExitNotifyV2>, CircuitState), KernelErrorCode> {
        fault.validate()?;
        let slot = self
            .find_slot_by_domain(domain_id)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        self.ready_mask &= !(1u64 << slot);
        let exit_notify = if let Some(ph) = self.units[slot].proc_handle.take() {
            Some(ctrl.teardown_cascade(ph, -i32::from(fault.fault_code))?)
        } else {
            None
        };
        self.revocation_epoch = self.revocation_epoch.saturating_add(1);
        let pol = self.units[slot].circuit_policy;
        let seed = now_tick ^ (u64::from(domain_id) << 16) ^ u64::from(fault.fault_code);
        let cstate = self.units[slot]
            .circuit
            .record_failure(now_tick, seed, &pol);
        let next_state = if cstate == CircuitState::Open {
            ServiceStateV2::Quarantined
        } else {
            ServiceStateV2::Degraded
        };
        self.set_slot_state(slot, next_state);
        let u = &mut self.units[slot];
        u.last_fault_code = fault.fault_code;
        u.restart_count = u.restart_count.saturating_add(1);
        Ok((slot, exit_notify, cstate))
    }

    /// Consume Ring 0 -> Ring 1 `ProcExited` / `DomainFault` upcall events directly from `UpcallRingV2`.
    pub fn ingest_upcalls<const CAP: usize, C: ProcControlPort>(
        &mut self,
        upcalls: &mut UpcallRingV2<CAP>,
        ctrl: &mut C,
        now_tick: u64,
    ) -> usize {
        let mut buf = [KernelUpcallEventV2::empty(); 8];
        let kind_mask = KernelUpcallKind::ProcExited.bit() | KernelUpcallKind::DomainFault.bit();
        let n = upcalls.drain_for_domain(u32::from(DOMAIN_PROCMGR), kind_mask, &mut buf);
        let mut handled = 0usize;
        for ev in buf.iter().take(n) {
            if ev.validate().is_err() {
                continue;
            }
            let dom_id = ev.source_domain_id;
            let mut f = FaultFrameV2 {
                magic: ABI_FAULT_MAGIC,
                abi_version: ABI_VERSION,
                fault_code: (ev.detail_code & 0xFFFF) as u16,
                faulting_tcb_id: ev.subject_id,
                reserved0: 0,
                flags: 0,
                faulting_badge: u64::from(dom_id),
                addr_or_detail_hash: ev.payload_word0,
                policy_epoch: u64::from(ev.epoch.max(1)),
                reserved1: [0; 20],
                crc32c: 0,
            };
            let wire = f.to_le_bytes();
            f.crc32c = read_u32_le(&wire, 60);
            if self.handle_fault(dom_id, &f, ctrl, now_tick).is_ok() {
                handled += 1;
            }
        }
        handled
    }

    /// Explicitly transition a managed unit's lifecycle state validated by `SERVICE_FSM`.
    #[inline]
    pub fn transition_state(
        &mut self,
        slot: usize,
        to: ServiceStateV2,
    ) -> Result<ServiceStateV2, KernelErrorCode> {
        if slot >= N || (self.occupied_mask & (1u64 << slot)) == 0 {
            return Err(KernelErrorCode::ResourceNotFound);
        }
        let cur = self.hot_states[slot];
        let _ = SERVICE_FSM.transition(cur as u8, to as u8)?;
        self.set_slot_state(slot, to);
        if to == ServiceStateV2::Running {
            self.ready_mask |= 1u64 << slot;
        } else {
            self.ready_mask &= !(1u64 << slot);
        }
        Ok(to)
    }

    /// O(live) hot-SoA heartbeat timeout scanner; returns bitmask of timed-out ready slots.
    #[inline]
    #[must_use]
    pub fn scan_liveness_timeouts(&self, now_tick: u64) -> u64 {
        let mut timed_out = 0u64;
        let mut mask = self.ready_mask;
        while mask != 0 {
            let slot = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if now_tick.saturating_sub(self.hot_last_hb[slot]) > self.hot_hb_timeout[slot] {
                timed_out |= 1u64 << slot;
            }
        }
        timed_out
    }
}
