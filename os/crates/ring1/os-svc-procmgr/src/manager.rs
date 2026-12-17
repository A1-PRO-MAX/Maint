//! Zero-allocation Ring 1 Process & Service Manager (`ProcessManager<N>`, `#![no_std]`,
//! `#![forbid(unsafe_code)]`) uniting `BitDependencyDag`, `ZeroAllocCircuitBreaker`,
//! `os-svc-bus::ServiceSupervisor`, level-triggered `(spec_generation, observed_generation)`
//! convergence, and Ring 0 `ProcControlPort` cascade teardown.

use os_abi::bitset_pool::{GenHandle, valid_mask_u64};
use os_abi::error::KernelErrorCode;
use os_abi::ipc::FaultFrameV2;
use os_abi::procmgr_abi::{
    HeartbeatFrameV2, ManagedUnitKind, ProcControlPort, ProcExitNotifyV2, ProcSpawnRequestV2,
};
use os_abi::service_channel::{ServiceChannelDescV2, ServiceStateV2};
use os_svc_bus::ServiceSupervisor;

use crate::circuit::{CircuitBreakerPolicy, CircuitState, ZeroAllocCircuitBreaker};
use crate::dag::BitDependencyDag;

/// Declarative registration specification for one managed Ring 1 service or isolated driver unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManagedUnitSpec {
    pub unit_id: u32,
    pub unit_kind: ManagedUnitKind,
    pub domain_id: u32,
    pub service_id: u32,
    pub dep_mask: u64,
    pub heartbeat_timeout_ticks: u64,
    pub spec_fingerprint: u64,
    pub spawn_req: ProcSpawnRequestV2,
    pub circuit_policy: CircuitBreakerPolicy,
}

/// Level-triggered reconciliation directive emitted for a managed slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReconcileDirective {
    None,
    WaitingDeps,
    CircuitOpen,
    Spawn,
    Restart,
    Teardown,
    Quarantined,
}

/// Runtime state for one managed unit slot (`0` heap).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManagedUnitState {
    pub occupied: bool,
    pub unit_id: u32,
    pub unit_kind: ManagedUnitKind,
    pub domain_id: u32,
    pub service_id: u32,
    pub spec_generation: u32,
    pub observed_generation: u32,
    pub last_spec_fingerprint: u64,
    pub proc_handle: Option<GenHandle>,
    pub supervisor_handle: Option<GenHandle>,
    pub service_state: ServiceStateV2,
    pub circuit: ZeroAllocCircuitBreaker,
    pub circuit_policy: CircuitBreakerPolicy,
    pub heartbeat_timeout_ticks: u64,
    pub last_heartbeat_tick: u64,
    pub spawn_req: ProcSpawnRequestV2,
    pub restart_count: u32,
    pub last_fault_code: u16,
}

impl ManagedUnitState {
    const fn empty() -> Self {
        Self {
            occupied: false,
            unit_id: 0,
            unit_kind: ManagedUnitKind(0),
            domain_id: 0,
            service_id: 0,
            spec_generation: 0,
            observed_generation: 0,
            last_spec_fingerprint: 0,
            proc_handle: None,
            supervisor_handle: None,
            service_state: ServiceStateV2::Unregistered,
            circuit: ZeroAllocCircuitBreaker::new(),
            circuit_policy: CircuitBreakerPolicy {
                failure_threshold: 3,
                cooldown_base_ticks: 8,
                cooldown_max_ticks: 256,
                backoff_shift_max: 5,
                jitter_pct: 12,
                half_open_success_threshold: 1,
                success_reset_ticks: 64,
            },
            heartbeat_timeout_ticks: 32,
            last_heartbeat_tick: 0,
            spawn_req: ProcSpawnRequestV2 {
                magic: 0,
                abi_version: 0,
                unit_kind: 0,
                unit_id: 0,
                domain_id: 0,
                service_id: 0,
                cspace_root_cap: 0,
                vspace_id: 0,
                page_table_root_phys: 0,
                affinity_mask: 0,
                asid: 0,
                home_cpu: 0,
                prio: 0,
                placement_class: 0,
                reserved0: [0; 3],
                policy_epoch: 0,
                crc32c: 0,
            },
            restart_count: 0,
            last_fault_code: 0,
        }
    }
}

/// Fixed-capacity Ring 1 Process & Service Manager (`1 <= N <= 64`, 0 heap, 0 unsafe).
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct ProcessManager<const N: usize = 64> {
    occupied_mask: u64,
    ready_mask: u64,
    dag: BitDependencyDag<N>,
    supervisor: ServiceSupervisor<N>,
    units: [ManagedUnitState; N],
}

impl<const N: usize> Default for ProcessManager<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> ProcessManager<N> {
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
            dag: BitDependencyDag::new(),
            supervisor: ServiceSupervisor::new(),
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
        self.supervisor.revocation_epoch()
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
            if self.units[idx].domain_id == domain_id {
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
            if self.units[idx].unit_id == unit_id {
                return Some(idx);
            }
        }
        None
    }

    #[must_use]
    pub fn unit(&self, slot: usize) -> Option<&ManagedUnitState> {
        if slot < N && self.units[slot].occupied {
            Some(&self.units[slot])
        } else {
            None
        }
    }

    /// Register or update a managed unit specification (rejects DAG cycles & invalid spawn specs).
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
        if let Some(existing) = self.find_slot_by_unit_id(spec.unit_id) {
            if self.units[existing].domain_id != spec.domain_id {
                return Err(KernelErrorCode::IdentityMismatch);
            }
            self.dag.set_node(existing, spec.dep_mask)?;
            let u = &mut self.units[existing];
            if u.last_spec_fingerprint != spec.spec_fingerprint {
                u.last_spec_fingerprint = spec.spec_fingerprint;
                u.spec_generation = u.spec_generation.saturating_add(1);
                u.spawn_req = spec.spawn_req;
                u.circuit_policy = spec.circuit_policy;
                u.heartbeat_timeout_ticks = spec.heartbeat_timeout_ticks.max(1);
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
            supervisor_handle: None,
            service_state: ServiceStateV2::Unregistered,
            circuit: ZeroAllocCircuitBreaker::new(),
            circuit_policy: spec.circuit_policy,
            heartbeat_timeout_ticks: spec.heartbeat_timeout_ticks.max(1),
            last_heartbeat_tick: 0,
            spawn_req: spec.spawn_req,
            restart_count: 0,
            last_fault_code: 0,
        };
        Ok(slot)
    }

    /// Evaluate level-triggered reconciliation directive for `slot` at `now_tick`.
    pub fn evaluate_slot(&mut self, slot: usize, now_tick: u64) -> ReconcileDirective {
        if slot >= N || !self.units[slot].occupied {
            return ReconcileDirective::None;
        }
        let pol = self.units[slot].circuit_policy;
        let cstate = self.units[slot].circuit.poll_tick(now_tick, &pol);
        if cstate == CircuitState::Open {
            return ReconcileDirective::CircuitOpen;
        }
        if self.units[slot].service_state == ServiceStateV2::Quarantined
            && cstate != CircuitState::HalfOpen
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

    /// Spawn or restart `slot` via Ring 0 `ProcControlPort` and register in `ServiceSupervisor`.
    pub fn reconcile_spawn<C: ProcControlPort>(
        &mut self,
        slot: usize,
        ctrl: &mut C,
        channel: Option<ServiceChannelDescV2>,
        now_tick: u64,
    ) -> Result<GenHandle, KernelErrorCode> {
        if slot >= N || !self.units[slot].occupied {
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
        }
        let svc_id = self.units[slot].service_id;
        let dom_id = self.units[slot].domain_id;
        let sup_rec = if let Some(existing) = self.supervisor.get(svc_id) {
            if existing.state == ServiceStateV2::Quarantined {
                let _ = self
                    .supervisor
                    .transition(existing.handle, ServiceStateV2::Starting)?;
                self.supervisor
                    .transition(existing.handle, ServiceStateV2::Running)?
            } else {
                existing
            }
        } else {
            self.supervisor.register_service(svc_id, dom_id)?
        };
        if let Some(desc) = channel {
            let _ = self.supervisor.bind_channel(sup_rec.handle, desc);
        }
        let u = &mut self.units[slot];
        u.proc_handle = Some(handle);
        u.supervisor_handle = Some(sup_rec.handle);
        u.service_state = ServiceStateV2::Running;
        u.observed_generation = u.spec_generation;
        u.last_heartbeat_tick = now_tick;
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
        if hb.error_streak == 0 {
            let _ = self.units[slot].circuit.record_success(hb.tick, &pol);
        }
        Ok(slot)
    }

    /// Handle a verified Ring 0 `FaultFrameV2`: trigger Ring 0 cascade teardown (incl. DMA/PASID),
    /// bump `ServiceSupervisor::revocation_epoch`, advance circuit breaker, and clear `ready_mask`.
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
        let svc_id = self.units[slot].service_id;
        let new_svc_state = match self.supervisor.handle_fault(svc_id, fault) {
            Ok(rec) => rec.state,
            Err(_) => ServiceStateV2::Quarantined,
        };
        let pol = self.units[slot].circuit_policy;
        let seed = now_tick ^ (u64::from(domain_id) << 16) ^ u64::from(fault.fault_code);
        let cstate = self.units[slot]
            .circuit
            .record_failure(now_tick, seed, &pol);
        let u = &mut self.units[slot];
        u.last_fault_code = fault.fault_code;
        u.restart_count = u.restart_count.saturating_add(1);
        u.service_state = if cstate == CircuitState::Open {
            ServiceStateV2::Quarantined
        } else {
            new_svc_state
        };
        Ok((slot, exit_notify, cstate))
    }

    /// Detect units whose heartbeat exceeded `heartbeat_timeout_ticks`; returns bitmask of timed-out slots.
    #[must_use]
    pub fn scan_liveness_timeouts(&self, now_tick: u64) -> u64 {
        let mut timed_out = 0u64;
        let mut mask = self.ready_mask;
        while mask != 0 {
            let slot = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            let u = &self.units[slot];
            if u.proc_handle.is_some()
                && now_tick.saturating_sub(u.last_heartbeat_tick) > u.heartbeat_timeout_ticks
            {
                timed_out |= 1u64 << slot;
            }
        }
        timed_out
    }
}
