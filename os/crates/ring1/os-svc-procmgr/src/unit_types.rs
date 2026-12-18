//! Ring 1 SystemProcManager unit specification and cold runtime state types (`#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap).

use os_abi::bitset_pool::GenHandle;
use os_abi::constants::{
    RING0_DEFAULT_CB_BACKOFF_SHIFT_MAX, RING0_DEFAULT_CB_COOLDOWN_BASE_TICKS,
    RING0_DEFAULT_CB_COOLDOWN_MAX_TICKS, RING0_DEFAULT_CB_FAILURE_THRESHOLD,
    RING0_DEFAULT_CB_HALF_OPEN_SUCCESSES, RING0_DEFAULT_CB_JITTER_PCT,
    RING0_DEFAULT_CB_SUCCESS_RESET_TICKS, RING0_DEFAULT_HEARTBEAT_TIMEOUT_TICKS,
};
use os_abi::procmgr_abi::{ManagedUnitKind, ProcSpawnRequestV2};
use os_abi::service_channel::{ServiceChannelDescV2, ServiceStateV2};

use crate::circuit::{CircuitBreakerPolicy, ZeroAllocCircuitBreaker};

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

/// Cold metadata for one managed Ring 1 unit slot (`0` heap).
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
    pub bound_channel: Option<ServiceChannelDescV2>,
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
    pub(crate) const fn empty() -> Self {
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
            bound_channel: None,
            service_state: ServiceStateV2::Unregistered,
            circuit: ZeroAllocCircuitBreaker::new(),
            circuit_policy: CircuitBreakerPolicy {
                failure_threshold: RING0_DEFAULT_CB_FAILURE_THRESHOLD,
                cooldown_base_ticks: RING0_DEFAULT_CB_COOLDOWN_BASE_TICKS,
                cooldown_max_ticks: RING0_DEFAULT_CB_COOLDOWN_MAX_TICKS,
                backoff_shift_max: RING0_DEFAULT_CB_BACKOFF_SHIFT_MAX,
                jitter_pct: RING0_DEFAULT_CB_JITTER_PCT,
                half_open_success_threshold: RING0_DEFAULT_CB_HALF_OPEN_SUCCESSES,
                success_reset_ticks: RING0_DEFAULT_CB_SUCCESS_RESET_TICKS,
            },
            heartbeat_timeout_ticks: RING0_DEFAULT_HEARTBEAT_TIMEOUT_TICKS,
            last_heartbeat_tick: 0,
            spawn_req: ProcSpawnRequestV2::empty(),
            restart_count: 0,
            last_fault_code: 0,
        }
    }
}
