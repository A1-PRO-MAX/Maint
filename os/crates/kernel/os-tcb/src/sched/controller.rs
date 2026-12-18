//! Normalized Ring 0 per-CPU Scheduler Controller (`CpuCoreScheduler`) and pure-mechanism
//! `KernelThreadEngine` boundary (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).
//!
//! Unifies Ring 0 hardware-mechanism scheduling (Band 0 MCS + Band 1 EEVDF-Lite + Direct IPC
//! handoff + O(1) 4-level hierarchical timer wheel) strictly separate from Ring 1 `SystemProcManager`
//! and Ring 2 `UserProcessManager`.

use os_abi::error::KernelErrorCode;
use os_abi::shared_epoch::SharedEpochTracker;

use crate::objects::SchedulingContext;

use super::direct_ipc::{DirectIpcScheduler, IpcTcbMeta, SwitchDecision};
use super::dual_band::DualBandScheduler;
use super::eevdf_types::{DualBandPick, EevdfTaskSpec};
use super::process::ProcessArena;
use super::thread_arena::ThreadArena;
use super::timer_wheel::{ExpiredTimer, HierarchicalTimerWheel, TimerHandle};

/// Live Ring 0 scheduler telemetry exported to `sched.stats` (zero hardcoded values).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SchedTelemetrySnapshot {
    pub cpu_id: u16,
    pub runnable_rt: u16,
    pub runnable_fair: u16,
    pub active_timers: u16,
    pub now_tick: u64,
    pub rt_picks: u64,
    pub fair_picks: u64,
    pub direct_ipc_switches: u64,
    pub timers_armed: u64,
    pub timers_fired: u64,
    pub timers_cancelled: u64,
}

/// Top-level Ring 0 per-CPU Scheduler Controller (mechanism only; zero policy, zero alloc, zero unsafe).
#[derive(Debug, Clone)]
pub struct CpuCoreScheduler<const MAX_TCBS: usize = 64> {
    cpu_id: u16,
    dual_band: DualBandScheduler<MAX_TCBS>,
    timer_wheel: HierarchicalTimerWheel<MAX_TCBS>,
    rt_picks: u64,
    fair_picks: u64,
    direct_ipc_switches: u64,
    timers_armed: u64,
    timers_fired: u64,
    timers_cancelled: u64,
}

impl<const MAX_TCBS: usize> CpuCoreScheduler<MAX_TCBS> {
    #[must_use]
    pub const fn new(cpu_id: u16, initial_tick: u64) -> Self {
        Self {
            cpu_id,
            dual_band: DualBandScheduler::new(cpu_id),
            timer_wheel: HierarchicalTimerWheel::new(initial_tick),
            rt_picks: 0,
            fair_picks: 0,
            direct_ipc_switches: 0,
            timers_armed: 0,
            timers_fired: 0,
            timers_cancelled: 0,
        }
    }

    #[inline]
    #[must_use]
    pub const fn dual_band(&self) -> &DualBandScheduler<MAX_TCBS> {
        &self.dual_band
    }

    #[inline]
    pub fn dual_band_mut(&mut self) -> &mut DualBandScheduler<MAX_TCBS> {
        &mut self.dual_band
    }

    #[inline]
    #[must_use]
    pub const fn timer_wheel(&self) -> &HierarchicalTimerWheel<MAX_TCBS> {
        &self.timer_wheel
    }

    #[inline]
    pub fn timer_wheel_mut(&mut self) -> &mut HierarchicalTimerWheel<MAX_TCBS> {
        &mut self.timer_wheel
    }

    /// Enqueue a Band 0 deterministic MCS real-time thread on this CPU.
    pub fn enqueue_rt(
        &mut self,
        tcb_idx: u16,
        prio: u8,
        affinity_mask: u64,
        sc_idx: u16,
    ) -> Result<(), KernelErrorCode> {
        self.dual_band
            .rt_band
            .enqueue(tcb_idx, prio, affinity_mask, sc_idx)
    }

    /// Enqueue a Band 1 EEVDF-Lite fair thread on this CPU.
    pub fn enqueue_fair(&mut self, spec: EevdfTaskSpec) -> Result<(), KernelErrorCode> {
        self.dual_band.fair_band.enqueue_task(spec)
    }

    /// True iff a Band 0 RT task is ready and must immediately preempt a running Band 1 fair task.
    #[inline(always)]
    #[must_use]
    pub const fn should_preempt_fair(&self) -> bool {
        self.dual_band.should_preempt_fair()
    }

    /// Select the next runnable thread (Band 0 MCS strictly preempts Band 1 EEVDF-Lite).
    #[inline]
    pub fn pick_next_on_cpu(&mut self) -> Option<DualBandPick> {
        let pick = self.dual_band.pick_next()?;
        match pick {
            DualBandPick::RtMcs { .. } => self.rt_picks = self.rt_picks.saturating_add(1),
            DualBandPick::FairEevdf { .. } => self.fair_picks = self.fair_picks.saturating_add(1),
        }
        Some(pick)
    }

    /// Perform zero-runqueue seL4-style Direct IPC call & scheduling-context donation.
    #[inline]
    pub fn direct_ipc_call_switch(
        &mut self,
        caller: &mut IpcTcbMeta,
        server: &mut IpcTcbMeta,
        sc_table: &mut [SchedulingContext],
    ) -> Result<SwitchDecision, KernelErrorCode> {
        let dec = DirectIpcScheduler::call_and_donate(caller, server, sc_table)?;
        if matches!(dec, SwitchDecision::DirectSwitch { .. }) {
            self.direct_ipc_switches = self.direct_ipc_switches.saturating_add(1);
        }
        Ok(dec)
    }

    /// Perform zero-runqueue Direct IPC reply & scheduling-context return.
    #[inline]
    pub fn direct_ipc_reply_switch(
        &mut self,
        server: &mut IpcTcbMeta,
        caller: &mut IpcTcbMeta,
        sc_table: &mut [SchedulingContext],
    ) -> Result<SwitchDecision, KernelErrorCode> {
        let dec = DirectIpcScheduler::reply_and_return(server, caller, sc_table)?;
        if matches!(dec, SwitchDecision::DirectSwitch { .. }) {
            self.direct_ipc_switches = self.direct_ipc_switches.saturating_add(1);
        }
        Ok(dec)
    }

    /// Arm a bounded Ring 0 timer on the 4-level bitmap wheel.
    pub fn arm_timer(
        &mut self,
        owner_domain_id: u32,
        deadline_tick: u64,
        notif_token: u64,
    ) -> Result<TimerHandle, KernelErrorCode> {
        let handle = self
            .timer_wheel
            .arm(owner_domain_id, deadline_tick, notif_token)?;
        self.timers_armed = self.timers_armed.saturating_add(1);
        Ok(handle)
    }

    /// Cancel an armed timer owned by `caller_domain_id`.
    pub fn cancel_timer(
        &mut self,
        handle: TimerHandle,
        caller_domain_id: u32,
    ) -> Result<(), KernelErrorCode> {
        self.timer_wheel.cancel(handle, caller_domain_id)?;
        self.timers_cancelled = self.timers_cancelled.saturating_add(1);
        Ok(())
    }

    /// Advance the timer wheel monotonically and collect expired timers.
    pub fn advance_timers(&mut self, target_tick: u64, out: &mut [ExpiredTimer]) -> usize {
        let fired = self.timer_wheel.advance_to(target_tick, out);
        self.timers_fired = self.timers_fired.saturating_add(fired as u64);
        fired
    }

    /// Release all timers owned by `domain_id` during cascade teardown.
    pub fn teardown_domain_timers(&mut self, domain_id: u32) -> usize {
        let removed = self.timer_wheel.cancel_by_domain(domain_id);
        self.timers_cancelled = self.timers_cancelled.saturating_add(removed as u64);
        removed
    }

    /// Export live non-hardcoded scheduler counters for `sched.stats` / telemetry.
    #[must_use]
    pub const fn snapshot_sched_telemetry(&self) -> SchedTelemetrySnapshot {
        SchedTelemetrySnapshot {
            cpu_id: self.cpu_id,
            runnable_rt: self.dual_band.rt_band.runnable_count() as u16,
            runnable_fair: self.dual_band.fair_band.runnable_count() as u16,
            active_timers: self.timer_wheel.active_count() as u16,
            now_tick: self.timer_wheel.now_tick(),
            rt_picks: self.rt_picks,
            fair_picks: self.fair_picks,
            direct_ipc_switches: self.direct_ipc_switches,
            timers_armed: self.timers_armed,
            timers_fired: self.timers_fired,
            timers_cancelled: self.timers_cancelled,
        }
    }
}

/// Pure-mechanism Ring 0 process/thread execution engine (zero service DAG, zero restart policy,
/// zero Ring 2 session semantics). Owns `ProcessArena`, `ThreadArena`, and cache-line-isolated QSBR.
#[derive(Debug)]
pub struct KernelThreadEngine<
    const MAX_PROCS: usize = 16,
    const MAX_THREADS: usize = 32,
    const CPUS: usize = 64,
> {
    pub procs: ProcessArena<MAX_PROCS>,
    pub threads: ThreadArena<MAX_THREADS>,
    pub qsbr: SharedEpochTracker<CPUS>,
}

impl<const MAX_PROCS: usize, const MAX_THREADS: usize, const CPUS: usize> Default
    for KernelThreadEngine<MAX_PROCS, MAX_THREADS, CPUS>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_PROCS: usize, const MAX_THREADS: usize, const CPUS: usize>
    KernelThreadEngine<MAX_PROCS, MAX_THREADS, CPUS>
{
    #[must_use]
    pub const fn new() -> Self {
        Self {
            procs: ProcessArena::new(),
            threads: ThreadArena::new(),
            qsbr: SharedEpochTracker::new(),
        }
    }

    /// Reap retired threads safely past the minimum observed quiescent epoch across `online_cpu_mask`.
    #[inline]
    pub fn reap_quiescent_threads(&mut self, online_cpu_mask: u64) -> usize {
        let safe_epoch = self.qsbr.min_active_epoch(online_cpu_mask);
        self.threads.reap_ready(safe_epoch)
    }
}
