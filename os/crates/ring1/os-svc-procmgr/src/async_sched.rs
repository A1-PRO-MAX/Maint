//! Ring 1 Cooperative Asynchronous Task Scheduler (`AsyncTaskScheduler<TASKS>`).
//!
//! Strictly `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap allocation, DOD SoA layout:
//! - 3-level O(1) priority bitmaps (`InteractiveForeground`, `ControlPlane`, `BackgroundBatch`)
//! - `BitDependencyDag<TASKS>` DAG readiness + Kahn acyclicity
//! - `CancelEpoch` cascading subtree & domain cancellation
//! - Foreground latency protection with bounded background anti-starvation stride
//! - Zero-syscall batch SQE staging and CQE wakeup propagation

use os_abi::async_abi::{
    ASYNC_SQE_FLAG_DOORBELL_COALESCE, AsyncCqeV2, AsyncEventKind, AsyncPriorityClass, AsyncSqeV2,
};
use os_abi::bitset_pool::valid_mask_u64;
use os_abi::error::KernelErrorCode;

use crate::dag::BitDependencyDag;

const FG_STREAK_LIMIT: u8 = 4;

/// Live Ring 1 cooperative async scheduler telemetry (zero hardcoded numbers).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AsyncSchedStats {
    pub active_tasks: u16,
    pub ready_foreground: u16,
    pub ready_control: u16,
    pub ready_background: u16,
    pub waiting_io: u16,
    pub total_spawned: u64,
    pub total_completed: u64,
    pub total_cancelled: u64,
    pub sqe_batches_staged: u64,
    pub cqe_wakeups: u64,
}

/// Specification for spawning a Ring 1 cooperative async task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AsyncTaskSpec {
    pub domain_id: u32,
    pub task_token: u64,
    pub priority: AsyncPriorityClass,
    pub budget_tokens: u32,
    pub dep_mask: u64,
    pub event_kind: AsyncEventKind,
    pub deadline_or_arg0: u64,
}

/// Fixed-capacity Ring 1 cooperative async task scheduler (`1 <= TASKS <= 64`, 0 alloc).
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct AsyncTaskScheduler<const TASKS: usize = 64> {
    occupied_mask: u64,
    ready_masks: [u64; 3],
    waiting_mask: u64,
    completed_mask: u64,
    domains: [u32; TASKS],
    task_tokens: [u64; TASKS],
    cancel_epochs: [u32; TASKS],
    budget_tokens: [u32; TASKS],
    priorities: [u8; TASKS],
    event_kinds: [u8; TASKS],
    deadlines: [u64; TASKS],
    dep_dag: BitDependencyDag<TASKS>,
    fg_streak: u8,
    total_spawned: u64,
    total_completed: u64,
    total_cancelled: u64,
    sqe_batches_staged: u64,
    cqe_wakeups: u64,
}

impl<const TASKS: usize> Default for AsyncTaskScheduler<TASKS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const TASKS: usize> AsyncTaskScheduler<TASKS> {
    #[must_use]
    pub const fn new() -> Self {
        assert!(TASKS > 0 && TASKS <= 64);
        Self {
            occupied_mask: 0,
            ready_masks: [0u64; 3],
            waiting_mask: 0,
            completed_mask: 0,
            domains: [0u32; TASKS],
            task_tokens: [0u64; TASKS],
            cancel_epochs: [0u32; TASKS],
            budget_tokens: [0u32; TASKS],
            priorities: [0u8; TASKS],
            event_kinds: [0u8; TASKS],
            deadlines: [0u64; TASKS],
            dep_dag: BitDependencyDag::new(),
            fg_streak: 0,
            total_spawned: 0,
            total_completed: 0,
            total_cancelled: 0,
            sqe_batches_staged: 0,
            cqe_wakeups: 0,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn active_count(&self) -> usize {
        self.occupied_mask.count_ones() as usize
    }

    /// Spawn a cooperative async task enforcing budget > 0 and acyclic DAG dependencies.
    pub fn spawn_task(&mut self, spec: AsyncTaskSpec) -> Result<usize, KernelErrorCode> {
        if spec.domain_id == 0 || spec.task_token == 0 || spec.budget_tokens == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let free = (!self.occupied_mask) & valid_mask_u64(TASKS);
        if free == 0 {
            return Err(KernelErrorCode::BackpressureFull);
        }
        let idx = free.trailing_zeros() as usize;
        self.dep_dag.set_node(idx, spec.dep_mask)?;
        let bit = 1u64 << idx;
        self.occupied_mask |= bit;
        self.completed_mask &= !bit;
        self.waiting_mask &= !bit;
        self.domains[idx] = spec.domain_id;
        self.task_tokens[idx] = spec.task_token;
        self.cancel_epochs[idx] = self.cancel_epochs[idx].wrapping_add(1).max(1);
        self.budget_tokens[idx] = spec.budget_tokens;
        self.priorities[idx] = spec.priority as u8;
        self.event_kinds[idx] = spec.event_kind as u8;
        self.deadlines[idx] = spec.deadline_or_arg0;
        if self.dep_dag.is_ready(idx, self.completed_mask) {
            self.ready_masks[spec.priority as usize] |= bit;
        }
        self.total_spawned = self.total_spawned.saturating_add(1);
        Ok(idx)
    }

    /// O(1) priority-bitmap task selection protecting foreground interactive latency while
    /// preventing unbounded starvation of control-plane / background queues.
    pub fn pick_next_ready(&mut self) -> Option<usize> {
        let fg = self.ready_masks[0];
        let ctl = self.ready_masks[1];
        let bg = self.ready_masks[2];
        let chosen_prio = if fg != 0 && (self.fg_streak < FG_STREAK_LIMIT || (ctl | bg) == 0) {
            self.fg_streak = self.fg_streak.saturating_add(1);
            0
        } else if ctl != 0 {
            self.fg_streak = 0;
            1
        } else if bg != 0 {
            self.fg_streak = 0;
            2
        } else if fg != 0 {
            self.fg_streak = 1;
            0
        } else {
            return None;
        };
        let idx = self.ready_masks[chosen_prio].trailing_zeros() as usize;
        self.ready_masks[chosen_prio] &= !(1u64 << idx);
        Some(idx)
    }

    /// Stage up to `out.len()` ready tasks into a single batched `AsyncSqeV2` slice for
    /// zero-per-task-syscall submission to Ring 0 `KernelAsyncPort`.
    pub fn stage_sqe_batch(&mut self, out: &mut [AsyncSqeV2]) -> usize {
        let mut staged = 0usize;
        while staged < out.len() {
            let Some(idx) = self.pick_next_ready() else {
                break;
            };
            if self.budget_tokens[idx] == 0 {
                continue;
            }
            self.budget_tokens[idx] -= 1;
            self.waiting_mask |= 1u64 << idx;
            out[staged] = AsyncSqeV2 {
                magic: 0,
                abi_version: 0,
                event_kind: self.event_kinds[idx],
                priority_class: self.priorities[idx],
                domain_id: self.domains[idx],
                cancel_epoch: self.cancel_epochs[idx],
                task_token: self.task_tokens[idx],
                target_cap_slot: 0,
                target_cap_gen: 0,
                deadline_or_arg0: self.deadlines[idx],
                arg1: idx as u64,
                arg2: 0,
                flags: ASYNC_SQE_FLAG_DOORBELL_COALESCE,
                reserved0: 0,
                crc32c: 0,
            }
            .seal();
            staged += 1;
        }
        if staged > 0 {
            self.sqe_batches_staged = self.sqe_batches_staged.saturating_add(1);
        }
        staged
    }

    /// Consume a batch of sealed Ring 0 completions, marking tasks completed and waking
    /// dependent DAG children with zero syscalls.
    pub fn on_cqe_batch(&mut self, cqes: &[AsyncCqeV2]) -> usize {
        let mut woken = 0usize;
        for cqe in cqes {
            if cqe.validate().is_err() {
                continue;
            }
            let mut wait = self.waiting_mask;
            while wait != 0 {
                let idx = wait.trailing_zeros() as usize;
                wait &= wait - 1;
                if self.task_tokens[idx] == cqe.task_token {
                    let bit = 1u64 << idx;
                    self.waiting_mask &= !bit;
                    self.occupied_mask &= !bit;
                    self.completed_mask |= bit;
                    self.total_completed = self.total_completed.saturating_add(1);
                    woken += 1;
                    // Wake any occupied dependent tasks whose dependencies are now all satisfied.
                    let mut deps = self.dep_dag.direct_dependents(idx) & self.occupied_mask;
                    while deps != 0 {
                        let child = deps.trailing_zeros() as usize;
                        deps &= deps - 1;
                        let cbit = 1u64 << child;
                        if (self.waiting_mask & cbit) == 0
                            && self.dep_dag.is_ready(child, self.completed_mask)
                        {
                            let p = usize::from(self.priorities[child]).min(2);
                            self.ready_masks[p] |= cbit;
                        }
                    }
                    let _ = self.dep_dag.remove_node(idx);
                    break;
                }
            }
        }
        self.cqe_wakeups = self.cqe_wakeups.saturating_add(woken as u64);
        woken
    }

    /// Cascade-cancel `root_idx` and all transitive DAG dependents (bounded fixed-point sweep).
    pub fn cancel_subtree(&mut self, root_idx: usize) -> usize {
        if root_idx >= TASKS || (self.occupied_mask & (1u64 << root_idx)) == 0 {
            return 0;
        }
        let mut to_cancel = 1u64 << root_idx;
        let mut frontier = to_cancel;
        while frontier != 0 {
            let mut next = 0u64;
            let mut scan = frontier;
            while scan != 0 {
                let idx = scan.trailing_zeros() as usize;
                scan &= scan - 1;
                next |= self.dep_dag.direct_dependents(idx) & self.occupied_mask & !to_cancel;
            }
            to_cancel |= next;
            frontier = next;
        }
        self.evict_mask(to_cancel)
    }

    /// Cancel all cooperative async tasks owned by `domain_id`.
    pub fn cancel_domain(&mut self, domain_id: u32) -> usize {
        if domain_id == 0 {
            return 0;
        }
        let mut to_cancel = 0u64;
        let mut mask = self.occupied_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.domains[idx] == domain_id {
                to_cancel |= 1u64 << idx;
            }
        }
        self.evict_mask(to_cancel)
    }

    fn evict_mask(&mut self, mut mask: u64) -> usize {
        let mut count = 0usize;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            let bit = 1u64 << idx;
            self.occupied_mask &= !bit;
            self.waiting_mask &= !bit;
            self.ready_masks[0] &= !bit;
            self.ready_masks[1] &= !bit;
            self.ready_masks[2] &= !bit;
            self.domains[idx] = 0;
            self.task_tokens[idx] = 0;
            self.budget_tokens[idx] = 0;
            let _ = self.dep_dag.remove_node(idx);
            count += 1;
        }
        self.total_cancelled = self.total_cancelled.saturating_add(count as u64);
        count
    }

    #[must_use]
    pub const fn snapshot_stats(&self) -> AsyncSchedStats {
        AsyncSchedStats {
            active_tasks: self.occupied_mask.count_ones() as u16,
            ready_foreground: self.ready_masks[0].count_ones() as u16,
            ready_control: self.ready_masks[1].count_ones() as u16,
            ready_background: self.ready_masks[2].count_ones() as u16,
            waiting_io: self.waiting_mask.count_ones() as u16,
            total_spawned: self.total_spawned,
            total_completed: self.total_completed,
            total_cancelled: self.total_cancelled,
            sqe_batches_staged: self.sqe_batches_staged,
            cqe_wakeups: self.cqe_wakeups,
        }
    }
}
