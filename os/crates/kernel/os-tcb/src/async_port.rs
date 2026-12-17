//! Ring 0 zero-syscall asynchronous event port (`KernelAsyncPort`).
//!
//! Strictly mechanism-only (zero coroutines/futures, zero heap, zero unsafe): ingests batched
//! `AsyncSqeV2` entries from Ring 1/Ring 2 shared rings, routes timers to `HierarchicalTimerWheel`,
//! tracks pending completions per domain, coalesces doorbells, and cleans up on domain teardown.

use os_abi::async_abi::{ASYNC_SQE_FLAG_DOORBELL_COALESCE, AsyncCqeV2, AsyncEventKind, AsyncSqeV2};
use os_abi::bitset_pool::valid_mask_u64;
use os_abi::constants::{RING0_ABI_VERSION, RING0_ASYNC_CQE_MAGIC};
use os_abi::error::KernelErrorCode;

use crate::sched::timer_wheel::{ExpiredTimer, HierarchicalTimerWheel, TimerHandle};

/// Batch submission summary returned by [`KernelAsyncPort::submit_batch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AsyncBatchOutcome {
    pub accepted: usize,
    pub rejected: usize,
    pub completed_inline: usize,
    pub doorbell_coalesced: bool,
}

const EMPTY_CQE: AsyncCqeV2 = AsyncCqeV2 {
    magic: RING0_ASYNC_CQE_MAGIC,
    abi_version: RING0_ABI_VERSION,
    event_kind: AsyncEventKind::TimerArm as u8,
    status_code: 0,
    task_token: 0,
    result_value: 0,
    completed_tick_low: 0,
    crc32c: 0,
};

/// Bounded DOD SoA Ring 0 asynchronous event multiplexer (`1 <= N <= 64`, zero heap).
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct KernelAsyncPort<const N: usize = 64> {
    pending_mask: u64,
    domains: [u32; N],
    cancel_epochs: [u32; N],
    task_tokens: [u64; N],
    event_kinds: [u8; N],
    timer_handles: [TimerHandle; N],
    cqe_ring: [AsyncCqeV2; N],
    cqe_head: usize,
    cqe_tail: usize,
    cqe_len: usize,
    doorbell_armed: bool,
    total_submitted: u64,
    total_completed: u64,
    total_cancelled: u64,
}

impl<const N: usize> Default for KernelAsyncPort<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> KernelAsyncPort<N> {
    #[must_use]
    pub const fn new() -> Self {
        assert!(N > 0 && N <= 64);
        Self {
            pending_mask: 0,
            domains: [0u32; N],
            cancel_epochs: [0u32; N],
            task_tokens: [0u64; N],
            event_kinds: [0u8; N],
            timer_handles: [TimerHandle::INVALID; N],
            cqe_ring: [EMPTY_CQE; N],
            cqe_head: 0,
            cqe_tail: 0,
            cqe_len: 0,
            doorbell_armed: false,
            total_submitted: 0,
            total_completed: 0,
            total_cancelled: 0,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn pending_count(&self) -> usize {
        self.pending_mask.count_ones() as usize
    }

    #[inline(always)]
    #[must_use]
    pub const fn ready_cqe_count(&self) -> usize {
        self.cqe_len
    }

    #[inline(always)]
    #[must_use]
    pub const fn total_submitted(&self) -> u64 {
        self.total_submitted
    }

    #[inline(always)]
    #[must_use]
    pub const fn total_completed(&self) -> u64 {
        self.total_completed
    }

    /// Arm doorbell sleep only if completion ring is currently empty (eliminates redundant syscalls).
    #[inline]
    pub fn arm_doorbell_if_empty(&mut self) -> bool {
        if self.cqe_len == 0 {
            self.doorbell_armed = true;
            true
        } else {
            self.doorbell_armed = false;
            false
        }
    }

    #[inline]
    #[must_use]
    pub const fn doorbell_armed(&self) -> bool {
        self.doorbell_armed
    }

    fn push_cqe(&mut self, cqe: AsyncCqeV2) -> bool {
        if self.cqe_len >= N {
            return false;
        }
        self.cqe_ring[self.cqe_tail] = cqe;
        self.cqe_tail = (self.cqe_tail + 1) % N;
        self.cqe_len += 1;
        self.total_completed = self.total_completed.saturating_add(1);
        true
    }

    /// Submit a batch of `AsyncSqeV2` entries into Ring 0 in a single ring transition.
    pub fn submit_batch(
        &mut self,
        sqes: &[AsyncSqeV2],
        wheel: &mut HierarchicalTimerWheel<N>,
        now_tick: u64,
    ) -> AsyncBatchOutcome {
        let mut out = AsyncBatchOutcome::default();
        let mut coalesce = false;
        for sqe in sqes {
            if sqe.validate().is_err() {
                out.rejected += 1;
                continue;
            }
            if (sqe.flags & ASYNC_SQE_FLAG_DOORBELL_COALESCE) != 0 {
                coalesce = true;
            }
            let Some(kind) = AsyncEventKind::from_u8(sqe.event_kind) else {
                out.rejected += 1;
                continue;
            };
            // Immediate completion path for already-expired timers avoids table pressure.
            if kind == AsyncEventKind::TimerArm && sqe.deadline_or_arg0 <= now_tick {
                let cqe = AsyncCqeV2 {
                    magic: RING0_ASYNC_CQE_MAGIC,
                    abi_version: RING0_ABI_VERSION,
                    event_kind: sqe.event_kind,
                    status_code: 0,
                    task_token: sqe.task_token,
                    result_value: now_tick,
                    completed_tick_low: now_tick as u32,
                    crc32c: 0,
                }
                .seal();
                if self.push_cqe(cqe) {
                    self.total_submitted = self.total_submitted.saturating_add(1);
                    out.accepted += 1;
                    out.completed_inline += 1;
                } else {
                    out.rejected += 1;
                }
                continue;
            }
            let free = (!self.pending_mask) & valid_mask_u64(N);
            if free == 0 {
                out.rejected += 1;
                continue;
            }
            let idx = free.trailing_zeros() as usize;
            let timer_handle = if kind == AsyncEventKind::TimerArm {
                match wheel.arm(sqe.domain_id, sqe.deadline_or_arg0, sqe.task_token) {
                    Ok(h) => h,
                    Err(_) => {
                        out.rejected += 1;
                        continue;
                    }
                }
            } else {
                TimerHandle::INVALID
            };
            self.pending_mask |= 1u64 << idx;
            self.domains[idx] = sqe.domain_id;
            self.cancel_epochs[idx] = sqe.cancel_epoch;
            self.task_tokens[idx] = sqe.task_token;
            self.event_kinds[idx] = sqe.event_kind;
            self.timer_handles[idx] = timer_handle;
            self.total_submitted = self.total_submitted.saturating_add(1);
            out.accepted += 1;
        }
        out.doorbell_coalesced = coalesce && self.cqe_len > 0 && self.doorbell_armed;
        if out.doorbell_coalesced {
            self.doorbell_armed = false;
        }
        out
    }

    /// Advance the attached timer wheel and materialize expired timer entries into sealed CQEs.
    pub fn poll_timer_completions(
        &mut self,
        wheel: &mut HierarchicalTimerWheel<N>,
        now_tick: u64,
    ) -> usize {
        let mut expired = [ExpiredTimer::default(); 16];
        let count = wheel.advance_to(now_tick, &mut expired);
        let mut emitted = 0usize;
        for item in expired.iter().take(count) {
            // Clear matching pending slot (bounded scan over active bits).
            let mut mask = self.pending_mask;
            while mask != 0 {
                let idx = mask.trailing_zeros() as usize;
                mask &= mask - 1;
                if self.domains[idx] == item.owner_domain_id
                    && self.task_tokens[idx] == item.notif_token
                    && self.timer_handles[idx] == item.handle
                {
                    self.pending_mask &= !(1u64 << idx);
                    self.domains[idx] = 0;
                    self.task_tokens[idx] = 0;
                    self.timer_handles[idx] = TimerHandle::INVALID;
                    break;
                }
            }
            let cqe = AsyncCqeV2 {
                magic: RING0_ASYNC_CQE_MAGIC,
                abi_version: RING0_ABI_VERSION,
                event_kind: AsyncEventKind::TimerArm as u8,
                status_code: 0,
                task_token: item.notif_token,
                result_value: item.deadline_tick,
                completed_tick_low: now_tick as u32,
                crc32c: 0,
            }
            .seal();
            if self.push_cqe(cqe) {
                emitted += 1;
            }
        }
        if emitted > 0 {
            self.doorbell_armed = false;
        }
        emitted
    }

    /// Complete a pending non-timer async operation for `(domain_id, task_token)`.
    pub fn complete_by_token(
        &mut self,
        domain_id: u32,
        task_token: u64,
        result_value: u64,
        status_code: u8,
        now_tick: u64,
    ) -> Result<(), KernelErrorCode> {
        if domain_id == 0 || task_token == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let mut mask = self.pending_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.task_tokens[idx] == task_token {
                if self.domains[idx] != domain_id {
                    return Err(KernelErrorCode::OwnerMismatch);
                }
                let kind = self.event_kinds[idx];
                self.pending_mask &= !(1u64 << idx);
                self.domains[idx] = 0;
                self.task_tokens[idx] = 0;
                self.timer_handles[idx] = TimerHandle::INVALID;
                let cqe = AsyncCqeV2 {
                    magic: RING0_ASYNC_CQE_MAGIC,
                    abi_version: RING0_ABI_VERSION,
                    event_kind: kind,
                    status_code,
                    task_token,
                    result_value,
                    completed_tick_low: now_tick as u32,
                    crc32c: 0,
                }
                .seal();
                if !self.push_cqe(cqe) {
                    return Err(KernelErrorCode::BackpressureFull);
                }
                self.doorbell_armed = false;
                return Ok(());
            }
        }
        Err(KernelErrorCode::ResourceNotFound)
    }

    /// Drain sealed completions into `out` in FIFO order (batch zero-syscall consumer read).
    pub fn drain_cqes(&mut self, out: &mut [AsyncCqeV2]) -> usize {
        let mut drained = 0usize;
        while drained < out.len() && self.cqe_len > 0 {
            out[drained] = self.cqe_ring[self.cqe_head];
            self.cqe_head = (self.cqe_head + 1) % N;
            self.cqe_len -= 1;
            drained += 1;
        }
        drained
    }

    /// Cascade-cancel every pending async submission and armed timer owned by `domain_id`.
    pub fn teardown_domain(
        &mut self,
        domain_id: u32,
        wheel: &mut HierarchicalTimerWheel<N>,
    ) -> usize {
        if domain_id == 0 {
            return 0;
        }
        let mut mask = self.pending_mask;
        let mut removed = 0usize;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.domains[idx] == domain_id {
                let h = self.timer_handles[idx];
                if h.is_valid() {
                    let _ = wheel.cancel(h, domain_id);
                }
                self.pending_mask &= !(1u64 << idx);
                self.domains[idx] = 0;
                self.task_tokens[idx] = 0;
                self.timer_handles[idx] = TimerHandle::INVALID;
                removed += 1;
            }
        }
        let extra = wheel.cancel_by_domain(domain_id);
        self.total_cancelled = self
            .total_cancelled
            .saturating_add((removed + extra) as u64);
        removed + extra
    }
}
