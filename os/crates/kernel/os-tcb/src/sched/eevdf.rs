//! Zero-float DOD SoA EEVDF-Lite virtual-deadline scheduler (`EevdfRunQueue`) and
//! Dual-Band Hybrid Scheduler (`DualBandScheduler` = Band 0 seL4 MCS + Band 1 EEVDF-Lite).
//!
//! Strictly `#![no_std]`, `#![forbid(unsafe_code)]`, 0 `f32`/`f64`, 0 heap allocation:
//! - Band 0 (Hard Real-Time / Human / IRQ / Governance): `PerCpuRunQueue` (`2.58 ns` O(1))
//!   unconditionally preempts Band 1 so batch AI workloads can never induce tail jitter.
//! - Band 1 (Latency-Sensitive Fair Throughput): pure fixed-point integer EEVDF with
//!   compile-time `INV_WEIGHT_MUL_LUT[40]` (zero division on virtual runtime updates) and
//!   flat SoA `vruntimes`/`vdeadlines` arrays (zero red-black tree pointer chasing).

use os_abi::error::KernelErrorCode;

use super::runqueue::{NO_TCB, PerCpuRunQueue};

/// Valid nice index range `0..40` (maps nice `-20..=+19`; index `20` = nice `0` = weight `1024`).
pub const NICE_LEVELS: usize = 40;
/// Neutral nice index (`nice 0`, weight `1024`).
pub const NICE_ZERO_IDX: u8 = 20;
/// Minimum virtual slice quantum (ticks).
pub const MIN_SLICE_TICKS: u32 = 1;

/// Standard Linux 1.25x geometric nice-to-weight table (`nice -20` = 88761 .. `nice +19` = 15).
pub const NICE_WEIGHT_LUT: [u32; NICE_LEVELS] = [
    88761, 71755, 56483, 46273, 36291, 29154, 23254, 18705, 14949, 11916, 9548, 7620, 6100, 4904,
    3906, 3121, 2501, 1991, 1586, 1277, 1024, 820, 655, 526, 423, 335, 272, 215, 172, 137, 110, 87,
    70, 56, 45, 36, 29, 23, 18, 15,
];

const VTIME_SHIFT: u32 = 22;

const fn build_inv_weight_lut() -> [u64; NICE_LEVELS] {
    let mut lut = [0u64; NICE_LEVELS];
    let mut i = 0usize;
    while i < NICE_LEVELS {
        // Fixed-point multiplier for `delta_vruntime = (delta_ticks * 1024) / weight`.
        lut[i] = (1024u64 << VTIME_SHIFT) / (NICE_WEIGHT_LUT[i] as u64);
        i += 1;
    }
    lut
}

static INV_WEIGHT_MUL_LUT: [u64; NICE_LEVELS] = build_inv_weight_lut();

/// Scale real execution ticks into virtual time using compile-time reciprocal multiply (0 div).
#[inline(always)]
#[must_use]
pub fn scale_vruntime_delta(real_ticks: u64, nice_idx: u8) -> u64 {
    let idx = (nice_idx as usize).min(NICE_LEVELS - 1);
    let scaled = ((real_ticks as u128) * (INV_WEIGHT_MUL_LUT[idx] as u128)) >> VTIME_SHIFT;
    (scaled as u64).max(1)
}

/// Flat DOD SoA EEVDF-Lite runqueue (`1 <= MAX_TCBS <= 64`, 64 B aligned, zero heap).
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct EevdfRunQueue<const MAX_TCBS: usize = 64> {
    queued_mask: u64,
    min_vruntime: u64,
    avg_vruntime: u64,
    total_weight: u64,
    weighted_vdiff_sum: i64,
    current_tcb: u16,
    _pad: [u16; 3],
    // Hot SoA parallel arrays scanned contiguously during `pick_next()`.
    vruntimes: [u64; MAX_TCBS],
    vdeadlines: [u64; MAX_TCBS],
    slice_ticks: [u32; MAX_TCBS],
    nice_indices: [u8; MAX_TCBS],
}

const _: () = {
    assert!(core::mem::align_of::<EevdfRunQueue<64>>() == 64);
};

impl<const MAX_TCBS: usize> Default for EevdfRunQueue<MAX_TCBS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_TCBS: usize> EevdfRunQueue<MAX_TCBS> {
    #[must_use]
    pub const fn new() -> Self {
        assert!(MAX_TCBS > 0 && MAX_TCBS <= 64);
        Self {
            queued_mask: 0,
            min_vruntime: 0,
            avg_vruntime: 0,
            total_weight: 0,
            weighted_vdiff_sum: 0,
            current_tcb: NO_TCB,
            _pad: [0; 3],
            vruntimes: [0u64; MAX_TCBS],
            vdeadlines: [0u64; MAX_TCBS],
            slice_ticks: [0u32; MAX_TCBS],
            nice_indices: [NICE_ZERO_IDX; MAX_TCBS],
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn runnable_count(&self) -> usize {
        self.queued_mask.count_ones() as usize
    }

    #[inline(always)]
    #[must_use]
    pub const fn min_vruntime(&self) -> u64 {
        self.min_vruntime
    }

    #[inline(always)]
    #[must_use]
    pub const fn avg_vruntime(&self) -> u64 {
        self.avg_vruntime
    }

    #[inline(always)]
    #[must_use]
    pub const fn vruntime_of(&self, tcb_idx: u16) -> Option<u64> {
        let idx = tcb_idx as usize;
        if idx >= MAX_TCBS {
            return None;
        }
        Some(self.vruntimes[idx])
    }

    #[inline(always)]
    fn advance_min_vruntime(&mut self) {
        let mut has_any = false;
        let mut new_min = 0u64;
        if self.current_tcb != NO_TCB {
            let cur = usize::from(self.current_tcb);
            if cur < MAX_TCBS {
                new_min = self.vruntimes[cur];
                has_any = true;
            }
        }
        let mut scan = self.queued_mask;
        while scan != 0 {
            let i = scan.trailing_zeros() as usize;
            scan &= scan - 1;
            let vr = self.vruntimes[i];
            if !has_any || (vr as i64).wrapping_sub(new_min as i64) < 0 {
                new_min = vr;
                has_any = true;
            }
        }
        if has_any && (new_min as i64).wrapping_sub(self.min_vruntime as i64) > 0 {
            let shift = (new_min as i64).wrapping_sub(self.min_vruntime as i64);
            self.weighted_vdiff_sum = self
                .weighted_vdiff_sum
                .saturating_sub(shift.saturating_mul(self.total_weight as i64));
            self.min_vruntime = new_min;
        }
    }

    #[inline(always)]
    fn recompute_avg(&mut self) {
        if self.total_weight == 0 {
            self.avg_vruntime = self.min_vruntime;
            self.weighted_vdiff_sum = 0;
            return;
        }
        let delta = self.weighted_vdiff_sum / (self.total_weight as i64);
        self.avg_vruntime = self.min_vruntime.wrapping_add(delta as u64);
    }

    /// Clear `current_tcb` when the active task blocks or exits, allowing `min_vruntime` to advance.
    pub fn clear_current(&mut self) {
        self.current_tcb = NO_TCB;
        self.advance_min_vruntime();
        self.recompute_avg();
    }

    /// Enqueue `tcb_idx` with nice level `nice_idx` (`0..40`) and latency-sensitive `slice_ticks`.
    /// Shorter `slice_ticks` yields an earlier virtual deadline (EEVDF latency priority) while
    /// preserving proportional fairness across all tasks.
    pub fn enqueue(
        &mut self,
        tcb_idx: u16,
        nice_idx: u8,
        slice_ticks: u32,
        initial_vruntime: Option<u64>,
    ) -> Result<(), KernelErrorCode> {
        let idx = usize::from(tcb_idx);
        if idx >= MAX_TCBS || usize::from(nice_idx) >= NICE_LEVELS || slice_ticks < MIN_SLICE_TICKS
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let bit = 1u64 << idx;
        if (self.queued_mask & bit) != 0 {
            return Err(KernelErrorCode::InvalidRequest);
        }
        let was_current = self.current_tcb == tcb_idx;
        if was_current {
            self.current_tcb = NO_TCB;
        }
        let base_v = initial_vruntime.unwrap_or(self.avg_vruntime);
        let vr = if (base_v as i64).wrapping_sub(self.min_vruntime as i64) < 0 {
            self.min_vruntime
        } else {
            base_v
        };
        let vslice = scale_vruntime_delta(u64::from(slice_ticks), nice_idx);
        let vdl = vr.wrapping_add(vslice);
        let w = u64::from(NICE_WEIGHT_LUT[usize::from(nice_idx)]);
        let vdiff = (vr as i64).wrapping_sub(self.min_vruntime as i64);

        self.queued_mask |= bit;
        self.vruntimes[idx] = vr;
        self.vdeadlines[idx] = vdl;
        self.slice_ticks[idx] = slice_ticks;
        self.nice_indices[idx] = nice_idx;
        self.total_weight = self.total_weight.saturating_add(w);
        self.weighted_vdiff_sum = self
            .weighted_vdiff_sum
            .saturating_add(vdiff.saturating_mul(w as i64));
        if was_current {
            self.advance_min_vruntime();
        }
        self.recompute_avg();
        Ok(())
    }

    /// Account `exec_ticks` consumed by queued/running `tcb_idx`, advancing its `vruntime` and
    /// `vdeadline` without division and updating `avg_vruntime`.
    pub fn charge_execution(
        &mut self,
        tcb_idx: u16,
        exec_ticks: u64,
    ) -> Result<u64, KernelErrorCode> {
        let idx = usize::from(tcb_idx);
        if idx >= MAX_TCBS || exec_ticks == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let nice = self.nice_indices[idx];
        let dv = scale_vruntime_delta(exec_ticks, nice);
        let old_vr = self.vruntimes[idx];
        let new_vr = old_vr.wrapping_add(dv);
        let vslice = scale_vruntime_delta(u64::from(self.slice_ticks[idx].max(1)), nice);
        self.vruntimes[idx] = new_vr;
        self.vdeadlines[idx] = new_vr.wrapping_add(vslice);
        if (self.queued_mask & (1u64 << idx)) != 0 {
            let w = u64::from(NICE_WEIGHT_LUT[usize::from(nice)]) as i64;
            self.weighted_vdiff_sum = self
                .weighted_vdiff_sum
                .saturating_add((dv as i64).saturating_mul(w));
            self.recompute_avg();
        }
        Ok(new_vr)
    }

    /// Pick the **Earliest Eligible Virtual Deadline First** TCB without dequeuing.
    /// Guarantees an eligible task exists whenever `queued_mask != 0`.
    #[inline]
    #[must_use]
    pub fn peek_earliest_eligible(&self) -> Option<(u16, u64)> {
        let mut mask = self.queued_mask;
        if mask == 0 {
            return None;
        }
        let avg = self.avg_vruntime;
        let mut best_idx = NO_TCB;
        let mut best_vdl = u64::MAX;
        let mut fallback_idx = NO_TCB;
        let mut fallback_vdl = u64::MAX;

        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            let vr = self.vruntimes[idx];
            let vdl = self.vdeadlines[idx];
            if fallback_idx == NO_TCB || (vdl as i64).wrapping_sub(fallback_vdl as i64) < 0 {
                fallback_idx = idx as u16;
                fallback_vdl = vdl;
            }
            if (vr as i64).wrapping_sub(avg as i64) <= 0
                && (best_idx == NO_TCB || (vdl as i64).wrapping_sub(best_vdl as i64) < 0)
            {
                best_idx = idx as u16;
                best_vdl = vdl;
            }
        }
        if best_idx != NO_TCB {
            Some((best_idx, best_vdl))
        } else if fallback_idx != NO_TCB {
            Some((fallback_idx, fallback_vdl))
        } else {
            None
        }
    }

    /// Pick and dequeue the earliest eligible task, keeping `current_tcb` in the `min_vruntime`
    /// floor so returning tasks never lose accumulated virtual-runtime fairness credit.
    #[inline]
    pub fn pick_next(&mut self) -> Option<(u16, u64)> {
        let (tcb, vdl) = self.peek_earliest_eligible()?;
        self.current_tcb = tcb;
        let _ = self.remove_queued(tcb);
        Some((tcb, vdl))
    }

    fn remove_queued(&mut self, tcb_idx: u16) -> Result<(), KernelErrorCode> {
        let idx = usize::from(tcb_idx);
        let bit = 1u64 << idx;
        if idx >= MAX_TCBS || (self.queued_mask & bit) == 0 {
            return Err(KernelErrorCode::ResourceNotFound);
        }
        let w = u64::from(NICE_WEIGHT_LUT[usize::from(self.nice_indices[idx])]);
        let removed_vr = self.vruntimes[idx];
        let vdiff = (removed_vr as i64).wrapping_sub(self.min_vruntime as i64);
        self.queued_mask &= !bit;
        self.total_weight = self.total_weight.saturating_sub(w);
        self.weighted_vdiff_sum = self
            .weighted_vdiff_sum
            .saturating_sub(vdiff.saturating_mul(w as i64));
        if removed_vr == self.min_vruntime && self.current_tcb != tcb_idx {
            self.advance_min_vruntime();
        }
        self.recompute_avg();
        Ok(())
    }

    /// Remove `tcb_idx` from the runqueue (and clear `current_tcb` if matching), advancing `min_vruntime`.
    pub fn remove(&mut self, tcb_idx: u16) -> Result<(), KernelErrorCode> {
        if self.current_tcb == tcb_idx {
            self.current_tcb = NO_TCB;
        }
        self.remove_queued(tcb_idx)
    }
}

/// Dispatch result emitted by [`DualBandScheduler::pick_next`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DualBandPick {
    /// Band 0: Hard real-time / human / IRQ / governance task (unconditional priority).
    RtMcs { tcb_idx: u16, prio: u8 },
    /// Band 1: Fair latency-sensitive / batch task chosen by EEVDF virtual deadline.
    FairEevdf { tcb_idx: u16, vdeadline: u64 },
}

/// Differentiated Dual-Band Hybrid Scheduler: Band 0 (seL4 MCS) + Band 1 (EEVDF-Lite).
#[derive(Debug, Clone)]
pub struct DualBandScheduler<const MAX_TCBS: usize = 64> {
    pub rt_band: PerCpuRunQueue<MAX_TCBS>,
    pub fair_band: EevdfRunQueue<MAX_TCBS>,
}

impl<const MAX_TCBS: usize> DualBandScheduler<MAX_TCBS> {
    #[must_use]
    pub const fn new(cpu_id: u16) -> Self {
        Self {
            rt_band: PerCpuRunQueue::new(cpu_id),
            fair_band: EevdfRunQueue::new(),
        }
    }

    /// Always schedule Band 0 MCS first (O(1) `ready_mask` check); run Band 1 EEVDF only when idle.
    #[inline]
    pub fn pick_next(&mut self) -> Option<DualBandPick> {
        if let Some((tcb_idx, prio)) = self.rt_band.pick_next() {
            return Some(DualBandPick::RtMcs { tcb_idx, prio });
        }
        self.fair_band
            .pick_next()
            .map(|(tcb_idx, vdeadline)| DualBandPick::FairEevdf { tcb_idx, vdeadline })
    }
}
