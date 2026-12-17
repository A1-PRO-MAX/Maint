//! EEVDF-Lite weight tables, reciprocal virtual-time scaling, and explicit task profile/state
//! types (`#![no_std]`, `#![forbid(unsafe_code)]`).

pub const NICE_LEVELS: usize = 40;
pub const NICE_ZERO_IDX: u8 = 20;
pub const MIN_SLICE_TICKS: u32 = 1;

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
        lut[i] = (1024u64 << VTIME_SHIFT) / (NICE_WEIGHT_LUT[i] as u64);
        i += 1;
    }
    lut
}

static INV_WEIGHT_MUL_LUT: [u64; NICE_LEVELS] = build_inv_weight_lut();

#[inline(always)]
pub(super) const fn vtime_diff(a: u64, b: u64) -> i64 {
    (a as i64).wrapping_sub(b as i64)
}

/// Scale real execution ticks into virtual time using compile-time reciprocal multiply (0 div).
#[inline(always)]
#[must_use]
pub fn scale_vruntime_delta(real_ticks: u64, nice_idx: u8) -> u64 {
    let idx = (nice_idx as usize).min(NICE_LEVELS - 1);
    let scaled = ((real_ticks as u128) * (INV_WEIGHT_MUL_LUT[idx] as u128)) >> VTIME_SHIFT;
    (scaled as u64).max(1)
}

/// Explicit per-task Band-1 scheduling profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EevdfTaskSpec {
    pub tcb_idx: u16,
    pub nice_idx: u8,
    pub slice_ticks: u32,
}

/// Explicit three-state task lifecycle inside [`super::eevdf::EevdfRunQueue`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EevdfTaskState {
    Dormant,
    Queued,
    Running,
}

/// Snapshot of a task's virtual timing for telemetry, debugging, and verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EevdfTaskSnapshot {
    pub state: EevdfTaskState,
    pub vruntime: u64,
    pub vdeadline: u64,
    pub slice_ticks: u32,
    pub nice_idx: u8,
    pub eligible_now: bool,
}

/// Dispatch result emitted by [`super::eevdf::DualBandScheduler::pick_next`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DualBandPick {
    RtMcs { tcb_idx: u16, prio: u8 },
    FairEevdf { tcb_idx: u16, vdeadline: u64 },
}
