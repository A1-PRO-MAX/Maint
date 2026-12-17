//! Differentiated Dual-Band Hybrid Scheduler: Band 0 (seL4 MCS real-time) +
//! Band 1 (EEVDF-Lite virtual-deadline fair scheduler).

use super::eevdf::EevdfRunQueue;
use super::eevdf_types::DualBandPick;
use super::runqueue::PerCpuRunQueue;

/// Two-band hybrid scheduler: Band 0 (strict-priority MCS) always preempts Band 1 (EEVDF-Lite).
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

    /// Returns `true` when at least one Band-0 RT task is runnable and should preempt Band 1.
    #[inline(always)]
    #[must_use]
    pub const fn should_preempt_fair(&self) -> bool {
        self.rt_band.ready_mask() != 0
    }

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
