//! Zero-Syscall Doorbell + `TimelineFenceV2` CPL3 Accelerator Driver Loop Host (`AccelDriverHost`,
//! `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, zero runtime `%` division).

use core::sync::atomic::Ordering;

use os_abi::accel_grant::TimelineFenceV2;
use os_abi::constants::DRV_ACCEL_TDR_TIMEOUT_TICKS;
use os_abi::device_abi::DriverClassId;
use os_abi::driver_loop::{
    DriverControlCmd, DriverHostHealth, DriverHostPort, DriverLoopHostPort, PollBudget,
};
use os_abi::driver_ports::FixedDriverRing;
use os_abi::error::KernelErrorCode;
use os_abi::passthrough_abi::{DriverPassthroughGrantV2, PassthroughMode};
use os_abi::procmgr_abi::HeartbeatFrameV2;

/// Zero-syscall GPU/NPU compute batch request queued to an isolated `AccelDriverHost`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccelJobReq {
    pub revocation_epoch: u32,
    pub vram_bytes: u64,
    pub submit_tick: u64,
}

/// Specialized CPL3 Accelerator/GPU PASID driver loop host (`CLASS_ACCEL`, P0 0-syscall doorbell,
/// monotonic `TimelineFenceV2`, and `ActiveOnly` TDR hang timeout -> atomic fence poison).
pub struct AccelDriverHost<'a, const Q: usize = 32> {
    fence: &'a TimelineFenceV2,
    vram_budget_bytes: u64,
    tdr_timeout_ticks: u64,
    passthrough_grant: Option<DriverPassthroughGrantV2>,
    pending_cmd: DriverControlCmd,
    queue: FixedDriverRing<AccelJobReq, Q>,
    submitted_seq: u64,
    oldest_inflight_tick: u64,
    doorbell_kicks: u64,
    last_heartbeat: Option<HeartbeatFrameV2>,
}

impl<'a, const Q: usize> AccelDriverHost<'a, Q> {
    #[must_use]
    pub const fn new(fence: &'a TimelineFenceV2, vram_budget_bytes: u64) -> Self {
        Self {
            fence,
            vram_budget_bytes,
            tdr_timeout_ticks: DRV_ACCEL_TDR_TIMEOUT_TICKS,
            passthrough_grant: None,
            pending_cmd: DriverControlCmd::None,
            queue: FixedDriverRing::new(),
            submitted_seq: 0,
            oldest_inflight_tick: 0,
            doorbell_kicks: 0,
            last_heartbeat: None,
        }
    }

    /// Attach a sealed Ring 0 P0 `DriverPassthroughGrantV2` (`ZeroSyscallDoorbell` + PASID).
    pub fn attach_passthrough_grant(
        &mut self,
        grant: DriverPassthroughGrantV2,
    ) -> Result<(), KernelErrorCode> {
        grant.validate()?;
        if grant.class_id != DriverClassId::ACCEL.0
            || PassthroughMode::from_u8(grant.mode) != Some(PassthroughMode::ZeroSyscallDoorbell)
            || grant.pasid == 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        self.vram_budget_bytes = self.vram_budget_bytes.min(grant.dma_budget_bytes.max(4096));
        self.passthrough_grant = Some(grant);
        Ok(())
    }

    pub fn set_tdr_timeout_ticks(&mut self, ticks: u64) {
        self.tdr_timeout_ticks = ticks.max(1);
    }

    pub fn push_control(&mut self, cmd: DriverControlCmd) {
        self.pending_cmd = cmd;
    }

    #[inline]
    pub fn enqueue_job(&mut self, req: AccelJobReq) -> Result<(), KernelErrorCode> {
        self.queue.push(req)
    }

    #[inline(always)]
    #[must_use]
    pub const fn doorbell_kicks(&self) -> u64 {
        self.doorbell_kicks
    }

    #[inline(always)]
    #[must_use]
    pub const fn last_heartbeat(&self) -> Option<HeartbeatFrameV2> {
        self.last_heartbeat
    }
}

impl<const Q: usize> DriverLoopHostPort for AccelDriverHost<'_, Q> {
    fn class_id(&self) -> DriverClassId {
        DriverClassId::ACCEL
    }

    fn poll_control(&mut self) -> DriverControlCmd {
        let cmd = self.pending_cmd;
        self.pending_cmd = DriverControlCmd::None;
        cmd
    }

    fn intake_and_submit(
        &mut self,
        max_sqes: usize,
        expected_epoch: u32,
    ) -> Result<usize, KernelErrorCode> {
        if self.fence.is_poisoned() {
            return Err(KernelErrorCode::ShmPoisoned);
        }
        if let Some(grant) = self.passthrough_grant
            && grant.revocation_epoch != expected_epoch
        {
            return Err(KernelErrorCode::StalePolicyEpoch);
        }
        let mut submitted = 0usize;
        while submitted < max_sqes {
            let Some(req) = self.queue.pop() else {
                break;
            };
            if req.revocation_epoch != expected_epoch {
                return Err(KernelErrorCode::StalePolicyEpoch);
            }
            if req.vram_bytes == 0 || req.vram_bytes > self.vram_budget_bytes {
                return Err(KernelErrorCode::BudgetExhausted);
            }
            self.submitted_seq = self.fence.submit_next()?;
            if self.oldest_inflight_tick == 0 {
                self.oldest_inflight_tick = req.submit_tick;
            }
            submitted += 1;
        }
        if submitted > 0 {
            // Zero-syscall CPL3 4 KiB doorbell kick!
            self.doorbell_kicks = self.doorbell_kicks.saturating_add(1);
        }
        Ok(submitted)
    }

    fn harvest_completions(&mut self, now_tick: u64) -> Result<usize, KernelErrorCode> {
        if self.fence.is_poisoned() {
            return Err(KernelErrorCode::ShmPoisoned);
        }
        let completed = self.fence.completed_seq.load(Ordering::Acquire);
        let in_flight = self.submitted_seq.saturating_sub(completed);
        if in_flight == 0 {
            self.oldest_inflight_tick = 0;
            return Ok(0);
        }
        if self.oldest_inflight_tick > 0
            && now_tick.saturating_sub(self.oldest_inflight_tick) >= self.tdr_timeout_ticks
        {
            // GPU hang / TDR timeout detected -> atomically poison TimelineFenceV2!
            self.fence.poison();
            return Err(KernelErrorCode::Overrun);
        }
        Ok(0)
    }

    fn in_flight_count(&self) -> u16 {
        let completed = self.fence.completed_seq.load(Ordering::Acquire);
        self.submitted_seq
            .saturating_sub(completed)
            .min(u64::from(u16::MAX)) as u16
    }

    fn abort_and_quarantine(&mut self, _fault_code: u16) {
        self.fence.poison();
        self.passthrough_grant = None;
        self.queue.clear();
    }

    fn emit_heartbeat(&mut self, frame: HeartbeatFrameV2) {
        self.last_heartbeat = Some(frame);
    }
}

impl<const Q: usize> DriverHostPort for AccelDriverHost<'_, Q> {
    fn driver_class_id(&self) -> DriverClassId {
        DriverClassId::ACCEL
    }

    fn poll_budget(&self) -> PollBudget {
        PollBudget {
            max_items: Q.min(32) as u16,
            irq_rearm_watermark: 1,
        }
    }

    fn service_rx_batch(
        &mut self,
        budget: PollBudget,
        expected_epoch: u32,
        now_tick: u64,
    ) -> Result<u16, KernelErrorCode> {
        let sub = self.intake_and_submit(usize::from(budget.max_items), expected_epoch)?;
        let done = self.harvest_completions(now_tick)?;
        Ok(sub.max(done).min(usize::from(u16::MAX)) as u16)
    }

    fn handle_irq_or_rearm(&mut self, serviced_items: u16) -> bool {
        self.poll_budget()
            .should_rearm_irq(serviced_items, self.in_flight_count())
    }

    fn health_snapshot(&self) -> DriverHostHealth {
        DriverHostHealth {
            class_id: DriverClassId::ACCEL,
            in_flight: self.in_flight_count(),
            irq_armed: self.in_flight_count() == 0,
            quarantined: self.fence.is_poisoned(),
            completed_total: self.fence.completed_seq.load(Ordering::Acquire),
        }
    }
}
