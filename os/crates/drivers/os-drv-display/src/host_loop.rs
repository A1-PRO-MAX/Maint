//! Isolated CPL3 Display Driver Loop Host (`DisplayDriverHost`, `#![no_std]`, `#![forbid(unsafe_code)]`).

use os_abi::device_abi::DriverClassId;
use os_abi::display_abi::{DirtyRectV2, DisplaySurfaceGrantV2};
use os_abi::driver_loop::{
    DriverControlCmd, DriverHostHealth, DriverHostPort, DriverLoopHostPort, PollBudget,
};
use os_abi::driver_ports::FixedDriverRing;
use os_abi::error::KernelErrorCode;
use os_abi::procmgr_abi::HeartbeatFrameV2;

use crate::dirty_rect::DamageCoalescer;

/// Damage/commit request submitted to `DisplayDriverHost`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DisplayDamageReq {
    pub revocation_epoch: u32,
    pub rect: DirtyRectV2,
}

/// CPL3 Display Driver Domain Loop Host aligned 1:1 with `DriverDomainLoop` `D0..=D5`.
#[derive(Debug, Clone)]
pub struct DisplayDriverHost<const Q: usize = 32> {
    grant: Option<DisplaySurfaceGrantV2>,
    pending_cmd: DriverControlCmd,
    queue: FixedDriverRing<DisplayDamageReq, Q>,
    coalescer: DamageCoalescer,
    in_flight_rects: u16,
    frames_committed: u64,
    rects_committed: u64,
    quarantined: bool,
    last_heartbeat: Option<HeartbeatFrameV2>,
}

impl<const Q: usize> DisplayDriverHost<Q> {
    #[must_use]
    pub const fn new(screen_w: u16, screen_h: u16) -> Self {
        Self {
            grant: None,
            pending_cmd: DriverControlCmd::None,
            queue: FixedDriverRing::new(),
            coalescer: DamageCoalescer::new(screen_w, screen_h),
            in_flight_rects: 0,
            frames_committed: 0,
            rects_committed: 0,
            quarantined: false,
            last_heartbeat: None,
        }
    }

    pub fn attach_surface_grant(
        &mut self,
        grant: DisplaySurfaceGrantV2,
    ) -> Result<(), KernelErrorCode> {
        grant.validate()?;
        self.grant = Some(grant);
        Ok(())
    }

    pub fn push_control(&mut self, cmd: DriverControlCmd) {
        self.pending_cmd = cmd;
    }

    pub fn enqueue_damage(&mut self, req: DisplayDamageReq) -> Result<(), KernelErrorCode> {
        if self.quarantined {
            return Err(KernelErrorCode::PermissionDenied);
        }
        self.queue.push(req)
    }

    #[must_use]
    pub const fn frames_committed(&self) -> u64 {
        self.frames_committed
    }

    #[must_use]
    pub const fn rects_committed(&self) -> u64 {
        self.rects_committed
    }

    #[must_use]
    pub const fn is_quarantined(&self) -> bool {
        self.quarantined
    }

    #[must_use]
    pub const fn last_heartbeat(&self) -> Option<HeartbeatFrameV2> {
        self.last_heartbeat
    }
}

impl<const Q: usize> DriverLoopHostPort for DisplayDriverHost<Q> {
    fn class_id(&self) -> DriverClassId {
        DriverClassId::DISPLAY
    }

    fn poll_control(&mut self) -> DriverControlCmd {
        let c = self.pending_cmd;
        self.pending_cmd = DriverControlCmd::None;
        c
    }

    fn intake_and_submit(
        &mut self,
        max_sqes: usize,
        expected_epoch: u32,
    ) -> Result<usize, KernelErrorCode> {
        if self.quarantined {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if let Some(g) = self.grant
            && g.revocation_epoch != expected_epoch
        {
            return Err(KernelErrorCode::StalePolicyEpoch);
        }
        let mut accepted = 0usize;
        while accepted < max_sqes {
            let Some(req) = self.queue.pop() else {
                break;
            };
            if req.revocation_epoch != expected_epoch {
                return Err(KernelErrorCode::StalePolicyEpoch);
            }
            self.coalescer.push(req.rect);
            accepted += 1;
        }
        self.in_flight_rects = self.coalescer.len() as u16;
        Ok(accepted)
    }

    fn harvest_completions(&mut self, _now_tick: u64) -> Result<usize, KernelErrorCode> {
        if self.coalescer.is_empty() {
            self.in_flight_rects = 0;
            return Ok(0);
        }
        let mut out = [DirtyRectV2::default(); 16];
        let n = self.coalescer.drain_into(&mut out);
        self.in_flight_rects = 0;
        self.frames_committed = self.frames_committed.saturating_add(1);
        self.rects_committed = self.rects_committed.saturating_add(n as u64);
        Ok(n)
    }

    fn in_flight_count(&self) -> u16 {
        self.in_flight_rects
    }

    fn abort_and_quarantine(&mut self, _fault_code: u16) {
        self.quarantined = true;
        self.grant = None;
        self.queue.clear();
        let mut dump = [DirtyRectV2::default(); 16];
        let _ = self.coalescer.drain_into(&mut dump);
        self.in_flight_rects = 0;
    }

    fn emit_heartbeat(&mut self, frame: HeartbeatFrameV2) {
        self.last_heartbeat = Some(frame);
    }
}

impl<const Q: usize> DriverHostPort for DisplayDriverHost<Q> {
    fn driver_class_id(&self) -> DriverClassId {
        DriverClassId::DISPLAY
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
        let _ = self.intake_and_submit(usize::from(budget.max_items), expected_epoch)?;
        let done = self.harvest_completions(now_tick)?;
        Ok(done.min(usize::from(u16::MAX)) as u16)
    }

    fn handle_irq_or_rearm(&mut self, serviced_items: u16) -> bool {
        self.poll_budget()
            .should_rearm_irq(serviced_items, self.in_flight_rects)
    }

    fn health_snapshot(&self) -> DriverHostHealth {
        DriverHostHealth {
            class_id: DriverClassId::DISPLAY,
            in_flight: self.in_flight_rects,
            irq_armed: self.in_flight_rects == 0,
            quarantined: self.quarantined,
            completed_total: self.rects_committed,
        }
    }
}
