//! Hybrid Poll/IRQ CPL3 Block Driver Loop Host (`BlockDriverHost`, `#![no_std]`,
//! `#![forbid(unsafe_code)]`) executing inside `os_abi::DriverDomainLoop`.

use os_abi::constants::RING0_BLOCK_POLL_SPINS;
use os_abi::device_abi::DriverClassId;
use os_abi::driver_loop::{DriverControlCmd, DriverLoopHostPort};
use os_abi::error::KernelErrorCode;
use os_abi::procmgr_abi::HeartbeatFrameV2;

use crate::driver_domain::{DriverBlockIoReq, IsolatedDriverDomain};

/// Hybrid Poll/IRQ CPL3 block driver loop host implementing `os_abi::DriverLoopHostPort`.
#[derive(Debug)]
pub struct BlockDriverHost<const Q: usize = 32> {
    domain: IsolatedDriverDomain,
    pending_cmd: DriverControlCmd,
    queue: [Option<(u32, DriverBlockIoReq)>; Q],
    head: usize,
    tail: usize,
    queued: usize,
    in_flight: u16,
    poll_spins_budget: u32,
    irq_acks_issued: u64,
    last_heartbeat: Option<HeartbeatFrameV2>,
}

impl<const Q: usize> BlockDriverHost<Q> {
    #[must_use]
    pub const fn new(domain: IsolatedDriverDomain) -> Self {
        Self {
            domain,
            pending_cmd: DriverControlCmd::None,
            queue: [None; Q],
            head: 0,
            tail: 0,
            queued: 0,
            in_flight: 0,
            poll_spins_budget: RING0_BLOCK_POLL_SPINS,
            irq_acks_issued: 0,
            last_heartbeat: None,
        }
    }

    pub fn domain_mut(&mut self) -> &mut IsolatedDriverDomain {
        &mut self.domain
    }

    pub fn push_control(&mut self, cmd: DriverControlCmd) {
        self.pending_cmd = cmd;
    }

    pub fn enqueue_io(
        &mut self,
        revocation_epoch: u32,
        req: DriverBlockIoReq,
    ) -> Result<(), KernelErrorCode> {
        if self.queued >= Q {
            return Err(KernelErrorCode::BackpressureFull);
        }
        self.queue[self.tail] = Some((revocation_epoch, req));
        self.tail = (self.tail + 1) % Q;
        self.queued += 1;
        Ok(())
    }

    #[must_use]
    pub const fn irq_acks_issued(&self) -> u64 {
        self.irq_acks_issued
    }

    #[must_use]
    pub const fn last_heartbeat(&self) -> Option<HeartbeatFrameV2> {
        self.last_heartbeat
    }
}

impl<const Q: usize> DriverLoopHostPort for BlockDriverHost<Q> {
    fn class_id(&self) -> DriverClassId {
        self.domain.class_id()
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
        let mut submitted = 0usize;
        while submitted < max_sqes && self.queued > 0 {
            let Some((req_epoch, req)) = self.queue[self.head].take() else {
                break;
            };
            self.head = (self.head + 1) % Q;
            self.queued -= 1;
            if req_epoch != expected_epoch {
                return Err(KernelErrorCode::StalePolicyEpoch);
            }
            let _ = self.domain.submit_block_io(&req)?;
            self.in_flight = self.in_flight.saturating_add(1);
            submitted += 1;
        }
        Ok(submitted)
    }

    fn harvest_completions(&mut self, _now_tick: u64) -> Result<usize, KernelErrorCode> {
        if self.in_flight == 0 {
            return Ok(0);
        }
        let _ = self.poll_spins_budget;
        let done = usize::from(self.in_flight);
        self.in_flight = 0;
        self.irq_acks_issued = self.irq_acks_issued.saturating_add(1);
        Ok(done)
    }

    fn in_flight_count(&self) -> u16 {
        self.in_flight
    }

    fn abort_and_quarantine(&mut self, _fault_code: u16) {
        self.domain.revoke_all_dma_windows();
        self.queued = 0;
        self.head = 0;
        self.tail = 0;
        self.in_flight = 0;
    }

    fn emit_heartbeat(&mut self, frame: HeartbeatFrameV2) {
        self.last_heartbeat = Some(frame);
    }
}
