//! Isolated CPL3 Non-TCB Firmware & Platform Driver Loop Host (`PlatformDriverHost`,
//! `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, zero runtime `%` division).

use os_abi::device_abi::DriverClassId;
use os_abi::driver_loop::{
    DriverControlCmd, DriverHostHealth, DriverHostPort, DriverLoopHostPort, PollBudget,
};
use os_abi::driver_ports::FixedDriverRing;
use os_abi::error::KernelErrorCode;
use os_abi::passthrough_abi::{DriverPassthroughGrantV2, PassthroughMode};
use os_abi::procmgr_abi::HeartbeatFrameV2;

/// Non-TCB firmware/platform operations mediated strictly at CPL3 (zero Ring 0 register writes).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirmwarePlatformOp {
    ReadThermalTelemetry = 1,
    ReadSmbiosInventory = 2,
    Tpm2QuoteProxy = 3,
    StageUefiCapsule = 4,
}

/// Bounded request submitted to `PlatformDriverHost`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirmwarePlatformReq {
    pub revocation_epoch: u32,
    pub op: FirmwarePlatformOp,
    pub sample_value: u32,
    pub payload_bytes: u32,
}

/// CPL3 Non-TCB Firmware & Platform Driver Loop Host (`DriverClassId::FIRMWARE_PLATFORM`).
#[derive(Debug, Clone)]
pub struct PlatformDriverHost<const Q: usize = 16> {
    thermal_alert_threshold_mc: u32,
    max_capsule_bytes: u32,
    passthrough_grant: Option<DriverPassthroughGrantV2>,
    pending_cmd: DriverControlCmd,
    queue: FixedDriverRing<FirmwarePlatformReq, Q>,
    in_flight: u16,
    telemetry_reads: u64,
    tpm_quotes_proxied: u64,
    capsules_staged: u64,
    thermal_alerts: u64,
    quarantined: bool,
    last_heartbeat: Option<HeartbeatFrameV2>,
}

impl<const Q: usize> PlatformDriverHost<Q> {
    #[must_use]
    pub const fn new(thermal_alert_threshold_mc: u32, max_capsule_bytes: u32) -> Self {
        Self {
            thermal_alert_threshold_mc,
            max_capsule_bytes,
            passthrough_grant: None,
            pending_cmd: DriverControlCmd::None,
            queue: FixedDriverRing::new(),
            in_flight: 0,
            telemetry_reads: 0,
            tpm_quotes_proxied: 0,
            capsules_staged: 0,
            thermal_alerts: 0,
            quarantined: false,
            last_heartbeat: None,
        }
    }

    /// Attach a sealed Ring 0 P1/P2 mediated grant (explicitly rejects P0 raw doorbell passthrough).
    pub fn attach_passthrough_grant(
        &mut self,
        grant: DriverPassthroughGrantV2,
    ) -> Result<(), KernelErrorCode> {
        grant.validate()?;
        let Some(mode) = PassthroughMode::from_u8(grant.mode) else {
            return Err(KernelErrorCode::InvalidField);
        };
        if grant.class_id != DriverClassId::FIRMWARE_PLATFORM.0
            || mode == PassthroughMode::ZeroSyscallDoorbell
        {
            return Err(KernelErrorCode::PermissionDenied);
        }
        self.passthrough_grant = Some(grant);
        Ok(())
    }

    pub fn push_control(&mut self, cmd: DriverControlCmd) {
        self.pending_cmd = cmd;
    }

    #[inline]
    pub fn enqueue_req(&mut self, req: FirmwarePlatformReq) -> Result<(), KernelErrorCode> {
        if self.quarantined {
            return Err(KernelErrorCode::PermissionDenied);
        }
        self.queue.push(req)
    }

    #[inline(always)]
    #[must_use]
    pub const fn telemetry_reads(&self) -> u64 {
        self.telemetry_reads
    }

    #[inline(always)]
    #[must_use]
    pub const fn tpm_quotes_proxied(&self) -> u64 {
        self.tpm_quotes_proxied
    }

    #[inline(always)]
    #[must_use]
    pub const fn capsules_staged(&self) -> u64 {
        self.capsules_staged
    }

    #[inline(always)]
    #[must_use]
    pub const fn thermal_alerts(&self) -> u64 {
        self.thermal_alerts
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_quarantined(&self) -> bool {
        self.quarantined
    }

    #[inline(always)]
    #[must_use]
    pub const fn last_heartbeat(&self) -> Option<HeartbeatFrameV2> {
        self.last_heartbeat
    }
}

impl<const Q: usize> DriverLoopHostPort for PlatformDriverHost<Q> {
    fn class_id(&self) -> DriverClassId {
        DriverClassId::FIRMWARE_PLATFORM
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
        if let Some(grant) = self.passthrough_grant
            && grant.revocation_epoch != expected_epoch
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
            match req.op {
                FirmwarePlatformOp::ReadThermalTelemetry => {
                    self.telemetry_reads = self.telemetry_reads.saturating_add(1);
                    if req.sample_value >= self.thermal_alert_threshold_mc {
                        self.thermal_alerts = self.thermal_alerts.saturating_add(1);
                    }
                }
                FirmwarePlatformOp::ReadSmbiosInventory => {
                    self.telemetry_reads = self.telemetry_reads.saturating_add(1);
                }
                FirmwarePlatformOp::Tpm2QuoteProxy => {
                    if req.payload_bytes == 0 || req.payload_bytes > 4096 {
                        return Err(KernelErrorCode::InvalidLength);
                    }
                    self.tpm_quotes_proxied = self.tpm_quotes_proxied.saturating_add(1);
                }
                FirmwarePlatformOp::StageUefiCapsule => {
                    if req.payload_bytes == 0 || req.payload_bytes > self.max_capsule_bytes {
                        return Err(KernelErrorCode::QuotaExceeded);
                    }
                    self.capsules_staged = self.capsules_staged.saturating_add(1);
                }
            }
            self.in_flight = self.in_flight.saturating_add(1);
            accepted += 1;
        }
        Ok(accepted)
    }

    fn harvest_completions(&mut self, _now_tick: u64) -> Result<usize, KernelErrorCode> {
        let done = usize::from(self.in_flight);
        self.in_flight = 0;
        Ok(done)
    }

    fn in_flight_count(&self) -> u16 {
        self.in_flight
    }

    fn abort_and_quarantine(&mut self, _fault_code: u16) {
        self.quarantined = true;
        self.passthrough_grant = None;
        self.queue.clear();
        self.in_flight = 0;
    }

    fn emit_heartbeat(&mut self, frame: HeartbeatFrameV2) {
        self.last_heartbeat = Some(frame);
    }
}

impl<const Q: usize> DriverHostPort for PlatformDriverHost<Q> {
    fn driver_class_id(&self) -> DriverClassId {
        DriverClassId::FIRMWARE_PLATFORM
    }

    fn poll_budget(&self) -> PollBudget {
        PollBudget {
            max_items: Q.min(16) as u16,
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
            .should_rearm_irq(serviced_items, self.in_flight)
    }

    fn health_snapshot(&self) -> DriverHostHealth {
        DriverHostHealth {
            class_id: DriverClassId::FIRMWARE_PLATFORM,
            in_flight: self.in_flight,
            irq_armed: self.in_flight == 0,
            quarantined: self.quarantined,
            completed_total: self
                .telemetry_reads
                .saturating_add(self.tpm_quotes_proxied)
                .saturating_add(self.capsules_staged),
        }
    }
}
