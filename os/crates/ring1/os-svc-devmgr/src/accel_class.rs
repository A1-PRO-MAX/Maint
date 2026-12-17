//! Reference Open Driver Class Manager #2: Accelerator / GPU PASID Manager (`AccelClassManager`)
//! & Zero-Syscall Doorbell + `TimelineFenceV2` Driver Domain Loop (`AccelDriverHost`, `#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap).
//!
//! Uses strictly PCI-SIG standard class codes (`PCI_SPEC_CLASS_DISPLAY`,
//! `PCI_SPEC_CLASS_PROCESSING_ACCEL`) via declarative `DriverMatchRuleV2` — zero vendor hardcoding!

use core::sync::atomic::Ordering;

use os_abi::accel_grant::TimelineFenceV2;
use os_abi::bitset_pool::GenHandle;
use os_abi::constants::{
    PCI_SPEC_CLASS_DISPLAY, PCI_SPEC_CLASS_PROCESSING_ACCEL, RING0_ACCEL_TDR_TIMEOUT_TICKS,
    RING0_BUS_KIND_PCIE_ECAM, RING0_DOMAIN_ACCEL, RING0_DRIVER_CLASS_ACCEL, RING0_MATCH_BUS,
    RING0_MATCH_CLASS, RING0_MATCH_REQUIRE_ACS,
};
use os_abi::device_abi::{
    DeviceDescV2, DriverBindPlanV2, DriverClassId, DriverClassManagerPort, DriverMatchRuleV2,
};
use os_abi::driver_loop::{DriverControlCmd, DriverLoopHostPort};
use os_abi::error::KernelErrorCode;
use os_abi::procmgr_abi::HeartbeatFrameV2;
use os_abi::service_channel::ServiceChannelDescV2;
use os_abi::thread_abi::TaskPlacementClass;

/// Standard declarative match rules for PCI-SIG Processing Accelerator & Display classes.
#[must_use]
pub fn default_accel_match_rules(image_hash_prefix: u64) -> [DriverMatchRuleV2; 2] {
    [
        DriverMatchRuleV2 {
            rule_id: 2001,
            class_id: RING0_DRIVER_CLASS_ACCEL,
            bus_kind: RING0_BUS_KIND_PCIE_ECAM,
            match_mask: RING0_MATCH_BUS | RING0_MATCH_CLASS | RING0_MATCH_REQUIRE_ACS,
            class_code: PCI_SPEC_CLASS_PROCESSING_ACCEL,
            driver_image_hash_prefix: image_hash_prefix,
            priority: 120,
            max_dma_budget_mb: 512,
            service_id_hint: 800,
            ..DriverMatchRuleV2::default()
        }
        .seal(),
        DriverMatchRuleV2 {
            rule_id: 2002,
            class_id: RING0_DRIVER_CLASS_ACCEL,
            bus_kind: RING0_BUS_KIND_PCIE_ECAM,
            match_mask: RING0_MATCH_BUS | RING0_MATCH_CLASS | RING0_MATCH_REQUIRE_ACS,
            class_code: PCI_SPEC_CLASS_DISPLAY,
            driver_image_hash_prefix: image_hash_prefix,
            priority: 110,
            max_dma_budget_mb: 512,
            service_id_hint: 801,
            ..DriverMatchRuleV2::default()
        }
        .seal(),
    ]
}

#[derive(Debug, Clone, Copy, Default)]
struct BoundAccelSlot {
    active: bool,
    device_uid: u32,
    pasid: u32,
    proc_handle: GenHandle,
    channel: ServiceChannelDescV2,
}

/// Open Accelerator/GPU PASID Class Manager implementing `DriverClassManagerPort`.
#[derive(Debug, Clone)]
pub struct AccelClassManager<const MAX_DEVS: usize = 8> {
    next_pasid: u32,
    bound: [BoundAccelSlot; MAX_DEVS],
    fault_events: u32,
}

impl<const MAX_DEVS: usize> Default for AccelClassManager<MAX_DEVS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_DEVS: usize> AccelClassManager<MAX_DEVS> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            next_pasid: 1,
            bound: [const {
                BoundAccelSlot {
                    active: false,
                    device_uid: 0,
                    pasid: 0,
                    proc_handle: GenHandle::new(0, 0),
                    channel: ServiceChannelDescV2 {
                        magic: 0,
                        abi_version: 0,
                        flags: 0,
                        service_id: 0,
                        domain_id: 0,
                        generation: 0,
                        endpoint_gen: 0,
                        preauth_lane_gen: 0,
                        sq_shm_region_id: 0,
                        cq_shm_region_id: 0,
                        endpoint_slot: 0,
                        preauth_lane_id: 0,
                        fixed_buf_base_slot: 0,
                        fixed_buf_count: 0,
                        placement_class: 0,
                        state: 0,
                        reserved0: 0,
                        reserved1: [0; 3],
                        crc32c: 0,
                    },
                }
            }; MAX_DEVS],
            fault_events: 0,
        }
    }

    #[must_use]
    pub fn bound_count(&self) -> usize {
        self.bound.iter().filter(|b| b.active).count()
    }

    #[must_use]
    pub const fn fault_events(&self) -> u32 {
        self.fault_events
    }

    #[must_use]
    pub fn channel_for(&self, device_uid: u32) -> Option<(u32, GenHandle, ServiceChannelDescV2)> {
        self.bound
            .iter()
            .find(|b| b.active && b.device_uid == device_uid)
            .map(|b| (b.pasid, b.proc_handle, b.channel))
    }
}

impl<const MAX_DEVS: usize> DriverClassManagerPort for AccelClassManager<MAX_DEVS> {
    fn class_id(&self) -> DriverClassId {
        DriverClassId::ACCEL
    }

    fn build_bind_plan(
        &self,
        dev: &DeviceDescV2,
        rule: &DriverMatchRuleV2,
    ) -> Result<DriverBindPlanV2, KernelErrorCode> {
        let dma_bytes = u64::from(rule.max_dma_budget_mb.max(16)).saturating_mul(1024 * 1024);
        let pasid = self.next_pasid.saturating_add(dev.device_uid & 0xFF).max(1);
        Ok(DriverBindPlanV2 {
            device_uid: dev.device_uid,
            rule_id: rule.rule_id,
            class_id: DriverClassId::ACCEL.0,
            placement_class: TaskPlacementClass::ThroughputCompute as u8,
            requested_pasid_flag: 1,
            domain_id: u32::from(RING0_DOMAIN_ACCEL)
                .saturating_mul(100)
                .saturating_add(dev.device_uid & 0x3F),
            service_id: rule
                .service_id_hint
                .max(800)
                .saturating_add(dev.device_uid & 0x3F),
            irq_line: dev.irq_hint,
            requested_dma_bytes: dma_bytes,
            bar0_phys: dev.bar0_phys,
            bar0_len: dev.bar0_len.max(4096),
            requested_pasid: pasid,
            ..DriverBindPlanV2::default()
        }
        .seal())
    }

    fn on_bound(
        &mut self,
        device_uid: u32,
        proc_handle: GenHandle,
        channel: ServiceChannelDescV2,
    ) -> Result<(), KernelErrorCode> {
        for slot in &mut self.bound {
            if !slot.active || slot.device_uid == device_uid {
                let pasid = self.next_pasid;
                self.next_pasid = self.next_pasid.saturating_add(1);
                *slot = BoundAccelSlot {
                    active: true,
                    device_uid,
                    pasid,
                    proc_handle,
                    channel,
                };
                return Ok(());
            }
        }
        Err(KernelErrorCode::QuotaExceeded)
    }

    fn on_fault_or_unplug(&mut self, device_uid: u32, _reason: u16) -> Result<(), KernelErrorCode> {
        self.fault_events = self.fault_events.saturating_add(1);
        for slot in &mut self.bound {
            if slot.active && slot.device_uid == device_uid {
                slot.active = false;
                return Ok(());
            }
        }
        Ok(())
    }
}

/// Zero-syscall GPU/NPU compute batch request queued to an isolated `AccelDriverHost`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccelJobReq {
    pub revocation_epoch: u32,
    pub vram_bytes: u64,
    pub submit_tick: u64,
}

/// Specialized CPL3 Accelerator/GPU PASID driver loop host (`CLASS_ACCEL`, 0 Syscall doorbell,
/// monotonic `TimelineFenceV2`, and `ActiveOnly` TDR hang timeout -> atomic fence poison).
pub struct AccelDriverHost<'a, const Q: usize = 32> {
    fence: &'a TimelineFenceV2,
    vram_budget_bytes: u64,
    tdr_timeout_ticks: u64,
    pending_cmd: DriverControlCmd,
    queue: [Option<AccelJobReq>; Q],
    head: usize,
    tail: usize,
    queued: usize,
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
            tdr_timeout_ticks: RING0_ACCEL_TDR_TIMEOUT_TICKS,
            pending_cmd: DriverControlCmd::None,
            queue: [None; Q],
            head: 0,
            tail: 0,
            queued: 0,
            submitted_seq: 0,
            oldest_inflight_tick: 0,
            doorbell_kicks: 0,
            last_heartbeat: None,
        }
    }

    pub fn set_tdr_timeout_ticks(&mut self, ticks: u64) {
        self.tdr_timeout_ticks = ticks.max(1);
    }

    pub fn push_control(&mut self, cmd: DriverControlCmd) {
        self.pending_cmd = cmd;
    }

    pub fn enqueue_job(&mut self, req: AccelJobReq) -> Result<(), KernelErrorCode> {
        if self.queued >= Q {
            return Err(KernelErrorCode::BackpressureFull);
        }
        self.queue[self.tail] = Some(req);
        self.tail = (self.tail + 1) % Q;
        self.queued += 1;
        Ok(())
    }

    #[must_use]
    pub const fn doorbell_kicks(&self) -> u64 {
        self.doorbell_kicks
    }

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
        let mut submitted = 0usize;
        while submitted < max_sqes && self.queued > 0 {
            let Some(req) = self.queue[self.head].take() else {
                break;
            };
            self.head = (self.head + 1) % Q;
            self.queued -= 1;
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
        self.queued = 0;
        self.head = 0;
        self.tail = 0;
    }

    fn emit_heartbeat(&mut self, frame: HeartbeatFrameV2) {
        self.last_heartbeat = Some(frame);
    }
}
