//! 4-Domain Closed-Loop Device Orchestrator (`DriverOrchestrator<N>`, `#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap, strictly driven by `os_abi::DEVICE_FSM`).
//!
//! Connects: Read-only Bus Discovery -> Declarative `DriverMatchTable` -> Governance `DeviceAdmissionPort`
//! -> Open `DriverClassManagerPort` plugin -> `ProcControlPort` process spawn + channel bind ->
//! Fault/Unplug Quarantine & `HalfOpen` Rebind.

use os_abi::bitset_pool::{GenHandle, valid_mask_u64};
use os_abi::constants::RING0_UNIT_KIND_DRIVER;
use os_abi::device_abi::{
    DeviceAdmissionPort, DeviceDescV2, DeviceLifecycleState, DriverBindPlanV2, DriverClassId,
    DriverClassManagerPort, DriverMatchRuleV2,
};
use os_abi::error::KernelErrorCode;
use os_abi::procmgr_abi::{DeviceAdmissionReqV2, ProcControlPort, ProcSpawnRequestV2};
use os_abi::service_channel::{
    SERVICE_CHAN_FLAG_ISOLATED_DMA, ServiceChannelDescV2, ServiceStateV2,
};
use os_abi::state_machine::DEVICE_FSM;

use crate::matcher::DriverMatchTable;

/// Stateful record tracking one discovered hardware device across `DEVICE_FSM`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceSlotRecord {
    pub occupied: bool,
    pub device: DeviceDescV2,
    pub state: DeviceLifecycleState,
    pub matched_rule: Option<DriverMatchRuleV2>,
    pub bind_plan: Option<DriverBindPlanV2>,
    pub proc_handle: Option<GenHandle>,
    pub policy_epoch: u64,
    pub fault_count: u16,
    pub last_deny_or_fault: u16,
    pub bind_generation: u32,
}

impl DeviceSlotRecord {
    const fn empty() -> Self {
        Self {
            occupied: false,
            device: DeviceDescV2 {
                magic: 0,
                abi_version: 0,
                flags: 0,
                device_uid: 0,
                bus_kind: 0,
                segment: 0,
                bus_addr_bdf: 0,
                vendor_id: 0,
                device_id: 0,
                class_code: 0,
                subclass: 0,
                prog_if: 0,
                revision: 0,
                bar_count: 0,
                iommu_unit_idx: 0,
                irq_hint: 0,
                compat_hash: 0,
                bar0_phys: 0,
                bar0_len: 0,
                acs_group_id: 0,
                crc32c: 0,
            },
            state: DeviceLifecycleState::Discovered,
            matched_rule: None,
            bind_plan: None,
            proc_handle: None,
            policy_epoch: 0,
            fault_count: 0,
            last_deny_or_fault: 0,
            bind_generation: 0,
        }
    }
}

/// Fixed-capacity `DEVICE_FSM` driver lifecycle orchestrator (`1 <= N <= 64`, 0 heap).
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct DriverOrchestrator<const N: usize = 32> {
    occupied_mask: u64,
    uids: [u32; N],
    slots: [DeviceSlotRecord; N],
    policy_epoch: u64,
}

impl<const N: usize> Default for DriverOrchestrator<N> {
    fn default() -> Self {
        Self::new(1)
    }
}

impl<const N: usize> DriverOrchestrator<N> {
    const VALID_MASK: u64 = {
        assert!(N > 0 && N <= 64);
        valid_mask_u64(N)
    };

    #[must_use]
    pub const fn new(policy_epoch: u64) -> Self {
        let _ = Self::VALID_MASK;
        Self {
            occupied_mask: 0,
            uids: [0u32; N],
            slots: [const { DeviceSlotRecord::empty() }; N],
            policy_epoch: if policy_epoch == 0 { 1 } else { policy_epoch },
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn occupied_mask(&self) -> u64 {
        self.occupied_mask
    }

    #[inline(always)]
    #[must_use]
    pub const fn live_count(&self) -> usize {
        self.occupied_mask.count_ones() as usize
    }

    pub fn set_policy_epoch(&mut self, epoch: u64) -> Result<(), KernelErrorCode> {
        if epoch < self.policy_epoch {
            return Err(KernelErrorCode::PolicyDowngradeDenied);
        }
        self.policy_epoch = epoch;
        Ok(())
    }

    #[inline]
    #[must_use]
    pub fn find_slot(&self, device_uid: u32) -> Option<usize> {
        let mut mask = self.occupied_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.uids[idx] == device_uid {
                return Some(idx);
            }
        }
        None
    }

    #[must_use]
    pub fn record(&self, device_uid: u32) -> Option<&DeviceSlotRecord> {
        let idx = self.find_slot(device_uid)?;
        Some(&self.slots[idx])
    }

    #[must_use]
    pub fn record_by_slot(&self, slot: usize) -> Option<&DeviceSlotRecord> {
        if slot < N && self.slots[slot].occupied {
            Some(&self.slots[slot])
        } else {
            None
        }
    }

    fn transition_slot(
        &mut self,
        slot: usize,
        next: DeviceLifecycleState,
    ) -> Result<(), KernelErrorCode> {
        let _ = DEVICE_FSM.transition(self.slots[slot].state as u8, next as u8)?;
        self.slots[slot].state = next;
        Ok(())
    }

    /// Register a newly probed hardware device in `Discovered` state.
    pub fn on_discovered(&mut self, desc: DeviceDescV2) -> Result<usize, KernelErrorCode> {
        desc.validate()?;
        if let Some(existing) = self.find_slot(desc.device_uid) {
            self.slots[existing].device = desc;
            return Ok(existing);
        }
        let free = (!self.occupied_mask) & Self::VALID_MASK;
        if free == 0 {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let slot = free.trailing_zeros() as usize;
        self.occupied_mask |= 1u64 << slot;
        self.uids[slot] = desc.device_uid;
        self.slots[slot] = DeviceSlotRecord {
            occupied: true,
            device: desc,
            state: DeviceLifecycleState::Discovered,
            matched_rule: None,
            bind_plan: None,
            proc_handle: None,
            policy_epoch: self.policy_epoch,
            fault_count: 0,
            last_deny_or_fault: 0,
            bind_generation: 0,
        };
        Ok(slot)
    }

    /// Advance one slot through `Discovered -> Matched -> Admitted -> Binding -> Online` using
    /// declarative rules, governance admission, an open `DriverClassManagerPort`, and `ProcControlPort`.
    pub fn drive_slot_toward_online<
        const RULES: usize,
        A: DeviceAdmissionPort,
        C: ProcControlPort,
    >(
        &mut self,
        slot: usize,
        rules: &DriverMatchTable<RULES>,
        gov: &mut A,
        class_managers: &mut [&mut dyn DriverClassManagerPort],
        proc_ctrl: &mut C,
    ) -> Result<DeviceLifecycleState, KernelErrorCode> {
        if slot >= N || !self.slots[slot].occupied {
            return Err(KernelErrorCode::ResourceNotFound);
        }

        // Step 1: Discovered -> Matched via SoA declarative rule engine (zero hardcoding).
        if self.slots[slot].state == DeviceLifecycleState::Discovered {
            let dev = self.slots[slot].device;
            let Some(matched) = rules.match_device(&dev) else {
                return Ok(DeviceLifecycleState::Discovered);
            };
            self.slots[slot].matched_rule = Some(matched.rule);
            self.transition_slot(slot, DeviceLifecycleState::Matched)?;
        }

        // Step 2: Matched -> Admitted (or Quarantined if governance denies policy/ACS/DMA/PASID).
        if self.slots[slot].state == DeviceLifecycleState::Matched {
            let dev = self.slots[slot].device;
            let rule = self.slots[slot]
                .matched_rule
                .ok_or(KernelErrorCode::InternalCorruption)?;
            let Some(mgr_idx) = find_class_mgr(class_managers, DriverClassId(rule.class_id)) else {
                return Ok(DeviceLifecycleState::Matched);
            };
            let plan = class_managers[mgr_idx].build_bind_plan(&dev, &rule)?;
            plan.validate()?;
            let req = DeviceAdmissionReqV2 {
                device_uid: dev.device_uid,
                rule_id: rule.rule_id,
                bus_kind: dev.bus_kind,
                class_id: rule.class_id,
                vendor_id: dev.vendor_id,
                device_id: dev.device_id,
                driver_image_hash_prefix: rule.driver_image_hash_prefix,
                requested_dma_bytes: plan.requested_dma_bytes,
                acs_group_id: dev.acs_group_id,
                requested_pasid: if plan.requested_pasid_flag != 0 {
                    plan.requested_pasid
                } else {
                    0
                },
                dev_flags: dev.flags,
                policy_epoch: self.policy_epoch,
                ..DeviceAdmissionReqV2::default()
            }
            .seal();
            let verdict = gov.evaluate_device_admission(&req)?;
            verdict.validate()?;
            if !verdict.is_admitted() {
                self.slots[slot].last_deny_or_fault = u16::from(verdict.deny_reason);
                self.transition_slot(slot, DeviceLifecycleState::Quarantined)?;
                return Ok(DeviceLifecycleState::Quarantined);
            }
            self.slots[slot].bind_plan = Some(plan);
            self.slots[slot].policy_epoch = verdict.policy_epoch;
            self.transition_slot(slot, DeviceLifecycleState::Admitted)?;
        }

        // Step 3: Admitted -> Binding -> Online via ProcControlPort + DriverClassManagerPort::on_bound.
        if self.slots[slot].state == DeviceLifecycleState::Admitted {
            let dev = self.slots[slot].device;
            let plan = self.slots[slot]
                .bind_plan
                .ok_or(KernelErrorCode::InternalCorruption)?;
            let Some(mgr_idx) = find_class_mgr(class_managers, DriverClassId(plan.class_id)) else {
                return Err(KernelErrorCode::ResourceNotFound);
            };
            self.transition_slot(slot, DeviceLifecycleState::Binding)?;
            let next_gen = self.slots[slot].bind_generation.saturating_add(1);
            let spawn_req = ProcSpawnRequestV2 {
                unit_kind: RING0_UNIT_KIND_DRIVER,
                unit_id: dev.device_uid,
                domain_id: plan.domain_id,
                service_id: plan.service_id,
                cspace_root_cap: 1,
                vspace_id: u64::from(plan.domain_id),
                page_table_root_phys: 0x0020_0000 + u64::from(dev.device_uid) * 4096,
                affinity_mask: 0xF,
                asid: (plan.domain_id as u16).max(1),
                home_cpu: 0,
                prio: 4,
                placement_class: plan.placement_class,
                policy_epoch: self.slots[slot].policy_epoch as u32,
                ..ProcSpawnRequestV2::default()
            }
            .seal();
            let proc_handle = match proc_ctrl.spawn_process(&spawn_req) {
                Ok(h) => h,
                Err(err) => {
                    self.slots[slot].last_deny_or_fault = err.as_u16();
                    let _ = self.transition_slot(slot, DeviceLifecycleState::Quarantined);
                    return Ok(DeviceLifecycleState::Quarantined);
                }
            };
            let channel = ServiceChannelDescV2 {
                magic: os_abi::constants::RING0_SERVICE_CHANNEL_MAGIC,
                abi_version: os_abi::constants::RING0_ABI_VERSION,
                flags: SERVICE_CHAN_FLAG_ISOLATED_DMA,
                service_id: plan.service_id,
                domain_id: plan.domain_id,
                generation: next_gen,
                endpoint_gen: 1,
                preauth_lane_gen: 1,
                sq_shm_region_id: dev.device_uid,
                cq_shm_region_id: dev.device_uid,
                endpoint_slot: 1,
                preauth_lane_id: 1,
                fixed_buf_base_slot: 0,
                fixed_buf_count: 4,
                placement_class: plan.placement_class,
                state: ServiceStateV2::Running as u8,
                reserved0: 0,
                reserved1: [0; 3],
                crc32c: 0,
            }
            .seal();
            if let Err(err) = proc_ctrl.bind_channel(proc_handle, &channel) {
                let _ = proc_ctrl.teardown_cascade(proc_handle, -i32::from(err.as_u16()));
                self.slots[slot].last_deny_or_fault = err.as_u16();
                let _ = self.transition_slot(slot, DeviceLifecycleState::Quarantined);
                return Ok(DeviceLifecycleState::Quarantined);
            }
            if let Err(err) = class_managers[mgr_idx].on_bound(dev.device_uid, proc_handle, channel)
            {
                let _ = proc_ctrl.teardown_cascade(proc_handle, -i32::from(err.as_u16()));
                self.slots[slot].last_deny_or_fault = err.as_u16();
                let _ = self.transition_slot(slot, DeviceLifecycleState::Quarantined);
                return Ok(DeviceLifecycleState::Quarantined);
            }
            self.slots[slot].proc_handle = Some(proc_handle);
            self.slots[slot].bind_generation = next_gen;
            self.transition_slot(slot, DeviceLifecycleState::Online)?;
        }

        Ok(self.slots[slot].state)
    }

    /// Fault isolation path: tear down driver process via `ProcControlPort`, notify class manager,
    /// and transition `Online|Degraded -> Quarantined`.
    pub fn on_driver_fault<C: ProcControlPort>(
        &mut self,
        device_uid: u32,
        fault_code: u16,
        class_managers: &mut [&mut dyn DriverClassManagerPort],
        proc_ctrl: &mut C,
    ) -> Result<DeviceLifecycleState, KernelErrorCode> {
        let slot = self
            .find_slot(device_uid)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        if let Some(ph) = self.slots[slot].proc_handle.take() {
            let _ = proc_ctrl.teardown_cascade(ph, -i32::from(fault_code));
        }
        if let Some(plan) = self.slots[slot].bind_plan
            && let Some(idx) = find_class_mgr(class_managers, DriverClassId(plan.class_id))
        {
            let _ = class_managers[idx].on_fault_or_unplug(device_uid, fault_code);
        }
        self.slots[slot].fault_count = self.slots[slot].fault_count.saturating_add(1);
        self.slots[slot].last_deny_or_fault = fault_code;
        if self.slots[slot].state != DeviceLifecycleState::Quarantined {
            self.transition_slot(slot, DeviceLifecycleState::Quarantined)?;
        }
        Ok(DeviceLifecycleState::Quarantined)
    }

    /// Re-arm a quarantined device for re-admission and rebind (`Quarantined -> Matched`).
    pub fn request_rebind(
        &mut self,
        device_uid: u32,
    ) -> Result<DeviceLifecycleState, KernelErrorCode> {
        let slot = self
            .find_slot(device_uid)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        if self.slots[slot].matched_rule.is_none() {
            return Err(KernelErrorCode::InvalidRequest);
        }
        self.transition_slot(slot, DeviceLifecycleState::Matched)?;
        Ok(DeviceLifecycleState::Matched)
    }

    /// Permanent hot-unplug removal (`* -> Detached`) with cascade teardown & class notification.
    pub fn on_hot_unplug<C: ProcControlPort>(
        &mut self,
        device_uid: u32,
        class_managers: &mut [&mut dyn DriverClassManagerPort],
        proc_ctrl: &mut C,
    ) -> Result<(), KernelErrorCode> {
        let slot = self
            .find_slot(device_uid)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        if let Some(ph) = self.slots[slot].proc_handle.take() {
            let _ = proc_ctrl.teardown_cascade(ph, 0);
        }
        if let Some(plan) = self.slots[slot].bind_plan
            && let Some(idx) = find_class_mgr(class_managers, DriverClassId(plan.class_id))
        {
            let _ = class_managers[idx]
                .on_fault_or_unplug(device_uid, KernelErrorCode::ResourceNotFound.as_u16());
        }
        let _ = self.transition_slot(slot, DeviceLifecycleState::Detached);
        self.occupied_mask &= !(1u64 << slot);
        self.uids[slot] = 0;
        self.slots[slot].occupied = false;
        Ok(())
    }
}

#[inline]
fn find_class_mgr(
    class_managers: &[&mut dyn DriverClassManagerPort],
    class_id: DriverClassId,
) -> Option<usize> {
    let mut i = 0usize;
    while i < class_managers.len() {
        if class_managers[i].class_id() == class_id {
            return Some(i);
        }
        i += 1;
    }
    None
}
