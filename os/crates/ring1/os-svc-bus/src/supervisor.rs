//! Canonical Ring 1 CPL3 Service Supervisor (`ServiceSupervisor`, `#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap, arch-neutral).
//!
//! Backed by `os_abi::GenSlotPool64` (O(1) bitset slot allocation, zero-ABA permanent retirement),
//! `os_abi::SERVICE_FSM` (`Unregistered -> Starting -> Running -> Degraded|Draining|Quarantined|Stopped`),
//! and `ServiceChannelDescV2` channel binding. Replaces the legacy linear-scan `SupervisorTable`.

use os_abi::bitset_pool::{GenHandle, GenSlotPool64};
use os_abi::error::KernelErrorCode;
use os_abi::ipc::FaultFrameV2;
use os_abi::service_channel::{ServiceChannelDescV2, ServiceStateV2};
use os_abi::state_machine::SERVICE_FSM;

/// Maximum consecutive crashes before automatic quarantine (prevents crash-loop DoS).
pub const MAX_CONSECUTIVE_CRASHES: u8 = 3;

/// Supervised Ring 1 service record bound to an optional sealed `ServiceChannelDescV2`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SupervisedService {
    pub handle: GenHandle,
    pub service_id: u32,
    pub domain_id: u32,
    pub restart_generation: u32,
    pub state: ServiceStateV2,
    pub crash_count: u8,
    pub last_fault_code: u16,
    pub channel: Option<ServiceChannelDescV2>,
}

impl SupervisedService {
    const fn empty() -> Self {
        Self {
            handle: GenHandle::new(0, 0),
            service_id: 0,
            domain_id: 0,
            restart_generation: 0,
            state: ServiceStateV2::Unregistered,
            crash_count: 0,
            last_fault_code: 0,
            channel: None,
        }
    }
}

/// Fixed-capacity zero-ABA Ring 1 service supervisor (`1 <= N <= 64`, `SERVICE_FSM`).
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct ServiceSupervisor<const N: usize = 16> {
    pool: GenSlotPool64<N>,
    service_ids: [u32; N],
    domain_ids: [u32; N],
    services: [SupervisedService; N],
    revocation_epoch: u64,
}

impl<const N: usize> Default for ServiceSupervisor<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> ServiceSupervisor<N> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            pool: GenSlotPool64::new(),
            service_ids: [0u32; N],
            domain_ids: [0u32; N],
            services: [const { SupervisedService::empty() }; N],
            revocation_epoch: 1,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn revocation_epoch(&self) -> u64 {
        self.revocation_epoch
    }

    #[inline(always)]
    #[must_use]
    pub const fn live_count(&self) -> usize {
        self.pool.live_count()
    }

    #[inline]
    fn find_by_service_id(&self, service_id: u32) -> Option<usize> {
        let mut mask = self.pool.live_mask();
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.service_ids[idx] == service_id {
                return Some(idx);
            }
        }
        None
    }

    #[inline]
    fn has_domain_conflict(&self, domain_id: u32) -> bool {
        let mut mask = self.pool.live_mask();
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.domain_ids[idx] == domain_id {
                return true;
            }
        }
        false
    }

    /// Register and start a new Ring 1 service (`Unregistered -> Starting -> Running`).
    pub fn register_service(
        &mut self,
        service_id: u32,
        domain_id: u32,
    ) -> Result<SupervisedService, KernelErrorCode> {
        if service_id == 0 || domain_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.find_by_service_id(service_id).is_some() || self.has_domain_conflict(domain_id) {
            return Err(KernelErrorCode::ProviderConflict);
        }
        let s1 = SERVICE_FSM.transition(
            ServiceStateV2::Unregistered as u8,
            ServiceStateV2::Starting as u8,
        )?;
        let _ = SERVICE_FSM.transition(s1, ServiceStateV2::Running as u8)?;
        let handle = self.pool.alloc()?;
        let idx = usize::from(handle.slot);
        self.service_ids[idx] = service_id;
        self.domain_ids[idx] = domain_id;
        let rec = SupervisedService {
            handle,
            service_id,
            domain_id,
            restart_generation: 1,
            state: ServiceStateV2::Running,
            crash_count: 0,
            last_fault_code: 0,
            channel: None,
        };
        self.services[idx] = rec;
        Ok(rec)
    }

    /// Bind a validated, CRC-sealed `ServiceChannelDescV2` to a registered service.
    pub fn bind_channel(
        &mut self,
        handle: GenHandle,
        desc: ServiceChannelDescV2,
    ) -> Result<(), KernelErrorCode> {
        desc.validate()?;
        let idx = self.pool.resolve(handle)?;
        if self.services[idx].service_id != desc.service_id
            || self.services[idx].domain_id != desc.domain_id
        {
            return Err(KernelErrorCode::IdentityMismatch);
        }
        self.services[idx].channel = Some(desc);
        Ok(())
    }

    /// Apply an explicit `SERVICE_FSM`-checked lifecycle transition.
    pub fn transition(
        &mut self,
        handle: GenHandle,
        to: ServiceStateV2,
    ) -> Result<SupervisedService, KernelErrorCode> {
        let idx = self.pool.resolve(handle)?;
        let _ = SERVICE_FSM.transition(self.services[idx].state as u8, to as u8)?;
        self.services[idx].state = to;
        Ok(self.services[idx])
    }

    /// Handle a verified Ring 0 `FaultFrameV2`: bump `restart_generation++` and global
    /// `revocation_epoch`, quarantine on `MAX_CONSECUTIVE_CRASHES`, else restart cleanly.
    pub fn handle_fault(
        &mut self,
        service_id: u32,
        fault: &FaultFrameV2,
    ) -> Result<SupervisedService, KernelErrorCode> {
        fault.validate()?;
        let idx = self
            .find_by_service_id(service_id)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        let rec = &mut self.services[idx];
        rec.restart_generation = rec
            .restart_generation
            .checked_add(1)
            .ok_or(KernelErrorCode::CapRetired)?;
        self.revocation_epoch = self
            .revocation_epoch
            .checked_add(1)
            .ok_or(KernelErrorCode::PolicyEpochOverflow)?;
        rec.last_fault_code = fault.fault_code;
        rec.crash_count = rec.crash_count.saturating_add(1);
        if rec.crash_count >= MAX_CONSECUTIVE_CRASHES {
            let _ = SERVICE_FSM.transition(rec.state as u8, ServiceStateV2::Quarantined as u8)?;
            rec.state = ServiceStateV2::Quarantined;
            rec.channel = None;
        } else {
            // Restart cycle: Running/Degraded -> Stopped -> Starting -> Running via SERVICE_FSM.
            let stopped = SERVICE_FSM.transition(rec.state as u8, ServiceStateV2::Stopped as u8)?;
            let starting = SERVICE_FSM.transition(stopped, ServiceStateV2::Starting as u8)?;
            let _ = SERVICE_FSM.transition(starting, ServiceStateV2::Running as u8)?;
            rec.state = ServiceStateV2::Running;
        }
        Ok(*rec)
    }

    /// Explicitly stop a service (`* -> Stopped`) and invalidate previous handles/epoch.
    pub fn stop_service(&mut self, service_id: u32) -> Result<SupervisedService, KernelErrorCode> {
        let idx = self
            .find_by_service_id(service_id)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        let rec = &mut self.services[idx];
        let _ = SERVICE_FSM.transition(rec.state as u8, ServiceStateV2::Stopped as u8)?;
        rec.restart_generation = rec
            .restart_generation
            .checked_add(1)
            .ok_or(KernelErrorCode::CapRetired)?;
        self.revocation_epoch = self
            .revocation_epoch
            .checked_add(1)
            .ok_or(KernelErrorCode::PolicyEpochOverflow)?;
        rec.state = ServiceStateV2::Stopped;
        rec.channel = None;
        Ok(*rec)
    }

    /// Unregister a stopped service and release its `GenSlotPool64` slot (0 ABA).
    pub fn unregister_stopped(&mut self, handle: GenHandle) -> Result<(), KernelErrorCode> {
        let idx = self.pool.resolve(handle)?;
        let _ = SERVICE_FSM.transition(
            self.services[idx].state as u8,
            ServiceStateV2::Unregistered as u8,
        )?;
        let _ = self.pool.free(handle)?;
        self.service_ids[idx] = 0;
        self.domain_ids[idx] = 0;
        self.services[idx] = SupervisedService::empty();
        Ok(())
    }

    #[must_use]
    pub fn is_live(&self, service_id: u32, restart_generation: u32) -> bool {
        let Some(idx) = self.find_by_service_id(service_id) else {
            return false;
        };
        let rec = &self.services[idx];
        rec.restart_generation == restart_generation && rec.state == ServiceStateV2::Running
    }

    #[must_use]
    pub fn get(&self, service_id: u32) -> Option<SupervisedService> {
        let idx = self.find_by_service_id(service_id)?;
        Some(self.services[idx])
    }
}
