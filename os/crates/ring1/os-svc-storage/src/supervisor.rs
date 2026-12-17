//! Hubris / El Jefe-inspired CPL3 service supervisor (`SupervisorTable`).
//!
//! Enforces monotonic `generation++` on every crash/restart, bumps global revocation epoch so
//! stale leases/handles fail closed immediately, and quarantines crash-looping services instead
//! of blindly auto-retrying into resource exhaustion.

use os_abi::error::KernelErrorCode;
use os_abi::ipc::FaultFrameV2;

pub const MAX_CONSECUTIVE_CRASHES: u8 = 3;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceLifecycleState {
    Stopped = 0,
    Running = 1,
    Quarantined = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceRecord {
    pub service_id: u32,
    pub domain_id: u32,
    pub generation: u32,
    pub state: ServiceLifecycleState,
    pub crash_count: u8,
    pub last_fault_code: u16,
    pub active: bool,
}

impl ServiceRecord {
    const fn empty() -> Self {
        Self {
            service_id: 0,
            domain_id: 0,
            generation: 0,
            state: ServiceLifecycleState::Stopped,
            crash_count: 0,
            last_fault_code: 0,
            active: false,
        }
    }
}

/// Fixed-capacity Ring 1 supervisor table with deterministic `gen++` restart semantics.
#[derive(Debug, Clone)]
pub struct SupervisorTable<const N: usize = 16> {
    services: [ServiceRecord; N],
    revocation_epoch: u64,
}

impl<const N: usize> Default for SupervisorTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> SupervisorTable<N> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            services: [ServiceRecord::empty(); N],
            revocation_epoch: 1,
        }
    }

    #[must_use]
    pub const fn revocation_epoch(&self) -> u64 {
        self.revocation_epoch
    }

    pub fn register_service(
        &mut self,
        service_id: u32,
        domain_id: u32,
    ) -> Result<ServiceRecord, KernelErrorCode> {
        if service_id == 0 || domain_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let mut free: Option<usize> = None;
        for (i, s) in self.services.iter().enumerate() {
            if s.active {
                if s.service_id == service_id || s.domain_id == domain_id {
                    return Err(KernelErrorCode::ProviderConflict);
                }
            } else if free.is_none() {
                free = Some(i);
            }
        }
        let Some(idx) = free else {
            return Err(KernelErrorCode::QuotaExceeded);
        };
        let rec = ServiceRecord {
            service_id,
            domain_id,
            generation: 1,
            state: ServiceLifecycleState::Running,
            crash_count: 0,
            last_fault_code: 0,
            active: true,
        };
        self.services[idx] = rec;
        Ok(rec)
    }

    /// Handle a verified Ring 0 `FaultFrameV2`: bump `generation++` and global `revocation_epoch`,
    /// quarantine if consecutive crashes reach `MAX_CONSECUTIVE_CRASHES`, else restart cleanly.
    pub fn handle_fault(
        &mut self,
        service_id: u32,
        fault: &FaultFrameV2,
    ) -> Result<ServiceRecord, KernelErrorCode> {
        fault.validate()?;
        let Some(rec) = self
            .services
            .iter_mut()
            .find(|s| s.active && s.service_id == service_id)
        else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        rec.generation = rec
            .generation
            .checked_add(1)
            .ok_or(KernelErrorCode::CapRetired)?;
        self.revocation_epoch = self
            .revocation_epoch
            .checked_add(1)
            .ok_or(KernelErrorCode::PolicyEpochOverflow)?;
        rec.last_fault_code = fault.fault_code;
        rec.crash_count = rec.crash_count.saturating_add(1);
        rec.state = if rec.crash_count >= MAX_CONSECUTIVE_CRASHES {
            ServiceLifecycleState::Quarantined
        } else {
            ServiceLifecycleState::Running
        };
        Ok(*rec)
    }

    /// Explicitly stop a service (e.g. via offline rescue), invalidating active handles.
    pub fn stop_service(&mut self, service_id: u32) -> Result<ServiceRecord, KernelErrorCode> {
        let Some(rec) = self
            .services
            .iter_mut()
            .find(|s| s.active && s.service_id == service_id)
        else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        rec.generation = rec
            .generation
            .checked_add(1)
            .ok_or(KernelErrorCode::CapRetired)?;
        self.revocation_epoch = self
            .revocation_epoch
            .checked_add(1)
            .ok_or(KernelErrorCode::PolicyEpochOverflow)?;
        rec.state = ServiceLifecycleState::Stopped;
        Ok(*rec)
    }

    /// Verify a presented `(service_id, generation)` is still live and running.
    #[must_use]
    pub fn is_live(&self, service_id: u32, generation: u32) -> bool {
        self.services.iter().any(|s| {
            s.active
                && s.service_id == service_id
                && s.generation == generation
                && s.state == ServiceLifecycleState::Running
        })
    }

    #[must_use]
    pub fn get(&self, service_id: u32) -> Option<ServiceRecord> {
        self.services
            .iter()
            .find(|s| s.active && s.service_id == service_id)
            .copied()
    }
}
