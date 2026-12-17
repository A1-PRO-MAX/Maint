//! Bounded Ring 1 native service registry & capability-scoped discovery (`#![no_std]`, zero alloc).
//!
//! Data-Oriented Hot/Cold SoA layout:
//! - Hot scan path touches `ServiceHotEntry` (`16 B`) + `OpHotEntry` (`16 B`) + `u64` ready bitset.
//! - Cold metadata (`owner_domain_id`, `[NativeOperationSpec; 8]` with 48 B names & 32 B schema digests)
//!   is indexed ONLY after a hot filter match.

use os_abi::error::KernelErrorCode;
use os_abi::native_bus::NativeOperationSpec;

pub use crate::catalog_types::{
    CatalogRouteState, DiscoveryCursor, MAX_OPS_PER_SERVICE, OpHotEntry, ServiceHotEntry,
};
use crate::catalog_types::{ServiceColdSlot, blank_op};

/// Fixed-capacity Ring 1 service catalog (`ServiceCatalog<S>`), Hot/Cold SoA separated.
#[derive(Debug, Clone)]
pub struct ServiceCatalog<const S: usize = 8> {
    hot_services: [ServiceHotEntry; S],
    hot_ops: [[OpHotEntry; MAX_OPS_PER_SERVICE]; S],
    cold_slots: [ServiceColdSlot; S],
    ready_mask_lo: u64,
    catalog_epoch: u64,
}

impl<const S: usize> Default for ServiceCatalog<S> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const S: usize> ServiceCatalog<S> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            hot_services: [const { ServiceHotEntry::empty() }; S],
            hot_ops: [[const { OpHotEntry::empty() }; MAX_OPS_PER_SERVICE]; S],
            cold_slots: [const { ServiceColdSlot::empty() }; S],
            ready_mask_lo: 0,
            catalog_epoch: 1,
        }
    }

    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.catalog_epoch
    }

    #[must_use]
    pub const fn hot_services(&self) -> &[ServiceHotEntry; S] {
        &self.hot_services
    }

    #[must_use]
    pub const fn ready_bitset_lo(&self) -> u64 {
        self.ready_mask_lo
    }

    fn sync_ready_bit(&mut self, idx: usize) {
        if idx < 64 {
            let bit = 1u64 << idx;
            let svc = &self.hot_services[idx];
            if svc.occupied && svc.state == CatalogRouteState::Ready {
                self.ready_mask_lo |= bit;
            } else {
                self.ready_mask_lo &= !bit;
            }
        }
    }

    fn bump_epoch(&mut self) -> Result<u64, KernelErrorCode> {
        let next = self
            .catalog_epoch
            .checked_add(1)
            .ok_or(KernelErrorCode::PolicyEpochOverflow)?;
        self.catalog_epoch = next;
        Ok(next)
    }

    fn find_domain(&self, domain_id: u16) -> Option<usize> {
        self.hot_services
            .iter()
            .position(|s| s.occupied && s.domain_id == domain_id)
    }

    /// Register or upgrade a service domain (rejects duplicate `(domain, operation_id)`).
    pub fn register_service(
        &mut self,
        domain_id: u16,
        owner_domain_id: u32,
        ops: &[NativeOperationSpec],
    ) -> Result<u64, KernelErrorCode> {
        if domain_id == 0
            || owner_domain_id == 0
            || ops.is_empty()
            || ops.len() > MAX_OPS_PER_SERVICE
        {
            return Err(KernelErrorCode::InvalidField);
        }
        for (idx, op) in ops.iter().enumerate() {
            op.validate()?;
            if op.domain_id != domain_id {
                return Err(KernelErrorCode::InvalidField);
            }
            if ops[..idx].iter().any(|p| p.operation_id == op.operation_id) {
                return Err(KernelErrorCode::ProviderConflict);
            }
        }
        let target_idx = if let Some(existing) = self.find_domain(domain_id) {
            if self.cold_slots[existing].owner_domain_id != owner_domain_id {
                return Err(KernelErrorCode::OwnerMismatch);
            }
            if self.hot_services[existing].state == CatalogRouteState::Revoked {
                return Err(KernelErrorCode::CapRetired);
            }
            existing
        } else {
            let Some(free) = self.hot_services.iter().position(|s| !s.occupied) else {
                return Err(KernelErrorCode::QuotaExceeded);
            };
            free
        };

        let next_gen = self.hot_services[target_idx]
            .generation
            .checked_add(1)
            .ok_or(KernelErrorCode::PolicyEpochOverflow)?;
        let svc = &mut self.hot_services[target_idx];
        svc.occupied = true;
        svc.domain_id = domain_id;
        svc.generation = next_gen;
        svc.state = CatalogRouteState::Starting;
        svc.op_count = ops.len() as u8;
        self.cold_slots[target_idx].owner_domain_id = owner_domain_id;
        self.hot_ops[target_idx] = [const { OpHotEntry::empty() }; MAX_OPS_PER_SERVICE];
        self.cold_slots[target_idx].ops = [const { blank_op() }; MAX_OPS_PER_SERVICE];
        for (i, op) in ops.iter().enumerate() {
            self.hot_ops[target_idx][i] = OpHotEntry::from_spec(op);
            self.cold_slots[target_idx].ops[i] = *op;
        }
        self.sync_ready_bit(target_idx);
        let _ = self.bump_epoch()?;
        Ok(next_gen)
    }

    pub fn set_state(
        &mut self,
        domain_id: u16,
        owner_domain_id: u32,
        new_state: CatalogRouteState,
    ) -> Result<u64, KernelErrorCode> {
        let Some(idx) = self.find_domain(domain_id) else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        if self.cold_slots[idx].owner_domain_id != owner_domain_id {
            return Err(KernelErrorCode::OwnerMismatch);
        }
        if self.hot_services[idx].state == CatalogRouteState::Revoked {
            return Err(KernelErrorCode::CapRetired);
        }
        self.hot_services[idx].state = new_state;
        self.sync_ready_bit(idx);
        self.bump_epoch()
    }

    /// Simulate service crash/restart: bumps generation + catalog epoch so stale cursors fail closed.
    pub fn restart_service(
        &mut self,
        domain_id: u16,
        owner_domain_id: u32,
    ) -> Result<(u64, u64), KernelErrorCode> {
        let Some(idx) = self.find_domain(domain_id) else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        if self.cold_slots[idx].owner_domain_id != owner_domain_id {
            return Err(KernelErrorCode::OwnerMismatch);
        }
        if self.hot_services[idx].state == CatalogRouteState::Revoked {
            return Err(KernelErrorCode::CapRetired);
        }
        let next_gen = self.hot_services[idx]
            .generation
            .checked_add(1)
            .ok_or(KernelErrorCode::PolicyEpochOverflow)?;
        self.hot_services[idx].generation = next_gen;
        self.hot_services[idx].state = CatalogRouteState::Ready;
        self.sync_ready_bit(idx);
        let epoch = self.bump_epoch()?;
        Ok((next_gen, epoch))
    }

    #[must_use]
    pub fn service_generation(&self, domain_id: u16) -> Option<u64> {
        let idx = self.find_domain(domain_id)?;
        Some(self.hot_services[idx].generation)
    }

    #[must_use]
    pub fn service_state(&self, domain_id: u16) -> Option<CatalogRouteState> {
        let idx = self.find_domain(domain_id)?;
        Some(self.hot_services[idx].state)
    }

    /// Look up ready `(domain_id, operation_id)` via compact `16 B` SoA arrays before fetching cold spec.
    pub fn lookup_ready(
        &self,
        domain_id: u16,
        operation_id: u32,
    ) -> Result<(&NativeOperationSpec, u64), KernelErrorCode> {
        let Some(idx) = self.find_domain(domain_id) else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        let hot = &self.hot_services[idx];
        if hot.state != CatalogRouteState::Ready {
            return Err(KernelErrorCode::Suspended);
        }
        let count = usize::from(hot.op_count).min(MAX_OPS_PER_SERVICE);
        for (op_i, hop) in self.hot_ops[idx][..count].iter().enumerate() {
            if hop.active && hop.operation_id == operation_id {
                return Ok((&self.cold_slots[idx].ops[op_i], hot.generation));
            }
        }
        Err(KernelErrorCode::ToolNotFound)
    }

    fn is_ready_slot(&self, idx: usize) -> bool {
        if idx < 64 {
            ((self.ready_mask_lo >> idx) & 1) == 1
        } else {
            let hot = &self.hot_services[idx];
            hot.occupied && hot.state == CatalogRouteState::Ready
        }
    }

    /// Paginated, capability-scoped discovery over compact hot operation entries.
    pub fn discover(
        &self,
        session_badge: u64,
        principal_max_tier: u8,
        held_rights_mask: u32,
        cursor: Option<DiscoveryCursor>,
        out: &mut [NativeOperationSpec],
    ) -> Result<(usize, Option<DiscoveryCursor>), KernelErrorCode> {
        if session_badge == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let start_offset = if let Some(cur) = cursor {
            if cur.session_badge != session_badge {
                return Err(KernelErrorCode::OwnerMismatch);
            }
            if cur.catalog_epoch != self.catalog_epoch {
                return Err(KernelErrorCode::StalePolicyEpoch);
            }
            usize::from(cur.offset)
        } else {
            0
        };

        let mut matched_idx = 0usize;
        let mut written = 0usize;
        let mut more = false;
        for svc_i in 0..S {
            if !self.is_ready_slot(svc_i) {
                continue;
            }
            let count = usize::from(self.hot_services[svc_i].op_count).min(MAX_OPS_PER_SERVICE);
            for op_i in 0..count {
                let hop = &self.hot_ops[svc_i][op_i];
                if !hop.active
                    || hop.required_tier > principal_max_tier
                    || (held_rights_mask & hop.required_cap_rights) != hop.required_cap_rights
                {
                    continue;
                }
                if matched_idx < start_offset {
                    matched_idx += 1;
                    continue;
                }
                if written < out.len() {
                    out[written] = self.cold_slots[svc_i].ops[op_i];
                    written += 1;
                    matched_idx += 1;
                } else {
                    more = true;
                    break;
                }
            }
            if more {
                break;
            }
        }

        let next_cursor = if more {
            let next_off =
                u16::try_from(matched_idx).map_err(|_| KernelErrorCode::QuotaExceeded)?;
            Some(DiscoveryCursor {
                catalog_epoch: self.catalog_epoch,
                session_badge,
                offset: next_off,
            })
        } else {
            None
        };
        Ok((written, next_cursor))
    }

    /// Capability-scoped command prefix completion (`16 B` hot prefilter before name prefix check).
    pub fn discover_by_prefix(
        &self,
        session_badge: u64,
        principal_max_tier: u8,
        held_rights_mask: u32,
        prefix: &str,
        out: &mut [NativeOperationSpec],
    ) -> Result<usize, KernelErrorCode> {
        if session_badge == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let mut matched = 0usize;
        for svc_i in 0..S {
            if !self.is_ready_slot(svc_i) {
                continue;
            }
            let count = usize::from(self.hot_services[svc_i].op_count).min(MAX_OPS_PER_SERVICE);
            for op_i in 0..count {
                let hop = &self.hot_ops[svc_i][op_i];
                if !hop.active
                    || hop.required_tier > principal_max_tier
                    || (held_rights_mask & hop.required_cap_rights) != hop.required_cap_rights
                {
                    continue;
                }
                let cold = &self.cold_slots[svc_i].ops[op_i];
                if cold.name_str().starts_with(prefix) {
                    if matched >= out.len() {
                        return Ok(matched);
                    }
                    out[matched] = *cold;
                    matched += 1;
                }
            }
        }
        Ok(matched)
    }
}
