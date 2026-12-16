//! Ring 1 service lifecycle registry, capability-filtered discovery, and bound cursors.

use maint_ring0_abi::error::KernelErrorCode;
use maint_ring0_abi::native_bus::NativeOperationSpec;

/// Lifecycle state of a Ring 1 service registered on the native bus.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceState {
    Starting = 0,
    Ready = 1,
    Draining = 2,
    Stopped = 3,
    Revoked = 4,
}

/// Cursor bound strictly to `(catalog_epoch, session_badge, offset)` so stale or cross-session
/// pagination fails closed immediately.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiscoveryCursor {
    pub catalog_epoch: u64,
    pub session_badge: u64,
    pub offset: u16,
}

const MAX_OPS_PER_SERVICE: usize = 8;

#[derive(Debug, Clone, Copy)]
struct ServiceSlot {
    occupied: bool,
    domain_id: u16,
    owner_domain_id: u32,
    generation: u64,
    state: ServiceState,
    op_count: u8,
    ops: [NativeOperationSpec; MAX_OPS_PER_SERVICE],
}

const fn blank_op() -> NativeOperationSpec {
    NativeOperationSpec {
        domain_id: 0,
        operation_id: 0,
        required_tier: 0,
        manifest_flags: 0,
        required_cap_rights: 0,
        required_cap_kind: 0,
        supports_preview: false,
        idempotent: false,
        max_args_bytes: 0,
        schema_sha256: [0; 32],
        name: [0; 48],
        name_len: 0,
    }
}

impl ServiceSlot {
    const fn empty() -> Self {
        Self {
            occupied: false,
            domain_id: 0,
            owner_domain_id: 0,
            generation: 0,
            state: ServiceState::Stopped,
            op_count: 0,
            ops: [blank_op(); MAX_OPS_PER_SERVICE],
        }
    }
}

/// Fixed-capacity Ring 1 service catalog (zero heap, epoch-monitored).
#[derive(Debug, Clone)]
pub struct ServiceCatalog<const S: usize> {
    slots: [ServiceSlot; S],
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
            slots: [const { ServiceSlot::empty() }; S],
            catalog_epoch: 1,
        }
    }

    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.catalog_epoch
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
        (0..S).find(|&i| self.slots[i].occupied && self.slots[i].domain_id == domain_id)
    }

    /// Register a service domain and its typed operation descriptors in `Starting` state.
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
        if self.find_domain(domain_id).is_some() {
            return Err(KernelErrorCode::ProviderConflict);
        }
        for (i, op) in ops.iter().enumerate() {
            op.validate()?;
            if op.domain_id != domain_id {
                return Err(KernelErrorCode::IdentityMismatch);
            }
            if ops[..i].iter().any(|p| p.operation_id == op.operation_id) {
                return Err(KernelErrorCode::ProviderConflict);
            }
        }
        let Some(slot_idx) = (0..S).find(|&i| !self.slots[i].occupied) else {
            return Err(KernelErrorCode::QuotaExceeded);
        };
        let next_gen = self.slots[slot_idx]
            .generation
            .checked_add(1)
            .ok_or(KernelErrorCode::PolicyEpochOverflow)?;
        let slot = &mut self.slots[slot_idx];
        slot.occupied = true;
        slot.domain_id = domain_id;
        slot.owner_domain_id = owner_domain_id;
        slot.generation = next_gen;
        slot.state = ServiceState::Starting;
        slot.op_count = ops.len() as u8;
        for (idx, op) in ops.iter().enumerate() {
            slot.ops[idx] = *op;
        }
        let _ = self.bump_epoch()?;
        Ok(next_gen)
    }

    /// Transition service lifecycle state; bumps `catalog_epoch` so stale cursors fail closed.
    pub fn set_state(
        &mut self,
        domain_id: u16,
        owner_domain_id: u32,
        new_state: ServiceState,
    ) -> Result<u64, KernelErrorCode> {
        let Some(idx) = self.find_domain(domain_id) else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        if self.slots[idx].owner_domain_id != owner_domain_id {
            return Err(KernelErrorCode::OwnerMismatch);
        }
        if self.slots[idx].state == ServiceState::Revoked {
            return Err(KernelErrorCode::CapRetired);
        }
        self.slots[idx].state = new_state;
        self.bump_epoch()
    }

    /// Restart a service: bumps service `generation` AND `catalog_epoch`, invalidating any
    /// pre-restart handles, cursors, or pending subscriptions.
    pub fn restart_service(
        &mut self,
        domain_id: u16,
        owner_domain_id: u32,
    ) -> Result<(u64, u64), KernelErrorCode> {
        let Some(idx) = self.find_domain(domain_id) else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        if self.slots[idx].owner_domain_id != owner_domain_id {
            return Err(KernelErrorCode::OwnerMismatch);
        }
        if self.slots[idx].state == ServiceState::Revoked {
            return Err(KernelErrorCode::CapRetired);
        }
        let next_gen = self.slots[idx]
            .generation
            .checked_add(1)
            .ok_or(KernelErrorCode::PolicyEpochOverflow)?;
        self.slots[idx].generation = next_gen;
        self.slots[idx].state = ServiceState::Ready;
        let epoch = self.bump_epoch()?;
        Ok((next_gen, epoch))
    }

    #[must_use]
    pub fn service_generation(&self, domain_id: u16) -> Option<u64> {
        let idx = self.find_domain(domain_id)?;
        Some(self.slots[idx].generation)
    }

    #[must_use]
    pub fn service_state(&self, domain_id: u16) -> Option<ServiceState> {
        let idx = self.find_domain(domain_id)?;
        Some(self.slots[idx].state)
    }

    /// Lookup one ready operation by `(domain_id, operation_id)`.
    pub fn lookup_ready(
        &self,
        domain_id: u16,
        operation_id: u32,
    ) -> Result<(&NativeOperationSpec, u64), KernelErrorCode> {
        let Some(idx) = self.find_domain(domain_id) else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        let slot = &self.slots[idx];
        if slot.state != ServiceState::Ready {
            return Err(KernelErrorCode::Suspended);
        }
        let count = usize::from(slot.op_count).min(MAX_OPS_PER_SERVICE);
        for op in &slot.ops[..count] {
            if op.operation_id == operation_id {
                return Ok((op, slot.generation));
            }
        }
        Err(KernelErrorCode::ToolNotFound)
    }

    /// Capability-filtered paginated discovery: exposes ONLY `Ready` operations permitted by
    /// `principal_max_tier` and `held_rights_mask`. Rejects stale or cross-session cursors.
    pub fn discover(
        &self,
        session_badge: u64,
        principal_max_tier: u8,
        held_rights_mask: u32,
        cursor: Option<DiscoveryCursor>,
        out: &mut [NativeOperationSpec],
    ) -> Result<(usize, Option<DiscoveryCursor>), KernelErrorCode> {
        if session_badge == 0 || out.is_empty() {
            return Err(KernelErrorCode::InvalidField);
        }
        let start_offset = if let Some(c) = cursor {
            if c.session_badge != session_badge {
                return Err(KernelErrorCode::OwnerMismatch);
            }
            if c.catalog_epoch != self.catalog_epoch {
                return Err(KernelErrorCode::StalePolicyEpoch);
            }
            usize::from(c.offset)
        } else {
            0
        };
        let mut visible_idx = 0usize;
        let mut written = 0usize;
        let mut has_more = false;
        for slot in &self.slots {
            if !slot.occupied || slot.state != ServiceState::Ready {
                continue;
            }
            let count = usize::from(slot.op_count).min(MAX_OPS_PER_SERVICE);
            for op in &slot.ops[..count] {
                let allowed_tier = op.required_tier <= principal_max_tier;
                let allowed_rights =
                    (held_rights_mask & op.required_cap_rights) == op.required_cap_rights;
                if !allowed_tier || !allowed_rights {
                    continue;
                }
                if visible_idx < start_offset {
                    visible_idx += 1;
                    continue;
                }
                if written < out.len() {
                    out[written] = *op;
                    written += 1;
                } else {
                    has_more = true;
                    break;
                }
                visible_idx += 1;
            }
            if has_more {
                break;
            }
        }
        let next_cursor = if has_more {
            let next_off = u16::try_from(start_offset.saturating_add(written))
                .map_err(|_| KernelErrorCode::QuotaExceeded)?;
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

    /// Direct capability-filtered prefix discovery directly into `out` (zero intermediate
    /// stack copy for Ring 2 console Tab completion).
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
        for slot in &self.slots {
            if !slot.occupied || slot.state != ServiceState::Ready {
                continue;
            }
            let count = usize::from(slot.op_count).min(MAX_OPS_PER_SERVICE);
            for op in &slot.ops[..count] {
                if op.required_tier <= principal_max_tier
                    && (held_rights_mask & op.required_cap_rights) == op.required_cap_rights
                    && op.name_str().starts_with(prefix)
                {
                    if matched >= out.len() {
                        return Ok(matched);
                    }
                    out[matched] = *op;
                    matched += 1;
                }
            }
        }
        Ok(matched)
    }
}
