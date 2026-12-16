//! MCS `BudgetContext`: checked atomic decrement-only charging with Zero-PTY enforcement.

use maint_ring0_abi::error::KernelErrorCode;
use maint_ring0_abi::gov_policy::BudgetContextDescV2;

/// Deterministic blast-radius budget context bound to a domain/TCB.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetContext {
    pub id: u32,
    pub generation: u32,
    pub owner_domain_id: u32,
    pub parent_id: u32,
    pub parent_generation: u32,
    pub epoch: u64,
    pub max_targets: u64,
    pub max_bytes: u64,
    pub max_deletes: u64,
    pub max_subprocesses: u32,
    pub consumed_targets: u64,
    pub consumed_bytes: u64,
    pub consumed_deletes: u64,
    pub consumed_subprocesses: u32,
    pub revoked: bool,
}

impl BudgetContext {
    pub fn from_desc(desc: &BudgetContextDescV2) -> Result<Self, KernelErrorCode> {
        desc.validate()?;
        let budgets = Self {
            id: desc.id,
            generation: desc.generation,
            owner_domain_id: desc.owner_domain_id,
            parent_id: desc.parent_id,
            parent_generation: desc.parent_generation,
            epoch: desc.epoch,
            max_targets: desc.max_targets,
            max_bytes: desc.max_bytes,
            max_deletes: desc.max_deletes,
            max_subprocesses: desc.max_subprocesses,
            consumed_targets: desc.consumed_targets,
            consumed_bytes: desc.consumed_bytes,
            consumed_deletes: desc.consumed_deletes,
            consumed_subprocesses: desc.consumed_subprocesses,
            revoked: false,
        };
        if budgets.consumed_subprocesses > 0 {
            return Err(KernelErrorCode::BudgetExhausted);
        }
        if budgets.consumed_targets > budgets.max_targets
            || budgets.consumed_bytes > budgets.max_bytes
            || budgets.consumed_deletes > budgets.max_deletes
        {
            return Err(KernelErrorCode::BudgetExhausted);
        }
        Ok(budgets)
    }

    #[must_use]
    pub const fn remaining_targets(&self) -> u64 {
        self.max_targets.saturating_sub(self.consumed_targets)
    }

    #[must_use]
    pub const fn remaining_bytes(&self) -> u64 {
        self.max_bytes.saturating_sub(self.consumed_bytes)
    }

    #[must_use]
    pub const fn remaining_deletes(&self) -> u64 {
        self.max_deletes.saturating_sub(self.consumed_deletes)
    }

    /// Atomically pre-charge the authoritative `ChargeVectorV2` before side effects.
    /// Zero-PTY is absolute: any subprocess charge is rejected for agent callers.
    pub fn charge(
        &mut self,
        targets: u64,
        bytes: u64,
        deletes: u64,
        subprocesses: u32,
    ) -> Result<(), KernelErrorCode> {
        if self.revoked {
            return Err(KernelErrorCode::BudgetContextRevoked);
        }
        if subprocesses > 0 {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let next_targets = self
            .consumed_targets
            .checked_add(targets)
            .ok_or(KernelErrorCode::BudgetExhausted)?;
        let next_bytes = self
            .consumed_bytes
            .checked_add(bytes)
            .ok_or(KernelErrorCode::BudgetExhausted)?;
        let next_deletes = self
            .consumed_deletes
            .checked_add(deletes)
            .ok_or(KernelErrorCode::BudgetExhausted)?;
        if next_targets > self.max_targets
            || next_bytes > self.max_bytes
            || next_deletes > self.max_deletes
        {
            return Err(KernelErrorCode::BudgetExhausted);
        }
        self.consumed_targets = next_targets;
        self.consumed_bytes = next_bytes;
        self.consumed_deletes = next_deletes;
        Ok(())
    }

    /// Derive a child context whose limits never exceed the parent's remaining quota.
    pub fn derive_child(
        &self,
        id: u32,
        generation: u32,
        child_targets: u64,
        child_bytes: u64,
        child_deletes: u64,
    ) -> Result<Self, KernelErrorCode> {
        if self.revoked {
            return Err(KernelErrorCode::BudgetContextRevoked);
        }
        if child_targets > self.remaining_targets()
            || child_bytes > self.remaining_bytes()
            || child_deletes > self.remaining_deletes()
        {
            return Err(KernelErrorCode::BudgetExhausted);
        }
        Ok(Self {
            id,
            generation,
            owner_domain_id: self.owner_domain_id,
            parent_id: self.id,
            parent_generation: self.generation,
            epoch: self.epoch,
            max_targets: child_targets,
            max_bytes: child_bytes,
            max_deletes: child_deletes,
            max_subprocesses: 0,
            consumed_targets: 0,
            consumed_bytes: 0,
            consumed_deletes: 0,
            consumed_subprocesses: 0,
            revoked: false,
        })
    }

    /// Monotonic revocation: once revoked a context never becomes usable again.
    pub fn revoke(&mut self) {
        self.revoked = true;
    }
}
