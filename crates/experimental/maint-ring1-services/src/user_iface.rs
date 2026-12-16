//! Ring 1 <-> Ring 2 session interface: session-scoped local handle table, capability
//! revocation cascade, subscription backpressure, and strict multi-principal separation.

use maint_ring0_abi::error::KernelErrorCode;
use maint_ring0_abi::native_bus::{
    ApprovalAuthority, FrontendKind, LocalHandle, NativePrincipalRole, ObjectId, ObjectVersion,
};
use maint_ring0_abi::uri::CanonicalUriV2;

/// Target referenced by a Ring 2 session-scoped [`LocalHandle`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandleBinding {
    pub domain_id: u16,
    pub service_generation: u64,
    pub object_id: ObjectId,
    pub version: ObjectVersion,
    pub uri: CanonicalUriV2,
    pub rights: u32,
    pub cap_slot: u32,
    pub cap_generation: u32,
    pub is_subscription: bool,
    pub pending_events: u16,
    pub max_backlog: u16,
    pub dropped_events: u32,
}

#[derive(Debug, Clone, Copy)]
struct HandleSlot {
    live: bool,
    retired: bool,
    generation: u32,
    binding: Option<HandleBinding>,
}

impl HandleSlot {
    const fn empty() -> Self {
        Self {
            live: false,
            retired: false,
            generation: 0,
            binding: None,
        }
    }
}

/// Multi-principal Ring 2 session context (shared across Human GUI, Typed Console, ordinary
/// UserApp, AI Agent, and Automation — never carries ApprovalAuthority).
#[derive(Debug, Clone)]
pub struct Ring2Session<const H: usize = 16> {
    pub session_badge: u64,
    pub owner_domain_id: u32,
    pub principal_role: NativePrincipalRole,
    pub frontend: FrontendKind,
    approval_authority: ApprovalAuthority,
    handles: [HandleSlot; H],
}

impl<const H: usize> Ring2Session<H> {
    /// Construct an ordinary Ring 2 caller session; approval authority is always `None`
    /// regardless of whether the principal is a human, app, AI agent, or automation.
    pub fn new_caller(
        session_badge: u64,
        owner_domain_id: u32,
        principal_role: NativePrincipalRole,
        frontend: FrontendKind,
    ) -> Result<Self, KernelErrorCode> {
        if session_badge == 0 || owner_domain_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(Self {
            session_badge,
            owner_domain_id,
            principal_role,
            frontend,
            approval_authority: ApprovalAuthority::None,
            handles: [const { HandleSlot::empty() }; H],
        })
    }

    #[must_use]
    pub const fn approval_authority(&self) -> ApprovalAuthority {
        self.approval_authority
    }

    #[must_use]
    pub const fn can_approve(&self) -> bool {
        !matches!(self.approval_authority, ApprovalAuthority::None)
    }

    #[must_use]
    pub fn live_handle_count(&self) -> usize {
        self.handles.iter().filter(|h| h.live).count()
    }

    /// Open a session-scoped handle (object or subscription) with monotonic generation.
    pub fn open_handle(&mut self, binding: HandleBinding) -> Result<LocalHandle, KernelErrorCode> {
        if binding.domain_id == 0 || binding.cap_slot == 0 || binding.cap_generation == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        for (idx, slot) in self.handles.iter_mut().enumerate() {
            if slot.live || slot.retired {
                continue;
            }
            let Some(next_gen) = slot.generation.checked_add(1) else {
                slot.retired = true;
                continue;
            };
            let Ok(slot_u32) = u32::try_from(idx + 1) else {
                return Err(KernelErrorCode::QuotaExceeded);
            };
            slot.live = true;
            slot.generation = next_gen;
            slot.binding = Some(binding);
            return Ok(LocalHandle {
                slot: slot_u32,
                generation: next_gen,
            });
        }
        Err(KernelErrorCode::QuotaExceeded)
    }

    /// Resolve a live handle while verifying exact service generation (post-restart invalidation).
    pub fn resolve_handle(
        &self,
        handle: LocalHandle,
        current_service_generation: u64,
    ) -> Result<&HandleBinding, KernelErrorCode> {
        if !handle.is_valid() {
            return Err(KernelErrorCode::InvalidField);
        }
        let idx = (handle.slot - 1) as usize;
        let Some(slot) = self.handles.get(idx) else {
            return Err(KernelErrorCode::SlotNotFound);
        };
        if slot.retired {
            return Err(KernelErrorCode::CapRetired);
        }
        if !slot.live || slot.generation != handle.generation {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        let Some(ref binding) = slot.binding else {
            return Err(KernelErrorCode::InvalidGeneration);
        };
        if binding.service_generation != current_service_generation {
            return Err(KernelErrorCode::StalePolicyEpoch);
        }
        Ok(binding)
    }

    /// Close (`clunk`) a local handle; subsequent use fails closed with `InvalidGeneration`.
    pub fn clunk_handle(&mut self, handle: LocalHandle) -> Result<(), KernelErrorCode> {
        if !handle.is_valid() {
            return Err(KernelErrorCode::InvalidField);
        }
        let idx = (handle.slot - 1) as usize;
        let Some(slot) = self.handles.get_mut(idx) else {
            return Err(KernelErrorCode::SlotNotFound);
        };
        if !slot.live || slot.generation != handle.generation {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        slot.live = false;
        if slot.generation == u32::MAX {
            slot.retired = true;
        }
        Ok(())
    }

    /// Propagate Ring 0 capability revocation into all derived Ring 2 handles immediately.
    pub fn on_cap_revoked(&mut self, cap_slot: u32, cap_generation: u32) -> usize {
        let mut closed = 0usize;
        for slot in &mut self.handles {
            if slot.live
                && slot
                    .binding
                    .is_some_and(|b| b.cap_slot == cap_slot && b.cap_generation == cap_generation)
            {
                slot.live = false;
                slot.binding = None;
                if slot.generation == u32::MAX {
                    slot.retired = true;
                }
                closed += 1;
            }
        }
        closed
    }

    /// Push a bounded subscription notification; enforces explicit backpressure/drop count.
    pub fn notify_subscription(&mut self, handle: LocalHandle) -> Result<bool, KernelErrorCode> {
        if !handle.is_valid() {
            return Err(KernelErrorCode::InvalidField);
        }
        let idx = (handle.slot - 1) as usize;
        let Some(slot) = self.handles.get_mut(idx) else {
            return Err(KernelErrorCode::SlotNotFound);
        };
        if !slot.live || slot.generation != handle.generation {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        let Some(ref mut binding) = slot.binding else {
            return Err(KernelErrorCode::InvalidGeneration);
        };
        if !binding.is_subscription {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        if binding.pending_events >= binding.max_backlog {
            binding.dropped_events = binding.dropped_events.saturating_add(1);
            return Ok(false);
        }
        binding.pending_events += 1;
        Ok(true)
    }
}
