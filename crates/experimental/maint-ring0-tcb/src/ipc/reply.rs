//! One-shot reply capability and kernel-authoritative `ReplyTable` (global one-shot
//! consumption keyed by `(slot, generation)` — copies of handles cannot double-reply).

use maint_ring0_abi::error::KernelErrorCode;
use maint_ring0_abi::ipc::ReplyDescV2;

/// Value-level reply object (kept for low-level descriptor tests; production IPC MUST route
/// through [`ReplyTable`] so copied handles share one authoritative kernel state).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplyObject {
    pub cap_id: u32,
    pub generation: u32,
    pub owner_domain_id: u32,
    pub badge: u64,
    pub expires_tick: u64,
    consumed: bool,
}

impl ReplyObject {
    pub fn new(
        cap_id: u32,
        generation: u32,
        owner_domain_id: u32,
        badge: u64,
        expires_tick: u64,
    ) -> Result<Self, KernelErrorCode> {
        if cap_id == 0 || generation == 0 || owner_domain_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(Self {
            cap_id,
            generation,
            owner_domain_id,
            badge,
            expires_tick,
            consumed: false,
        })
    }

    pub fn from_desc(desc: &ReplyDescV2) -> Result<Self, KernelErrorCode> {
        desc.validate()?;
        Ok(Self {
            cap_id: desc.cap_id,
            generation: desc.generation,
            owner_domain_id: desc.owner_domain_id,
            badge: desc.badge,
            expires_tick: desc.expires_tick,
            consumed: false,
        })
    }

    #[must_use]
    pub const fn is_consumed(&self) -> bool {
        self.consumed
    }

    /// Consume the reply capability exactly once before `now_tick`.
    pub fn reply_once(&mut self, now_tick: u64) -> Result<u64, KernelErrorCode> {
        if self.consumed {
            return Err(KernelErrorCode::ReplyConsumed);
        }
        if self.expires_tick != 0 && now_tick > self.expires_tick {
            self.consumed = true;
            return Err(KernelErrorCode::ApprovalExpired);
        }
        self.consumed = true;
        Ok(self.badge)
    }
}

/// Copyable unprivileged reply handle referencing one kernel-owned slot in [`ReplyTable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReplyHandle {
    pub slot: u16,
    pub generation: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReplySlotState {
    Free,
    Live,
    Retired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ReplySlot {
    state: ReplySlotState,
    generation: u32,
    owner_domain_id: u32,
    badge: u64,
    expires_tick: u64,
}

impl ReplySlot {
    const fn empty() -> Self {
        Self {
            state: ReplySlotState::Free,
            generation: 0,
            owner_domain_id: 0,
            badge: 0,
            expires_tick: 0,
        }
    }
}

/// Kernel-authoritative bounded reply capability table (zero heap, zero ABA, global one-shot).
#[derive(Debug, Clone)]
pub struct ReplyTable<const N: usize> {
    slots: [ReplySlot; N],
}

impl<const N: usize> Default for ReplyTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> ReplyTable<N> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [const { ReplySlot::empty() }; N],
        }
    }

    #[must_use]
    pub fn live_count(&self) -> usize {
        self.slots
            .iter()
            .filter(|s| s.state == ReplySlotState::Live)
            .count()
    }

    /// Mint a fresh one-shot reply capability in the kernel table.
    pub fn mint(
        &mut self,
        owner_domain_id: u32,
        badge: u64,
        expires_tick: u64,
    ) -> Result<ReplyHandle, KernelErrorCode> {
        if owner_domain_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if slot.state != ReplySlotState::Free {
                continue;
            }
            let Some(next_gen) = slot.generation.checked_add(1) else {
                slot.state = ReplySlotState::Retired;
                continue;
            };
            let Ok(slot_u16) = u16::try_from(idx + 1) else {
                return Err(KernelErrorCode::QuotaExceeded);
            };
            slot.state = ReplySlotState::Live;
            slot.generation = next_gen;
            slot.owner_domain_id = owner_domain_id;
            slot.badge = badge;
            slot.expires_tick = expires_tick;
            return Ok(ReplyHandle {
                slot: slot_u16,
                generation: next_gen,
            });
        }
        Err(KernelErrorCode::QuotaExceeded)
    }

    /// Globally consume a reply handle once (copies of `handle` fail closed after first call).
    pub fn reply_once(
        &mut self,
        handle: ReplyHandle,
        caller_domain_id: u32,
        now_tick: u64,
    ) -> Result<u64, KernelErrorCode> {
        if handle.slot == 0 || handle.generation == 0 || caller_domain_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let idx = usize::from(handle.slot - 1);
        let Some(slot) = self.slots.get_mut(idx) else {
            return Err(KernelErrorCode::SlotNotFound);
        };
        if slot.state == ReplySlotState::Retired {
            return Err(KernelErrorCode::CapRetired);
        }
        if slot.state != ReplySlotState::Live {
            return if slot.generation == handle.generation {
                Err(KernelErrorCode::ReplyConsumed)
            } else {
                Err(KernelErrorCode::InvalidGeneration)
            };
        }
        if slot.generation != handle.generation {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        if slot.owner_domain_id != caller_domain_id {
            return Err(KernelErrorCode::OwnerMismatch);
        }
        let expired = slot.expires_tick != 0 && now_tick > slot.expires_tick;
        let badge = slot.badge;
        slot.state = if slot.generation == u32::MAX {
            ReplySlotState::Retired
        } else {
            ReplySlotState::Free
        };
        slot.owner_domain_id = 0;
        slot.badge = 0;
        slot.expires_tick = 0;
        if expired {
            return Err(KernelErrorCode::ApprovalExpired);
        }
        Ok(badge)
    }

    /// Reclaim all expired live reply slots.
    pub fn expire(&mut self, now_tick: u64) -> usize {
        let mut count = 0usize;
        for slot in &mut self.slots {
            if slot.state == ReplySlotState::Live
                && slot.expires_tick != 0
                && now_tick > slot.expires_tick
            {
                slot.state = if slot.generation == u32::MAX {
                    ReplySlotState::Retired
                } else {
                    ReplySlotState::Free
                };
                slot.owner_domain_id = 0;
                slot.badge = 0;
                slot.expires_tick = 0;
                count += 1;
            }
        }
        count
    }
}
