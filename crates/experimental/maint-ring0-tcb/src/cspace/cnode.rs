//! Fixed-capacity CNode with monotonic generations, zero-ABA `u32::MAX` slot retirement,
//! and a 64-epoch revocation bitmap per slot.

use maint_ring0_abi::error::KernelErrorCode;

use super::types::{CAP_ID_RETIRED, CapEntry, EpochBitmap, NO_CAP, SlotState};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapSlot {
    pub cap_id: u32,
    pub generation: u32,
    pub state: SlotState,
    pub entry: CapEntry,
    pub epochs: EpochBitmap,
}

impl Default for CapSlot {
    fn default() -> Self {
        Self {
            cap_id: NO_CAP,
            generation: 0,
            state: SlotState::Empty,
            entry: CapEntry::zeroed(),
            epochs: EpochBitmap::new(),
        }
    }
}

/// Fixed-capacity capability node (no heap; slot id encodes `cap_id = index + 1`).
#[derive(Debug, Clone)]
pub struct CNode<const N: usize> {
    slots: [CapSlot; N],
    live_count: usize,
    free_hint: usize,
}

impl<const N: usize> Default for CNode<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> CNode<N> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [const {
                CapSlot {
                    cap_id: NO_CAP,
                    generation: 0,
                    state: SlotState::Empty,
                    entry: CapEntry::zeroed(),
                    epochs: EpochBitmap::new(),
                }
            }; N],
            live_count: 0,
            free_hint: 0,
        }
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        N
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        N == 0
    }

    #[must_use]
    pub const fn live_count(&self) -> usize {
        self.live_count
    }

    fn index_of(cap_id: u32) -> Result<usize, KernelErrorCode> {
        if cap_id == NO_CAP || cap_id == CAP_ID_RETIRED {
            return Err(KernelErrorCode::SlotNotFound);
        }
        let idx = (cap_id as usize).wrapping_sub(1);
        if idx >= N {
            return Err(KernelErrorCode::SlotNotFound);
        }
        Ok(idx)
    }

    #[must_use]
    pub fn lookup(&self, cap_id: u32) -> Option<&CapEntry> {
        let idx = Self::index_of(cap_id).ok()?;
        let slot = &self.slots[idx];
        if matches!(slot.state, SlotState::Live) && slot.entry.cap_id == cap_id {
            Some(&slot.entry)
        } else {
            None
        }
    }

    #[must_use]
    pub fn lookup_generation(&self, cap_id: u32, generation: u32) -> Option<&CapEntry> {
        let entry = self.lookup(cap_id)?;
        if entry.generation == generation {
            Some(entry)
        } else {
            None
        }
    }

    #[must_use]
    pub fn slot_state(&self, cap_id: u32) -> Option<SlotState> {
        let idx = Self::index_of(cap_id).ok()?;
        Some(self.slots[idx].state)
    }

    /// Allocate the first reusable slot starting at `free_hint`, bumping its monotonic
    /// generation. Slots whose generation reaches `u32::MAX` are permanently retired (`CapRetired`).
    pub fn allocate(&mut self, mut entry: CapEntry) -> Result<CapEntry, KernelErrorCode> {
        entry.cap_id = 0;
        let start = self.free_hint.min(N);
        let mut found = None;
        let mut i = start;
        while i < N {
            if matches!(self.slots[i].state, SlotState::Empty) {
                found = Some(i);
                break;
            }
            i += 1;
        }
        if found.is_none() {
            let mut j = 0usize;
            while j < start {
                if matches!(self.slots[j].state, SlotState::Empty) {
                    found = Some(j);
                    break;
                }
                j += 1;
            }
        }
        let Some(idx) = found else {
            return Err(KernelErrorCode::CapTableFull);
        };
        let Ok(slot_id) = u32::try_from(idx.saturating_add(1)) else {
            return Err(KernelErrorCode::CapTableFull);
        };
        let next_generation = self.slots[idx]
            .generation
            .checked_add(1)
            .ok_or(KernelErrorCode::CapRetired)?;
        entry.cap_id = slot_id;
        entry.generation = next_generation;
        entry.validate()?;
        let slot = &mut self.slots[idx];
        slot.cap_id = slot_id;
        slot.generation = next_generation;
        slot.entry = entry;
        slot.state = SlotState::Live;
        self.live_count = self.live_count.saturating_add(1);
        self.free_hint = if idx + 1 < N { idx + 1 } else { 0 };
        Ok(entry)
    }

    /// Mark `slot_cap_id` revoked/empty, bump its generation, and record `epoch`.
    /// Returns the previous entry for CDT cleanup.
    pub fn retire_slot(
        &mut self,
        slot_cap_id: u32,
        epoch: u64,
    ) -> Result<CapEntry, KernelErrorCode> {
        let idx = Self::index_of(slot_cap_id)?;
        let slot = &mut self.slots[idx];
        if !matches!(slot.state, SlotState::Live) {
            return Err(KernelErrorCode::SlotNotFound);
        }
        slot.epochs.mark(epoch)?;
        let previous = slot.entry;
        slot.entry = CapEntry::zeroed();
        slot.generation = slot
            .generation
            .checked_add(1)
            .ok_or(KernelErrorCode::CapRetired)?;
        // After 64 epoch-stamps the slot is retired permanently (zero ABA).
        if slot.generation == CAP_ID_RETIRED || slot.epochs.saturated() {
            slot.state = SlotState::Retired;
        } else {
            slot.state = SlotState::Empty;
            if idx < self.free_hint {
                self.free_hint = idx;
            }
        }
        self.live_count = self.live_count.saturating_sub(1);
        Ok(previous)
    }
}
