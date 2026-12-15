//! seL4-inspired intrusive Capability Derivation Tree (CDT) [`CapTable`] with O(1) allocation,
//! O(1) validation, zero-allocation zero-stack O(k) iterative leaf-peeling cascading revocation,
//! `parent_generation` ABA immunity, bounded zero-alloc epoch revocation, and 1:1 `CapSlotDescV1` export.

mod revoke;
mod types;

pub use types::{CapSlotEntry, CapTableError, DEFAULT_CAP_TABLE_CAPACITY};

use alloc::borrow::ToOwned;
use alloc::string::String;
use alloc::vec::Vec;
use maint_governance_core::CapRevocationCheckPort;
use maint_ring0_abi::{CAP_FLAG_LIVE, CapSlotDescV1};

use crate::frame::{CAP_RIGHT_ALL, CapHandle};
use types::{MAX_TRACKED_REVOKED_EPOCHS, NONE_IDX};

/// Bounded generational seL4-CDT capability table supporting O(1) mint/walk/validate,
/// zero-allocation zero-stack O(k) cascading `clunk` revocation, `parent_generation`
/// cross-generation ABA protection, and permanent retirement at `generation == u32::MAX`.
#[derive(Debug, Clone)]
pub struct CapTable {
    pub(super) slots: Vec<CapSlotEntry>,
    max_slots: usize,
    initial_generation: u32,
    pub(super) free_head: u32,
    pub(super) min_live_epoch: u32,
    pub(super) revoked_epochs: [u32; MAX_TRACKED_REVOKED_EPOCHS],
    pub(super) revoked_epoch_count: usize,
}

impl Default for CapTable {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_CAP_TABLE_CAPACITY)
    }
}

impl CapTable {
    #[must_use]
    pub fn with_capacity(max_slots: usize) -> Self {
        Self::with_initial_generation(max_slots, 1)
    }

    /// Construct a fresh capability table with a configurable starting generation (`>= 1`),
    /// allowing boundary verification at `u32::MAX` without exposing any live-slot mutation backdoor.
    #[must_use]
    pub fn with_initial_generation(max_slots: usize, initial_generation: u32) -> Self {
        Self {
            slots: Vec::new(),
            max_slots: max_slots.max(1).min((u32::MAX - 1) as usize),
            initial_generation: initial_generation.max(1),
            free_head: NONE_IDX,
            min_live_epoch: 0,
            revoked_epochs: [0u32; MAX_TRACKED_REVOKED_EPOCHS],
            revoked_epoch_count: 0,
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    #[must_use]
    pub fn is_epoch_revoked(&self, epoch: u32) -> bool {
        if epoch < self.min_live_epoch {
            return true;
        }
        self.revoked_epochs[..self.revoked_epoch_count].contains(&epoch)
    }

    /// O(1) slot allocator pulling from intrusive `free_head` before growing up to `max_slots`.
    fn alloc_slot_index(&mut self) -> Result<(usize, u32), CapTableError> {
        while self.free_head != NONE_IDX {
            let idx = self.free_head as usize;
            let Some(slot) = self.slots.get(idx) else {
                self.free_head = NONE_IDX;
                break;
            };
            self.free_head = slot.next_free;
            if !slot.is_live() && !slot.is_retired_exhausted() {
                return Ok((idx, slot.generation));
            }
        }
        if self.slots.len() >= self.max_slots {
            return Err(CapTableError::TableFull);
        }
        let idx = self.slots.len();
        Ok((idx, self.initial_generation))
    }

    fn link_child(&mut self, parent_idx: usize, child_idx: usize) {
        let old_first = self.slots[parent_idx].first_child;
        let child_u32 = child_idx as u32;
        self.slots[child_idx].parent_idx = parent_idx as u32;
        self.slots[child_idx].prev_sibling = NONE_IDX;
        self.slots[child_idx].next_sibling = old_first;
        if old_first != NONE_IDX {
            self.slots[old_first as usize].prev_sibling = child_u32;
        }
        self.slots[parent_idx].first_child = child_u32;
    }

    pub(super) fn unlink_from_parent(&mut self, idx: usize) {
        let parent = self.slots[idx].parent_idx;
        let prev = self.slots[idx].prev_sibling;
        let next = self.slots[idx].next_sibling;
        if parent != NONE_IDX {
            let p = parent as usize;
            if prev == NONE_IDX {
                if self.slots[p].first_child == idx as u32 {
                    self.slots[p].first_child = next;
                }
            } else {
                self.slots[prev as usize].next_sibling = next;
            }
            if next != NONE_IDX {
                self.slots[next as usize].prev_sibling = prev;
            }
        }
        self.slots[idx].parent_idx = NONE_IDX;
        self.slots[idx].prev_sibling = NONE_IDX;
        self.slots[idx].next_sibling = NONE_IDX;
    }

    /// Mint a new root capability slot returning only `(cap_id, generation)` with ZERO heap allocation
    /// (empty `mime_type`, ideal for Ring 0/1 binary governance permits).
    pub fn mint_root_id(
        &mut self,
        object_ref: u64,
        len_bytes: u64,
        rights: u32,
        owner_domain_id: u32,
        revocation_epoch: u32,
        cap_kind: u16,
    ) -> Result<(u64, u32), CapTableError> {
        if self.is_epoch_revoked(revocation_epoch) {
            return Err(CapTableError::EpochRevoked);
        }
        let (idx, generation) = self.alloc_slot_index()?;
        let cap_id = (idx as u64) + 1;
        let masked_rights = rights & CAP_RIGHT_ALL;
        let entry = CapSlotEntry {
            cap_id,
            parent_cap_id: 0,
            parent_generation: 0,
            object_ref,
            len_bytes,
            generation,
            rights_mask: masked_rights,
            owner_domain_id,
            revocation_epoch,
            cap_kind,
            flags: CAP_FLAG_LIVE,
            mime_type: String::new(),
            parent_idx: NONE_IDX,
            first_child: NONE_IDX,
            next_sibling: NONE_IDX,
            prev_sibling: NONE_IDX,
            next_free: NONE_IDX,
        };
        if idx < self.slots.len() {
            self.slots[idx] = entry;
        } else {
            self.slots.push(entry);
        }
        Ok((cap_id, generation))
    }

    /// Mint a new root capability handle (`parent_cap_id == 0`, `parent_generation == 0`).
    // ALLOW_REASON: mirrors 1:1 kernel ABI CapSlotDescV1 root descriptor fields without heap wrapper.
    #[allow(clippy::too_many_arguments)]
    pub fn mint_root(
        &mut self,
        object_ref: u64,
        len_bytes: u64,
        rights: u32,
        owner_domain_id: u32,
        revocation_epoch: u32,
        cap_kind: u16,
        mime_type: &str,
    ) -> Result<CapHandle, CapTableError> {
        if self.is_epoch_revoked(revocation_epoch) {
            return Err(CapTableError::EpochRevoked);
        }
        let (idx, generation) = self.alloc_slot_index()?;
        let cap_id = (idx as u64) + 1;
        let masked_rights = rights & CAP_RIGHT_ALL;
        let entry = CapSlotEntry {
            cap_id,
            parent_cap_id: 0,
            parent_generation: 0,
            object_ref,
            len_bytes,
            generation,
            rights_mask: masked_rights,
            owner_domain_id,
            revocation_epoch,
            cap_kind,
            flags: CAP_FLAG_LIVE,
            mime_type: mime_type.to_owned(),
            parent_idx: NONE_IDX,
            first_child: NONE_IDX,
            next_sibling: NONE_IDX,
            prev_sibling: NONE_IDX,
            next_free: NONE_IDX,
        };
        if idx < self.slots.len() {
            self.slots[idx] = entry;
        } else {
            self.slots.push(entry);
        }
        Ok(CapHandle::new(
            cap_id,
            generation,
            masked_rights,
            len_bytes,
            mime_type,
        ))
    }

    /// 9P Fid `walk`: derive an attenuated child capability handle bound to `(parent.id, parent.generation)`.
    pub fn walk(
        &mut self,
        parent: &CapHandle,
        keep_rights: u32,
        mime_type_override: Option<&str>,
    ) -> Result<CapHandle, CapTableError> {
        let parent_entry = self.validate(parent, 0)?.clone();
        let parent_idx =
            usize::try_from(parent_entry.cap_id - 1).map_err(|_| CapTableError::InvalidCapId)?;
        let child_rights = parent_entry.rights_mask & parent.rights & keep_rights & CAP_RIGHT_ALL;
        let (idx, generation) = self.alloc_slot_index()?;
        let cap_id = (idx as u64) + 1;
        let mime = mime_type_override
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| parent_entry.mime_type.clone());
        let entry = CapSlotEntry {
            cap_id,
            parent_cap_id: parent_entry.cap_id,
            parent_generation: parent_entry.generation,
            object_ref: parent_entry.object_ref,
            len_bytes: parent_entry.len_bytes,
            generation,
            rights_mask: child_rights,
            owner_domain_id: parent_entry.owner_domain_id,
            revocation_epoch: parent_entry.revocation_epoch,
            cap_kind: parent_entry.cap_kind,
            flags: CAP_FLAG_LIVE,
            mime_type: mime.clone(),
            parent_idx: NONE_IDX,
            first_child: NONE_IDX,
            next_sibling: NONE_IDX,
            prev_sibling: NONE_IDX,
            next_free: NONE_IDX,
        };
        if idx < self.slots.len() {
            self.slots[idx] = entry;
        } else {
            self.slots.push(entry);
        }
        self.link_child(parent_idx, idx);
        Ok(CapHandle::new(
            cap_id,
            generation,
            child_rights,
            parent_entry.len_bytes,
            &mime,
        ))
    }

    /// Zero-allocation O(1) validation by raw `(cap_id, generation, handle_rights, required_rights)`.
    pub fn validate_by_id(
        &self,
        cap_id: u64,
        generation: u32,
        handle_rights: u32,
        required_rights: u32,
    ) -> Result<&CapSlotEntry, CapTableError> {
        if cap_id == 0 {
            return Err(CapTableError::InvalidCapId);
        }
        let idx = usize::try_from(cap_id - 1).map_err(|_| CapTableError::InvalidCapId)?;
        let slot = self.slots.get(idx).ok_or(CapTableError::InvalidCapId)?;
        if slot.is_retired_exhausted() {
            return Err(CapTableError::RetiredExhausted);
        }
        if !slot.is_live() {
            return Err(CapTableError::Revoked);
        }
        if slot.generation != generation {
            return Err(CapTableError::StaleGeneration);
        }
        if self.is_epoch_revoked(slot.revocation_epoch) {
            return Err(CapTableError::EpochRevoked);
        }
        if slot.parent_cap_id != 0
            && let Ok(p_idx) = usize::try_from(slot.parent_cap_id - 1)
            && let Some(parent) = self.slots.get(p_idx)
            && (!parent.is_live() || parent.generation != slot.parent_generation)
        {
            return Err(CapTableError::Revoked);
        }
        let effective_rights = slot.rights_mask & handle_rights;
        if (effective_rights & required_rights) != required_rights {
            return Err(CapTableError::InsufficientRights);
        }
        Ok(slot)
    }

    /// Validate a [`CapHandle`] in O(1) time against slot liveness, generation, parent generation,
    /// epoch, and rights.
    pub fn validate(
        &self,
        handle: &CapHandle,
        required_rights: u32,
    ) -> Result<&CapSlotEntry, CapTableError> {
        self.validate_by_id(handle.id, handle.generation, handle.rights, required_rights)
    }

    /// Export a sealed 64-byte `#[repr(C)]` [`CapSlotDescV1`] for slot `cap_id`.
    #[must_use]
    pub fn export_abi_slot(&self, cap_id: u64) -> Option<CapSlotDescV1> {
        let idx = usize::try_from(cap_id.checked_sub(1)?).ok()?;
        self.slots.get(idx).map(CapSlotEntry::to_abi_desc)
    }
}

impl CapRevocationCheckPort for CapTable {
    fn verify_cap_live(&self, cap_id: u64, generation: u32, min_rights: u32) -> bool {
        self.validate_by_id(cap_id, generation, CAP_RIGHT_ALL, min_rights)
            .is_ok()
    }
}
