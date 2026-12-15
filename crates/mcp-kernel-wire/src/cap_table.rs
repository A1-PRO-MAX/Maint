//! Generational 9P Fid / OCap [`CapTable`] with mathematically ABA-free slot retirement
//! and recursive parent-to-child cascading revocation, mapped 1:1 to `maint_rustos_abi::CapSlotDescV1`.

use alloc::borrow::ToOwned;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use maint_rustos_abi::{
    CAP_FLAG_LIVE, CAP_FLAG_RETIRED_EXHAUSTED, CAP_FLAG_REVOKED, CapSlotDescV1,
};

use crate::frame::{CAP_RIGHT_ALL, CapHandle};

/// Default bounded capacity of a kernel domain capability table.
pub const DEFAULT_CAP_TABLE_CAPACITY: usize = 256;

/// Typed errors returned by [`CapTable`] operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapTableError {
    TableFull,
    InvalidCapId,
    StaleGeneration,
    Revoked,
    RetiredExhausted,
    EpochRevoked,
    InsufficientRights,
}

impl fmt::Display for CapTableError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TableFull => write!(f, "kernel capability table full"),
            Self::InvalidCapId => write!(f, "invalid capability slot id"),
            Self::StaleGeneration => write!(f, "stale capability handle generation"),
            Self::Revoked => write!(f, "capability handle has been revoked"),
            Self::RetiredExhausted => {
                write!(
                    f,
                    "capability slot generation exhausted (permanently retired)"
                )
            }
            Self::EpochRevoked => write!(f, "capability revocation epoch has been invalidated"),
            Self::InsufficientRights => write!(f, "capability handle lacks required rights"),
        }
    }
}

/// In-kernel capability table entry mirroring [`CapSlotDescV1`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapSlotEntry {
    pub cap_id: u64,
    pub parent_cap_id: u64,
    pub object_ref: u64,
    pub len_bytes: u64,
    pub generation: u32,
    pub rights_mask: u32,
    pub owner_domain_id: u32,
    pub revocation_epoch: u32,
    pub cap_kind: u16,
    pub flags: u16,
    pub mime_type: String,
}

impl CapSlotEntry {
    #[inline]
    #[must_use]
    pub const fn is_live(&self) -> bool {
        (self.flags & CAP_FLAG_LIVE) != 0
            && (self.flags & (CAP_FLAG_REVOKED | CAP_FLAG_RETIRED_EXHAUSTED)) == 0
    }

    #[inline]
    #[must_use]
    pub const fn is_retired_exhausted(&self) -> bool {
        (self.flags & CAP_FLAG_RETIRED_EXHAUSTED) != 0
    }

    /// Export a sealed 64-byte `#[repr(C)]` [`CapSlotDescV1`] for Ring 0/1 ABI inspection.
    #[must_use]
    pub fn to_abi_desc(&self) -> CapSlotDescV1 {
        let mut desc = CapSlotDescV1 {
            cap_id: self.cap_id,
            parent_cap_id: self.parent_cap_id,
            object_ref: self.object_ref,
            len_bytes: self.len_bytes,
            generation: self.generation,
            rights_mask: self.rights_mask,
            owner_domain_id: self.owner_domain_id,
            revocation_epoch: self.revocation_epoch,
            cap_kind: self.cap_kind,
            flags: self.flags,
            reserved: 0,
            slot_crc32c: 0,
            pad: 0,
        };
        desc.seal();
        desc
    }
}

/// Bounded generational capability table supporting 9P Fid `walk` derivation, O(1) validation,
/// `clunk` recursive parent->child revocation, and permanent retirement at `generation == u32::MAX`.
#[derive(Debug, Clone)]
pub struct CapTable {
    slots: Vec<CapSlotEntry>,
    max_slots: usize,
    revoked_epochs: Vec<u32>,
}

impl Default for CapTable {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_CAP_TABLE_CAPACITY)
    }
}

impl CapTable {
    #[must_use]
    pub fn with_capacity(max_slots: usize) -> Self {
        Self {
            slots: Vec::new(),
            max_slots: max_slots.max(1),
            revoked_epochs: Vec::new(),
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
        self.revoked_epochs.contains(&epoch)
    }

    fn alloc_slot_index(&self) -> Result<(usize, u32), CapTableError> {
        for (idx, slot) in self.slots.iter().enumerate() {
            if !slot.is_live() && !slot.is_retired_exhausted() {
                return Ok((idx, slot.generation));
            }
        }
        if self.slots.len() >= self.max_slots {
            return Err(CapTableError::TableFull);
        }
        let idx = self.slots.len();
        Ok((idx, 1))
    }

    /// Mint a new root capability handle (`parent_cap_id == 0`).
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
            object_ref,
            len_bytes,
            generation,
            rights_mask: masked_rights,
            owner_domain_id,
            revocation_epoch,
            cap_kind,
            flags: CAP_FLAG_LIVE,
            mime_type: mime_type.to_owned(),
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

    /// 9P Fid `walk`: derive an attenuated child capability handle bound to `parent`.
    /// Child rights are strictly `parent.rights & keep_rights` (never amplified), and
    /// revoking `parent` cascades to all derived children.
    pub fn walk(
        &mut self,
        parent: &CapHandle,
        keep_rights: u32,
        mime_type_override: Option<&str>,
    ) -> Result<CapHandle, CapTableError> {
        let parent_entry = self.validate(parent, 0)?.clone();
        let child_rights = parent_entry.rights_mask & parent.rights & keep_rights & CAP_RIGHT_ALL;
        let (idx, generation) = self.alloc_slot_index()?;
        let cap_id = (idx as u64) + 1;
        let mime = mime_type_override
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| parent_entry.mime_type.clone());
        let entry = CapSlotEntry {
            cap_id,
            parent_cap_id: parent_entry.cap_id,
            object_ref: parent_entry.object_ref,
            len_bytes: parent_entry.len_bytes,
            generation,
            rights_mask: child_rights,
            owner_domain_id: parent_entry.owner_domain_id,
            revocation_epoch: parent_entry.revocation_epoch,
            cap_kind: parent_entry.cap_kind,
            flags: CAP_FLAG_LIVE,
            mime_type: mime.clone(),
        };
        if idx < self.slots.len() {
            self.slots[idx] = entry;
        } else {
            self.slots.push(entry);
        }
        Ok(CapHandle::new(
            cap_id,
            generation,
            child_rights,
            parent_entry.len_bytes,
            &mime,
        ))
    }

    /// Validate a [`CapHandle`] in O(1) time against slot liveness, generation, epoch, and rights.
    pub fn validate(
        &self,
        handle: &CapHandle,
        required_rights: u32,
    ) -> Result<&CapSlotEntry, CapTableError> {
        if handle.id == 0 {
            return Err(CapTableError::InvalidCapId);
        }
        let idx = usize::try_from(handle.id - 1).map_err(|_| CapTableError::InvalidCapId)?;
        let slot = self.slots.get(idx).ok_or(CapTableError::InvalidCapId)?;
        if slot.is_retired_exhausted() {
            return Err(CapTableError::RetiredExhausted);
        }
        if !slot.is_live() {
            return Err(CapTableError::Revoked);
        }
        if slot.generation != handle.generation {
            return Err(CapTableError::StaleGeneration);
        }
        if self.is_epoch_revoked(slot.revocation_epoch) {
            return Err(CapTableError::EpochRevoked);
        }
        let effective_rights = slot.rights_mask & handle.rights;
        if (effective_rights & required_rights) != required_rights {
            return Err(CapTableError::InsufficientRights);
        }
        Ok(slot)
    }

    /// Internal helper: revoke a single slot and bump its generation with saturation-to-retire.
    fn revoke_single_index(&mut self, idx: usize) -> bool {
        let Some(slot) = self.slots.get_mut(idx) else {
            return false;
        };
        if !slot.is_live() {
            return false;
        }
        match slot.generation.checked_add(1) {
            Some(next_gen) => {
                slot.generation = next_gen;
                slot.flags = CAP_FLAG_REVOKED;
            }
            None => {
                // Reached u32::MAX: permanently retire slot so generation can NEVER wrap (zero ABA).
                slot.flags = CAP_FLAG_REVOKED | CAP_FLAG_RETIRED_EXHAUSTED;
            }
        }
        true
    }

    /// 9P `clunk` / revoke: invalidate `cap_id` and recursively cascade revocation to every
    /// descendant handle whose `parent_cap_id` chain leads to `cap_id`.
    pub fn clunk(&mut self, cap_id: u64) -> Result<usize, CapTableError> {
        if cap_id == 0 {
            return Err(CapTableError::InvalidCapId);
        }
        let root_idx = usize::try_from(cap_id - 1).map_err(|_| CapTableError::InvalidCapId)?;
        if root_idx >= self.slots.len() {
            return Err(CapTableError::InvalidCapId);
        }
        // Zero-allocation fixed-point cascade revocation (never OOMs in Ring 0 kernel mode).
        let mut revoked_count = usize::from(self.revoke_single_index(root_idx));
        if revoked_count == 0 {
            return Ok(0);
        }
        loop {
            let mut progressed = false;
            for idx in 0..self.slots.len() {
                if !self.slots[idx].is_live() {
                    continue;
                }
                let parent_id = self.slots[idx].parent_cap_id;
                if parent_id != 0
                    && let Ok(p_idx) = usize::try_from(parent_id - 1)
                    && self.slots.get(p_idx).is_some_and(|p| !p.is_live())
                    && self.revoke_single_index(idx)
                {
                    revoked_count += 1;
                    progressed = true;
                }
            }
            if !progressed {
                break;
            }
        }
        Ok(revoked_count)
    }

    /// Revoke an entire session/namespace epoch, cascading across all live capabilities in that epoch.
    pub fn revoke_epoch(&mut self, epoch: u32) -> usize {
        if !self.revoked_epochs.contains(&epoch) {
            self.revoked_epochs.push(epoch);
        }
        let matching_ids: Vec<u64> = self
            .slots
            .iter()
            .filter(|s| s.is_live() && s.revocation_epoch == epoch)
            .map(|s| s.cap_id)
            .collect();
        let mut total = 0usize;
        for id in matching_ids {
            if let Ok(n) = self.clunk(id) {
                total += n;
            }
        }
        total
    }

    /// Force a slot's generation to a specific value (used for boundary verification at `u32::MAX`).
    pub fn set_slot_generation_for_exhaustion_check(
        &mut self,
        cap_id: u64,
        generation: u32,
    ) -> Result<CapHandle, CapTableError> {
        let idx =
            usize::try_from(cap_id.saturating_sub(1)).map_err(|_| CapTableError::InvalidCapId)?;
        let slot = self.slots.get_mut(idx).ok_or(CapTableError::InvalidCapId)?;
        if !slot.is_live() {
            return Err(CapTableError::Revoked);
        }
        slot.generation = generation;
        Ok(CapHandle::new(
            slot.cap_id,
            slot.generation,
            slot.rights_mask,
            slot.len_bytes,
            &slot.mime_type,
        ))
    }

    /// Export a sealed 64-byte `#[repr(C)]` [`CapSlotDescV1`] for slot `cap_id`.
    #[must_use]
    pub fn export_abi_slot(&self, cap_id: u64) -> Option<CapSlotDescV1> {
        let idx = usize::try_from(cap_id.checked_sub(1)?).ok()?;
        self.slots.get(idx).map(CapSlotEntry::to_abi_desc)
    }
}
