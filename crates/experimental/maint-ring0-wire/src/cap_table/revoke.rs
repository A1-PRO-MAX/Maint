//! Zero-allocation O(k) iterative leaf-peeling cascading revocation and bounded epoch revocation.

use maint_ring0_abi::{CAP_FLAG_RETIRED_EXHAUSTED, CAP_FLAG_REVOKED};

use super::types::{MAX_TRACKED_REVOKED_EPOCHS, NONE_IDX};
use super::{CapTable, CapTableError};

impl CapTable {
    /// Internal helper: revoke a single leaf slot, bump generation with saturation-to-retire,
    /// and push reusable slots onto the O(1) intrusive free-list.
    pub(super) fn revoke_single_index(&mut self, idx: usize) -> bool {
        let Some(slot) = self.slots.get_mut(idx) else {
            return false;
        };
        if !slot.is_live() {
            return false;
        }
        slot.first_child = NONE_IDX;
        slot.parent_idx = NONE_IDX;
        slot.next_sibling = NONE_IDX;
        slot.prev_sibling = NONE_IDX;
        match slot.generation.checked_add(1) {
            Some(next_gen) => {
                slot.generation = next_gen;
                slot.flags = CAP_FLAG_REVOKED;
                slot.next_free = self.free_head;
                self.free_head = idx as u32;
            }
            None => {
                // Reached u32::MAX: permanently retire slot so generation can NEVER wrap (zero ABA).
                slot.flags = CAP_FLAG_REVOKED | CAP_FLAG_RETIRED_EXHAUSTED;
                slot.next_free = NONE_IDX;
            }
        }
        true
    }

    /// 9P `clunk` / seL4 CDT revoke: invalidate `cap_id` and every descendant in strict
    /// **zero-allocation, zero-recursion, zero-stack `O(k)`** iterative leaf-peeling order.
    pub fn clunk(&mut self, cap_id: u64) -> Result<usize, CapTableError> {
        if cap_id == 0 {
            return Err(CapTableError::InvalidCapId);
        }
        let root_idx = usize::try_from(cap_id - 1).map_err(|_| CapTableError::InvalidCapId)?;
        if root_idx >= self.slots.len() {
            return Err(CapTableError::InvalidCapId);
        }
        if !self.slots[root_idx].is_live() {
            return Ok(0);
        }
        self.unlink_from_parent(root_idx);

        let mut revoked_count = 0usize;
        let mut cur = root_idx;
        let max_steps = self.slots.len().saturating_mul(2).saturating_add(1);
        let mut steps = 0usize;
        while steps < max_steps {
            steps += 1;
            let first_child = self.slots[cur].first_child;
            if first_child != NONE_IDX {
                cur = first_child as usize;
                continue;
            }
            let parent = self.slots[cur].parent_idx;
            let next_sib = self.slots[cur].next_sibling;
            self.unlink_from_parent(cur);
            if self.revoke_single_index(cur) {
                revoked_count += 1;
            }
            if cur == root_idx {
                break;
            }
            if next_sib != NONE_IDX {
                cur = next_sib as usize;
            } else if parent != NONE_IDX {
                cur = parent as usize;
            } else {
                break;
            }
        }
        Ok(revoked_count)
    }

    /// Revoke an entire session/namespace epoch with ZERO heap allocation, cascading across
    /// all live capabilities in that epoch.
    pub fn revoke_epoch(&mut self, epoch: u32) -> usize {
        if !self.is_epoch_revoked(epoch) {
            if self.revoked_epoch_count < MAX_TRACKED_REVOKED_EPOCHS {
                self.revoked_epochs[self.revoked_epoch_count] = epoch;
                self.revoked_epoch_count += 1;
            } else {
                let next_floor = epoch.saturating_add(1);
                if next_floor > self.min_live_epoch {
                    self.min_live_epoch = next_floor;
                }
            }
        }
        let mut total = 0usize;
        for idx in 0..self.slots.len() {
            if self.slots[idx].is_live() && self.slots[idx].revocation_epoch == epoch {
                let cap_id = self.slots[idx].cap_id;
                if let Ok(n) = self.clunk(cap_id) {
                    total += n;
                }
            }
        }
        total
    }
}
