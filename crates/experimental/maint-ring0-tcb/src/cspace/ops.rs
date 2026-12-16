//! Capability space operations: mint, lookup, revoke cascade, delete, retype-install.

use maint_ring0_abi::cap_obj::rights_mask_allowed_for_kind;
use maint_ring0_abi::constants::RING0_CAP_FLAG_LIVE;
use maint_ring0_abi::error::KernelErrorCode;

use super::cdt::Cdt;
use super::cnode::CNode;
use super::types::{CapEntry, NO_CAP};

/// Fixed-capacity capability space combining a CNode and its capability derivation tree.
#[derive(Debug, Clone)]
pub struct CapSpace<const N: usize, const E: usize = N> {
    cnode: CNode<N>,
    cdt: Cdt<E>,
    revocation_epoch: u64,
}

impl<const N: usize, const E: usize> Default for CapSpace<N, E> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize, const E: usize> CapSpace<N, E> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            cnode: CNode::new(),
            cdt: Cdt::new(),
            revocation_epoch: 1,
        }
    }

    #[must_use]
    pub const fn revocation_epoch(&self) -> u64 {
        self.revocation_epoch
    }

    #[must_use]
    pub fn live_count(&self) -> usize {
        self.cnode.live_count()
    }

    #[must_use]
    pub fn lookup(&self, cap_id: u32, generation: u32) -> Option<&CapEntry> {
        self.cnode.lookup_generation(cap_id, generation)
    }

    /// Install a root (non-derived) capability (kernel retype / initial CSpace setup).
    pub fn install_root(&mut self, mut entry: CapEntry) -> Result<CapEntry, KernelErrorCode> {
        entry.parent_cap_id = NO_CAP;
        entry.parent_generation = 0;
        entry.flags = (entry.flags & !RING0_CAP_FLAG_LIVE) | RING0_CAP_FLAG_LIVE;
        if entry.revocation_epoch == 0 {
            entry.revocation_epoch = self.revocation_epoch;
        }
        self.cnode.allocate(entry)
    }

    /// Mint a derived capability from a live parent: rights can only shrink, kind/object
    /// are inherited, and the child is linked into the CDT.
    pub fn mint(
        &mut self,
        parent_cap_id: u32,
        parent_generation: u32,
        requested_rights: u32,
        badge: u64,
    ) -> Result<CapEntry, KernelErrorCode> {
        let parent = *self
            .cnode
            .lookup_generation(parent_cap_id, parent_generation)
            .ok_or(KernelErrorCode::SlotNotFound)?;
        if (requested_rights & !parent.rights) != 0 {
            return Err(KernelErrorCode::InvalidRights);
        }
        let allowed =
            rights_mask_allowed_for_kind(parent.kind).ok_or(KernelErrorCode::InvalidObjectKind)?;
        if requested_rights == 0 || (requested_rights & !allowed) != 0 {
            return Err(KernelErrorCode::InvalidRights);
        }
        let child = CapEntry {
            cap_id: NO_CAP,
            generation: 0,
            kind: parent.kind,
            owner_domain_id: parent.owner_domain_id,
            rights: requested_rights,
            flags: RING0_CAP_FLAG_LIVE,
            badge,
            object_ref: parent.object_ref,
            parent_cap_id: parent.cap_id,
            parent_generation: parent.generation,
            revocation_epoch: parent.revocation_epoch,
            uri_sha256_prefix: parent.uri_sha256_prefix,
        };
        let allocated = self.cnode.allocate(child)?;
        if let Err(err) = self.cdt.add_child(
            parent.cap_id,
            parent.generation,
            allocated.cap_id,
            allocated.generation,
        ) {
            let _ = self
                .cnode
                .retire_slot(allocated.cap_id, self.revocation_epoch);
            return Err(err);
        }
        Ok(allocated)
    }

    /// Revoke the target capability and every live descendant (fixed-point, zero-alloc, O(K)).
    /// Returns the number of revoked capabilities including the target.
    pub fn revoke(
        &mut self,
        cap_id: u32,
        generation: u32,
        epoch: u64,
    ) -> Result<usize, KernelErrorCode> {
        let target = *self
            .cnode
            .lookup_generation(cap_id, generation)
            .ok_or(KernelErrorCode::SlotNotFound)?;
        let mut descendants = [0u32; 64];
        let count = if N > 1 {
            self.cdt.collect_descendants(
                target.cap_id,
                target.generation,
                descendants.len().min(N - 1),
                &mut descendants,
            )?
        } else {
            0
        };
        let mut revoked = 0usize;
        for child_id in &descendants[..count] {
            let Some(child) = self.cnode.lookup(*child_id).copied() else {
                continue;
            };
            if self
                .cnode
                .retire_slot(prev_id(&child), epoch.max(prev_epoch(&child)))
                .is_ok()
            {
                let _ = self.cdt.remove_edges_for(NO_CAP, *child_id);
                revoked += 1;
            }
        }
        let _ = self
            .cnode
            .retire_slot(target.cap_id, epoch.max(target.revocation_epoch))?;
        self.cdt.remove_edges_for(target.cap_id, target.cap_id);
        self.revocation_epoch = self.revocation_epoch.saturating_add(1);
        Ok(revoked.saturating_add(1))
    }

    /// Delete a single capability after revoking all descendants (seL4 `cteDelete`).
    pub fn delete(&mut self, cap_id: u32, generation: u32) -> Result<usize, KernelErrorCode> {
        let epoch = self.revocation_epoch;
        self.revoke(cap_id, generation, epoch)
    }

    /// Kernel permit check: O(1) generation + liveness + minimum-rights verification.
    #[must_use]
    pub fn verify_cap_live(&self, cap_id: u32, generation: u32, min_rights: u32) -> bool {
        match self.cnode.lookup_generation(cap_id, generation) {
            Some(entry) => (entry.rights & min_rights) == min_rights,
            None => false,
        }
    }
}

const fn prev_id(entry: &CapEntry) -> u32 {
    entry.cap_id
}

const fn prev_epoch(entry: &CapEntry) -> u64 {
    entry.revocation_epoch
}
