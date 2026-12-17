//! Capability Derivation Tree (CDT) stored as an O(1) intrusive index-linked tree
//! with exact 16-byte cache-aligned `CdtNode` (4 nodes per 64 B cache line, zero heap).

use os_abi::error::KernelErrorCode;

const NONE: u16 = u16::MAX;

#[repr(C, align(16))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CdtNode {
    parent_gen: u32,
    child_gen: u32,
    parent: u16,
    first_child: u16,
    prev_sibling: u16,
    next_sibling: u16,
}

const _: () = {
    assert!(core::mem::size_of::<CdtNode>() == 16);
    assert!(core::mem::align_of::<CdtNode>() == 16);
};

impl CdtNode {
    const fn empty() -> Self {
        Self {
            parent_gen: 0,
            child_gen: 0,
            parent: NONE,
            first_child: NONE,
            prev_sibling: NONE,
            next_sibling: NONE,
        }
    }

    #[inline(always)]
    const fn has_parent(self) -> bool {
        self.parent != NONE
    }
}

/// Fixed-capacity intrusive derivation tree (bounded by `MAX_EDGES`, zero heap allocation).
/// Slot indices map directly from `cap_id - 1` for O(1) insertion, unlink, and O(K) traversal.
#[derive(Debug, Clone)]
pub struct Cdt<const MAX_EDGES: usize> {
    nodes: [CdtNode; MAX_EDGES],
    live_edges: usize,
}

impl<const MAX_EDGES: usize> Default for Cdt<MAX_EDGES> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_EDGES: usize> Cdt<MAX_EDGES> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            nodes: [const { CdtNode::empty() }; MAX_EDGES],
            live_edges: 0,
        }
    }

    #[must_use]
    pub const fn live_edges(&self) -> usize {
        self.live_edges
    }

    #[must_use]
    pub const fn capacity(&self) -> usize {
        MAX_EDGES
    }

    #[inline(always)]
    fn slot_index(cap_id: u32) -> Option<usize> {
        if cap_id == 0 {
            return None;
        }
        let idx = (cap_id as usize).wrapping_sub(1);
        if idx < MAX_EDGES && idx < usize::from(NONE) {
            Some(idx)
        } else {
            None
        }
    }

    /// Link `child_cap_id` under `(parent_cap_id, parent_generation)` in O(1) time.
    /// Rejects self-parenting, duplicate parent links, out-of-range ids, and ancestor cycles.
    pub fn add_child(
        &mut self,
        parent_cap_id: u32,
        parent_generation: u32,
        child_cap_id: u32,
        child_generation: u32,
    ) -> Result<(), KernelErrorCode> {
        if parent_cap_id == 0 || child_cap_id == 0 || parent_cap_id == child_cap_id {
            return Err(KernelErrorCode::InvalidCdtParent);
        }
        let Some(p_idx) = Self::slot_index(parent_cap_id) else {
            return Err(KernelErrorCode::CdtQueueFull);
        };
        let Some(c_idx) = Self::slot_index(child_cap_id) else {
            return Err(KernelErrorCode::CdtQueueFull);
        };
        if self.nodes[c_idx].has_parent() {
            return Err(KernelErrorCode::InvalidCdtParent);
        }
        // O(1) fast-path: a child with no subtree cannot be an ancestor of `parent`.
        if self.nodes[c_idx].first_child != NONE {
            let mut cur = p_idx;
            let mut steps = 0usize;
            while steps < MAX_EDGES && self.nodes[cur].has_parent() {
                let next = usize::from(self.nodes[cur].parent);
                if next == c_idx {
                    return Err(KernelErrorCode::InvalidCdtParent);
                }
                if next >= MAX_EDGES {
                    return Err(KernelErrorCode::CorruptCdt);
                }
                cur = next;
                steps += 1;
            }
        }
        let p_u16 = p_idx as u16;
        let c_u16 = c_idx as u16;
        let old_head = self.nodes[p_idx].first_child;
        let child = &mut self.nodes[c_idx];
        child.parent = p_u16;
        child.parent_gen = parent_generation;
        child.child_gen = child_generation;
        child.prev_sibling = NONE;
        child.next_sibling = old_head;
        if old_head != NONE {
            let head_idx = usize::from(old_head);
            if head_idx < MAX_EDGES {
                self.nodes[head_idx].prev_sibling = c_u16;
            }
        }
        self.nodes[p_idx].first_child = c_u16;
        self.live_edges = self.live_edges.saturating_add(1);
        Ok(())
    }

    /// Collect direct live children of `(parent_cap_id, parent_generation)` into `out`.
    /// Returns the number of children written; fails closed if `out` is too small.
    pub fn direct_children(
        &self,
        parent_cap_id: u32,
        parent_generation: u32,
        out: &mut [u32],
    ) -> Result<usize, KernelErrorCode> {
        let Some(p_idx) = Self::slot_index(parent_cap_id) else {
            return Ok(0);
        };
        let p_u16 = p_idx as u16;
        let mut count = 0usize;
        let mut cur = self.nodes[p_idx].first_child;
        let mut steps = 0usize;
        while cur != NONE && steps < MAX_EDGES {
            let c_idx = usize::from(cur);
            if c_idx >= MAX_EDGES {
                return Err(KernelErrorCode::CorruptCdt);
            }
            let node = &self.nodes[c_idx];
            if node.parent == p_u16 && node.parent_gen == parent_generation {
                if count >= out.len() {
                    return Err(KernelErrorCode::CdtQueueFull);
                }
                out[count] = (c_idx + 1) as u32;
                count += 1;
            }
            cur = node.next_sibling;
            steps += 1;
        }
        Ok(count)
    }

    fn unlink_from_parent(&mut self, c_idx: usize) -> bool {
        if !self.nodes[c_idx].has_parent() {
            return false;
        }
        let p_idx = usize::from(self.nodes[c_idx].parent);
        let prev = self.nodes[c_idx].prev_sibling;
        let next = self.nodes[c_idx].next_sibling;
        if prev != NONE {
            let prev_idx = usize::from(prev);
            if prev_idx < MAX_EDGES {
                self.nodes[prev_idx].next_sibling = next;
            }
        } else if p_idx < MAX_EDGES && self.nodes[p_idx].first_child == c_idx as u16 {
            self.nodes[p_idx].first_child = next;
        }
        if next != NONE {
            let next_idx = usize::from(next);
            if next_idx < MAX_EDGES {
                self.nodes[next_idx].prev_sibling = prev;
            }
        }
        let node = &mut self.nodes[c_idx];
        node.parent = NONE;
        node.parent_gen = 0;
        node.child_gen = 0;
        node.prev_sibling = NONE;
        node.next_sibling = NONE;
        self.live_edges = self.live_edges.saturating_sub(1);
        true
    }

    fn detach_children(&mut self, p_idx: usize) -> usize {
        let mut removed = 0usize;
        let mut steps = 0usize;
        while steps < MAX_EDGES {
            let head = self.nodes[p_idx].first_child;
            if head == NONE {
                break;
            }
            let c_idx = usize::from(head);
            if c_idx >= MAX_EDGES {
                self.nodes[p_idx].first_child = NONE;
                break;
            }
            if self.unlink_from_parent(c_idx) {
                removed += 1;
            } else {
                self.nodes[p_idx].first_child = NONE;
                break;
            }
            steps += 1;
        }
        removed
    }

    /// Remove all edges targeting `child_cap_id` or parented by `parent_cap_id` in O(deg).
    pub fn remove_edges_for(&mut self, parent_cap_id: u32, child_cap_id: u32) -> usize {
        let mut removed = 0usize;
        let child_slot = Self::slot_index(child_cap_id);
        if let Some(c_idx) = child_slot {
            if self.unlink_from_parent(c_idx) {
                removed += 1;
            }
            removed += self.detach_children(c_idx);
        }
        if let Some(p_idx) = Self::slot_index(parent_cap_id)
            && Some(p_idx) != child_slot
        {
            removed += self.detach_children(p_idx);
        }
        removed
    }

    /// Bulk O(K) subtree teardown after `collect_descendants`: unlinks `root_cap_id` from its
    /// parent once, then linearly resets `root` and every collected 16-byte descendant node.
    #[inline]
    pub fn detach_collected_subtree(&mut self, root_cap_id: u32, descendants: &[u32]) -> usize {
        if self.live_edges == 0 {
            return 0;
        }
        let mut removed = 0usize;
        if let Some(r_idx) = Self::slot_index(root_cap_id) {
            if self.unlink_from_parent(r_idx) {
                removed += 1;
            }
            self.nodes[r_idx] = CdtNode::empty();
        }
        let mut edge_drops = 0usize;
        for &cid in descendants {
            if let Some(c_idx) = Self::slot_index(cid) {
                if self.nodes[c_idx].has_parent() {
                    edge_drops += 1;
                }
                self.nodes[c_idx] = CdtNode::empty();
            }
        }
        self.live_edges = self.live_edges.saturating_sub(edge_drops);
        removed.saturating_add(edge_drops)
    }

    /// Zero-allocation O(K) BFS revocation traversal using `out` itself as the frontier
    /// (zero extra stack queues, no recursion); exceeds-capacity trees fail closed.
    pub fn collect_descendants(
        &self,
        root_cap_id: u32,
        root_generation: u32,
        capacity: usize,
        out: &mut [u32],
    ) -> Result<usize, KernelErrorCode> {
        if self.live_edges == 0 {
            return Ok(0);
        }
        let Some(root_idx) = Self::slot_index(root_cap_id) else {
            return Ok(0);
        };
        let limit = capacity.min(out.len());
        let mut found = 0usize;
        let mut total_steps = 0usize;
        let root_u16 = root_idx as u16;
        let mut cur = self.nodes[root_idx].first_child;
        while cur != NONE {
            if total_steps >= MAX_EDGES {
                return Err(KernelErrorCode::CorruptCdt);
            }
            total_steps += 1;
            let c_idx = usize::from(cur);
            if c_idx >= MAX_EDGES {
                return Err(KernelErrorCode::CorruptCdt);
            }
            let node = self.nodes[c_idx];
            if node.parent == root_u16 && node.parent_gen == root_generation {
                if found >= limit {
                    return Err(KernelErrorCode::CdtQueueFull);
                }
                out[found] = (c_idx + 1) as u32;
                found += 1;
            }
            cur = node.next_sibling;
        }
        let mut cursor = 0usize;
        while cursor < found {
            let parent_id = out[cursor];
            cursor += 1;
            let Some(p_idx) = Self::slot_index(parent_id) else {
                continue;
            };
            let p_u16 = p_idx as u16;
            let p_gen = self.nodes[p_idx].child_gen;
            let mut child_cur = self.nodes[p_idx].first_child;
            while child_cur != NONE {
                if total_steps >= MAX_EDGES {
                    return Err(KernelErrorCode::CorruptCdt);
                }
                total_steps += 1;
                let c_idx = usize::from(child_cur);
                if c_idx >= MAX_EDGES {
                    return Err(KernelErrorCode::CorruptCdt);
                }
                let node = self.nodes[c_idx];
                if node.parent == p_u16 && node.parent_gen == p_gen {
                    if found >= limit {
                        return Err(KernelErrorCode::CdtQueueFull);
                    }
                    out[found] = (c_idx + 1) as u32;
                    found += 1;
                }
                child_cur = node.next_sibling;
            }
        }
        Ok(found)
    }
}
