//! Single-pass flat complete-subtree RFC 6962 Merkle slab (`FlatMerkleTree`) enabling
//! `O(log N)` zero-hash inclusion proofs for power-of-two subtrees and logarithmic boundary proofs.

use alloc::vec::Vec;

use super::{
    Hash32, MerkleInclusionProof, MerkleProofStep, hash_node, hash32_to_hex, largest_pow2_lt,
};

/// Contiguous multi-level RFC 6962 Merkle slab built in a single `O(N)` pass (`<= 2*N` nodes).
///
/// Level `h` stores complete power-of-two subtree roots of width `2^h`, so any aligned
/// `2^h`-leaf subtree resolves in `O(1)` with **zero** extra SHA-256 invocations.
#[derive(Debug, Clone)]
pub struct FlatMerkleTree {
    nodes: Vec<Hash32>,
    level_offsets: [usize; 65],
    max_level: usize,
    leaf_count: usize,
    root: Hash32,
}

impl FlatMerkleTree {
    /// Build a complete flat RFC 6962 Merkle slab in one bottom-up pass (`<= N - 1` SHA-256 hashes).
    #[must_use]
    pub fn from_leaves(leaves: &[Hash32]) -> Self {
        let leaf_count = leaves.len();
        if leaf_count == 0 {
            return Self {
                nodes: Vec::new(),
                level_offsets: [0; 65],
                max_level: 0,
                leaf_count: 0,
                root: super::empty_merkle_root(),
            };
        }

        let mut nodes = Vec::with_capacity(leaf_count.saturating_mul(2));
        let mut level_offsets = [0usize; 65];
        let mut level_lens = [0usize; 65];

        level_offsets[0] = 0;
        level_lens[0] = leaf_count;
        nodes.extend_from_slice(leaves);

        let mut level = 0usize;
        while level_lens[level] >= 2 && level + 1 < 64 {
            let prev_off = level_offsets[level];
            let pairs = level_lens[level] >> 1;
            let next_off = nodes.len();
            level_offsets[level + 1] = next_off;
            level_lens[level + 1] = pairs;
            for p in 0..pairs {
                let left = nodes[prev_off + (p << 1)];
                let right = nodes[prev_off + (p << 1) + 1];
                nodes.push(hash_node(&left, &right));
            }
            level += 1;
        }

        let mut tree = Self {
            nodes,
            level_offsets,
            max_level: level,
            leaf_count,
            root: [0u8; 32],
        };
        tree.root = tree.range_root(0, leaf_count);
        tree
    }

    #[inline]
    #[must_use]
    pub const fn leaf_count(&self) -> usize {
        self.leaf_count
    }

    #[inline]
    #[must_use]
    pub const fn root(&self) -> Hash32 {
        self.root
    }

    /// Compute the exact RFC 6962 Merkle Tree Hash for `[lo..hi]` where `lo` is aligned to the
    /// largest power-of-two chunk inside `hi - lo` (`O(1)` for aligned powers of two, `O(log N)` worst-case).
    #[must_use]
    pub fn range_root(&self, lo: usize, hi: usize) -> Hash32 {
        if lo >= hi || hi > self.leaf_count {
            return super::empty_merkle_root();
        }
        let mut len = hi - lo;
        if len == 1 {
            return self.nodes[lo];
        }
        // Decompose `[lo..hi]` into maximal aligned power-of-two complete subtrees (left to right),
        // then fold right-to-left exactly per RFC 6962 §2.1.
        let mut peaks = [[0u8; 32]; 64];
        let mut peak_cnt = 0usize;
        let mut current_idx = lo;
        while len > 0 {
            let mut node_height = (usize::BITS - 1 - len.leading_zeros()) as usize;
            if current_idx > 0 {
                let align_height = current_idx.trailing_zeros() as usize;
                if align_height < node_height {
                    node_height = align_height;
                }
            }
            if node_height > self.max_level {
                node_height = self.max_level;
            }
            let block_idx = current_idx >> node_height;
            let node = self.nodes[self.level_offsets[node_height] + block_idx];
            peaks[peak_cnt] = node;
            peak_cnt += 1;
            let step = 1usize << node_height;
            current_idx += step;
            len -= step;
        }
        let mut acc = peaks[peak_cnt - 1];
        let mut i = peak_cnt - 1;
        while i > 0 {
            i -= 1;
            acc = hash_node(&peaks[i], &acc);
        }
        acc
    }

    /// Generate an RFC 6962 §2.1.1 inclusion proof for `leaf_index` in `O(log N)` time.
    /// For power-of-two tree sizes this performs **zero** SHA-256 computations!
    #[must_use]
    pub fn generate_inclusion_proof(&self, leaf_index: usize) -> Option<MerkleInclusionProof> {
        if leaf_index >= self.leaf_count {
            return None;
        }
        let mut raw_steps = [(false, [0u8; 32]); 64];
        let mut step_count = 0usize;
        let mut lo = 0usize;
        let mut hi = self.leaf_count;
        let mut idx = leaf_index;
        while hi - lo > 1 && step_count < raw_steps.len() {
            let subtree_size = hi - lo;
            let left_subtree_size = largest_pow2_lt(subtree_size);
            if idx < left_subtree_size {
                let right_root = self.range_root(lo + left_subtree_size, hi);
                raw_steps[step_count] = (false, right_root);
                hi = lo + left_subtree_size;
            } else {
                let left_root = self.range_root(lo, lo + left_subtree_size);
                raw_steps[step_count] = (true, left_root);
                lo += left_subtree_size;
                idx -= left_subtree_size;
            }
            step_count += 1;
        }
        let mut steps = Vec::with_capacity(step_count);
        for &(sibling_is_left, ref sibling_hash) in raw_steps[..step_count].iter().rev() {
            steps.push(MerkleProofStep {
                sibling_is_left,
                sibling_hex: hash32_to_hex(sibling_hash),
            });
        }
        Some(MerkleInclusionProof {
            leaf_index,
            tree_size: self.leaf_count,
            root_hex: hash32_to_hex(&self.root),
            steps,
        })
    }
}
