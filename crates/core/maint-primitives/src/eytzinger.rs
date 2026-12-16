//! `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` cache-friendly Eytzinger search layout
//! (Khuong & Morin, *Array Layouts for Comparison-Based Searching*, ACM JEA 2017) and
//! word-at-a-time [`BitSet64`].

use alloc::vec;
use alloc::vec::Vec;

/// Cache-friendly 1-based BFS Eytzinger array built once from a sorted slice.
///
/// Reduces L2/L3 cache misses on large read-only sorted tables while preserving exact
/// `lower_bound` semantics via branchless traversal and single `trailing_ones` recovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EytzingerIndex<K: Ord + Copy> {
    /// 1-based BFS array (`tree[0]` is unused sentinel; valid nodes occupy `1..=len`).
    tree: Vec<K>,
    /// Original sorted index corresponding to each 1-based BFS node (`orig[0]` unused).
    orig: Vec<u32>,
    len: usize,
}

impl<K: Ord + Copy + Default> EytzingerIndex<K> {
    /// Build an [`EytzingerIndex`] in `O(N)` iterative time from a sorted slice `sorted`.
    ///
    /// Returns an empty index if `sorted` is empty or exceeds `u32::MAX - 1`.
    #[must_use]
    pub fn from_sorted(sorted: &[K]) -> Self {
        let n = sorted.len();
        if n == 0 || u32::try_from(n).is_err() {
            return Self {
                tree: Vec::new(),
                orig: Vec::new(),
                len: 0,
            };
        }
        let mut tree = vec![K::default(); n + 1];
        let mut orig = vec![0u32; n + 1];
        // Iterative in-order traversal over the complete binary tree `1..=n` using a fixed
        // stack (height <= 32 for `n < u32::MAX`, so max live frames <= 64 with zero heap alloc).
        let mut stack = [(0usize, false); 64];
        let mut sp = 1usize;
        stack[0] = (1usize, false);
        let mut cursor = 0usize;
        while sp > 0 {
            sp -= 1;
            let (node, visited_left) = stack[sp];
            if node > n {
                continue;
            }
            if !visited_left {
                if sp < stack.len() {
                    stack[sp] = (node, true);
                    sp += 1;
                }
                let left = node << 1;
                if left <= n && sp < stack.len() {
                    stack[sp] = (left, false);
                    sp += 1;
                }
            } else {
                if let Some(&val) = sorted.get(cursor) {
                    tree[node] = val;
                    orig[node] = cursor as u32;
                    cursor += 1;
                }
                let right = (node << 1) | 1;
                if right <= n && sp < stack.len() {
                    stack[sp] = (right, false);
                    sp += 1;
                }
            }
        }
        Self { tree, orig, len: n }
    }
}

impl<K: Ord + Copy> EytzingerIndex<K> {
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Return the original sorted index of the first element `>= key` (`lower_bound`).
    #[inline]
    #[must_use]
    pub fn lower_bound_orig_index(&self, key: K) -> Option<usize> {
        if self.len == 0 {
            return None;
        }
        let mut k = 1usize;
        while k <= self.len {
            let val = self.tree[k];
            k = (k << 1) + usize::from(val < key);
        }
        k = k.checked_shr(k.trailing_ones() + 1).unwrap_or(0);
        if k == 0 || k > self.len {
            None
        } else {
            Some(self.orig[k] as usize)
        }
    }

    /// Return the original sorted index of an exact match for `key`, if present.
    #[inline]
    #[must_use]
    pub fn find_orig_index(&self, key: K) -> Option<usize> {
        if self.len == 0 {
            return None;
        }
        let mut k = 1usize;
        while k <= self.len {
            let val = self.tree[k];
            k = (k << 1) + usize::from(val < key);
        }
        k = k.checked_shr(k.trailing_ones() + 1).unwrap_or(0);
        if k == 0 || k > self.len {
            None
        } else if self.tree[k] == key {
            Some(self.orig[k] as usize)
        } else {
            None
        }
    }

    /// Exact membership check.
    #[inline]
    #[must_use]
    pub fn contains(&self, key: K) -> bool {
        self.find_orig_index(key).is_some()
    }

    /// Heap footprint in bytes of the BFS arrays.
    #[inline]
    #[must_use]
    pub fn heap_bytes(&self) -> usize {
        self.tree.len().saturating_mul(core::mem::size_of::<K>())
            + self.orig.len().saturating_mul(core::mem::size_of::<u32>())
    }
}

/// Compact 64-bit word-aligned bitset for branchless SoA row filtering and popcnt tallying.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BitSet64 {
    words: Vec<u64>,
    bit_len: usize,
}

impl BitSet64 {
    #[must_use]
    pub fn with_bits(bit_len: usize) -> Self {
        let words = vec![0u64; bit_len.div_ceil(64)];
        Self { words, bit_len }
    }

    #[inline]
    pub fn push(&mut self, value: bool) {
        let idx = self.bit_len;
        let word_idx = idx >> 6;
        if word_idx >= self.words.len() {
            self.words.push(0);
        }
        if value {
            self.words[word_idx] |= 1u64 << (idx & 63);
        }
        self.bit_len = idx.saturating_add(1);
    }

    #[inline]
    pub fn set(&mut self, idx: usize) {
        if idx >= self.bit_len {
            return;
        }
        let word_idx = idx >> 6;
        if let Some(w) = self.words.get_mut(word_idx) {
            *w |= 1u64 << (idx & 63);
        }
    }

    #[inline]
    pub fn clear_bit(&mut self, idx: usize) {
        if idx >= self.bit_len {
            return;
        }
        let word_idx = idx >> 6;
        if let Some(w) = self.words.get_mut(word_idx) {
            *w &= !(1u64 << (idx & 63));
        }
    }

    #[inline]
    #[must_use]
    pub fn get(&self, idx: usize) -> bool {
        if idx >= self.bit_len {
            return false;
        }
        self.words
            .get(idx >> 6)
            .is_some_and(|w| (w & (1u64 << (idx & 63))) != 0)
    }

    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.bit_len
    }

    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bit_len == 0
    }

    /// Count set bits using hardware `POPCNT` word-at-a-time.
    #[inline]
    #[must_use]
    pub fn count_ones(&self) -> usize {
        self.words.iter().map(|w| w.count_ones() as usize).sum()
    }

    /// Count set bits in `self & other` word-at-a-time.
    #[inline]
    #[must_use]
    pub fn and_count(&self, other: &Self) -> usize {
        self.words
            .iter()
            .zip(other.words.iter())
            .map(|(&a, &b)| (a & b).count_ones() as usize)
            .sum()
    }

    /// Zero-allocation iterator over set bit indices using `trailing_zeros` word skipping.
    #[inline]
    #[must_use]
    pub fn iter_ones(&self) -> BitSetOnesIter<'_> {
        BitSetOnesIter {
            words: &self.words,
            word_idx: 0,
            cur_word: self.words.first().copied().unwrap_or(0),
            bit_len: self.bit_len,
        }
    }

    #[inline]
    #[must_use]
    pub fn heap_bytes(&self) -> usize {
        self.words.len().saturating_mul(8)
    }

    pub fn clear_all(&mut self) {
        self.words.clear();
        self.bit_len = 0;
    }
}

/// Sparse set-bit iterator advancing directly between set bits via `trailing_zeros`.
pub struct BitSetOnesIter<'a> {
    words: &'a [u64],
    word_idx: usize,
    cur_word: u64,
    bit_len: usize,
}

impl Iterator for BitSetOnesIter<'_> {
    type Item = usize;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        while self.cur_word == 0 {
            self.word_idx += 1;
            if self.word_idx >= self.words.len() {
                return None;
            }
            self.cur_word = self.words[self.word_idx];
        }
        let tz = self.cur_word.trailing_zeros() as usize;
        self.cur_word &= self.cur_word - 1;
        let idx = (self.word_idx << 6) + tz;
        if idx < self.bit_len { Some(idx) } else { None }
    }
}
