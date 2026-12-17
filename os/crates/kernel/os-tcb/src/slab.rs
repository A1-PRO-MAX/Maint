//! Flat zero-heap generation-checked `BitSet64` slab arena (`#![no_std]`, `#![forbid(unsafe_code)]`).
//!
//! Eliminates pointer chasing and ABA slot reuse across bounded kernel object pools (`N <= 64`)
//! using a single `u64` free bitmask (`trailing_zeros` = `O(1)` alloc) and a parallel `u32`
//! generation table.

use os_abi::error::KernelErrorCode;

/// Generation-tagged handle referencing a slot inside [`FlatSlabArena`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SlabHandle {
    pub slot: u16,
    pub generation: u32,
}

/// Fixed-capacity flat slab arena (`1 <= N <= 64`, zero heap, O(1) bitset allocation).
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct FlatSlabArena<T: Copy, const N: usize> {
    free_mask: u64,
    live_mask: u64,
    generations: [u32; N],
    items: [T; N],
}

impl<T: Copy, const N: usize> FlatSlabArena<T, N> {
    /// Construct a new empty arena filled with `empty_val` sentinel entries.
    #[must_use]
    pub const fn new(empty_val: T) -> Self {
        let cap = if N > 64 { 64 } else { N };
        let free_mask = if cap == 64 {
            u64::MAX
        } else if cap == 0 {
            0
        } else {
            (1u64 << cap) - 1
        };
        Self {
            free_mask,
            live_mask: 0,
            generations: [1u32; N],
            items: [empty_val; N],
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn capacity(&self) -> usize {
        if N > 64 { 64 } else { N }
    }

    #[inline(always)]
    #[must_use]
    pub const fn live_count(&self) -> usize {
        self.live_mask.count_ones() as usize
    }

    #[inline(always)]
    #[must_use]
    pub const fn live_mask(&self) -> u64 {
        self.live_mask
    }

    /// Allocate one slot in `O(1)` via `trailing_zeros`, storing `value`.
    #[inline]
    pub fn alloc(&mut self, value: T) -> Result<SlabHandle, KernelErrorCode> {
        if self.free_mask == 0 {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let idx = self.free_mask.trailing_zeros() as usize;
        if idx >= N {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let bit = 1u64 << idx;
        self.free_mask &= !bit;
        self.live_mask |= bit;
        self.items[idx] = value;
        Ok(SlabHandle {
            slot: idx as u16,
            generation: self.generations[idx],
        })
    }

    /// Generation-checked immutable lookup (`O(1)`).
    #[inline(always)]
    #[must_use]
    pub fn get(&self, handle: SlabHandle) -> Option<&T> {
        let idx = usize::from(handle.slot);
        if idx >= N || idx >= 64 {
            return None;
        }
        if (self.live_mask & (1u64 << idx)) == 0 || self.generations[idx] != handle.generation {
            return None;
        }
        Some(&self.items[idx])
    }

    /// Generation-checked mutable lookup (`O(1)`).
    #[inline(always)]
    #[must_use]
    pub fn get_mut(&mut self, handle: SlabHandle) -> Option<&mut T> {
        let idx = usize::from(handle.slot);
        if idx >= N || idx >= 64 {
            return None;
        }
        if (self.live_mask & (1u64 << idx)) == 0 || self.generations[idx] != handle.generation {
            return None;
        }
        Some(&mut self.items[idx])
    }

    /// Free a live slot, incrementing its generation to poison stale handles (`O(1)`).
    #[inline]
    pub fn free(&mut self, handle: SlabHandle, empty_val: T) -> Result<T, KernelErrorCode> {
        let idx = usize::from(handle.slot);
        if idx >= N || idx >= 64 {
            return Err(KernelErrorCode::InvalidField);
        }
        let bit = 1u64 << idx;
        if (self.live_mask & bit) == 0 || self.generations[idx] != handle.generation {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        let prev = self.items[idx];
        self.items[idx] = empty_val;
        self.live_mask &= !bit;
        self.free_mask |= bit;
        let next_gen = self.generations[idx].wrapping_add(1);
        self.generations[idx] = if next_gen == 0 { 1 } else { next_gen };
        Ok(prev)
    }

    /// Visit only live slots via bit-scan (`mask &= mask - 1`).
    #[inline]
    pub fn for_each_live(&self, mut f: impl FnMut(SlabHandle, &T)) {
        let mut mask = self.live_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if idx < N {
                f(
                    SlabHandle {
                        slot: idx as u16,
                        generation: self.generations[idx],
                    },
                    &self.items[idx],
                );
            }
        }
    }
}
