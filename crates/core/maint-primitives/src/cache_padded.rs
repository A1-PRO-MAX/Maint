//! `#![no_std]` cache-line padding primitive eliminating multi-core false sharing.
//!
//! Aligns hot atomic counters, SPSC cursors, and per-worker state onto isolated 64-byte cache lines
//! (x86_64 / RISC-V standard), alongside architecture constants for 128-byte ARM64 coherence lines.

use core::ops::{Deref, DerefMut};

/// Canonical L1D cache line width on x86_64 and RISC-V cores.
pub const CACHE_LINE_BYTES_X86_RISCV: usize = 64;

/// Extended cache coherence granule on big-core ARM64 (Apple Silicon / Neoverse L2 prefetchers).
pub const CACHE_LINE_BYTES_ARM64_BIG: usize = 128;

/// Wrapper aligning `T` to a dedicated 64-byte hardware cache line (`#![forbid(unsafe_code)]`).
#[repr(C, align(64))]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CachePadded<T> {
    value: T,
}

const _: () = assert!(core::mem::size_of::<CachePadded<u64>>() == CACHE_LINE_BYTES_X86_RISCV);
const _: () = assert!(core::mem::align_of::<CachePadded<u64>>() == CACHE_LINE_BYTES_X86_RISCV);

impl<T> CachePadded<T> {
    #[inline]
    #[must_use]
    pub const fn new(value: T) -> Self {
        Self { value }
    }

    #[inline]
    #[must_use]
    pub fn into_inner(self) -> T {
        self.value
    }

    #[inline]
    #[must_use]
    pub const fn as_ref(&self) -> &T {
        &self.value
    }
}

impl<T> Deref for CachePadded<T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.value
    }
}

impl<T> DerefMut for CachePadded<T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.value
    }
}

impl<T> From<T> for CachePadded<T> {
    #[inline]
    fn from(value: T) -> Self {
        Self::new(value)
    }
}
