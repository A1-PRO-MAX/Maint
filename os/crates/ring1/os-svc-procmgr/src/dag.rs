//! Zero-allocation 64-node bitset dependency DAG (`BitDependencyDag<N>`)
//! with O(1) bitmask readiness checks and Kahn's topological cycle rejection.

use os_abi::bitset_pool::valid_mask_u64;
use os_abi::error::KernelErrorCode;

/// Fixed-capacity bitset dependency graph (`1 <= N <= 64`, 0 heap, O(1) readiness check).
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct BitDependencyDag<const N: usize = 64> {
    present_mask: u64,
    deps: [u64; N],
}

impl<const N: usize> Default for BitDependencyDag<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> BitDependencyDag<N> {
    const VALID_MASK: u64 = {
        assert!(N > 0 && N <= 64);
        valid_mask_u64(N)
    };

    #[must_use]
    pub const fn new() -> Self {
        let _ = Self::VALID_MASK;
        Self {
            present_mask: 0,
            deps: [0u64; N],
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn node_count(&self) -> usize {
        self.present_mask.count_ones() as usize
    }

    /// Register node `idx` with hard dependency bitmask `dep_mask`; rejects self-loops & cycles fail-closed.
    pub fn set_node(&mut self, idx: usize, dep_mask: u64) -> Result<(), KernelErrorCode> {
        if idx >= N || (dep_mask & !Self::VALID_MASK) != 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let bit = 1u64 << idx;
        if (dep_mask & bit) != 0 {
            return Err(KernelErrorCode::InvalidRequest);
        }
        let prev_present = self.present_mask;
        let prev_deps = self.deps[idx];
        self.present_mask |= bit;
        self.deps[idx] = dep_mask;
        if self.has_cycle() {
            self.present_mask = prev_present;
            self.deps[idx] = prev_deps;
            return Err(KernelErrorCode::InvalidRequest);
        }
        Ok(())
    }

    /// Remove node `idx` and clear incoming dependency bits referencing it.
    pub fn remove_node(&mut self, idx: usize) -> Result<(), KernelErrorCode> {
        if idx >= N {
            return Err(KernelErrorCode::InvalidField);
        }
        let bit = 1u64 << idx;
        self.present_mask &= !bit;
        self.deps[idx] = 0;
        let mut mask = self.present_mask;
        while mask != 0 {
            let n = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            self.deps[n] &= !bit;
        }
        Ok(())
    }

    #[inline(always)]
    #[must_use]
    pub const fn deps_of(&self, idx: usize) -> u64 {
        if idx < N { self.deps[idx] } else { 0 }
    }

    /// O(1) single-instruction check: true iff every hard dependency of `idx` is set in `ready_mask`.
    #[inline(always)]
    #[must_use]
    pub const fn is_ready(&self, idx: usize, ready_mask: u64) -> bool {
        if idx >= N || ((self.present_mask >> idx) & 1) == 0 {
            return false;
        }
        let need = self.deps[idx];
        (ready_mask & need) == need
    }

    /// Compute the bitmask of all nodes present in the DAG whose dependencies are satisfied by `ready_mask`.
    #[inline]
    #[must_use]
    pub fn runnable_mask(&self, ready_mask: u64) -> u64 {
        let mut out = 0u64;
        let mut mask = self.present_mask & !ready_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            let need = self.deps[idx];
            if (ready_mask & need) == need {
                out |= 1u64 << idx;
            }
        }
        out
    }

    /// Return bitmask of present nodes depending directly on `failed_idx`.
    #[inline]
    #[must_use]
    pub fn direct_dependents(&self, failed_idx: usize) -> u64 {
        if failed_idx >= N {
            return 0;
        }
        let target = 1u64 << failed_idx;
        let mut out = 0u64;
        let mut mask = self.present_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if (self.deps[idx] & target) != 0 {
                out |= 1u64 << idx;
            }
        }
        out
    }

    /// Zero-alloc Kahn's topological sweep: returns `true` iff any cycle exists among present nodes.
    #[must_use]
    pub fn has_cycle(&self) -> bool {
        let mut resolved = !self.present_mask;
        let mut remaining = self.present_mask;
        while remaining != 0 {
            let mut progressed = false;
            let mut scan = remaining;
            while scan != 0 {
                let idx = scan.trailing_zeros() as usize;
                scan &= scan - 1;
                if (self.deps[idx] & remaining) == 0 {
                    resolved |= 1u64 << idx;
                    remaining &= !(1u64 << idx);
                    progressed = true;
                }
            }
            if !progressed {
                return true;
            }
        }
        let _ = resolved;
        false
    }
}
