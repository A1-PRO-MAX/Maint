//! Hardware cache persistence (`CLWB` / `CLFLUSHOPT` + `SFENCE`) and L1 prefetch (`PREFETCHT0`)
//! (`mm` unsafe bucket: **2** audited blocks, 0 XMM/SIMD instructions, `#![no_std]`).

use os_abi::error::KernelErrorCode;
use os_abi::service_channel::CachePersistPort;

use crate::cpu::CpuFeatures;
use crate::paging::is_canonical_vaddr;

/// x86_64 cache-line stride in bytes.
pub const CACHE_LINE_BYTES: usize = 64;

/// Write back a single 64-byte cache line containing `addr` to persistence domain (`CLWB` if
/// supported, falling back to `CLFLUSHOPT`), followed by `SFENCE` on bare-metal x86_64.
#[inline]
pub fn cache_writeback_line_hw(addr: u64) -> Result<(), KernelErrorCode> {
    if addr == 0 || !is_canonical_vaddr(addr) {
        return Err(KernelErrorCode::InvalidField);
    }
    let feat = CpuFeatures::detect();
    if !feat.has_clwb() && !feat.has_clflushopt() {
        return Err(KernelErrorCode::Unsupported);
    }
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        // SAFETY: `addr` was checked non-null and canonical; CPUID verified CLWB/CLFLUSHOPT;
        // `clwb`/`clflushopt` + `sfence` only flush cache hierarchy without modifying architectural registers.
        unsafe {
            if feat.has_clwb() {
                core::arch::asm!("clwb [{p}]", "sfence", p = in(reg) addr, options(nostack, preserves_flags));
            } else {
                core::arch::asm!("clflushopt [{p}]", "sfence", p = in(reg) addr, options(nostack, preserves_flags));
            }
        }
        Ok(())
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        Err(KernelErrorCode::Unsupported)
    }
}

/// Non-faulting software prefetch hint (`PREFETCHT0`) pulling the 64-byte line at `addr` into L1d.
#[inline(always)]
pub fn prefetch_read_t0(addr: u64) {
    if addr == 0 || !is_canonical_vaddr(addr) {
        return;
    }
    #[cfg(all(target_arch = "x86_64", not(miri)))]
    {
        // SAFETY: `prefetcht0` is an architectural non-faulting hint (never traps on unmapped or
        // invalid pages, touches zero GPR/XMM state, and has zero memory write side effects).
        unsafe {
            core::arch::asm!(
                "prefetcht0 [{p}]",
                p = in(reg) addr,
                options(nostack, preserves_flags)
            );
        }
    }
}

/// Hardware `CachePersistPort` implementation backed by `CLWB` / `CLFLUSHOPT` + `SFENCE`.
#[derive(Debug, Clone, Copy, Default)]
pub struct HwCachePersist;

impl CachePersistPort for HwCachePersist {
    #[inline]
    fn persist_range(&self, base_addr: u64, len_bytes: usize) {
        if base_addr == 0 || len_bytes == 0 || !is_canonical_vaddr(base_addr) {
            return;
        }
        let start = base_addr & !((CACHE_LINE_BYTES as u64) - 1);
        let end = base_addr.saturating_add(len_bytes as u64);
        let mut cur = start;
        while cur < end {
            if cache_writeback_line_hw(cur).is_err() {
                break;
            }
            cur = cur.saturating_add(CACHE_LINE_BYTES as u64);
        }
    }
}
