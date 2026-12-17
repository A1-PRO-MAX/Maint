//! GPR-only x86_64 hardware CRC32C acceleration (`crc32q`/`crc32b`, ZERO XMM/YMM/FPU touch).
//!
//! Preserves lazy `XSAVEOPT` by operating strictly on integer GPRs (`rax`/`rdx`/`rcx`).
//! Automatically checks `CPUID leaf 1 ECX bit 20` (SSE4.2) and falls back to `os_abi::crc32c_abi`.

use os_abi::codec::crc32c_abi;

/// True iff the CPU advertises hardware Castagnoli `crc32` instructions (`CPUID.01H:ECX[20]`).
#[inline]
#[must_use]
pub fn has_hw_crc32c() -> bool {
    #[cfg(all(target_arch = "x86_64", not(miri)))]
    {
        (core::arch::x86_64::__cpuid(1).ecx & (1 << 20)) != 0
    }
    #[cfg(not(all(target_arch = "x86_64", not(miri))))]
    {
        false
    }
}

/// Compute Castagnoli CRC32C using integer-only `crc32q`/`crc32b` when supported (0 XMM touch).
#[must_use]
pub fn crc32c_gpr(bytes: &[u8]) -> u32 {
    #[cfg(all(target_arch = "x86_64", not(miri)))]
    {
        if has_hw_crc32c() {
            let mut crc: u64 = 0xFFFF_FFFF;
            let chunks = bytes.len() / 8;
            let mut i = 0usize;
            while i < chunks {
                let off = i * 8;
                let word = u64::from_le_bytes([
                    bytes[off],
                    bytes[off + 1],
                    bytes[off + 2],
                    bytes[off + 3],
                    bytes[off + 4],
                    bytes[off + 5],
                    bytes[off + 6],
                    bytes[off + 7],
                ]);
                // SAFETY: CPUID leaf 1 ECX bit 20 confirmed hardware `crc32` support; instruction
                // uses strictly integer GPRs with zero memory accesses and zero FPU/SIMD state.
                unsafe {
                    core::arch::asm!(
                        "crc32 {crc}, {word}",
                        crc = inout(reg) crc,
                        word = in(reg) word,
                        options(pure, nomem, nostack, preserves_flags)
                    );
                }
                i += 1;
            }
            let mut tail_idx = chunks * 8;
            while tail_idx < bytes.len() {
                let b = bytes[tail_idx];
                let mut crc32 = crc as u32;
                // SAFETY: CPUID leaf 1 ECX bit 20 confirmed hardware `crc32` support; 8-bit GPR form
                // uses strictly integer registers with zero memory or FPU/SIMD state.
                unsafe {
                    core::arch::asm!(
                        "crc32 {crc:e}, {b}",
                        crc = inout(reg) crc32,
                        b = in(reg_byte) b,
                        options(pure, nomem, nostack, preserves_flags)
                    );
                }
                crc = u64::from(crc32);
                tail_idx += 1;
            }
            return !(crc as u32);
        }
    }
    crc32c_abi(bytes)
}
