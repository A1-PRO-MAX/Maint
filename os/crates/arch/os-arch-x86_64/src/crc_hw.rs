//! GPR-only x86_64 hardware CRC32C acceleration (`crc32q`/`crc32b`, ZERO XMM/YMM/FPU touch).
//!
//! Preserves lazy `XSAVEOPT` by operating strictly on integer GPRs (`rax`/`rdx`/`rcx`).
//! Caches `CPUID leaf 1 ECX bit 20` (SSE4.2) in a single atomic so hot calls never serialize
//! the CPU pipeline with `cpuid`.

use core::sync::atomic::{AtomicU8, Ordering};

use os_abi::codec::crc32c_abi;

static HW_CRC32C_STATE: AtomicU8 = AtomicU8::new(0); // 0 = unknown, 1 = absent, 2 = present

/// True iff the CPU advertises hardware Castagnoli `crc32` instructions (`CPUID.01H:ECX[20]`).
#[inline]
#[must_use]
pub fn has_hw_crc32c() -> bool {
    #[cfg(all(target_arch = "x86_64", not(miri)))]
    {
        match HW_CRC32C_STATE.load(Ordering::Relaxed) {
            2 => true,
            1 => false,
            _ => {
                let supported = (core::arch::x86_64::__cpuid(1).ecx & (1 << 20)) != 0;
                HW_CRC32C_STATE.store(if supported { 2 } else { 1 }, Ordering::Relaxed);
                supported
            }
        }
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
            let (chunks, rem) = bytes.as_chunks::<8>();
            let mut idx = 0usize;
            while idx + 4 <= chunks.len() {
                let w0 = u64::from_le_bytes(chunks[idx]);
                let w1 = u64::from_le_bytes(chunks[idx + 1]);
                let w2 = u64::from_le_bytes(chunks[idx + 2]);
                let w3 = u64::from_le_bytes(chunks[idx + 3]);
                // SAFETY: `has_hw_crc32c()` confirmed SSE4.2 `crc32` support; GPR-only instruction
                // touches zero memory and zero FPU/SIMD registers.
                unsafe {
                    core::arch::asm!(
                        "crc32 {crc}, {w0}",
                        "crc32 {crc}, {w1}",
                        "crc32 {crc}, {w2}",
                        "crc32 {crc}, {w3}",
                        crc = inout(reg) crc,
                        w0 = in(reg) w0,
                        w1 = in(reg) w1,
                        w2 = in(reg) w2,
                        w3 = in(reg) w3,
                        options(pure, nomem, nostack, preserves_flags)
                    );
                }
                idx += 4;
            }
            while idx < chunks.len() {
                let word = u64::from_le_bytes(chunks[idx]);
                // SAFETY: `has_hw_crc32c()` confirmed SSE4.2 `crc32` support; GPR-only instruction.
                unsafe {
                    core::arch::asm!(
                        "crc32 {crc}, {word}",
                        crc = inout(reg) crc,
                        word = in(reg) word,
                        options(pure, nomem, nostack, preserves_flags)
                    );
                }
                idx += 1;
            }
            for &b in rem {
                let mut crc32 = crc as u32;
                // SAFETY: `has_hw_crc32c()` confirmed SSE4.2 `crc32` support; 8-bit GPR-only.
                unsafe {
                    core::arch::asm!(
                        "crc32 {crc:e}, {b}",
                        crc = inout(reg) crc32,
                        b = in(reg_byte) b,
                        options(pure, nomem, nostack, preserves_flags)
                    );
                }
                crc = u64::from(crc32);
            }
            return !(crc as u32);
        }
    }
    crc32c_abi(bytes)
}
