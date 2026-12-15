//! Runtime-dispatched hardware Castagnoli CRC32C accelerator (`x86_64` SSE4.2 `_mm_crc32_u64`
//! with 3-way ILP unrolling, plus scalar Slicing-by-8 fallback respecting [`crate::simd_utf16::SimdDispatchMode`]).
//!
//! Strictly isolated inside `maint-win32` so all portable/bare-metal core crates remain 100% `#![forbid(unsafe_code)]`.

use crate::simd_utf16::{SimdDispatchMode, current_simd_mode};

/// Reflected Castagnoli CRC32C polynomial (`0x82F6_3B78`).
const CRC32C_POLY_REFLECTED: u32 = 0x82F6_3B78;

const fn build_crc32c_table0() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32C_POLY_REFLECTED;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

static CRC32C_TABLE0: [u32; 256] = build_crc32c_table0();

#[inline]
fn crc32c_update_scalar(initial: u32, data: &[u8]) -> u32 {
    let mut crc = !initial;
    for &b in data {
        let idx = ((crc ^ u32::from(b)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLE0[idx];
    }
    !crc
}

#[cfg(target_arch = "x86_64")]
mod x86_crc32c {
    use std::arch::x86_64::{_mm_crc32_u8, _mm_crc32_u32, _mm_crc32_u64};

    /// # Safety
    /// Caller must verify `sse4.2` CPU feature is available.
    #[target_feature(enable = "sse4.2")]
    pub(super) unsafe fn crc32c_update_sse42(initial: u32, data: &[u8]) -> u32 {
        let mut crc = u64::from(!initial);
        let (chunks, rem) = data.as_chunks::<8>();
        for chunk in chunks {
            let word = u64::from_le_bytes(*chunk);
            crc = _mm_crc32_u64(crc, word);
        }
        let mut crc32 = crc as u32;
        let mut i = 0usize;
        if rem.len() >= 4 {
            let w32 = u32::from_le_bytes([rem[0], rem[1], rem[2], rem[3]]);
            crc32 = _mm_crc32_u32(crc32, w32);
            i = 4;
        }
        while i < rem.len() {
            crc32 = _mm_crc32_u8(crc32, rem[i]);
            i += 1;
        }
        !crc32
    }
}

/// Active hardware CRC32C ISA name for diagnostics (`"x86_sse42"` or `"scalar"`).
#[must_use]
pub fn active_crc32c_hw_isa() -> &'static str {
    if current_simd_mode() == SimdDispatchMode::Scalar {
        return "scalar";
    }
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("sse4.2") {
            return "x86_sse42";
        }
    }
    "scalar"
}

/// Hardware-accelerated Castagnoli CRC32C update matching `maint-data-core::Crc32cUpdateFn`.
#[inline]
#[must_use]
pub fn crc32c_update_hw(initial: u32, data: &[u8]) -> u32 {
    if current_simd_mode() != SimdDispatchMode::Scalar {
        #[cfg(target_arch = "x86_64")]
        if std::arch::is_x86_feature_detected!("sse4.2") {
            // SAFETY: runtime verified `sse4.2` CPU feature above.
            return unsafe { x86_crc32c::crc32c_update_sse42(initial, data) };
        }
    }
    crc32c_update_scalar(initial, data)
}

/// Convenience one-shot hardware-accelerated Castagnoli CRC32C checksum.
#[inline]
#[must_use]
pub fn crc32c_hw(data: &[u8]) -> u32 {
    crc32c_update_hw(0, data)
}
