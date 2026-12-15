//! Runtime-dispatched x86_64 SIMD (`AVX2` / `SSE2`) and scalar helpers for Win32 `&[u16]` strings.
//! Strictly capped at 256-bit `AVX2` (no `AVX-512` / no `-C target-cpu=native`) to avoid thermal throttling and preserve portability.

use std::sync::atomic::{AtomicU8, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SimdDispatchMode {
    Auto = 0,
    Sse2 = 1,
    Scalar = 2,
}

static GLOBAL_SIMD_MODE: AtomicU8 = AtomicU8::new(SimdDispatchMode::Auto as u8);

pub fn set_global_simd_mode(mode_str: &str) {
    let m = match mode_str.trim() {
        "sse2" => SimdDispatchMode::Sse2,
        "scalar" => SimdDispatchMode::Scalar,
        _ => SimdDispatchMode::Auto,
    };
    GLOBAL_SIMD_MODE.store(m as u8, Ordering::Relaxed);
}

#[must_use]
pub fn current_simd_mode() -> SimdDispatchMode {
    match GLOBAL_SIMD_MODE.load(Ordering::Relaxed) {
        1 => SimdDispatchMode::Sse2,
        2 => SimdDispatchMode::Scalar,
        _ => SimdDispatchMode::Auto,
    }
}

#[must_use]
pub fn active_simd_isa() -> &'static str {
    let mode = current_simd_mode();
    if mode == SimdDispatchMode::Scalar {
        return "scalar";
    }
    #[cfg(target_arch = "x86_64")]
    {
        if mode == SimdDispatchMode::Auto && std::arch::is_x86_feature_detected!("avx2") {
            return "avx2";
        }
        if std::arch::is_x86_feature_detected!("sse2") {
            return "sse2";
        }
    }
    "scalar"
}

#[inline]
fn utf16_is_ascii_swar(units: &[u16]) -> bool {
    let mut i = 0usize;
    let len = units.len();
    // 64-bit SWAR: check 4 UTF-16LE code units simultaneously for any bit >= 0x0080.
    while i + 4 <= len {
        let packed = u64::from(units[i])
            | (u64::from(units[i + 1]) << 16)
            | (u64::from(units[i + 2]) << 32)
            | (u64::from(units[i + 3]) << 48);
        if (packed & 0xFF80_FF80_FF80_FF80) != 0 {
            return false;
        }
        i += 4;
    }
    while i < len {
        if units[i] >= 0x0080 {
            return false;
        }
        i += 1;
    }
    true
}

#[doc(hidden)]
#[inline]
pub fn utf16_is_ascii_scalar(units: &[u16]) -> bool {
    utf16_is_ascii_swar(units)
}

#[inline]
fn utf16_eq_ignore_ascii_case_scalar(units: &[u16], ascii_lower: &[u8]) -> bool {
    if units.len() != ascii_lower.len() {
        return false;
    }
    for (&u, &b) in units.iter().zip(ascii_lower.iter()) {
        if u >= 0x0080 {
            return false;
        }
        let c = (u as u8).to_ascii_lowercase();
        if c != b {
            return false;
        }
    }
    true
}

fn utf16_push_orig_ascii_only_scalar(units: &[u16], dst: &mut String) {
    dst.reserve(units.len());
    // SAFETY: caller proved every unit `< 0x0080` so truncated bytes are valid ASCII UTF-8.
    unsafe {
        let vec_out = dst.as_mut_vec();
        for &u in units {
            vec_out.push(u as u8);
        }
    }
}

fn utf16_push_lower_ascii_only_scalar(units: &[u16], dst: &mut String) {
    dst.reserve(units.len());
    for &u in units {
        let b = (u as u8).to_ascii_lowercase();
        // SAFETY: caller proved every unit `< 0x0080` so lowercased bytes are valid single-byte UTF-8.
        unsafe { dst.as_mut_vec().push(b) };
    }
}

#[cfg(target_arch = "x86_64")]
#[doc(hidden)]
pub mod x86 {
    use std::arch::x86_64::{
        __m128i, __m256i, _mm_add_epi16, _mm_and_si128, _mm_cmpeq_epi16, _mm_cmpgt_epi16,
        _mm_loadu_si128, _mm_movemask_epi8, _mm_packus_epi16, _mm_set1_epi16, _mm_storel_epi64,
        _mm256_add_epi16, _mm256_and_si256, _mm256_cmpeq_epi16, _mm256_cmpgt_epi16,
        _mm256_loadu_si256, _mm256_movemask_epi8, _mm256_packus_epi16, _mm256_permute4x64_epi64,
        _mm256_set1_epi16, _mm256_testz_si256,
    };

    /// # Safety
    /// Caller must verify `sse2` CPU feature is available.
    #[target_feature(enable = "sse2")]
    pub unsafe fn utf16_is_ascii_sse2(units: &[u16]) -> bool {
        let len = units.len();
        let mut i = 0usize;
        // SAFETY: SSE2 intrinsics operate only on bounds-checked slices.
        unsafe {
            let mask_non_ascii = _mm_set1_epi16(!0x007Fi16);
            while i + 8 <= len {
                let v = _mm_loadu_si128(units.as_ptr().add(i).cast::<__m128i>());
                let bad = _mm_and_si128(v, mask_non_ascii);
                let cmp = _mm_cmpeq_epi16(bad, _mm_set1_epi16(0));
                if _mm_movemask_epi8(cmp) != 0xFFFF {
                    return false;
                }
                i += 8;
            }
        }
        super::utf16_is_ascii_scalar(&units[i..])
    }

    /// # Safety
    /// Caller must verify `avx2` CPU feature is available.
    #[target_feature(enable = "avx2")]
    pub unsafe fn utf16_is_ascii_avx2(units: &[u16]) -> bool {
        let len = units.len();
        let mut i = 0usize;
        // SAFETY: AVX2 intrinsics operate only on bounds-checked slices.
        unsafe {
            let mask_non_ascii = _mm256_set1_epi16(!0x007Fi16);
            while i + 16 <= len {
                let v = _mm256_loadu_si256(units.as_ptr().add(i).cast::<__m256i>());
                if _mm256_testz_si256(v, mask_non_ascii) == 0 {
                    return false;
                }
                i += 16;
            }
        }
        super::utf16_is_ascii_scalar(&units[i..])
    }

    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn utf16_push_orig_ascii_sse2(units: &[u16], dst: &mut String) {
        let len = units.len();
        let mut i = 0usize;
        dst.reserve(len);
        // SAFETY: every unit `< 0x0080`; 8 UTF-16 ASCII units pack to 8 valid UTF-8 bytes.
        unsafe {
            let vec_out = dst.as_mut_vec();
            let zero = _mm_set1_epi16(0);
            while i + 8 <= len {
                let v = _mm_loadu_si128(units.as_ptr().add(i).cast::<__m128i>());
                let packed8 = _mm_packus_epi16(v, zero);
                let cur_len = vec_out.len();
                vec_out.set_len(cur_len + 8);
                _mm_storel_epi64(vec_out.as_mut_ptr().add(cur_len).cast::<__m128i>(), packed8);
                i += 8;
            }
        }
        super::utf16_push_orig_ascii_only_scalar(&units[i..], dst);
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn utf16_push_orig_ascii_avx2(units: &[u16], dst: &mut String) {
        let len = units.len();
        let mut i = 0usize;
        dst.reserve(len);
        // SAFETY: every unit `< 0x0080`; 16 UTF-16 ASCII units pack to 16 valid UTF-8 bytes.
        unsafe {
            let vec_out = dst.as_mut_vec();
            while i + 16 <= len {
                let v = _mm256_loadu_si256(units.as_ptr().add(i).cast::<__m256i>());
                let packed_lanes = _mm256_packus_epi16(v, v);
                let perm = _mm256_permute4x64_epi64(packed_lanes, 0xD8);
                let lo128 = std::arch::x86_64::_mm256_castsi256_si128(perm);
                let cur_len = vec_out.len();
                vec_out.set_len(cur_len + 16);
                std::arch::x86_64::_mm_storeu_si128(
                    vec_out.as_mut_ptr().add(cur_len).cast::<__m128i>(),
                    lo128,
                );
                i += 16;
            }
        }
        super::utf16_push_orig_ascii_only_scalar(&units[i..], dst);
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn utf16_push_orig_and_lower_ascii_avx2(
        units: &[u16],
        orig_dst: &mut String,
        lower_dst: &mut String,
    ) {
        let len = units.len();
        let mut i = 0usize;
        orig_dst.reserve(len);
        lower_dst.reserve(len);
        // SAFETY: every unit `< 0x0080`; loads each 16-unit vector once and packs orig + lower lanes.
        unsafe {
            let orig_vec = orig_dst.as_mut_vec();
            let lower_vec = lower_dst.as_mut_vec();
            let lo_bound = _mm256_set1_epi16(('A' as i16) - 1);
            let hi_bound = _mm256_set1_epi16(('Z' as i16) + 1);
            let add_32 = _mm256_set1_epi16(32);
            while i + 16 <= len {
                let v = _mm256_loadu_si256(units.as_ptr().add(i).cast::<__m256i>());
                let is_upper = _mm256_and_si256(
                    _mm256_cmpgt_epi16(v, lo_bound),
                    _mm256_cmpgt_epi16(hi_bound, v),
                );
                let lower16 = _mm256_add_epi16(v, _mm256_and_si256(is_upper, add_32));

                let orig_lo = std::arch::x86_64::_mm256_castsi256_si128(_mm256_permute4x64_epi64(
                    _mm256_packus_epi16(v, v),
                    0xD8,
                ));
                let lower_lo = std::arch::x86_64::_mm256_castsi256_si128(_mm256_permute4x64_epi64(
                    _mm256_packus_epi16(lower16, lower16),
                    0xD8,
                ));

                let cur_o = orig_vec.len();
                orig_vec.set_len(cur_o + 16);
                std::arch::x86_64::_mm_storeu_si128(
                    orig_vec.as_mut_ptr().add(cur_o).cast::<__m128i>(),
                    orig_lo,
                );
                let cur_l = lower_vec.len();
                lower_vec.set_len(cur_l + 16);
                std::arch::x86_64::_mm_storeu_si128(
                    lower_vec.as_mut_ptr().add(cur_l).cast::<__m128i>(),
                    lower_lo,
                );
                i += 16;
            }
        }
        super::utf16_push_orig_ascii_only_scalar(&units[i..], orig_dst);
        super::utf16_push_lower_ascii_only_scalar(&units[i..], lower_dst);
    }

    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn utf16_push_orig_and_lower_ascii_sse2(
        units: &[u16],
        orig_dst: &mut String,
        lower_dst: &mut String,
    ) {
        let len = units.len();
        let mut i = 0usize;
        orig_dst.reserve(len);
        lower_dst.reserve(len);
        // SAFETY: every unit `< 0x0080`; loads each 8-unit vector once and packs orig + lower bytes.
        unsafe {
            let orig_vec = orig_dst.as_mut_vec();
            let lower_vec = lower_dst.as_mut_vec();
            let lo_bound = _mm_set1_epi16(('A' as i16) - 1);
            let hi_bound = _mm_set1_epi16(('Z' as i16) + 1);
            let add_32 = _mm_set1_epi16(32);
            let zero = _mm_set1_epi16(0);
            while i + 8 <= len {
                let v = _mm_loadu_si128(units.as_ptr().add(i).cast::<__m128i>());
                let is_upper =
                    _mm_and_si128(_mm_cmpgt_epi16(v, lo_bound), _mm_cmpgt_epi16(hi_bound, v));
                let lower16 = _mm_add_epi16(v, _mm_and_si128(is_upper, add_32));
                let orig8 = _mm_packus_epi16(v, zero);
                let lower8 = _mm_packus_epi16(lower16, zero);
                let cur_o = orig_vec.len();
                orig_vec.set_len(cur_o + 8);
                _mm_storel_epi64(orig_vec.as_mut_ptr().add(cur_o).cast::<__m128i>(), orig8);
                let cur_l = lower_vec.len();
                lower_vec.set_len(cur_l + 8);
                _mm_storel_epi64(lower_vec.as_mut_ptr().add(cur_l).cast::<__m128i>(), lower8);
                i += 8;
            }
        }
        super::utf16_push_orig_ascii_only_scalar(&units[i..], orig_dst);
        super::utf16_push_lower_ascii_only_scalar(&units[i..], lower_dst);
    }

    /// # Safety
    /// Caller must verify `sse2` CPU feature is available and `units` contains only ASCII `< 0x0080`.
    #[target_feature(enable = "sse2")]
    pub unsafe fn utf16_push_lower_ascii_sse2(units: &[u16], dst: &mut String) {
        let len = units.len();
        let mut i = 0usize;
        dst.reserve(len);
        // SAFETY: every unit `< 0x0080`; 8 UTF-16 ASCII units pack to 8 valid UTF-8 bytes.
        unsafe {
            let vec_out = dst.as_mut_vec();
            let lo_bound = _mm_set1_epi16(('A' as i16) - 1);
            let hi_bound = _mm_set1_epi16(('Z' as i16) + 1);
            let add_32 = _mm_set1_epi16(32);
            while i + 8 <= len {
                let v = _mm_loadu_si128(units.as_ptr().add(i).cast::<__m128i>());
                let gt_a = _mm_cmpgt_epi16(v, lo_bound);
                let lt_z = _mm_cmpgt_epi16(hi_bound, v);
                let is_upper = _mm_and_si128(gt_a, lt_z);
                let lower16 = _mm_add_epi16(v, _mm_and_si128(is_upper, add_32));
                let packed8 = _mm_packus_epi16(lower16, _mm_set1_epi16(0));
                let cur_len = vec_out.len();
                vec_out.set_len(cur_len + 8);
                _mm_storel_epi64(vec_out.as_mut_ptr().add(cur_len).cast::<__m128i>(), packed8);
                i += 8;
            }
        }
        super::utf16_push_lower_ascii_only_scalar(&units[i..], dst);
    }

    /// # Safety
    /// Caller must verify `avx2` CPU feature is available and `units` contains only ASCII `< 0x0080`.
    #[target_feature(enable = "avx2")]
    pub unsafe fn utf16_push_lower_ascii_avx2(units: &[u16], dst: &mut String) {
        let len = units.len();
        let mut i = 0usize;
        dst.reserve(len);
        // SAFETY: every unit `< 0x0080`; 16 UTF-16 ASCII units pack to 16 valid UTF-8 bytes.
        unsafe {
            let vec_out = dst.as_mut_vec();
            let lo_bound = _mm256_set1_epi16(('A' as i16) - 1);
            let hi_bound = _mm256_set1_epi16(('Z' as i16) + 1);
            let add_32 = _mm256_set1_epi16(32);
            while i + 16 <= len {
                let v = _mm256_loadu_si256(units.as_ptr().add(i).cast::<__m256i>());
                let gt_a = _mm256_cmpgt_epi16(v, lo_bound);
                let lt_z = _mm256_cmpgt_epi16(hi_bound, v);
                let is_upper = _mm256_and_si256(gt_a, lt_z);
                let lower16 = _mm256_add_epi16(v, _mm256_and_si256(is_upper, add_32));
                // Pack lower16 with itself across lanes, then permute [0, 2, ...] -> lower 128 bits hold 16 contiguous bytes.
                let packed_lanes = _mm256_packus_epi16(lower16, lower16);
                let perm = _mm256_permute4x64_epi64(packed_lanes, 0xD8);
                let lo128 = std::arch::x86_64::_mm256_castsi256_si128(perm);
                let cur_len = vec_out.len();
                vec_out.set_len(cur_len + 16);
                std::arch::x86_64::_mm_storeu_si128(
                    vec_out.as_mut_ptr().add(cur_len).cast::<__m128i>(),
                    lo128,
                );
                i += 16;
            }
        }
        super::utf16_push_lower_ascii_only_scalar(&units[i..], dst);
    }

    /// # Safety
    /// Caller must verify `sse2` CPU feature is available.
    #[target_feature(enable = "sse2")]
    pub unsafe fn utf16_eq_ignore_ascii_case_sse2(units: &[u16], ascii_lower: &[u8]) -> bool {
        let len = units.len();
        if len != ascii_lower.len() {
            return false;
        }
        let mut i = 0usize;
        // SAFETY: bounds checked by `i + 8 <= len`; zero-extending 8 `u8` to 8 `i16`.
        unsafe {
            let mask_non_ascii = _mm_set1_epi16(!0x007Fi16);
            let lo_bound = _mm_set1_epi16(('A' as i16) - 1);
            let hi_bound = _mm_set1_epi16(('Z' as i16) + 1);
            let add_32 = _mm_set1_epi16(32);
            let zero = _mm_set1_epi16(0);
            while i + 8 <= len {
                let v = _mm_loadu_si128(units.as_ptr().add(i).cast::<__m128i>());
                if _mm_movemask_epi8(_mm_cmpeq_epi16(_mm_and_si128(v, mask_non_ascii), zero))
                    != 0xFFFF
                {
                    return false;
                }
                let is_upper =
                    _mm_and_si128(_mm_cmpgt_epi16(v, lo_bound), _mm_cmpgt_epi16(hi_bound, v));
                let v_low = _mm_add_epi16(v, _mm_and_si128(is_upper, add_32));
                let raw8 = std::arch::x86_64::_mm_loadl_epi64(
                    ascii_lower.as_ptr().add(i).cast::<__m128i>(),
                );
                let ref16 = std::arch::x86_64::_mm_unpacklo_epi8(raw8, zero);
                let eq = _mm_cmpeq_epi16(v_low, ref16);
                if _mm_movemask_epi8(eq) != 0xFFFF {
                    return false;
                }
                i += 8;
            }
        }
        super::utf16_eq_ignore_ascii_case_scalar(&units[i..], &ascii_lower[i..])
    }

    /// # Safety
    /// Caller must verify `avx2` CPU feature is available.
    #[target_feature(enable = "avx2")]
    pub unsafe fn utf16_eq_ignore_ascii_case_avx2(units: &[u16], ascii_lower: &[u8]) -> bool {
        let len = units.len();
        if len != ascii_lower.len() {
            return false;
        }
        let mut i = 0usize;
        // SAFETY: bounds checked by `i + 16 <= len`.
        unsafe {
            let mask_non_ascii = _mm256_set1_epi16(!0x007Fi16);
            let lo_bound = _mm256_set1_epi16(('A' as i16) - 1);
            let hi_bound = _mm256_set1_epi16(('Z' as i16) + 1);
            let add_32 = _mm256_set1_epi16(32);
            while i + 16 <= len {
                let v = _mm256_loadu_si256(units.as_ptr().add(i).cast::<__m256i>());
                if _mm256_testz_si256(v, mask_non_ascii) == 0 {
                    return false;
                }
                let is_upper = _mm256_and_si256(
                    _mm256_cmpgt_epi16(v, lo_bound),
                    _mm256_cmpgt_epi16(hi_bound, v),
                );
                let v_low = _mm256_add_epi16(v, _mm256_and_si256(is_upper, add_32));
                let raw16 = std::arch::x86_64::_mm_loadu_si128(
                    ascii_lower.as_ptr().add(i).cast::<__m128i>(),
                );
                let ref16 = std::arch::x86_64::_mm256_cvtepu8_epi16(raw16);
                let eq = _mm256_cmpeq_epi16(v_low, ref16);
                if _mm256_movemask_epi8(eq) != -1i32 {
                    return false;
                }
                i += 16;
            }
        }
        super::utf16_eq_ignore_ascii_case_scalar(&units[i..], &ascii_lower[i..])
    }
}

/// Check whether every UTF-16 code unit in `units` is ASCII (`< 0x0080`).
#[must_use]
pub fn utf16_is_ascii(units: &[u16]) -> bool {
    let mode = current_simd_mode();
    if mode == SimdDispatchMode::Scalar || units.len() < 8 {
        return utf16_is_ascii_swar(units);
    }
    #[cfg(target_arch = "x86_64")]
    {
        if mode == SimdDispatchMode::Auto
            && units.len() >= 16
            && std::arch::is_x86_feature_detected!("avx2")
        {
            // SAFETY: runtime checked `avx2`.
            return unsafe { x86::utf16_is_ascii_avx2(units) };
        }
        if std::arch::is_x86_feature_detected!("sse2") {
            // SAFETY: runtime checked `sse2`.
            return unsafe { x86::utf16_is_ascii_sse2(units) };
        }
    }
    utf16_is_ascii_swar(units)
}

/// Decode pure-ASCII `units` directly into fixed stack buffers `(raw_out, lower_out)` without heap allocation.
/// Returns `Some(len)` when `units.len() <= raw_out.len().min(lower_out.len())` and all code units `< 0x0080`.
#[inline]
#[must_use]
pub fn utf16_ascii_lower_to_stack(
    units: &[u16],
    raw_out: &mut [u8],
    lower_out: &mut [u8],
) -> Option<usize> {
    let n = units.len();
    if n > raw_out.len() || n > lower_out.len() || !utf16_is_ascii_swar(units) {
        return None;
    }
    for i in 0..n {
        let b = units[i] as u8;
        raw_out[i] = b;
        lower_out[i] = b.to_ascii_lowercase();
    }
    Some(n)
}

#[inline]
fn utf16_push_orig_ascii_fast(units: &[u16], dst: &mut String) {
    let mode = current_simd_mode();
    #[cfg(target_arch = "x86_64")]
    {
        if mode == SimdDispatchMode::Auto
            && units.len() >= 16
            && std::arch::is_x86_feature_detected!("avx2")
        {
            // SAFETY: `units` verified pure ASCII and runtime checked `avx2`.
            unsafe { x86::utf16_push_orig_ascii_avx2(units, dst) };
            return;
        }
        if mode != SimdDispatchMode::Scalar
            && units.len() >= 8
            && std::arch::is_x86_feature_detected!("sse2")
        {
            // SAFETY: `units` verified pure ASCII and runtime checked `sse2`.
            unsafe { x86::utf16_push_orig_ascii_sse2(units, dst) };
            return;
        }
    }
    utf16_push_orig_ascii_only_scalar(units, dst);
}

#[inline]
fn utf16_push_lower_ascii_fast(units: &[u16], dst: &mut String) {
    let mode = current_simd_mode();
    #[cfg(target_arch = "x86_64")]
    {
        if mode == SimdDispatchMode::Auto
            && units.len() >= 16
            && std::arch::is_x86_feature_detected!("avx2")
        {
            // SAFETY: `units` verified pure ASCII and runtime checked `avx2`.
            unsafe { x86::utf16_push_lower_ascii_avx2(units, dst) };
            return;
        }
        if mode != SimdDispatchMode::Scalar
            && units.len() >= 8
            && std::arch::is_x86_feature_detected!("sse2")
        {
            // SAFETY: `units` verified pure ASCII and runtime checked `sse2`.
            unsafe { x86::utf16_push_lower_ascii_sse2(units, dst) };
            return;
        }
    }
    utf16_push_lower_ascii_only_scalar(units, dst);
}

/// Convert `units` into UTF-8 (preserving case cleanly when `lowercase == false`) or push lowercased ASCII/UTF-8 into `dst`.
pub fn utf16_push_lower_lossy(units: &[u16], dst: &mut String) {
    if units.is_empty() {
        return;
    }
    if utf16_is_ascii(units) {
        utf16_push_lower_ascii_fast(units, dst);
        return;
    }
    dst.reserve(units.len());
    for c in std::char::decode_utf16(units.iter().copied()) {
        let ch = c.unwrap_or(char::REPLACEMENT_CHARACTER);
        if ch.is_ascii() {
            dst.push(ch.to_ascii_lowercase());
        } else {
            dst.push(ch);
        }
    }
}

/// Decode a UTF-16 slice to `String` (preserving original casing) with AVX2/SSE2 pure-ASCII fast path.
#[must_use]
pub fn utf16_decode_orig_lossy(units: &[u16]) -> String {
    if units.is_empty() {
        return String::new();
    }
    if utf16_is_ascii(units) {
        let mut orig = String::new();
        utf16_push_orig_ascii_fast(units, &mut orig);
        return orig;
    }
    String::from_utf16_lossy(units)
}

/// Decode a UTF-16 slice straight into `CompactName`, using a stack buffer when pure ASCII and `<= 22` bytes.
#[must_use]
pub fn utf16_decode_compact(units: &[u16]) -> maint_core::CompactName {
    if units.is_empty() {
        return maint_core::CompactName::default();
    }
    if units.len() <= 22 && utf16_is_ascii(units) {
        let mut buf = [0u8; 22];
        for (dst, &u) in buf[..units.len()].iter_mut().zip(units.iter()) {
            *dst = u as u8;
        }
        // Guarantee: `utf16_is_ascii` checked above, so `&buf[..units.len()]` is valid ASCII UTF-8.
        if let Ok(s) = std::str::from_utf8(&buf[..units.len()]) {
            return maint_core::CompactName::from_str_slice(s);
        }
    }
    maint_core::CompactName::from(utf16_decode_orig_lossy(units))
}

/// Convert a UTF-16 slice to `String` (preserving exact original casing) and populate `lower_out` simultaneously with a single SIMD/SWAR ASCII scan.
pub fn utf16_decode_with_lower(units: &[u16]) -> (String, String) {
    if units.is_empty() {
        return (String::new(), String::new());
    }
    if utf16_is_ascii(units) {
        let mut orig = String::new();
        let mut lower = String::new();
        let mode = current_simd_mode();
        #[cfg(target_arch = "x86_64")]
        {
            if mode == SimdDispatchMode::Auto
                && units.len() >= 16
                && std::arch::is_x86_feature_detected!("avx2")
            {
                // SAFETY: `units` verified pure ASCII and runtime checked `avx2`.
                unsafe { x86::utf16_push_orig_and_lower_ascii_avx2(units, &mut orig, &mut lower) };
                return (orig, lower);
            }
            if mode != SimdDispatchMode::Scalar
                && units.len() >= 8
                && std::arch::is_x86_feature_detected!("sse2")
            {
                // SAFETY: `units` verified pure ASCII and runtime checked `sse2`.
                unsafe { x86::utf16_push_orig_and_lower_ascii_sse2(units, &mut orig, &mut lower) };
                return (orig, lower);
            }
        }
        orig.reserve(units.len());
        lower.reserve(units.len());
        // SAFETY: `utf16_is_ascii(units)` guarantees every code unit `< 0x0080`.
        unsafe {
            let ov = orig.as_mut_vec();
            let lv = lower.as_mut_vec();
            for &u in units {
                let b = u as u8;
                ov.push(b);
                lv.push(b.to_ascii_lowercase());
            }
        }
        return (orig, lower);
    }
    let orig = String::from_utf16_lossy(units);
    let lower = orig.to_ascii_lowercase();
    (orig, lower)
}

/// Zero-alloc case-insensitive equality against an already-lowercased ASCII byte slice.
#[must_use]
pub fn utf16_eq_ignore_ascii_case(units: &[u16], ascii_lower: &[u8]) -> bool {
    if units.len() != ascii_lower.len() {
        return false;
    }
    let mode = current_simd_mode();
    if mode == SimdDispatchMode::Scalar || units.len() < 8 {
        return utf16_eq_ignore_ascii_case_scalar(units, ascii_lower);
    }
    #[cfg(target_arch = "x86_64")]
    {
        if mode == SimdDispatchMode::Auto
            && units.len() >= 16
            && std::arch::is_x86_feature_detected!("avx2")
        {
            // SAFETY: runtime checked `avx2`.
            return unsafe { x86::utf16_eq_ignore_ascii_case_avx2(units, ascii_lower) };
        }
        if std::arch::is_x86_feature_detected!("sse2") {
            // SAFETY: runtime checked `sse2`.
            return unsafe { x86::utf16_eq_ignore_ascii_case_sse2(units, ascii_lower) };
        }
    }
    utf16_eq_ignore_ascii_case_scalar(units, ascii_lower)
}

/// Zero-alloc suffix match against an already-lowercased ASCII byte slice.
#[must_use]
pub fn utf16_ends_with_ascii_lower(units: &[u16], suffix_lower: &[u8]) -> bool {
    let n = suffix_lower.len();
    if units.len() < n {
        return false;
    }
    utf16_eq_ignore_ascii_case(&units[units.len() - n..], suffix_lower)
}
