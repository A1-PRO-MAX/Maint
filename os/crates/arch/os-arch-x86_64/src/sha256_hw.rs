//! Hardware-accelerated SHA-256 (Intel/AMD SHA-NI) for Ring 1 / UEFI slow-path audit sealing.
//!
//! Strictly gated behind `target_feature = "sse2"` so Ring 0 bare-metal `x86_64-unknown-none`
//! (`-sse`) never emits XMM/SIMD instructions and preserves lazy `XSAVEOPT`. On hosts/Ring 1
//! with `CPUID.07H:EBX[29]` (SHA-NI), accelerates FIPS 180-4 compression by 4-8x with 100%
//! bit-identical output to `os_abi::crypto::sha256`.

use os_abi::crypto::sha256_compress_block;
use os_abi::service_channel::DigestAccelPort;

const H0: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// True iff this build target allows SSE2 and the CPU supports Intel/AMD SHA-NI extensions.
#[inline]
#[must_use]
pub fn has_hw_sha256() -> bool {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2", not(miri)))]
    {
        crate::cpu::CpuFeatures::detect().has_shani()
    }
    #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2", not(miri))))]
    {
        false
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2", not(miri)))]
#[inline(always)]
fn be_i32(block: &[u8; 64], off: usize) -> i32 {
    u32::from_be_bytes([block[off], block[off + 1], block[off + 2], block[off + 3]]) as i32
}

/// # Safety
/// Caller must verify `has_hw_sha256()` (CPUID SHA-NI + SSE4.1 + SSSE3) before invoking.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2", not(miri)))]
#[target_feature(enable = "sha,sse4.1,ssse3")]
unsafe fn sha256_compress_block_shani(state: &mut [u32; 8], block: &[u8; 64]) {
    use core::arch::x86_64::{
        _mm_add_epi32, _mm_alignr_epi8, _mm_blend_epi16, _mm_extract_epi32, _mm_setr_epi32,
        _mm_sha256msg1_epu32, _mm_sha256msg2_epu32, _mm_sha256rnds2_epu32, _mm_shuffle_epi32,
    };

    let s0 = _mm_setr_epi32(
        state[0] as i32,
        state[1] as i32,
        state[2] as i32,
        state[3] as i32,
    );
    let s1 = _mm_setr_epi32(
        state[4] as i32,
        state[5] as i32,
        state[6] as i32,
        state[7] as i32,
    );
    let tmp = _mm_shuffle_epi32(s0, 0xB1);
    let s1_rev = _mm_shuffle_epi32(s1, 0x1B);
    let mut abef = _mm_alignr_epi8(tmp, s1_rev, 8);
    let mut cdgh = _mm_blend_epi16(s1_rev, tmp, 0xF0);
    let abef_save = abef;
    let cdgh_save = cdgh;

    let mut m0 = _mm_setr_epi32(
        be_i32(block, 0),
        be_i32(block, 4),
        be_i32(block, 8),
        be_i32(block, 12),
    );
    let mut m1 = _mm_setr_epi32(
        be_i32(block, 16),
        be_i32(block, 20),
        be_i32(block, 24),
        be_i32(block, 28),
    );
    let mut m2 = _mm_setr_epi32(
        be_i32(block, 32),
        be_i32(block, 36),
        be_i32(block, 40),
        be_i32(block, 44),
    );
    let mut m3 = _mm_setr_epi32(
        be_i32(block, 48),
        be_i32(block, 52),
        be_i32(block, 56),
        be_i32(block, 60),
    );

    macro_rules! rnd4 {
        ($m:expr, $k0:expr, $k1:expr, $k2:expr, $k3:expr) => {{
            let msg = _mm_add_epi32(
                $m,
                _mm_setr_epi32($k0 as i32, $k1 as i32, $k2 as i32, $k3 as i32),
            );
            cdgh = _mm_sha256rnds2_epu32(cdgh, abef, msg);
            let msg_hi = _mm_shuffle_epi32(msg, 0x0E);
            abef = _mm_sha256rnds2_epu32(abef, cdgh, msg_hi);
        }};
    }
    macro_rules! sched {
        ($ma:ident, $mb:ident, $mc:ident, $md:ident) => {{
            $ma = _mm_sha256msg1_epu32($ma, $mb);
            let t = _mm_alignr_epi8($md, $mc, 4);
            $ma = _mm_add_epi32($ma, t);
            $ma = _mm_sha256msg2_epu32($ma, $md);
        }};
    }

    rnd4!(
        m0,
        0x428a_2f98u32,
        0x7137_4491u32,
        0xb5c0_fbcfu32,
        0xe9b5_dba5u32
    );
    rnd4!(
        m1,
        0x3956_c25bu32,
        0x59f1_11f1u32,
        0x923f_82a4u32,
        0xab1c_5ed5u32
    );
    rnd4!(
        m2,
        0xd807_aa98u32,
        0x1283_5b01u32,
        0x2431_85beu32,
        0x550c_7dc3u32
    );
    rnd4!(
        m3,
        0x72be_5d74u32,
        0x80de_b1feu32,
        0x9bdc_06a7u32,
        0xc19b_f174u32
    );

    sched!(m0, m1, m2, m3);
    rnd4!(
        m0,
        0xe49b_69c1u32,
        0xefbe_4786u32,
        0x0fc1_9dc6u32,
        0x240c_a1ccu32
    );
    sched!(m1, m2, m3, m0);
    rnd4!(
        m1,
        0x2de9_2c6fu32,
        0x4a74_84aau32,
        0x5cb0_a9dcu32,
        0x76f9_88dau32
    );
    sched!(m2, m3, m0, m1);
    rnd4!(
        m2,
        0x983e_5152u32,
        0xa831_c66du32,
        0xb003_27c8u32,
        0xbf59_7fc7u32
    );
    sched!(m3, m0, m1, m2);
    rnd4!(
        m3,
        0xc6e0_0bf3u32,
        0xd5a7_9147u32,
        0x06ca_6351u32,
        0x1429_2967u32
    );

    sched!(m0, m1, m2, m3);
    rnd4!(
        m0,
        0x27b7_0a85u32,
        0x2e1b_2138u32,
        0x4d2c_6dfcu32,
        0x5338_0d13u32
    );
    sched!(m1, m2, m3, m0);
    rnd4!(
        m1,
        0x650a_7354u32,
        0x766a_0abbu32,
        0x81c2_c92eu32,
        0x9272_2c85u32
    );
    sched!(m2, m3, m0, m1);
    rnd4!(
        m2,
        0xa2bf_e8a1u32,
        0xa81a_664bu32,
        0xc24b_8b70u32,
        0xc76c_51a3u32
    );
    sched!(m3, m0, m1, m2);
    rnd4!(
        m3,
        0xd192_e819u32,
        0xd699_0624u32,
        0xf40e_3585u32,
        0x106a_a070u32
    );

    sched!(m0, m1, m2, m3);
    rnd4!(
        m0,
        0x19a4_c116u32,
        0x1e37_6c08u32,
        0x2748_774cu32,
        0x34b0_bcb5u32
    );
    sched!(m1, m2, m3, m0);
    rnd4!(
        m1,
        0x391c_0cb3u32,
        0x4ed8_aa4au32,
        0x5b9c_ca4fu32,
        0x682e_6ff3u32
    );
    sched!(m2, m3, m0, m1);
    rnd4!(
        m2,
        0x748f_82eeu32,
        0x78a5_636fu32,
        0x84c8_7814u32,
        0x8cc7_0208u32
    );
    sched!(m3, m0, m1, m2);
    rnd4!(
        m3,
        0x90be_fffau32,
        0xa450_6cebu32,
        0xbef9_a3f7u32,
        0xc671_78f2u32
    );

    abef = _mm_add_epi32(abef, abef_save);
    cdgh = _mm_add_epi32(cdgh, cdgh_save);

    let t0 = _mm_shuffle_epi32(abef, 0x1B);
    let t1 = _mm_shuffle_epi32(cdgh, 0xB1);
    let out0 = _mm_blend_epi16(t0, t1, 0xF0);
    let out1 = _mm_alignr_epi8(t1, t0, 8);

    state[0] = _mm_extract_epi32(out0, 0) as u32;
    state[1] = _mm_extract_epi32(out0, 1) as u32;
    state[2] = _mm_extract_epi32(out0, 2) as u32;
    state[3] = _mm_extract_epi32(out0, 3) as u32;
    state[4] = _mm_extract_epi32(out1, 0) as u32;
    state[5] = _mm_extract_epi32(out1, 1) as u32;
    state[6] = _mm_extract_epi32(out1, 2) as u32;
    state[7] = _mm_extract_epi32(out1, 3) as u32;
}

/// Hardware-accelerated single-block SHA-256 compression (SHA-NI when available, else software).
#[inline]
pub fn sha256_compress_block_accel(state: &mut [u32; 8], block: &[u8; 64]) {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2", not(miri)))]
    {
        if has_hw_sha256() {
            // SAFETY: `has_hw_sha256()` verified CPUID SHA-NI + SSE4.1 + SSSE3 support.
            unsafe { sha256_compress_block_shani(state, block) };
            return;
        }
    }
    sha256_compress_block(state, block);
}

#[inline(always)]
fn finalize_state(state: [u32; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let (chunks, _) = out.as_chunks_mut::<4>();
    for (chunk, word) in chunks.iter_mut().zip(state) {
        chunk.copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Hardware-accelerated RFC 6962 internal Merkle node hash (`SHA-256(0x01 || left || right)`).
#[must_use]
pub fn sha256_rfc6962_node_accel(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut state = H0;
    let mut b0 = [0u8; 64];
    b0[0] = 0x01;
    b0[1..33].copy_from_slice(left);
    b0[33..64].copy_from_slice(&right[..31]);
    sha256_compress_block_accel(&mut state, &b0);

    let mut b1 = [0u8; 64];
    b1[0] = right[31];
    b1[1] = 0x80;
    b1[62] = 0x02;
    b1[63] = 0x08;
    sha256_compress_block_accel(&mut state, &b1);
    finalize_state(state)
}

/// Hardware-accelerated one-shot SHA-256 (SHA-NI on Ring 1/host, pure software fallback).
#[must_use]
pub fn sha256_accel(data: &[u8]) -> [u8; 32] {
    let mut state = H0;
    let (blocks, rem) = data.as_chunks::<64>();
    for block in blocks {
        sha256_compress_block_accel(&mut state, block);
    }
    let mut tail = [0u8; 64];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    if rem.len() >= 56 {
        sha256_compress_block_accel(&mut state, &tail);
        tail = [0u8; 64];
    }
    let bit_len = (data.len() as u64).wrapping_mul(8);
    tail[56..64].copy_from_slice(&bit_len.to_be_bytes());
    sha256_compress_block_accel(&mut state, &tail);
    finalize_state(state)
}

/// Hardware-accelerated RFC 6962 audit leaf digest (`SHA-256(0x00 || entry_96)`, 2 compressions).
#[must_use]
pub fn sha256_rfc6962_leaf_96_accel(entry_96: &[u8; 96]) -> [u8; 32] {
    let mut state = H0;
    let mut b0 = [0u8; 64];
    b0[0] = 0x00;
    b0[1..64].copy_from_slice(&entry_96[..63]);
    sha256_compress_block_accel(&mut state, &b0);

    let mut b1 = [0u8; 64];
    b1[0..33].copy_from_slice(&entry_96[63..96]);
    b1[33] = 0x80;
    // 97 bytes = 776 bits = 0x0308
    b1[62] = 0x03;
    b1[63] = 0x08;
    sha256_compress_block_accel(&mut state, &b1);
    finalize_state(state)
}

/// Hardware `DigestAccelPort` bridging Intel/AMD SHA-NI into arch-neutral Ring 1 governance services.
#[derive(Debug, Clone, Copy, Default)]
pub struct HwSha256Accel;

impl DigestAccelPort for HwSha256Accel {
    #[inline]
    fn sha256_rfc6962_leaf_96(&self, entry_96: &[u8; 96]) -> [u8; 32] {
        sha256_rfc6962_leaf_96_accel(entry_96)
    }

    #[inline]
    fn sha256_rfc6962_node(&self, left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
        sha256_rfc6962_node_accel(left, right)
    }
}
