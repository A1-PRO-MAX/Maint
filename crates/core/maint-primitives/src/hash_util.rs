//! Pure `#![no_std]`, `#![forbid(unsafe_code)]` hashing, hex-nibble, and constant-time equality primitives.

/// Canonical 64-bit FNV-1a offset basis (`0xcbf29ce484222325`).
pub const FNV1A_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;

/// Canonical 64-bit FNV-1a prime (`0x00000100000001b3`).
pub const FNV1A_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Extend a running 64-bit FNV-1a state with `bytes` (`const`-compatible).
#[inline]
#[must_use]
pub const fn fnv1a64_update(mut hash: u64, bytes: &[u8]) -> u64 {
    let mut i = 0usize;
    while i < bytes.len() {
        hash ^= bytes[i] as u64;
        hash = hash.wrapping_mul(FNV1A_PRIME);
        i += 1;
    }
    hash
}

/// Deterministic `const` 64-bit FNV-1a hash over raw bytes.
#[inline]
#[must_use]
pub const fn fnv1a64_bytes(bytes: &[u8]) -> u64 {
    fnv1a64_update(FNV1A_OFFSET_BASIS, bytes)
}

/// Deterministic `const` 64-bit FNV-1a hash over a UTF-8 string slice.
#[inline]
#[must_use]
pub const fn fnv1a64_str(s: &str) -> u64 {
    fnv1a64_bytes(s.as_bytes())
}

/// Decode a single ASCII hexadecimal nibble (`0-9`, `a-f`, `A-F`).
#[inline]
#[must_use]
pub const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Constant-time equality comparison for fixed/expected digests without early-exit branching.
#[inline]
#[must_use]
pub fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let (a_chunks, a_rem) = a.as_chunks::<8>();
    let (b_chunks, b_rem) = b.as_chunks::<8>();
    let mut diff_w = 0u64;
    for (ac, bc) in a_chunks.iter().zip(b_chunks.iter()) {
        diff_w |= u64::from_ne_bytes(*ac) ^ u64::from_ne_bytes(*bc);
    }
    let mut diff_b = 0u8;
    for (&ab, &bb) in a_rem.iter().zip(b_rem.iter()) {
        diff_b |= ab ^ bb;
    }
    (diff_w | u64::from(diff_b)) == 0
}
