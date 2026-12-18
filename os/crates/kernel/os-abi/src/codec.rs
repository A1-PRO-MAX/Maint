//! Pure `#![no_std]` Castagnoli CRC32C and panic-free little-endian byte helpers.

const CRC32C_POLY_REFLECTED: u32 = 0x82F6_3B78;

const fn build_crc32c_tables() -> [[u32; 256]; 4] {
    let mut tables = [[0u32; 256]; 4];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0u8;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32C_POLY_REFLECTED;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        tables[0][i] = crc;
        i += 1;
    }
    let mut t = 1usize;
    while t < 4 {
        let mut j = 0usize;
        while j < 256 {
            let prev = tables[t - 1][j];
            tables[t][j] = (prev >> 8) ^ tables[0][(prev & 0xFF) as usize];
            j += 1;
        }
        t += 1;
    }
    tables
}

/// 4 KiB Slice-by-4 Castagnoli CRC32C LUT (halves L1d pressure vs 8 KiB Slice-by-8).
const CRC32C_TABLES: [[u32; 256]; 4] = build_crc32c_tables();

/// Incremental Slice-by-4 Castagnoli CRC32C update over a byte slice (zero `unsafe`, zero SIMD).
#[inline]
#[must_use]
pub fn crc32c_update(crc_in: u32, bytes: &[u8]) -> u32 {
    let mut crc = !crc_in;
    let t0 = &CRC32C_TABLES[0];
    let t1 = &CRC32C_TABLES[1];
    let t2 = &CRC32C_TABLES[2];
    let t3 = &CRC32C_TABLES[3];
    let (chunks4, rem) = bytes.as_chunks::<4>();
    for chunk in chunks4 {
        crc ^= u32::from_le_bytes(*chunk);
        crc = t3[(crc & 0xFF) as usize]
            ^ t2[((crc >> 8) & 0xFF) as usize]
            ^ t1[((crc >> 16) & 0xFF) as usize]
            ^ t0[(crc >> 24) as usize];
    }
    for &b in rem {
        let idx = ((crc ^ u32::from(b)) & 0xFF) as usize;
        crc = (crc >> 8) ^ t0[idx];
    }
    !crc
}

/// Pure `#![no_std]` Castagnoli CRC32C (`0x82F6_3B78`, zero `unsafe`, zero FPU/SIMD).
#[inline]
#[must_use]
pub fn crc32c_abi(bytes: &[u8]) -> u32 {
    crc32c_update(0, bytes)
}

/// Compile-time Castagnoli CRC32C update using only the 1 KiB base table (`CRC32C_TABLES[0]`).
#[inline]
#[must_use]
pub const fn crc32c_update_const(crc_in: u32, bytes: &[u8]) -> u32 {
    let mut crc = !crc_in;
    let t0 = &CRC32C_TABLES[0];
    let mut i = 0usize;
    while i < bytes.len() {
        let idx = ((crc ^ (bytes[i] as u32)) & 0xFF) as usize;
        crc = (crc >> 8) ^ t0[idx];
        i += 1;
    }
    !crc
}

/// Compile-time Castagnoli CRC32C (`const fn`, bit-identical to [`crc32c_abi`]).
#[inline]
#[must_use]
pub const fn crc32c_const(bytes: &[u8]) -> u32 {
    crc32c_update_const(0, bytes)
}

/// Panic-free little-endian `u16` reader (returns 0 if out of bounds).
#[inline]
#[must_use]
pub const fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    match buf {
        _ if off > buf.len() || buf.len() - off < 2 => 0,
        _ => u16::from_le_bytes([buf[off], buf[off + 1]]),
    }
}

/// Panic-free little-endian `u32` reader.
#[inline]
#[must_use]
pub const fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    match buf {
        _ if off > buf.len() || buf.len() - off < 4 => 0,
        _ => u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]),
    }
}

/// Panic-free little-endian `u64` reader.
#[inline]
#[must_use]
pub const fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    match buf {
        _ if off > buf.len() || buf.len() - off < 8 => 0,
        _ => {
            let mut a = [0u8; 8];
            a[0] = buf[off];
            a[1] = buf[off + 1];
            a[2] = buf[off + 2];
            a[3] = buf[off + 3];
            a[4] = buf[off + 4];
            a[5] = buf[off + 5];
            a[6] = buf[off + 6];
            a[7] = buf[off + 7];
            u64::from_le_bytes(a)
        }
    }
}

/// Copy `src` into `dst[off..off + src.len()]` if it fits; returns `true` on success.
#[inline]
pub const fn write_bytes(dst: &mut [u8], off: usize, src: &[u8]) -> bool {
    let Some(end) = off.checked_add(src.len()) else {
        return false;
    };
    if end > dst.len() {
        return false;
    }
    let mut i = 0usize;
    while i < src.len() {
        dst[off + i] = src[i];
        i += 1;
    }
    true
}

/// Pack two `u64` words into a 16-byte little-endian summary buffer (single source of truth).
#[inline(always)]
#[must_use]
pub const fn pack_u64_pair(a: u64, b: u64) -> [u8; 16] {
    let lo = a.to_le_bytes();
    let hi = b.to_le_bytes();
    [
        lo[0], lo[1], lo[2], lo[3], lo[4], lo[5], lo[6], lo[7], hi[0], hi[1], hi[2], hi[3], hi[4],
        hi[5], hi[6], hi[7],
    ]
}

/// True iff every byte in `bytes` is zero.
#[inline]
#[must_use]
pub const fn is_all_zero(bytes: &[u8]) -> bool {
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != 0 {
            return false;
        }
        i += 1;
    }
    true
}

/// Fail-closed half-open `[start, start + len)` range overlap predicate (single source of truth).
/// Overflowing intervals are treated conservatively as overlapping.
#[inline(always)]
#[must_use]
pub const fn ranges_overlap_u64(a_start: u64, a_len: u64, b_start: u64, b_len: u64) -> bool {
    let Some(a_end) = a_start.checked_add(a_len) else {
        return true;
    };
    let Some(b_end) = b_start.checked_add(b_len) else {
        return true;
    };
    a_start < b_end && b_start < a_end
}

/// Zero-division ring index wrap helper (power-of-two compiles to single bitmask AND).
#[inline(always)]
#[must_use]
pub const fn wrap_ring_index<const CAP: usize>(idx: usize) -> usize {
    assert!(CAP > 0);
    if CAP.is_power_of_two() {
        idx & (CAP - 1)
    } else {
        idx % CAP
    }
}
