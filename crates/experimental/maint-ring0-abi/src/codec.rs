//! Pure `#![no_std]` Castagnoli CRC32C and panic-free little-endian byte helpers.

const CRC32C_POLY_REFLECTED: u32 = 0x82F6_3B78;

const fn build_crc32c_tables() -> [[u32; 256]; 8] {
    let mut tables = [[0u32; 256]; 8];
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
    while t < 8 {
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

const CRC32C_TABLES: [[u32; 256]; 8] = build_crc32c_tables();

/// Incremental Slice-by-8 Castagnoli CRC32C update over a byte slice (zero `unsafe`, zero SIMD).
#[inline]
#[must_use]
pub fn crc32c_update(crc_in: u32, bytes: &[u8]) -> u32 {
    let mut crc = !crc_in;
    let t0 = &CRC32C_TABLES[0];
    let t1 = &CRC32C_TABLES[1];
    let t2 = &CRC32C_TABLES[2];
    let t3 = &CRC32C_TABLES[3];
    let t4 = &CRC32C_TABLES[4];
    let t5 = &CRC32C_TABLES[5];
    let t6 = &CRC32C_TABLES[6];
    let t7 = &CRC32C_TABLES[7];
    let (chunks8, rem8) = bytes.as_chunks::<8>();
    for chunk in chunks8 {
        let lo = crc ^ u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        let hi = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
        crc = t7[(lo & 0xFF) as usize]
            ^ t6[((lo >> 8) & 0xFF) as usize]
            ^ t5[((lo >> 16) & 0xFF) as usize]
            ^ t4[(lo >> 24) as usize]
            ^ t3[(hi & 0xFF) as usize]
            ^ t2[((hi >> 8) & 0xFF) as usize]
            ^ t1[((hi >> 16) & 0xFF) as usize]
            ^ t0[(hi >> 24) as usize];
    }
    let (chunks4, rem) = rem8.as_chunks::<4>();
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
pub fn write_bytes(dst: &mut [u8], off: usize, src: &[u8]) -> bool {
    let Some(end) = off.checked_add(src.len()) else {
        return false;
    };
    let Some(target) = dst.get_mut(off..end) else {
        return false;
    };
    target.copy_from_slice(src);
    true
}

/// Copy a fixed array of bytes into `dst[off..]`.
#[inline]
pub fn write_fixed<const N: usize>(dst: &mut [u8], off: usize, src: &[u8; N]) -> bool {
    write_bytes(dst, off, src)
}
