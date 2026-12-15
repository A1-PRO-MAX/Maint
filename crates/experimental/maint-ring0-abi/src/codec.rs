//! Pure `#![no_std]` Castagnoli CRC32C (Slicing-by-8 + bitwise formal reference) and
//! canonical little-endian byte encoders/decoders for zero-`unsafe` ABI framing.

const CRC32C_POLY_REFLECTED: u32 = 0x82F6_3B78;

const fn build_crc32c_tables_8() -> [[u32; 256]; 8] {
    let mut tables = [[0u32; 256]; 8];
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

static CRC32C_TABLES_8: [[u32; 256]; 8] = build_crc32c_tables_8();

/// Canonical bit-by-bit Castagnoli CRC32C reference retained for Kani formal equivalence proofs.
#[must_use]
pub const fn crc32c_abi_bitwise_ref(bytes: &[u8]) -> u32 {
    let mut crc: u32 = !0u32;
    let mut i = 0usize;
    while i < bytes.len() {
        crc ^= bytes[i] as u32;
        let mut bit = 0u8;
        while bit < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (CRC32C_POLY_REFLECTED & mask);
            bit += 1;
        }
        i += 1;
    }
    !crc
}

/// Pure `#![no_std]` Slicing-by-8 Castagnoli CRC32C (`0x82F6_3B78`, zero `unsafe`, zero FPU/SIMD).
#[inline]
#[must_use]
pub fn crc32c_abi(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    let t = &CRC32C_TABLES_8;
    let (chunks, rem) = bytes.as_chunks::<8>();
    for chunk in chunks {
        let lo = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) ^ crc;
        let hi = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
        crc = t[7][(lo & 0xFF) as usize]
            ^ t[6][((lo >> 8) & 0xFF) as usize]
            ^ t[5][((lo >> 16) & 0xFF) as usize]
            ^ t[4][(lo >> 24) as usize]
            ^ t[3][(hi & 0xFF) as usize]
            ^ t[2][((hi >> 8) & 0xFF) as usize]
            ^ t[1][((hi >> 16) & 0xFF) as usize]
            ^ t[0][(hi >> 24) as usize];
    }
    let t0 = &t[0];
    for &b in rem {
        let idx = ((crc ^ u32::from(b)) & 0xFF) as usize;
        crc = (crc >> 8) ^ t0[idx];
    }
    !crc
}

#[inline]
pub(crate) const fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

#[inline]
pub(crate) const fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
pub(crate) const fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

#[inline]
pub(crate) fn write_bytes(dst: &mut [u8], off: usize, src: &[u8]) {
    dst[off..off + src.len()].copy_from_slice(src);
}
