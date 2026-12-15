//! Zero-dependency `#![no_std]` Castagnoli CRC32C record framing (`MFR1`) with torn-tail recovery.

use alloc::vec::Vec;

use crate::DataCoreError;

/// Frame magic header identifying Maint Framed Record v1.
pub const FRAME_MAGIC_V1: [u8; 4] = *b"MFR1";
/// Header byte size (`magic:4 + flags:2 + schema_version:2 + len:4`).
pub const FRAME_HEADER_LEN: usize = 12;
/// Trailer byte size (`crc32c:4`).
pub const FRAME_TRAILER_LEN: usize = 4;
/// Maximum accepted single frame payload (16 MiB) to guard against corrupted length headers.
pub const MAX_FRAMED_RECORD_BYTES: usize = 16 * 1024 * 1024;

/// Reflected Castagnoli CRC32C polynomial (`0x82F6_3B78`).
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

/// Signature for an optional platform-injected hardware CRC32C update kernel (`(initial_crc, data) -> crc`).
pub type Crc32cUpdateFn = fn(u32, &[u8]) -> u32;

#[cfg(feature = "std")]
static HW_CRC32C_BACKEND: std::sync::OnceLock<(&'static str, Crc32cUpdateFn)> =
    std::sync::OnceLock::new();

/// Register a verified platform hardware CRC32C backend once at host startup (`#![forbid(unsafe_code)]`).
/// Returns `true` if registered, or `false` if a backend was already installed.
#[cfg(feature = "std")]
pub fn register_hw_crc32c_backend(name: &'static str, backend: Crc32cUpdateFn) -> bool {
    HW_CRC32C_BACKEND.set((name, backend)).is_ok()
}

/// Active Castagnoli CRC32C backend identifier (`"slicing8"` in bare-metal/default mode, or registered ISA name).
#[inline]
#[must_use]
pub fn active_crc32c_backend_name() -> &'static str {
    #[cfg(feature = "std")]
    if let Some(&(name, _)) = HW_CRC32C_BACKEND.get() {
        return name;
    }
    "slicing8"
}

/// Compute standard Castagnoli CRC32C checksum (`crc32c(b"123456789") == 0xE306_9283`).
#[inline]
#[must_use]
pub fn crc32c(data: &[u8]) -> u32 {
    crc32c_update(0, data)
}

/// Scalar 1-byte reference Castagnoli CRC32C implementation retained for formal equivalence checks.
#[inline]
#[must_use]
pub fn crc32c_scalar_ref(initial: u32, data: &[u8]) -> u32 {
    let mut crc = !initial;
    let t0 = &CRC32C_TABLES_8[0];
    for &b in data {
        let idx = ((crc ^ u32::from(b)) & 0xFF) as usize;
        crc = (crc >> 8) ^ t0[idx];
    }
    !crc
}

/// Pure-Rust `#![no_std]` Slicing-by-8 Castagnoli CRC32C update (zero `unsafe`, zero FPU/SIMD).
#[inline]
#[must_use]
pub fn crc32c_slicing8(initial: u32, data: &[u8]) -> u32 {
    let mut crc = !initial;
    let t = &CRC32C_TABLES_8;
    let (chunks, rem) = data.as_chunks::<8>();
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

/// Incrementally update a Castagnoli CRC32C checksum, using the platform hardware backend when
/// registered and falling back cleanly to pure-Rust Slicing-by-8.
#[inline]
#[must_use]
pub fn crc32c_update(initial: u32, data: &[u8]) -> u32 {
    #[cfg(feature = "std")]
    if let Some(&(_, hw_fn)) = HW_CRC32C_BACKEND.get() {
        return hw_fn(initial, data);
    }
    crc32c_slicing8(initial, data)
}

/// Zero-copy borrowed view of a validated decoded frame inside an input byte slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedFrameRef<'a> {
    pub schema_version: u16,
    pub flags: u16,
    pub offset: usize,
    pub payload: &'a [u8],
}

/// Summary returned by zero-copy streaming [`for_each_framed_record_recovering`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FramedScanSummary {
    pub valid_records: usize,
    pub valid_prefix_bytes: usize,
    pub truncated_tail_bytes: usize,
    pub stop_reason: Option<FrameStopReason>,
}

/// A validated decoded frame extracted from a framed byte stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedFrame {
    pub schema_version: u16,
    pub flags: u16,
    pub offset: usize,
    pub payload: Vec<u8>,
}

/// Reason why sequential frame recovery halted before consuming the entire input buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameStopReason {
    TornHeader,
    BadMagic,
    PayloadTooLarge,
    TornPayload,
    CrcMismatch,
}

/// Outcome of crash-safe prefix recovery over an append-only framed log buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FramedRecoveryResult {
    pub records: Vec<DecodedFrame>,
    pub valid_prefix_bytes: usize,
    pub truncated_tail_bytes: usize,
    pub stop_reason: Option<FrameStopReason>,
}

/// Pure zero-formatting frame encoder verified symbolically by Kani.
/// Returns `None` when `payload.len() > MAX_FRAMED_RECORD_BYTES` or exceeds `u32::MAX`.
#[must_use]
pub fn encode_framed_record_raw(
    schema_version: u16,
    flags: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    if payload.len() > MAX_FRAMED_RECORD_BYTES {
        return None;
    }
    let payload_len = u32::try_from(payload.len()).ok()?;
    let mut out = Vec::with_capacity(FRAME_HEADER_LEN + payload.len() + FRAME_TRAILER_LEN);
    out.extend_from_slice(&FRAME_MAGIC_V1);
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&schema_version.to_le_bytes());
    out.extend_from_slice(&payload_len.to_le_bytes());
    out.extend_from_slice(payload);
    let checksum = crc32c(&out);
    out.extend_from_slice(&checksum.to_le_bytes());
    Some(out)
}

/// Encode a single payload with explicit flags and schema version into a CRC32C-protected frame.
pub fn encode_framed_record_core(
    schema_version: u16,
    flags: u16,
    payload: &[u8],
) -> Result<Vec<u8>, DataCoreError> {
    if payload.len() > MAX_FRAMED_RECORD_BYTES {
        return Err(DataCoreError::PayloadTooLarge {
            len: payload.len(),
            max: MAX_FRAMED_RECORD_BYTES,
        });
    }
    encode_framed_record_raw(schema_version, flags, payload).ok_or(DataCoreError::PayloadTooLarge {
        len: payload.len(),
        max: MAX_FRAMED_RECORD_BYTES,
    })
}

/// Stream all intact leading frames from `bytes` with zero heap allocations,
/// stopping safely at the first torn or corrupted tail.
pub fn for_each_framed_record_recovering<'a, F>(
    bytes: &'a [u8],
    mut on_frame: F,
) -> FramedScanSummary
where
    F: FnMut(DecodedFrameRef<'a>),
{
    let mut valid_records = 0usize;
    let mut offset = 0usize;
    let total = bytes.len();

    while offset < total {
        let remaining = total - offset;
        if remaining < FRAME_HEADER_LEN + FRAME_TRAILER_LEN {
            return FramedScanSummary {
                valid_records,
                valid_prefix_bytes: offset,
                truncated_tail_bytes: remaining,
                stop_reason: Some(FrameStopReason::TornHeader),
            };
        }

        let hdr = &bytes[offset..offset + FRAME_HEADER_LEN];
        if hdr[0..4] != FRAME_MAGIC_V1 {
            return FramedScanSummary {
                valid_records,
                valid_prefix_bytes: offset,
                truncated_tail_bytes: remaining,
                stop_reason: Some(FrameStopReason::BadMagic),
            };
        }

        let flags = u16::from_le_bytes([hdr[4], hdr[5]]);
        let schema_version = u16::from_le_bytes([hdr[6], hdr[7]]);
        let payload_len = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
        if payload_len > MAX_FRAMED_RECORD_BYTES {
            return FramedScanSummary {
                valid_records,
                valid_prefix_bytes: offset,
                truncated_tail_bytes: remaining,
                stop_reason: Some(FrameStopReason::PayloadTooLarge),
            };
        }

        let Some(frame_len) = FRAME_HEADER_LEN
            .checked_add(payload_len)
            .and_then(|v| v.checked_add(FRAME_TRAILER_LEN))
        else {
            return FramedScanSummary {
                valid_records,
                valid_prefix_bytes: offset,
                truncated_tail_bytes: remaining,
                stop_reason: Some(FrameStopReason::PayloadTooLarge),
            };
        };

        if remaining < frame_len {
            return FramedScanSummary {
                valid_records,
                valid_prefix_bytes: offset,
                truncated_tail_bytes: remaining,
                stop_reason: Some(FrameStopReason::TornPayload),
            };
        }

        let body_end = offset + FRAME_HEADER_LEN + payload_len;
        let stored_crc = u32::from_le_bytes([
            bytes[body_end],
            bytes[body_end + 1],
            bytes[body_end + 2],
            bytes[body_end + 3],
        ]);
        let computed_crc = crc32c(&bytes[offset..body_end]);
        if stored_crc != computed_crc {
            return FramedScanSummary {
                valid_records,
                valid_prefix_bytes: offset,
                truncated_tail_bytes: remaining,
                stop_reason: Some(FrameStopReason::CrcMismatch),
            };
        }

        on_frame(DecodedFrameRef {
            schema_version,
            flags,
            offset,
            payload: &bytes[offset + FRAME_HEADER_LEN..body_end],
        });
        valid_records += 1;
        offset += frame_len;
    }

    FramedScanSummary {
        valid_records,
        valid_prefix_bytes: offset,
        truncated_tail_bytes: 0,
        stop_reason: None,
    }
}

/// Decode all intact leading frames from `bytes`, stopping safely at the first torn or corrupted tail.
#[must_use]
pub fn decode_framed_records_recovering(bytes: &[u8]) -> FramedRecoveryResult {
    let mut records = Vec::new();
    let summary = for_each_framed_record_recovering(bytes, |f| {
        records.push(DecodedFrame {
            schema_version: f.schema_version,
            flags: f.flags,
            offset: f.offset,
            payload: f.payload.to_vec(),
        });
    });
    FramedRecoveryResult {
        records,
        valid_prefix_bytes: summary.valid_prefix_bytes,
        truncated_tail_bytes: summary.truncated_tail_bytes,
        stop_reason: summary.stop_reason,
    }
}
