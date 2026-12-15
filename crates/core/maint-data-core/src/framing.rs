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

const fn build_crc32c_table() -> [u32; 256] {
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

static CRC32C_TABLE: [u32; 256] = build_crc32c_table();

/// Compute standard Castagnoli CRC32C checksum (`crc32c(b"123456789") == 0xE306_9283`).
#[inline]
#[must_use]
pub fn crc32c(data: &[u8]) -> u32 {
    crc32c_update(0, data)
}

/// Incrementally update a Castagnoli CRC32C checksum with additional bytes.
#[inline]
#[must_use]
pub fn crc32c_update(initial: u32, data: &[u8]) -> u32 {
    let mut crc = !initial;
    for &b in data {
        let idx = ((crc ^ u32::from(b)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLE[idx];
    }
    !crc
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

/// Decode all intact leading frames from `bytes`, stopping safely at the first torn or corrupted tail.
#[must_use]
pub fn decode_framed_records_recovering(bytes: &[u8]) -> FramedRecoveryResult {
    let mut records = Vec::new();
    let mut offset = 0usize;
    let total = bytes.len();

    while offset < total {
        let remaining = total - offset;
        if remaining < FRAME_HEADER_LEN + FRAME_TRAILER_LEN {
            return FramedRecoveryResult {
                records,
                valid_prefix_bytes: offset,
                truncated_tail_bytes: remaining,
                stop_reason: Some(FrameStopReason::TornHeader),
            };
        }

        let hdr = &bytes[offset..offset + FRAME_HEADER_LEN];
        if hdr[0..4] != FRAME_MAGIC_V1 {
            return FramedRecoveryResult {
                records,
                valid_prefix_bytes: offset,
                truncated_tail_bytes: remaining,
                stop_reason: Some(FrameStopReason::BadMagic),
            };
        }

        let flags = u16::from_le_bytes([hdr[4], hdr[5]]);
        let schema_version = u16::from_le_bytes([hdr[6], hdr[7]]);
        let payload_len = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
        if payload_len > MAX_FRAMED_RECORD_BYTES {
            return FramedRecoveryResult {
                records,
                valid_prefix_bytes: offset,
                truncated_tail_bytes: remaining,
                stop_reason: Some(FrameStopReason::PayloadTooLarge),
            };
        }

        let Some(frame_len) = FRAME_HEADER_LEN
            .checked_add(payload_len)
            .and_then(|v| v.checked_add(FRAME_TRAILER_LEN))
        else {
            return FramedRecoveryResult {
                records,
                valid_prefix_bytes: offset,
                truncated_tail_bytes: remaining,
                stop_reason: Some(FrameStopReason::PayloadTooLarge),
            };
        };

        if remaining < frame_len {
            return FramedRecoveryResult {
                records,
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
            return FramedRecoveryResult {
                records,
                valid_prefix_bytes: offset,
                truncated_tail_bytes: remaining,
                stop_reason: Some(FrameStopReason::CrcMismatch),
            };
        }

        records.push(DecodedFrame {
            schema_version,
            flags,
            offset,
            payload: bytes[offset + FRAME_HEADER_LEN..body_end].to_vec(),
        });
        offset += frame_len;
    }

    FramedRecoveryResult {
        records,
        valid_prefix_bytes: offset,
        truncated_tail_bytes: 0,
        stop_reason: None,
    }
}
