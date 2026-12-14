//! Zero-dependency Castagnoli CRC32C record framing with crash-safe torn-tail recovery.
//!
//! Wire layout per frame (little-endian):
//! - `[0..4]`: Magic bytes `b"MFR1"`
//! - `[4..6]`: Flags (`u16`, currently `0`)
//! - `[6..8]`: Schema version (`u16`)
//! - `[8..12]`: Payload byte length (`u32`, capped at [`MAX_FRAMED_RECORD_BYTES`])
//! - `[12..12+len]`: Payload bytes
//! - `[12+len..16+len]`: Castagnoli CRC32C (`u32`) covering `[0..12+len]` (header + payload)

use maint_core::error::{MaintError, Result};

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

/// Compute standard Castagnoli CRC32C checksum (RFC 3720 / iSCSI: `crc32c(b"123456789") == 0xE306_9283`).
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

/// Encode a single payload with schema version into a CRC32C-protected binary frame.
pub fn encode_framed_record(schema_version: u16, payload: &[u8]) -> Result<Vec<u8>> {
    encode_framed_record_with_flags(schema_version, 0, payload)
}

/// Pure zero-formatting frame encoder shared with formal verification (`#[cfg(kani)]`) harnesses.
/// Returns `None` when `payload.len() > MAX_FRAMED_RECORD_BYTES` or exceeds `u32::MAX`.
pub(crate) fn encode_framed_record_raw(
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
pub fn encode_framed_record_with_flags(
    schema_version: u16,
    flags: u16,
    payload: &[u8],
) -> Result<Vec<u8>> {
    if payload.len() > MAX_FRAMED_RECORD_BYTES {
        return Err(MaintError::InvalidConfig(format!(
            "framed record payload {} bytes exceeds limit {}",
            payload.len(),
            MAX_FRAMED_RECORD_BYTES
        )));
    }
    encode_framed_record_raw(schema_version, flags, payload)
        .ok_or_else(|| MaintError::InvalidConfig("framed payload length exceeds u32".to_owned()))
}

/// Decode all intact leading frames from `bytes`, stopping safely at the first torn or corrupted tail.
///
/// Guarantees that every returned [`DecodedFrame`] passed exact magic, bounds, and CRC32C checks,
/// and reports `valid_prefix_bytes` so callers can safely truncate crash-damaged tails.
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dst::{FaultInjectFs, FaultSchedule};
    use std::path::Path;

    #[test]
    fn crc32c_matches_rfc3720_test_vector() {
        assert_eq!(crc32c(b""), 0x0000_0000);
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        let inc = crc32c_update(crc32c(b"1234"), b"56789");
        assert_eq!(inc, 0xE306_9283);
    }

    #[test]
    fn framed_records_roundtrip_and_recover_every_torn_tail_boundary() {
        let f1 = encode_framed_record(1, br#"{"event":"alpha"}"#).unwrap_or_default();
        let f2 = encode_framed_record(2, br#"{"event":"beta","n":42}"#).unwrap_or_default();
        let mut stream = Vec::new();
        stream.extend_from_slice(&f1);
        stream.extend_from_slice(&f2);

        let full = decode_framed_records_recovering(&stream);
        assert_eq!(full.records.len(), 2);
        assert_eq!(full.valid_prefix_bytes, stream.len());
        assert_eq!(full.truncated_tail_bytes, 0);
        assert_eq!(full.stop_reason, None);
        assert_eq!(full.records[0].schema_version, 1);
        assert_eq!(full.records[1].schema_version, 2);

        // Truncating anywhere inside the second frame recovers frame 1 cleanly.
        for cut in (f1.len() + 1)..stream.len() {
            let rec = decode_framed_records_recovering(&stream[..cut]);
            assert_eq!(rec.records.len(), 1, "cut={cut}");
            assert_eq!(rec.valid_prefix_bytes, f1.len(), "cut={cut}");
            assert_eq!(rec.truncated_tail_bytes, cut - f1.len(), "cut={cut}");
            assert!(rec.stop_reason.is_some());
        }
    }

    #[test]
    fn framed_records_detect_any_single_bit_flip() {
        let frame = encode_framed_record(1, b"governance-receipt-payload").unwrap_or_default();
        for idx in 0..frame.len() {
            let mut mutated = frame.clone();
            mutated[idx] ^= 0x01;
            let rec = decode_framed_records_recovering(&mutated);
            assert!(
                rec.records.is_empty(),
                "bitflip at byte {idx} was not rejected"
            );
            assert_eq!(rec.valid_prefix_bytes, 0);
            assert!(rec.stop_reason.is_some());
        }
    }

    #[test]
    fn dst_200_seeds_framed_log_never_returns_corrupted_payloads() {
        let path = Path::new("/sim/framed.log");
        let canonical_payloads: Vec<Vec<u8>> = (0..12)
            .map(|i| format!(r#"{{"seq":{i},"kind":"audit","ok":true}}"#).into_bytes())
            .collect();

        for seed in 0u64..200 {
            let fs = FaultInjectFs::new(FaultSchedule {
                seed,
                torn_write_pct: 25,
                bitflip_pct: 20,
                io_denied_pct: 10,
            });
            let mut log_buf = Vec::new();
            let mut clean_reads = 0usize;

            for (i, payload) in canonical_payloads.iter().enumerate() {
                let ver = ((i % 3) + 1) as u16;
                let frame = encode_framed_record(ver, payload).unwrap_or_default();
                let mut next_buf = log_buf.clone();
                next_buf.extend_from_slice(&frame);

                let write_ok = fs.write_raw(path, &next_buf).is_ok();
                if let Ok(on_disk) = fs.read_bytes(path) {
                    let rec = decode_framed_records_recovering(&on_disk);
                    // Invariant 1 & 2: every recovered frame MUST be a verbatim canonical payload
                    // in strictly ascending sequence order (zero corrupted bytes survive CRC32C).
                    let mut prev_pos: Option<usize> = None;
                    for frame_dec in &rec.records {
                        let pos = canonical_payloads
                            .iter()
                            .position(|p| p == &frame_dec.payload);
                        assert!(
                            pos.is_some(),
                            "seed={seed} seq={i}: CRC32C failed to reject corrupted payload!"
                        );
                        if let (Some(prev), Some(curr)) = (prev_pos, pos) {
                            assert!(
                                curr > prev,
                                "seed={seed} seq={i}: non-monotonic frame order {prev} -> {curr}"
                            );
                        }
                        prev_pos = pos;
                    }
                    // Recover valid prefix (simulating crash recovery truncation).
                    if write_ok && rec.stop_reason.is_none() {
                        clean_reads += 1;
                    }
                    log_buf = on_disk[..rec.valid_prefix_bytes].to_vec();
                }
            }
            assert!(
                clean_reads > 0 || fs.stats().writes_attempted > 0,
                "seed={seed} executed no operations"
            );
        }
    }
}
