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
pub use maint_data_core::framing::{
    DecodedFrame, FRAME_HEADER_LEN, FRAME_MAGIC_V1, FRAME_TRAILER_LEN, FrameStopReason,
    FramedRecoveryResult, MAX_FRAMED_RECORD_BYTES, crc32c, crc32c_update,
    decode_framed_records_recovering, encode_framed_record_raw,
};

/// Encode a single payload with schema version into a CRC32C-protected binary frame.
pub fn encode_framed_record(schema_version: u16, payload: &[u8]) -> Result<Vec<u8>> {
    encode_framed_record_with_flags(schema_version, 0, payload)
}

/// Encode a single payload with explicit flags and schema version into a CRC32C-protected frame.
pub fn encode_framed_record_with_flags(
    schema_version: u16,
    flags: u16,
    payload: &[u8],
) -> Result<Vec<u8>> {
    maint_data_core::encode_framed_record_core(schema_version, flags, payload)
        .map_err(|e| MaintError::InvalidConfig(e.to_string()))
}
