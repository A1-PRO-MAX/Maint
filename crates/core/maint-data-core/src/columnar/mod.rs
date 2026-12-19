//! Bare-metal `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` columnar time-series
//! compression primitives (`MAINT_COL1`) inspired by Gorilla (Pelkonen et al., VLDB 2015),
//! Delta-of-Delta integer coding, and block-local dictionary RLE.

mod bits;
mod codecs;

use alloc::string::String;
use alloc::vec::Vec;

use crate::DataCoreError;
use crate::framing::{
    FRAME_HEADER_LEN, FRAME_MAGIC_V1, FRAME_TRAILER_LEN, encode_framed_record_core,
    for_each_framed_record_recovering,
};

pub use bits::{BitReader, BitWriter};
pub use codecs::{
    decode_dict_rle_u16, decode_f32_gorilla, decode_f64_gorilla, decode_timestamps_dod,
    encode_dict_rle_u16, encode_f32_gorilla, encode_f64_gorilla, encode_timestamps_dod,
};

/// Magic identifying a `MAINT_COL1` columnar telemetry payload inside an `MFR1` frame.
pub const COLUMNAR_MAGIC_V1: [u8; 4] = *b"MCOL";
pub const COLUMNAR_SCHEMA_V1: u16 = 1;
pub const FRAME_FLAG_COLUMNAR: u16 = 0x0004;

/// Columnar batch for numeric host telemetry (timestamps + 4 Gorilla f32 series + 1 Dict-RLE label column).
#[derive(Debug, Clone, PartialEq)]
pub struct ColumnarTelemetryBatch {
    pub timestamps_sec: Vec<i64>,
    pub mem_used_pct: Vec<f32>,
    pub commit_pct: Vec<f32>,
    pub paged_pool_mb: Vec<f32>,
    pub nonpaged_pool_mb: Vec<f32>,
    pub top_driver: Vec<String>,
}

impl ColumnarTelemetryBatch {
    #[must_use]
    pub fn len(&self) -> usize {
        self.timestamps_sec.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.timestamps_sec.is_empty()
    }

    #[must_use]
    pub fn is_aligned(&self) -> bool {
        let n = self.timestamps_sec.len();
        self.mem_used_pct.len() == n
            && self.commit_pct.len() == n
            && self.paged_pool_mb.len() == n
            && self.nonpaged_pool_mb.len() == n
            && self.top_driver.len() == n
    }
}

fn push_len_prefixed(dst: &mut Vec<u8>, chunk: &[u8]) -> Result<(), DataCoreError> {
    let len = u32::try_from(chunk.len())
        .map_err(|_| DataCoreError::InvalidConfig(String::from("columnar section exceeds u32")))?;
    dst.extend_from_slice(&len.to_le_bytes());
    dst.extend_from_slice(chunk);
    Ok(())
}

fn take_len_prefixed<'a>(src: &'a [u8], cursor: &mut usize) -> Option<&'a [u8]> {
    let hdr = src.get(*cursor..*cursor + 4)?;
    *cursor += 4;
    let len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
    let end = cursor.checked_add(len)?;
    let slice = src.get(*cursor..end)?;
    *cursor = end;
    Some(slice)
}

/// Encode a [`ColumnarTelemetryBatch`] into a CRC32C-verified `MFR1` frame carrying a `MAINT_COL1` payload.
pub fn encode_telemetry_block_mfr1(
    batch: &ColumnarTelemetryBatch,
) -> Result<Vec<u8>, DataCoreError> {
    if !batch.is_aligned() {
        return Err(DataCoreError::InvalidConfig(String::from(
            "columnar telemetry columns have mismatched lengths",
        )));
    }
    let row_count = u32::try_from(batch.len())
        .map_err(|_| DataCoreError::InvalidConfig(String::from("row count exceeds u32")))?;
    let c_ts = encode_timestamps_dod(&batch.timestamps_sec);
    let c_mem = encode_f32_gorilla(&batch.mem_used_pct);
    let c_com = encode_f32_gorilla(&batch.commit_pct);
    let c_pp = encode_f32_gorilla(&batch.paged_pool_mb);
    let c_np = encode_f32_gorilla(&batch.nonpaged_pool_mb);
    let refs: Vec<&str> = batch.top_driver.iter().map(String::as_str).collect();
    let c_drv = encode_dict_rle_u16(&refs).ok_or_else(|| {
        DataCoreError::InvalidConfig(String::from("dictionary column exceeds u16 cardinality"))
    })?;

    let payload_cap =
        10 + 24 + c_ts.len() + c_mem.len() + c_com.len() + c_pp.len() + c_np.len() + c_drv.len();
    let mut payload = Vec::with_capacity(payload_cap);
    payload.extend_from_slice(&COLUMNAR_MAGIC_V1);
    payload.extend_from_slice(&COLUMNAR_SCHEMA_V1.to_le_bytes());
    payload.extend_from_slice(&row_count.to_le_bytes());
    push_len_prefixed(&mut payload, &c_ts)?;
    push_len_prefixed(&mut payload, &c_mem)?;
    push_len_prefixed(&mut payload, &c_com)?;
    push_len_prefixed(&mut payload, &c_pp)?;
    push_len_prefixed(&mut payload, &c_np)?;
    push_len_prefixed(&mut payload, &c_drv)?;

    encode_framed_record_core(COLUMNAR_SCHEMA_V1, FRAME_FLAG_COLUMNAR, &payload)
}

/// Decode a `MAINT_COL1` payload slice (already extracted from a verified `MFR1` frame).
#[must_use]
pub fn decode_telemetry_payload(payload: &[u8]) -> Option<ColumnarTelemetryBatch> {
    if payload.len() < 10 || payload[0..4] != COLUMNAR_MAGIC_V1 {
        return None;
    }
    let schema = u16::from_le_bytes([payload[4], payload[5]]);
    if schema != COLUMNAR_SCHEMA_V1 {
        return None;
    }
    let rows = u32::from_le_bytes([payload[6], payload[7], payload[8], payload[9]]) as usize;
    let mut cursor = 10usize;
    let c_ts = take_len_prefixed(payload, &mut cursor)?;
    let c_mem = take_len_prefixed(payload, &mut cursor)?;
    let c_com = take_len_prefixed(payload, &mut cursor)?;
    let c_pp = take_len_prefixed(payload, &mut cursor)?;
    let c_np = take_len_prefixed(payload, &mut cursor)?;
    let c_drv = take_len_prefixed(payload, &mut cursor)?;
    if cursor != payload.len() {
        return None;
    }
    Some(ColumnarTelemetryBatch {
        timestamps_sec: decode_timestamps_dod(c_ts, rows)?,
        mem_used_pct: decode_f32_gorilla(c_mem, rows)?,
        commit_pct: decode_f32_gorilla(c_com, rows)?,
        paged_pool_mb: decode_f32_gorilla(c_pp, rows)?,
        nonpaged_pool_mb: decode_f32_gorilla(c_np, rows)?,
        top_driver: decode_dict_rle_u16(c_drv, rows)?,
    })
}

/// Decode all intact `MAINT_COL1` blocks from an `MFR1` byte stream with zero intermediate frame copies.
#[must_use]
pub fn decode_telemetry_stream_mfr1(stream: &[u8]) -> Vec<ColumnarTelemetryBatch> {
    let mut out = Vec::new();
    let _ = FRAME_HEADER_LEN + FRAME_TRAILER_LEN + FRAME_MAGIC_V1.len();
    let _ = for_each_framed_record_recovering(stream, |frame| {
        if (frame.flags & FRAME_FLAG_COLUMNAR) != 0
            && let Some(batch) = decode_telemetry_payload(frame.payload)
        {
            out.push(batch);
        }
    });
    out
}
