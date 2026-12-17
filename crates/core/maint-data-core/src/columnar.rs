//! Bare-metal `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` columnar time-series
//! compression primitives (`MAINT_COL1`) inspired by Gorilla (Pelkonen et al., VLDB 2015),
//! Delta-of-Delta integer coding, and block-local dictionary RLE.
//!
//! All codecs are 100% lossless (bit-exact IEEE-754 roundtrip for `f32`/`f64`, exact `i64`
//! timestamps, exact UTF-8 dictionary strings) and wrap inside `MFR1` CRC32C frames.

use alloc::string::String;
use alloc::vec::Vec;

use crate::DataCoreError;
use crate::framing::{
    FRAME_HEADER_LEN, FRAME_MAGIC_V1, FRAME_TRAILER_LEN, encode_framed_record_core,
    for_each_framed_record_recovering,
};

/// Magic identifying a `MAINT_COL1` columnar telemetry payload inside an `MFR1` frame.
pub const COLUMNAR_MAGIC_V1: [u8; 4] = *b"MCOL";
pub const COLUMNAR_SCHEMA_V1: u16 = 1;
pub const FRAME_FLAG_COLUMNAR: u16 = 0x0004;

/// Zero-panic MSB-first bit writer.
#[derive(Debug, Default)]
pub struct BitWriter {
    buf: Vec<u8>,
    acc: u8,
    bits_in_acc: u8,
}

impl BitWriter {
    #[must_use]
    pub fn with_capacity(bytes: usize) -> Self {
        Self {
            buf: Vec::with_capacity(bytes),
            acc: 0,
            bits_in_acc: 0,
        }
    }

    #[inline]
    pub fn write_bit(&mut self, bit: bool) {
        self.acc = (self.acc << 1) | u8::from(bit);
        self.bits_in_acc += 1;
        if self.bits_in_acc == 8 {
            self.buf.push(self.acc);
            self.acc = 0;
            self.bits_in_acc = 0;
        }
    }

    #[inline]
    pub fn write_bits(&mut self, value: u64, count: u8) {
        let n = count.min(64);
        if self.bits_in_acc == 0 {
            if n == 64 {
                self.buf.extend_from_slice(&value.to_be_bytes());
                return;
            }
            if n == 32 {
                self.buf.extend_from_slice(&(value as u32).to_be_bytes());
                return;
            }
        }
        for shift in (0..n).rev() {
            self.write_bit(((value >> shift) & 1) != 0);
        }
    }

    #[must_use]
    pub fn finish(mut self) -> Vec<u8> {
        if self.bits_in_acc > 0 {
            self.acc <<= 8 - self.bits_in_acc;
            self.buf.push(self.acc);
        }
        self.buf
    }
}

/// Zero-panic MSB-first bit reader with explicit bounds checking.
#[derive(Debug, Clone, Copy)]
pub struct BitReader<'a> {
    data: &'a [u8],
    bit_pos: usize,
    total_bits: usize,
}

impl<'a> BitReader<'a> {
    #[must_use]
    pub fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            bit_pos: 0,
            total_bits: data.len().saturating_mul(8),
        }
    }

    #[inline]
    #[must_use]
    pub fn read_bit(&mut self) -> Option<bool> {
        if self.bit_pos >= self.total_bits {
            return None;
        }
        let byte = self.data[self.bit_pos >> 3];
        let shift = 7 - (self.bit_pos & 7);
        self.bit_pos += 1;
        Some(((byte >> shift) & 1) != 0)
    }

    #[inline]
    #[must_use]
    pub fn read_bits(&mut self, count: u8) -> Option<u64> {
        let n = count.min(64);
        if self.bit_pos.saturating_add(usize::from(n)) > self.total_bits {
            return None;
        }
        if (self.bit_pos & 7) == 0 {
            let byte_pos = self.bit_pos >> 3;
            if n == 64 {
                let slice = self.data.get(byte_pos..byte_pos + 8)?;
                let mut arr = [0u8; 8];
                arr.copy_from_slice(slice);
                self.bit_pos += 64;
                return Some(u64::from_be_bytes(arr));
            }
            if n == 32 {
                let slice = self.data.get(byte_pos..byte_pos + 4)?;
                let mut arr = [0u8; 4];
                arr.copy_from_slice(slice);
                self.bit_pos += 32;
                return Some(u64::from(u32::from_be_bytes(arr)));
            }
        }
        let mut out = 0u64;
        for _ in 0..n {
            let b = self.read_bit()?;
            out = (out << 1) | u64::from(b);
        }
        Some(out)
    }
}

#[inline]
fn sign_extend_u64(raw: u64, bits: u8) -> i64 {
    if bits == 0 || bits >= 64 {
        return raw as i64;
    }
    let shift = 64 - bits;
    ((raw << shift) as i64) >> shift
}

/// Gorilla Delta-of-Delta timestamp encoder (lossless `i64` timestamps, e.g. epoch seconds/ms).
///
/// Constant-interval sampling compresses to **1 bit per timestamp**.
#[must_use]
pub fn encode_timestamps_dod(ts: &[i64]) -> Vec<u8> {
    if ts.is_empty() {
        return Vec::new();
    }
    let mut w = BitWriter::with_capacity(ts.len().saturating_mul(2).saturating_add(24));
    w.write_bits(ts[0] as u64, 64);
    if ts.len() == 1 {
        return w.finish();
    }
    let first_delta = ts[1].wrapping_sub(ts[0]);
    w.write_bits(first_delta as u64, 64);
    let mut prev_ts = ts[1];
    let mut prev_delta = first_delta;
    for &t in &ts[2..] {
        let delta = t.wrapping_sub(prev_ts);
        let dod = delta.wrapping_sub(prev_delta);
        if dod == 0 {
            w.write_bit(false);
        } else if (-64..=63).contains(&dod) {
            w.write_bits(0b10, 2);
            w.write_bits((dod as u64) & 0x7F, 7);
        } else if (-256..=255).contains(&dod) {
            w.write_bits(0b110, 3);
            w.write_bits((dod as u64) & 0x1FF, 9);
        } else if (-2048..=2047).contains(&dod) {
            w.write_bits(0b1110, 4);
            w.write_bits((dod as u64) & 0xFFF, 12);
        } else {
            w.write_bits(0b1111, 4);
            w.write_bits(dod as u64, 64);
        }
        prev_ts = t;
        prev_delta = delta;
    }
    w.finish()
}

/// Decode `count` timestamps encoded by [`encode_timestamps_dod`].
#[must_use]
pub fn decode_timestamps_dod(bytes: &[u8], count: usize) -> Option<Vec<i64>> {
    if count == 0 {
        return Some(Vec::new());
    }
    let mut r = BitReader::new(bytes);
    let mut out = Vec::with_capacity(count);
    let first = r.read_bits(64)? as i64;
    out.push(first);
    if count == 1 {
        return Some(out);
    }
    let first_delta = r.read_bits(64)? as i64;
    let mut prev_ts = first.wrapping_add(first_delta);
    let mut prev_delta = first_delta;
    out.push(prev_ts);

    for _ in 2..count {
        let dod = if !r.read_bit()? {
            0i64
        } else if !r.read_bit()? {
            sign_extend_u64(r.read_bits(7)?, 7)
        } else if !r.read_bit()? {
            sign_extend_u64(r.read_bits(9)?, 9)
        } else if !r.read_bit()? {
            sign_extend_u64(r.read_bits(12)?, 12)
        } else {
            r.read_bits(64)? as i64
        };
        let delta = prev_delta.wrapping_add(dod);
        let t = prev_ts.wrapping_add(delta);
        out.push(t);
        prev_ts = t;
        prev_delta = delta;
    }
    Some(out)
}

/// Gorilla XOR lossless `f64` encoder (bit-exact IEEE-754 roundtrip via `to_bits`).
#[must_use]
pub fn encode_f64_gorilla(values: &[f64]) -> Vec<u8> {
    if values.is_empty() {
        return Vec::new();
    }
    let mut w = BitWriter::with_capacity(values.len() * 2 + 16);
    let mut prev = values[0].to_bits();
    w.write_bits(prev, 64);
    let mut prev_leading = u8::MAX;
    let mut prev_trailing = 0u8;

    for &val in &values[1..] {
        let cur = val.to_bits();
        let xor = prev ^ cur;
        if xor == 0 {
            w.write_bit(false);
        } else {
            w.write_bit(true);
            let leading = (xor.leading_zeros() as u8).min(31);
            let trailing = xor.trailing_zeros() as u8;
            if prev_leading != u8::MAX && leading >= prev_leading && trailing >= prev_trailing {
                w.write_bit(false);
                let sig_bits = 64u8
                    .saturating_sub(prev_leading)
                    .saturating_sub(prev_trailing);
                w.write_bits(xor >> prev_trailing, sig_bits);
            } else {
                w.write_bit(true);
                let sig_bits = 64u8.saturating_sub(leading).saturating_sub(trailing);
                w.write_bits(u64::from(leading), 5);
                w.write_bits(u64::from(sig_bits.saturating_sub(1)), 6);
                w.write_bits(xor >> trailing, sig_bits);
                prev_leading = leading;
                prev_trailing = trailing;
            }
        }
        prev = cur;
    }
    w.finish()
}

/// Decode `count` `f64` values bit-identically from [`encode_f64_gorilla`].
#[must_use]
pub fn decode_f64_gorilla(bytes: &[u8], count: usize) -> Option<Vec<f64>> {
    if count == 0 {
        return Some(Vec::new());
    }
    let mut r = BitReader::new(bytes);
    let mut out = Vec::with_capacity(count);
    let mut prev = r.read_bits(64)?;
    out.push(f64::from_bits(prev));
    let mut prev_leading = 0u8;
    let mut prev_trailing = 0u8;
    let mut has_window = false;

    for _ in 1..count {
        if !r.read_bit()? {
            out.push(f64::from_bits(prev));
            continue;
        }
        let xor = if !r.read_bit()? {
            if !has_window {
                return None;
            }
            let sig_bits = 64u8
                .saturating_sub(prev_leading)
                .saturating_sub(prev_trailing);
            let sig = r.read_bits(sig_bits)?;
            sig << prev_trailing
        } else {
            let leading = r.read_bits(5)? as u8;
            let sig_bits = (r.read_bits(6)? as u8).saturating_add(1);
            if leading.saturating_add(sig_bits) > 64 {
                return None;
            }
            let trailing = 64u8.saturating_sub(leading).saturating_sub(sig_bits);
            let sig = r.read_bits(sig_bits)?;
            prev_leading = leading;
            prev_trailing = trailing;
            has_window = true;
            sig << trailing
        };
        prev ^= xor;
        out.push(f64::from_bits(prev));
    }
    Some(out)
}

/// Gorilla XOR lossless `f32` encoder (bit-exact IEEE-754 roundtrip via `to_bits`).
#[must_use]
pub fn encode_f32_gorilla(values: &[f32]) -> Vec<u8> {
    if values.is_empty() {
        return Vec::new();
    }
    let mut w = BitWriter::with_capacity(values.len().saturating_mul(5) + 8);
    let mut prev = values[0].to_bits();
    w.write_bits(u64::from(prev), 32);
    let mut prev_leading = u8::MAX;
    let mut prev_trailing = 0u8;

    for &val in &values[1..] {
        let cur = val.to_bits();
        let xor = prev ^ cur;
        if xor == 0 {
            w.write_bit(false);
        } else {
            w.write_bit(true);
            let leading = (xor.leading_zeros() as u8).min(31);
            let trailing = xor.trailing_zeros() as u8;
            if prev_leading != u8::MAX && leading >= prev_leading && trailing >= prev_trailing {
                w.write_bit(false);
                let sig_bits = 32u8
                    .saturating_sub(prev_leading)
                    .saturating_sub(prev_trailing);
                w.write_bits(u64::from(xor >> prev_trailing), sig_bits);
            } else {
                w.write_bit(true);
                let sig_bits = 32u8.saturating_sub(leading).saturating_sub(trailing);
                w.write_bits(u64::from(leading), 5);
                w.write_bits(u64::from(sig_bits.saturating_sub(1)), 5);
                w.write_bits(u64::from(xor >> trailing), sig_bits);
                prev_leading = leading;
                prev_trailing = trailing;
            }
        }
        prev = cur;
    }
    w.finish()
}

/// Decode `count` `f32` values bit-identically from [`encode_f32_gorilla`].
#[must_use]
pub fn decode_f32_gorilla(bytes: &[u8], count: usize) -> Option<Vec<f32>> {
    if count == 0 {
        return Some(Vec::new());
    }
    let mut r = BitReader::new(bytes);
    let mut out = Vec::with_capacity(count);
    let mut prev = r.read_bits(32)? as u32;
    out.push(f32::from_bits(prev));
    let mut prev_leading = 0u8;
    let mut prev_trailing = 0u8;
    let mut has_window = false;

    for _ in 1..count {
        if !r.read_bit()? {
            out.push(f32::from_bits(prev));
            continue;
        }
        let xor = if !r.read_bit()? {
            if !has_window {
                return None;
            }
            let sig_bits = 32u8
                .saturating_sub(prev_leading)
                .saturating_sub(prev_trailing);
            let sig = r.read_bits(sig_bits)? as u32;
            sig << prev_trailing
        } else {
            let leading = r.read_bits(5)? as u8;
            let sig_bits = (r.read_bits(5)? as u8).saturating_add(1);
            if leading.saturating_add(sig_bits) > 32 {
                return None;
            }
            let trailing = 32u8.saturating_sub(leading).saturating_sub(sig_bits);
            let sig = r.read_bits(sig_bits)? as u32;
            prev_leading = leading;
            prev_trailing = trailing;
            has_window = true;
            sig << trailing
        };
        prev ^= xor;
        out.push(f32::from_bits(prev));
    }
    Some(out)
}

fn push_varint_u32(out: &mut Vec<u8>, mut v: u32) {
    loop {
        let mut byte = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            break;
        }
    }
}

fn read_varint_u32(bytes: &[u8], cursor: &mut usize) -> Option<u32> {
    let mut out = 0u32;
    let mut shift = 0u32;
    while shift <= 28 {
        let &b = bytes.get(*cursor)?;
        *cursor += 1;
        out |= u32::from(b & 0x7F) << shift;
        if (b & 0x80) == 0 {
            return Some(out);
        }
        shift += 7;
    }
    None
}

/// Block-local dictionary + RLE string column encoder.
#[must_use]
pub fn encode_dict_rle_u16(items: &[&str]) -> Option<Vec<u8>> {
    let mut dict: Vec<&str> = Vec::new();
    let mut ids: Vec<u16> = Vec::with_capacity(items.len());
    for &s in items {
        let idx = if let Some(pos) = dict.iter().position(|&d| d == s) {
            pos
        } else {
            let pos = dict.len();
            if pos >= usize::from(u16::MAX) {
                return None;
            }
            dict.push(s);
            pos
        };
        ids.push(idx as u16);
    }

    let mut out = Vec::with_capacity(items.len() + 32);
    push_varint_u32(&mut out, dict.len() as u32);
    for s in &dict {
        let len = u32::try_from(s.len()).ok()?;
        push_varint_u32(&mut out, len);
        out.extend_from_slice(s.as_bytes());
    }

    let mut i = 0usize;
    let mut runs: Vec<(u16, u32)> = Vec::new();
    while i < ids.len() {
        let sym = ids[i];
        let mut run = 1u32;
        while i + (run as usize) < ids.len() && ids[i + (run as usize)] == sym {
            run = run.saturating_add(1);
        }
        runs.push((sym, run));
        i += run as usize;
    }
    push_varint_u32(&mut out, runs.len() as u32);
    for (sym, run) in runs {
        out.extend_from_slice(&sym.to_le_bytes());
        push_varint_u32(&mut out, run);
    }
    Some(out)
}

/// Decode `expected_rows` strings from [`encode_dict_rle_u16`].
#[must_use]
pub fn decode_dict_rle_u16(bytes: &[u8], expected_rows: usize) -> Option<Vec<String>> {
    let mut cursor = 0usize;
    let dict_len = read_varint_u32(bytes, &mut cursor)? as usize;
    let mut dict: Vec<&str> = Vec::with_capacity(dict_len.min(4096));
    for _ in 0..dict_len {
        let slen = read_varint_u32(bytes, &mut cursor)? as usize;
        let end = cursor.checked_add(slen)?;
        let raw = bytes.get(cursor..end)?;
        let s = core::str::from_utf8(raw).ok()?;
        dict.push(s);
        cursor = end;
    }
    let run_count = read_varint_u32(bytes, &mut cursor)? as usize;
    let mut out = Vec::with_capacity(expected_rows.min(65_536));
    for _ in 0..run_count {
        let sym_bytes = bytes.get(cursor..cursor + 2)?;
        cursor += 2;
        let sym = u16::from_le_bytes([sym_bytes[0], sym_bytes[1]]) as usize;
        let run = read_varint_u32(bytes, &mut cursor)? as usize;
        let text = *dict.get(sym)?;
        if out.len().saturating_add(run) > expected_rows {
            return None;
        }
        for _ in 0..run {
            out.push(String::from(text));
        }
    }
    if out.len() == expected_rows {
        Some(out)
    } else {
        None
    }
}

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
