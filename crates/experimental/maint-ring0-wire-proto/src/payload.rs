//! JSON <-> canonical ABI `McpPayloadV2` conversion with strict hex/TLV validation.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use maint_ring0_abi::constants::RING0_MAX_MCP_PAYLOAD_BYTES;
use maint_ring0_abi::error::KernelErrorCode;
use maint_ring0_abi::mcp_payload::{ActionPayloadViewV2, validate_args_tlv_v2};
use maint_ring0_abi::uri::CanonicalUriV2;

use crate::error::ProtoError;
use crate::json::JsonValue;

/// Lowercase hex encoding (zero dependencies).
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        out.push(TABLE[usize::from(b >> 4)] as char);
        out.push(TABLE[usize::from(b & 0x0F)] as char);
    }
    out
}

/// Strict hex decoding (even length, bounded, rejects non-hex bytes).
pub fn hex_decode(text: &str) -> Result<Vec<u8>, ProtoError> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(2) || bytes.len() > 2 * RING0_MAX_MCP_PAYLOAD_BYTES.max(1024) {
        return Err(ProtoError::JsonOutOfRange("hex length"));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut idx = 0usize;
    while idx < bytes.len() {
        let Some(pair) = bytes.get(idx..idx + 2) else {
            return Err(ProtoError::JsonOutOfRange("hex length"));
        };
        let hi = nibble(pair[0]).ok_or(ProtoError::JsonOutOfRange("hex byte"))?;
        let lo = nibble(pair[1]).ok_or(ProtoError::JsonOutOfRange("hex byte"))?;
        out.push((hi << 4) | lo);
        idx += 2;
    }
    Ok(out)
}

const fn nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Encode an ordered, strictly increasing set of TLV `(tag, value)` items.
pub fn encode_tlv_items(items: &[(u16, &[u8])]) -> Result<Vec<u8>, ProtoError> {
    let mut out = Vec::new();
    let mut prev_tag = 0u16;
    for (idx, (tag, value)) in items.iter().enumerate() {
        if *tag == 0 || (idx > 0 && *tag <= prev_tag) {
            return Err(ProtoError::PayloadEncode(KernelErrorCode::InvalidField));
        }
        let len = u16::try_from(value.len())
            .map_err(|_| ProtoError::PayloadEncode(KernelErrorCode::InvalidLength))?;
        out.extend_from_slice(&tag.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(value);
        prev_tag = *tag;
    }
    validate_args_tlv_v2(&out).map_err(ProtoError::PayloadEncode)?;
    Ok(out)
}

/// Decode canonical args TLV bytes into `(tag, value)` pairs.
pub fn decode_tlv_items(bytes: &[u8]) -> Result<Vec<(u16, Vec<u8>)>, ProtoError> {
    validate_args_tlv_v2(bytes).map_err(ProtoError::PayloadDecode)?;
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < bytes.len() {
        let Some(header) = bytes.get(pos..pos + 4) else {
            return Err(ProtoError::PayloadDecode(KernelErrorCode::InvalidLength));
        };
        let tag = u16::from_le_bytes([header[0], header[1]]);
        let len = usize::from(u16::from_le_bytes([header[2], header[3]]));
        pos += 4;
        let Some(value) = bytes.get(pos..pos + len) else {
            return Err(ProtoError::PayloadDecode(KernelErrorCode::InvalidLength));
        };
        out.push((tag, value.to_vec()));
        pos += len;
    }
    Ok(out)
}

/// Convert strict JSON object `{uri, preEtagHash, idempotencyKey, argsTlvHex}` into
/// canonical binary `ActionPayloadViewV2`.
pub fn action_payload_from_json(value: &JsonValue) -> Result<Vec<u8>, ProtoError> {
    value.reject_unknown_keys(&["uri", "preEtagHash", "idempotencyKey", "argsTlvHex"])?;
    let uri_raw = value
        .get("uri")
        .and_then(JsonValue::as_str)
        .ok_or(ProtoError::JsonMissingField("uri"))?;
    let uri = CanonicalUriV2::from_raw(uri_raw).map_err(ProtoError::Kernel)?;
    let pre_etag_hash = value
        .get("preEtagHash")
        .and_then(JsonValue::as_u64)
        .ok_or(ProtoError::JsonMissingField("preEtagHash"))?;
    let idempotency_key = value
        .get("idempotencyKey")
        .and_then(JsonValue::as_u64)
        .ok_or(ProtoError::JsonMissingField("idempotencyKey"))?;
    let args_hex = value
        .get("argsTlvHex")
        .and_then(JsonValue::as_str)
        .ok_or(ProtoError::JsonMissingField("argsTlvHex"))?;
    let args_tlv = hex_decode(args_hex)?;
    validate_args_tlv_v2(&args_tlv).map_err(ProtoError::PayloadEncode)?;
    let view = ActionPayloadViewV2 {
        uri,
        pre_etag_hash,
        idempotency_key,
        args_tlv: &args_tlv,
    };
    let mut out = [0u8; RING0_MAX_MCP_PAYLOAD_BYTES];
    let written = view
        .encode_into(&mut out)
        .map_err(ProtoError::PayloadEncode)?;
    out.get(..written)
        .map(<[u8]>::to_vec)
        .ok_or(ProtoError::PayloadEncode(KernelErrorCode::InvalidLength))
}

/// Decode canonical binary `ActionPayloadViewV2` back to strict JSON.
pub fn action_payload_to_json(bytes: &[u8]) -> Result<JsonValue, ProtoError> {
    let view = ActionPayloadViewV2::parse(bytes).map_err(ProtoError::PayloadDecode)?;
    Ok(JsonValue::object(alloc::vec![
        ("uri", JsonValue::string(view.uri.as_str())),
        ("preEtagHash", JsonValue::u64(view.pre_etag_hash)),
        ("idempotencyKey", JsonValue::u64(view.idempotency_key)),
        ("argsTlvHex", JsonValue::string(hex_encode(view.args_tlv))),
    ]))
}

/// Encode a deterministic byte slice as lowercase hex prefixed with `0x` (diagnostics).
#[must_use]
pub fn hex_prefixed(bytes: &[u8]) -> String {
    format!("0x{}", hex_encode(bytes))
}
