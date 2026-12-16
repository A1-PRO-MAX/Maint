//! Strict JSON serializer with duplicate-key and non-finite rejection plus depth guard.

use alloc::format;
use alloc::string::String;

use super::value::{JsonNumber, JsonValue};
use crate::error::ProtoError;
use crate::limits::MAX_JSON_DEPTH;

/// Serialize a [`JsonValue`] to compact strict JSON.
pub fn to_json_string_strict(value: &JsonValue) -> Result<String, ProtoError> {
    let mut out = String::new();
    write_value(value, &mut out, 0)?;
    Ok(out)
}

fn write_value(value: &JsonValue, out: &mut String, depth: usize) -> Result<(), ProtoError> {
    if depth > MAX_JSON_DEPTH {
        return Err(ProtoError::JsonDepthExceeded);
    }
    match value {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(true) => out.push_str("true"),
        JsonValue::Bool(false) => out.push_str("false"),
        JsonValue::Number(JsonNumber::I64(v)) => out.push_str(&format!("{v}")),
        JsonValue::Number(JsonNumber::U64(v)) => out.push_str(&format!("{v}")),
        JsonValue::Number(JsonNumber::F64(v)) => {
            if !v.is_finite() {
                return Err(ProtoError::JsonNonFinite);
            }
            out.push_str(&format!("{v}"));
        }
        JsonValue::String(s) => write_string(s, out),
        JsonValue::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_value(item, out, depth + 1)?;
            }
            out.push(']');
        }
        JsonValue::Object(pairs) => {
            out.push('{');
            for (idx, (key, val)) in pairs.iter().enumerate() {
                if pairs[..idx].iter().any(|(existing, _)| existing == key) {
                    return Err(ProtoError::JsonDuplicateKey);
                }
                if idx > 0 {
                    out.push(',');
                }
                write_string(key, out);
                out.push(':');
                write_value(val, out, depth + 1)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_string(value: &str, out: &mut String) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}
