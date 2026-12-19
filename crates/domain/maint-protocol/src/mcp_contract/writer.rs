//! Hard-bounded single-pass JSON writer and payload bounding helpers (`LimitedStringWriter`).

use serde::Serialize;
use serde_json::{Value, json};

struct CountingWriter(usize);

impl std::io::Write for CountingWriter {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    #[inline]
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Compute the exact compact JSON byte length of `val` with zero heap allocation.
#[inline]
pub fn serialized_json_len<T: Serialize + ?Sized>(val: &T) -> Option<usize> {
    let mut cw = CountingWriter(0);
    serde_json::to_writer(&mut cw, val).ok().map(|()| cw.0)
}

/// Hard-bounded UTF-8 JSON buffer backed by `Vec<u8>`.
///
/// Aborts writes the instant `max_bytes` would be exceeded, never splits UTF-8 scalar boundaries
/// in [`Self::push_str_bounded`], and validates UTF-8 **once** when materialized.
#[derive(Debug, Clone)]
pub struct LimitedStringWriter {
    buf: Vec<u8>,
    max_bytes: usize,
    overflowed: bool,
}

impl LimitedStringWriter {
    /// Create a bounded writer enforcing `len() <= max_bytes`.
    #[must_use]
    pub fn new(max_bytes: usize) -> Self {
        Self::with_initial_capacity(max_bytes, max_bytes.min(4096))
    }

    /// Create a bounded writer with an explicit initial byte reservation capped to `max_bytes`.
    #[must_use]
    pub fn with_initial_capacity(max_bytes: usize, initial_cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(initial_cap.min(max_bytes)),
            max_bytes,
            overflowed: false,
        }
    }

    /// Append as many complete UTF-8 scalar values from `s` as fit within `max_bytes`.
    /// Returns `true` if the entire slice fit without truncation, `false` if truncated/overflowed.
    pub fn push_str_bounded(&mut self, s: &str) -> bool {
        if self.overflowed {
            return false;
        }
        let rem = self.max_bytes.saturating_sub(self.buf.len());
        if s.len() <= rem {
            self.buf.extend_from_slice(s.as_bytes());
            return true;
        }
        let mut cut = rem;
        while cut > 0 && !s.is_char_boundary(cut) {
            cut -= 1;
        }
        self.buf.extend_from_slice(&s.as_bytes()[..cut]);
        self.overflowed = true;
        false
    }

    /// Whether a write or append hit `max_bytes`.
    #[inline]
    #[must_use]
    pub const fn is_overflowed(&self) -> bool {
        self.overflowed
    }

    /// Configured maximum byte budget.
    #[inline]
    #[must_use]
    pub const fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// Current accumulated byte count.
    #[inline]
    #[must_use]
    pub const fn len(&self) -> usize {
        self.buf.len()
    }

    /// Returns `true` when zero bytes have been written.
    #[inline]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Borrow the accumulated valid UTF-8 text (empty string if incomplete/invalid UTF-8).
    #[inline]
    #[must_use]
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.buf).unwrap_or("")
    }

    /// Validate UTF-8 once and return an owned `String` on success.
    #[inline]
    pub fn try_into_string(self) -> std::result::Result<String, std::string::FromUtf8Error> {
        String::from_utf8(self.buf)
    }

    /// Consume the writer and return a valid UTF-8 `String` (validating UTF-8 once).
    #[inline]
    #[must_use]
    pub fn into_string(self) -> String {
        String::from_utf8(self.buf)
            .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
    }
}

impl std::io::Write for LimitedStringWriter {
    #[inline]
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.overflowed || self.buf.len().saturating_add(data.len()) > self.max_bytes {
            self.overflowed = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                crate::strings::TRUNCATE_REASON_CEILING,
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    #[inline]
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Serialize `val` to compact JSON, aborting immediately with `None` if output would exceed `max_bytes`.
#[inline]
pub fn try_to_json_string_bounded<T: Serialize + ?Sized>(
    val: &T,
    max_bytes: usize,
) -> Option<String> {
    let mut writer = LimitedStringWriter::with_initial_capacity(max_bytes, max_bytes.min(8192));
    if serde_json::to_writer(&mut writer, val).is_ok() && !writer.is_overflowed() {
        writer.try_into_string().ok()
    } else {
        None
    }
}

/// Bound oversized MCP `structuredContent` responses cleanly without blowing stdout/HTTP buffers.
#[must_use]
pub fn bound_mcp_response_payload(
    payload: Value,
    max_bytes: usize,
    overflow_resource_uri: Option<&str>,
) -> (Value, bool) {
    let (bounded, _text, truncated) =
        bound_mcp_response_payload_with_text(payload, max_bytes, overflow_resource_uri);
    (bounded, truncated)
}

fn estimate_value_bytes(val: &Value, depth: u8) -> usize {
    match val {
        Value::Null => 4,
        Value::Bool(b) => {
            if *b {
                4
            } else {
                5
            }
        }
        Value::Number(n) => n.to_string().len(),
        Value::String(s) => s.len().saturating_add(2),
        Value::Array(arr) => {
            if depth >= 3 || arr.is_empty() {
                return arr.len().saturating_mul(16).saturating_add(2);
            }
            let sample = arr.len().min(4);
            let sample_bytes: usize = arr
                .iter()
                .take(sample)
                .map(|v| estimate_value_bytes(v, depth + 1))
                .sum();
            let avg = (sample_bytes / sample.max(1)).saturating_add(1);
            arr.len().saturating_mul(avg).saturating_add(2)
        }
        Value::Object(obj) => {
            if depth >= 3 {
                return obj.len().saturating_mul(24).saturating_add(2);
            }
            obj.iter()
                .map(|(k, v)| k.len() + 4 + estimate_value_bytes(v, depth + 1))
                .sum::<usize>()
                .saturating_add(2)
        }
    }
}

fn shrink_arrays_to_cap(obj: &mut serde_json::Map<String, Value>, cap: usize, changed: &mut bool) {
    for val in obj.values_mut() {
        if let Value::Array(arr) = val {
            if arr.len() > cap {
                arr.truncate(cap);
                *changed = true;
            }
        } else if let Value::Object(inner) = val {
            for iv in inner.values_mut() {
                if let Value::Array(arr) = iv
                    && arr.len() > cap
                {
                    arr.truncate(cap);
                    *changed = true;
                }
            }
        }
    }
}

/// Bound oversized MCP payloads while returning serialized JSON text in a single pass on the
/// common path and single-shot shrink estimation on overflow (eliminating multi-pass re-serialization).
#[must_use]
pub fn bound_mcp_response_payload_with_text(
    mut payload: Value,
    max_bytes: usize,
    overflow_resource_uri: Option<&str>,
) -> (Value, String, bool) {
    if let Some(compact) = try_to_json_string_bounded(&payload, max_bytes) {
        return (payload, compact, false);
    }

    let meta_reserve = 112 + overflow_resource_uri.map_or(0, |u| u.len() + 28);
    let target_budget = max_bytes.saturating_sub(meta_reserve);
    if let Some(obj) = payload.as_object_mut() {
        let mut max_arr_len = 0usize;
        let mut est_array_total = 0usize;
        let mut est_non_array = 2usize;
        for (k, v) in obj.iter() {
            let key_cost = k.len() + 4;
            match v {
                Value::Array(arr) => {
                    max_arr_len = max_arr_len.max(arr.len());
                    est_array_total =
                        est_array_total.saturating_add(key_cost + estimate_value_bytes(v, 1));
                }
                Value::Object(inner) => {
                    est_non_array = est_non_array.saturating_add(key_cost + 2);
                    for (ik, iv) in inner {
                        let ik_cost = ik.len() + 4;
                        if let Value::Array(arr) = iv {
                            max_arr_len = max_arr_len.max(arr.len());
                            est_array_total = est_array_total
                                .saturating_add(ik_cost + estimate_value_bytes(iv, 2));
                        } else {
                            est_non_array =
                                est_non_array.saturating_add(ik_cost + estimate_value_bytes(iv, 2));
                        }
                    }
                }
                _ => {
                    est_non_array =
                        est_non_array.saturating_add(key_cost + estimate_value_bytes(v, 1));
                }
            }
        }
        let array_budget = target_budget.saturating_sub(est_non_array);
        let target_cap = if est_array_total == 0 || max_arr_len == 0 {
            3usize
        } else {
            ((max_arr_len as u128 * array_budget as u128) / est_array_total as u128) as usize
        }
        .clamp(3, 200);

        let mut changed = false;
        shrink_arrays_to_cap(obj, target_cap, &mut changed);
        obj.insert("truncated".to_owned(), Value::Bool(true));
        obj.insert(
            "truncateReason".to_owned(),
            Value::String(crate::strings::TRUNCATE_REASON_CEILING.to_owned()),
        );
        obj.insert("maxResponseBytes".to_owned(), Value::from(max_bytes as u64));
        if let Some(uri) = overflow_resource_uri {
            obj.insert(
                "overflowResourceUri".to_owned(),
                Value::String(uri.to_owned()),
            );
        }
        if let Some(compact) = try_to_json_string_bounded(obj, max_bytes) {
            return (payload, compact, true);
        }
        if target_cap > 3 {
            let mut shrunk_small = false;
            shrink_arrays_to_cap(obj, 3, &mut shrunk_small);
            if shrunk_small && let Some(compact) = try_to_json_string_bounded(obj, max_bytes) {
                return (payload, compact, true);
            }
        }
    }

    let fallback = json!({
        "ok": payload.get("ok").and_then(Value::as_bool).unwrap_or(true),
        "truncated": true,
        "truncateReason": crate::strings::TRUNCATE_REASON_SUMMARY,
        "maxResponseBytes": max_bytes,
        "overflowResourceUri": overflow_resource_uri,
    });
    let fallback_text = serde_json::to_string(&fallback)
        .unwrap_or_else(|_| crate::strings::EMPTY_JSON_OBJECT.to_owned());
    (fallback, fallback_text, true)
}
