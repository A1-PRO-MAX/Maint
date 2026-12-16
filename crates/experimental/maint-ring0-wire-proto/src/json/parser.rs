//! Strict bounded JSON parser: 64 KiB max, depth 16, 1024 keys, 16 KiB strings,
//! reject duplicate keys / NaN / Infinity / invalid UTF-8 / trailing tokens.

use alloc::string::String;
use alloc::vec::Vec;

use super::value::{JsonNumber, JsonValue};
use crate::error::ProtoError;
use crate::limits::{JsonLimits, MAX_JSON_BYTES};

/// Parse a UTF-8 JSON text with [`JsonLimits::STRICT`].
pub fn parse_json_strict(input: &str) -> Result<JsonValue, ProtoError> {
    parse_json_with_limits(input, JsonLimits::STRICT)
}

/// Parse raw bytes: enforces byte-size bound first, then strict UTF-8 validation.
pub fn parse_json_bytes_strict(bytes: &[u8]) -> Result<JsonValue, ProtoError> {
    if bytes.len() > MAX_JSON_BYTES {
        return Err(ProtoError::JsonTooLarge);
    }
    let text = core::str::from_utf8(bytes).map_err(|_| ProtoError::JsonInvalidUtf8)?;
    parse_json_with_limits(text, JsonLimits::STRICT)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
    total_keys: usize,
    limits: JsonLimits,
}

/// Parse JSON text under explicit limits.
pub fn parse_json_with_limits(input: &str, limits: JsonLimits) -> Result<JsonValue, ProtoError> {
    if input.len() > limits.max_bytes {
        return Err(ProtoError::JsonTooLarge);
    }
    let mut parser = Parser {
        bytes: input.as_bytes(),
        pos: 0,
        depth: 0,
        total_keys: 0,
        limits,
    };
    parser.skip_ws();
    let value = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(ProtoError::JsonSyntax("trailing tokens"));
    }
    Ok(value)
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let b = self.bytes.get(self.pos).copied()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn expect_bytes(&mut self, literal: &[u8]) -> Result<(), ProtoError> {
        let end = self
            .pos
            .checked_add(literal.len())
            .ok_or(ProtoError::JsonSyntax("literal overflow"))?;
        if self.bytes.get(self.pos..end) == Some(literal) {
            self.pos = end;
            Ok(())
        } else {
            Err(ProtoError::JsonSyntax("invalid literal"))
        }
    }

    fn parse_value(&mut self) -> Result<JsonValue, ProtoError> {
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(ProtoError::JsonSyntax("unexpected eof"));
        };
        match b {
            b'n' => {
                self.expect_bytes(b"null")?;
                Ok(JsonValue::Null)
            }
            b't' => {
                self.expect_bytes(b"true")?;
                Ok(JsonValue::Bool(true))
            }
            b'f' => {
                self.expect_bytes(b"false")?;
                Ok(JsonValue::Bool(false))
            }
            b'"' => Ok(JsonValue::String(self.parse_string()?)),
            b'[' => self.parse_array(),
            b'{' => self.parse_object(),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(ProtoError::JsonSyntax("unexpected token")),
        }
    }

    fn parse_array(&mut self) -> Result<JsonValue, ProtoError> {
        self.depth += 1;
        if self.depth > self.limits.max_depth {
            return Err(ProtoError::JsonDepthExceeded);
        }
        self.pos += 1;
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            let value = self.parse_value()?;
            items.push(value);
            self.skip_ws();
            match self.next() {
                Some(b',') => {
                    self.skip_ws();
                }
                Some(b']') => break,
                _ => return Err(ProtoError::JsonSyntax("expected , or ]")),
            }
        }
        self.depth -= 1;
        Ok(JsonValue::Array(items))
    }

    fn parse_object(&mut self) -> Result<JsonValue, ProtoError> {
        self.depth += 1;
        if self.depth > self.limits.max_depth {
            return Err(ProtoError::JsonDepthExceeded);
        }
        self.pos += 1;
        self.skip_ws();
        let mut pairs: Vec<(String, JsonValue)> = Vec::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Object(pairs));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(ProtoError::JsonSyntax("object key must be string"));
            }
            let key = self.parse_string()?;
            self.total_keys += 1;
            if self.total_keys > self.limits.max_keys {
                return Err(ProtoError::JsonTooManyKeys);
            }
            if pairs.iter().any(|(existing, _)| existing == &key) {
                return Err(ProtoError::JsonDuplicateKey);
            }
            self.skip_ws();
            if self.next() != Some(b':') {
                return Err(ProtoError::JsonSyntax("expected :"));
            }
            let value = self.parse_value()?;
            pairs.push((key, value));
            self.skip_ws();
            match self.next() {
                Some(b',') => {}
                Some(b'}') => break,
                _ => return Err(ProtoError::JsonSyntax("expected , or }")),
            }
        }
        self.depth -= 1;
        Ok(JsonValue::Object(pairs))
    }

    fn parse_hex4(&mut self) -> Result<u16, ProtoError> {
        let mut value = 0u16;
        for _ in 0..4 {
            let Some(b) = self.next() else {
                return Err(ProtoError::JsonSyntax("truncated unicode escape"));
            };
            let digit = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a') + 10,
                b'A'..=b'F' => u16::from(b - b'A') + 10,
                _ => return Err(ProtoError::JsonSyntax("invalid unicode escape")),
            };
            value = (value << 4) | digit;
        }
        Ok(value)
    }

    fn parse_string(&mut self) -> Result<String, ProtoError> {
        self.pos += 1; // opening quote
        let mut out = String::new();
        loop {
            let Some(b) = self.next() else {
                return Err(ProtoError::JsonSyntax("unterminated string"));
            };
            match b {
                b'"' => break,
                b'\\' => {
                    let Some(esc) = self.next() else {
                        return Err(ProtoError::JsonSyntax("truncated escape"));
                    };
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let first = self.parse_hex4()?;
                            let code = if (0xD800..=0xDBFF).contains(&first) {
                                if self.next() != Some(b'\\') || self.next() != Some(b'u') {
                                    return Err(ProtoError::JsonSyntax("missing low surrogate"));
                                }
                                let second = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&second) {
                                    return Err(ProtoError::JsonSyntax("invalid low surrogate"));
                                }
                                let combined = 0x10000
                                    + ((u32::from(first) - 0xD800) << 10)
                                    + (u32::from(second) - 0xDC00);
                                char::from_u32(combined)
                                    .ok_or(ProtoError::JsonSyntax("invalid codepoint"))?
                            } else if (0xDC00..=0xDFFF).contains(&first) {
                                return Err(ProtoError::JsonSyntax("lone low surrogate"));
                            } else {
                                char::from_u32(u32::from(first))
                                    .ok_or(ProtoError::JsonSyntax("invalid codepoint"))?
                            };
                            out.push(code);
                        }
                        _ => return Err(ProtoError::JsonSyntax("invalid escape")),
                    }
                }
                0x00..=0x1F => return Err(ProtoError::JsonSyntax("unescaped control char")),
                _ => {
                    // Copy a full UTF-8 scalar from the original &str bytes.
                    let start = self.pos - 1;
                    let width = if b < 0x80 {
                        1
                    } else if b & 0xE0 == 0xC0 {
                        2
                    } else if b & 0xF0 == 0xE0 {
                        3
                    } else if b & 0xF8 == 0xF0 {
                        4
                    } else {
                        return Err(ProtoError::JsonInvalidUtf8);
                    };
                    let end = start
                        .checked_add(width)
                        .ok_or(ProtoError::JsonInvalidUtf8)?;
                    if end > self.bytes.len() {
                        return Err(ProtoError::JsonInvalidUtf8);
                    }
                    let slice = self
                        .bytes
                        .get(start..end)
                        .ok_or(ProtoError::JsonInvalidUtf8)?;
                    let text =
                        core::str::from_utf8(slice).map_err(|_| ProtoError::JsonInvalidUtf8)?;
                    out.push_str(text);
                    self.pos = end;
                }
            }
            if out.len() > self.limits.max_string_bytes {
                return Err(ProtoError::JsonStringTooLong);
            }
        }
        Ok(out)
    }

    fn parse_number(&mut self) -> Result<JsonValue, ProtoError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(ProtoError::JsonSyntax("leading zero"));
                }
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(ProtoError::JsonSyntax("invalid number")),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(ProtoError::JsonSyntax("missing fraction digits"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(ProtoError::JsonSyntax("missing exponent digits"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let slice = self
            .bytes
            .get(start..self.pos)
            .ok_or(ProtoError::JsonSyntax("number slice"))?;
        let text = core::str::from_utf8(slice).map_err(|_| ProtoError::JsonInvalidUtf8)?;
        if !is_float {
            if let Ok(v) = text.parse::<i64>() {
                return Ok(JsonValue::Number(JsonNumber::I64(v)));
            }
            if let Ok(v) = text.parse::<u64>() {
                return Ok(JsonValue::Number(JsonNumber::U64(v)));
            }
        }
        let value = text
            .parse::<f64>()
            .map_err(|_| ProtoError::JsonSyntax("invalid float"))?;
        if !value.is_finite() {
            return Err(ProtoError::JsonNonFinite);
        }
        Ok(JsonValue::Number(JsonNumber::F64(value)))
    }
}
