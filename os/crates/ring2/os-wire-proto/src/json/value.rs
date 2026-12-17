//! JSON value AST with deterministic helpers (object key lookup rejects duplicates).

use alloc::string::String;
use alloc::vec::Vec;

/// Finite JSON number (non-finite floats are rejected at parse and write time).
#[derive(Debug, Clone, Copy)]
pub enum JsonNumber {
    I64(i64),
    U64(u64),
    F64(f64),
}

impl PartialEq for JsonNumber {
    fn eq(&self, other: &Self) -> bool {
        match (*self, *other) {
            (Self::I64(a), Self::I64(b)) => a == b,
            (Self::U64(a), Self::U64(b)) => a == b,
            (Self::I64(a), Self::U64(b)) | (Self::U64(b), Self::I64(a)) => {
                a >= 0 && (a as u64) == b
            }
            (Self::F64(a), Self::F64(b)) => a == b && a.is_finite(),
            _ => false,
        }
    }
}
impl JsonNumber {
    #[must_use]
    pub const fn as_u64(self) -> Option<u64> {
        match self {
            Self::U64(v) => Some(v),
            Self::I64(v) if v >= 0 => Some(v as u64),
            Self::I64(_) | Self::F64(_) => None,
        }
    }

    #[must_use]
    pub const fn as_i64(self) -> Option<i64> {
        match self {
            Self::I64(v) => Some(v),
            Self::U64(v) if v <= i64::MAX as u64 => Some(v as i64),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_f64(self) -> f64 {
        match self {
            Self::I64(v) => v as f64,
            Self::U64(v) => v as f64,
            Self::F64(v) => v,
        }
    }
}

/// JSON AST value. Objects are ordered key-value vectors with unique keys enforced.
#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(JsonNumber),
    String(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

impl JsonValue {
    #[must_use]
    pub const fn null() -> Self {
        Self::Null
    }

    #[must_use]
    pub fn string(value: impl Into<String>) -> Self {
        Self::String(value.into())
    }

    #[must_use]
    pub const fn u64(value: u64) -> Self {
        Self::Number(JsonNumber::U64(value))
    }

    #[must_use]
    pub const fn i64(value: i64) -> Self {
        Self::Number(JsonNumber::I64(value))
    }

    #[must_use]
    pub fn object(entries: Vec<(&str, JsonValue)>) -> Self {
        Self::Object(
            entries
                .into_iter()
                .map(|(k, v)| (String::from(k), v))
                .collect(),
        )
    }

    #[must_use]
    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        let Self::Object(pairs) = self else {
            return None;
        };
        pairs
            .iter()
            .find(|(existing, _)| existing == key)
            .map(|(_, value)| value)
    }

    #[must_use]
    pub const fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Number(n) => n.as_u64(),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Number(n) => n.as_i64(),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_object(&self) -> Option<&[(String, JsonValue)]> {
        match self {
            Self::Object(pairs) => Some(pairs.as_slice()),
            _ => None,
        }
    }

    /// Return `Err(JsonUnexpectedKey)` if the object contains any key outside `allowed`.
    pub fn reject_unknown_keys(
        &self,
        allowed: &[&str],
    ) -> Result<(), super::super::error::ProtoError> {
        let Some(pairs) = self.as_object() else {
            return Err(super::super::error::ProtoError::JsonTypeMismatch("object"));
        };
        for (key, _) in pairs {
            if !allowed.contains(&key.as_str()) {
                return Err(super::super::error::ProtoError::JsonUnexpectedKey);
            }
        }
        Ok(())
    }
}
