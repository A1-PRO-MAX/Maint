use super::DispatchErr;
use serde_json::{Map, Value};

#[inline]
fn invalid_param(key: &str, expected: &str) -> DispatchErr {
    DispatchErr::Protocol(
        -32602,
        format!("invalid params: field `{key}` expected {expected}"),
    )
}

/// Zero-deserializer direct extractor over an already-parsed MCP JSON-RPC `arguments` object.
/// Replaces per-struct `#[derive(Deserialize)]` state machines with one non-generic implementation.
pub struct JsonArgs<'a> {
    map: Option<&'a Map<String, Value>>,
}

impl<'a> JsonArgs<'a> {
    pub fn parse(args: &'a Value) -> std::result::Result<Self, DispatchErr> {
        match args {
            Value::Null => Ok(Self { map: None }),
            Value::Object(m) => Ok(Self { map: Some(m) }),
            _ => Err(DispatchErr::Protocol(
                -32602,
                "invalid params: expected JSON object".to_owned(),
            )),
        }
    }

    #[inline]
    fn get_non_null(&self, key: &str) -> Option<&'a Value> {
        self.map?.get(key).filter(|v| !v.is_null())
    }

    pub fn opt_str(&self, key: &str) -> std::result::Result<Option<String>, DispatchErr> {
        let Some(v) = self.get_non_null(key) else {
            return Ok(None);
        };
        v.as_str()
            .map(str::to_owned)
            .map(Some)
            .ok_or_else(|| invalid_param(key, "string"))
    }

    pub fn opt_bool(&self, key: &str) -> std::result::Result<Option<bool>, DispatchErr> {
        let Some(v) = self.get_non_null(key) else {
            return Ok(None);
        };
        v.as_bool()
            .map(Some)
            .ok_or_else(|| invalid_param(key, "boolean"))
    }

    pub fn bool_or(&self, key: &str, default: bool) -> std::result::Result<bool, DispatchErr> {
        Ok(self.opt_bool(key)?.unwrap_or(default))
    }

    pub fn opt_u64(&self, key: &str) -> std::result::Result<Option<u64>, DispatchErr> {
        let Some(v) = self.get_non_null(key) else {
            return Ok(None);
        };
        v.as_u64()
            .map(Some)
            .ok_or_else(|| invalid_param(key, "non-negative integer"))
    }

    pub fn opt_u32(&self, key: &str) -> std::result::Result<Option<u32>, DispatchErr> {
        match self.opt_u64(key)? {
            None => Ok(None),
            Some(n) => u32::try_from(n)
                .map(Some)
                .map_err(|_| invalid_param(key, "u32")),
        }
    }

    pub fn opt_usize(&self, key: &str) -> std::result::Result<Option<usize>, DispatchErr> {
        match self.opt_u64(key)? {
            None => Ok(None),
            Some(n) => usize::try_from(n)
                .map(Some)
                .map_err(|_| invalid_param(key, "usize")),
        }
    }

    pub fn opt_i64(&self, key: &str) -> std::result::Result<Option<i64>, DispatchErr> {
        let Some(v) = self.get_non_null(key) else {
            return Ok(None);
        };
        v.as_i64()
            .map(Some)
            .ok_or_else(|| invalid_param(key, "integer"))
    }

    pub fn opt_f64(&self, key: &str) -> std::result::Result<Option<f64>, DispatchErr> {
        let Some(v) = self.get_non_null(key) else {
            return Ok(None);
        };
        v.as_f64()
            .map(Some)
            .ok_or_else(|| invalid_param(key, "number"))
    }

    pub fn opt_str_vec(&self, key: &str) -> std::result::Result<Option<Vec<String>>, DispatchErr> {
        let Some(v) = self.get_non_null(key) else {
            return Ok(None);
        };
        let Some(arr) = v.as_array() else {
            return Err(invalid_param(key, "string array"));
        };
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            let Some(s) = item.as_str() else {
                return Err(invalid_param(key, "string array"));
            };
            out.push(s.to_owned());
        }
        Ok(Some(out))
    }

    pub fn opt_val(&self, key: &str) -> Option<Value> {
        self.get_non_null(key).cloned()
    }
}

pub(super) trait FromJsonArgs: Sized {
    fn from_json_args(a: &JsonArgs<'_>) -> std::result::Result<Self, DispatchErr>;
}
