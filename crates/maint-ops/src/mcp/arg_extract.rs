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
pub(super) struct JsonArgs<'a> {
    map: Option<&'a Map<String, Value>>,
}

impl<'a> JsonArgs<'a> {
    pub(super) fn parse(args: &'a Value) -> std::result::Result<Self, DispatchErr> {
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

    pub(super) fn opt_str(&self, key: &str) -> std::result::Result<Option<String>, DispatchErr> {
        let Some(v) = self.get_non_null(key) else {
            return Ok(None);
        };
        v.as_str()
            .map(str::to_owned)
            .map(Some)
            .ok_or_else(|| invalid_param(key, "string"))
    }

    pub(super) fn opt_bool(&self, key: &str) -> std::result::Result<Option<bool>, DispatchErr> {
        let Some(v) = self.get_non_null(key) else {
            return Ok(None);
        };
        v.as_bool()
            .map(Some)
            .ok_or_else(|| invalid_param(key, "boolean"))
    }

    pub(super) fn bool_or(
        &self,
        key: &str,
        default: bool,
    ) -> std::result::Result<bool, DispatchErr> {
        Ok(self.opt_bool(key)?.unwrap_or(default))
    }

    pub(super) fn opt_u64(&self, key: &str) -> std::result::Result<Option<u64>, DispatchErr> {
        let Some(v) = self.get_non_null(key) else {
            return Ok(None);
        };
        v.as_u64()
            .map(Some)
            .ok_or_else(|| invalid_param(key, "non-negative integer"))
    }

    pub(super) fn opt_u32(&self, key: &str) -> std::result::Result<Option<u32>, DispatchErr> {
        match self.opt_u64(key)? {
            None => Ok(None),
            Some(n) => u32::try_from(n)
                .map(Some)
                .map_err(|_| invalid_param(key, "u32")),
        }
    }

    pub(super) fn opt_usize(&self, key: &str) -> std::result::Result<Option<usize>, DispatchErr> {
        match self.opt_u64(key)? {
            None => Ok(None),
            Some(n) => usize::try_from(n)
                .map(Some)
                .map_err(|_| invalid_param(key, "usize")),
        }
    }

    pub(super) fn opt_i64(&self, key: &str) -> std::result::Result<Option<i64>, DispatchErr> {
        let Some(v) = self.get_non_null(key) else {
            return Ok(None);
        };
        v.as_i64()
            .map(Some)
            .ok_or_else(|| invalid_param(key, "integer"))
    }

    pub(super) fn opt_f64(&self, key: &str) -> std::result::Result<Option<f64>, DispatchErr> {
        let Some(v) = self.get_non_null(key) else {
            return Ok(None);
        };
        v.as_f64()
            .map(Some)
            .ok_or_else(|| invalid_param(key, "number"))
    }

    pub(super) fn opt_str_vec(
        &self,
        key: &str,
    ) -> std::result::Result<Option<Vec<String>>, DispatchErr> {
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

    pub(super) fn opt_val(&self, key: &str) -> Option<Value> {
        self.get_non_null(key).cloned()
    }
}

pub(super) trait FromJsonArgs: Sized {
    fn from_json_args(a: &JsonArgs<'_>) -> std::result::Result<Self, DispatchErr>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn json_args_handles_null_object_and_type_errors() {
        let null_val = Value::Null;
        let ja = JsonArgs::parse(&null_val).ok();
        assert!(ja.is_some());
        if let Some(j) = ja {
            assert_eq!(j.opt_str("k").ok().flatten(), None);
            assert_eq!(j.bool_or("flag", true).ok(), Some(true));
        }

        assert!(matches!(
            JsonArgs::parse(&json!([1, 2])),
            Err(DispatchErr::Protocol(-32602, _))
        ));

        let obj = json!({
            "name": "ok",
            "flag": true,
            "num": 42,
            "neg": -7,
            "ratio": 1.5,
            "tags": ["a", "b"],
            "nullable": null,
            "badBool": "yes",
            "badArr": [1, 2],
            "huge": u64::MAX
        });
        let Ok(ja) = JsonArgs::parse(&obj) else {
            assert!(JsonArgs::parse(&obj).is_ok());
            return;
        };
        assert_eq!(ja.opt_str("name").ok().flatten().as_deref(), Some("ok"));
        assert_eq!(ja.opt_bool("flag").ok().flatten(), Some(true));
        assert_eq!(ja.opt_u32("num").ok().flatten(), Some(42));
        assert_eq!(ja.opt_usize("num").ok().flatten(), Some(42));
        assert_eq!(ja.opt_i64("neg").ok().flatten(), Some(-7));
        assert_eq!(ja.opt_f64("ratio").ok().flatten(), Some(1.5));
        assert_eq!(
            ja.opt_str_vec("tags").ok().flatten(),
            Some(vec!["a".to_owned(), "b".to_owned()])
        );
        assert_eq!(ja.opt_str("nullable").ok().flatten(), None);
        assert!(matches!(
            ja.opt_bool("badBool"),
            Err(DispatchErr::Protocol(-32602, _))
        ));
        assert!(matches!(
            ja.opt_str_vec("badArr"),
            Err(DispatchErr::Protocol(-32602, _))
        ));
        assert!(matches!(
            ja.opt_u32("huge"),
            Err(DispatchErr::Protocol(-32602, _))
        ));
    }
}
