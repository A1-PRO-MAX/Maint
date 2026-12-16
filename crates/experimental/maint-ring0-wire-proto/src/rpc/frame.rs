//! Strict JSON-RPC 2.0 request / notification / response / error frame codec.

use alloc::string::String;
use alloc::vec::Vec;

use crate::error::ProtoError;
use crate::json::{
    JsonNumber, JsonValue, parse_json_strict, parse_json_with_limits, to_json_string_strict,
};
use crate::limits::{JsonLimits, MAX_RPC_BATCH_FRAMES, MAX_RPC_METHOD_BYTES};

pub const JSONRPC_VERSION: &str = "2.0";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonRpcId {
    Null,
    Number(i64),
    String(String),
}

impl JsonRpcId {
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        match self {
            Self::Null => JsonValue::Null,
            Self::Number(v) => JsonValue::Number(JsonNumber::I64(*v)),
            Self::String(s) => JsonValue::String(s.clone()),
        }
    }

    fn from_json(value: &JsonValue, allow_null: bool) -> Result<Self, ProtoError> {
        match value {
            JsonValue::Null if allow_null => Ok(Self::Null),
            JsonValue::String(s) if s.len() <= 128 && !s.is_empty() => Ok(Self::String(s.clone())),
            JsonValue::Number(n) => n
                .as_i64()
                .map(Self::Number)
                .ok_or(ProtoError::InvalidJsonRpc("non-integer id")),
            _ => Err(ProtoError::InvalidJsonRpc("invalid id")),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct JsonRpcRequest {
    pub id: JsonRpcId,
    pub method: String,
    pub params: Option<JsonValue>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct JsonRpcResponse {
    pub id: JsonRpcId,
    pub result: JsonValue,
}

#[derive(Debug, Clone, PartialEq)]
pub struct JsonRpcErrorObject {
    pub code: i32,
    pub message: String,
    pub data: Option<JsonValue>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum JsonRpcFrame {
    Request(JsonRpcRequest),
    Notification {
        method: String,
        params: Option<JsonValue>,
    },
    Response(JsonRpcResponse),
    Error {
        id: JsonRpcId,
        error: JsonRpcErrorObject,
    },
}

impl JsonRpcFrame {
    #[must_use]
    pub fn success(id: JsonRpcId, result: JsonValue) -> Self {
        Self::Response(JsonRpcResponse { id, result })
    }

    #[must_use]
    pub fn error(id: JsonRpcId, code: i32, message: &str, data: Option<JsonValue>) -> Self {
        Self::Error {
            id,
            error: JsonRpcErrorObject {
                code,
                message: String::from(message),
                data,
            },
        }
    }

    #[must_use]
    pub fn error_from_proto(id: JsonRpcId, err: &ProtoError) -> Self {
        let data = JsonValue::object(alloc::vec![(
            "error",
            JsonValue::string(err.detail_token())
        ),]);
        Self::error(id, err.json_rpc_code(), err.json_rpc_message(), Some(data))
    }

    #[must_use]
    pub fn notification(method: &str, params: Option<JsonValue>) -> Self {
        Self::Notification {
            method: String::from(method),
            params,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let mut entries: Vec<(&str, JsonValue)> = Vec::new();
        entries.push(("jsonrpc", JsonValue::string(JSONRPC_VERSION)));
        match self {
            Self::Request(req) => {
                entries.push(("id", req.id.to_json()));
                entries.push(("method", JsonValue::String(req.method.clone())));
                if let Some(params) = &req.params {
                    entries.push(("params", params.clone()));
                }
            }
            Self::Notification { method, params } => {
                entries.push(("method", JsonValue::String(method.clone())));
                if let Some(params) = params {
                    entries.push(("params", params.clone()));
                }
            }
            Self::Response(resp) => {
                entries.push(("id", resp.id.to_json()));
                entries.push(("result", resp.result.clone()));
            }
            Self::Error { id, error } => {
                entries.push(("id", id.to_json()));
                let mut err_entries = alloc::vec![
                    ("code", JsonValue::i64(i64::from(error.code))),
                    ("message", JsonValue::String(error.message.clone())),
                ];
                if let Some(data) = &error.data {
                    err_entries.push(("data", data.clone()));
                }
                entries.push((
                    "error",
                    JsonValue::Object(
                        err_entries
                            .into_iter()
                            .map(|(k, v)| (String::from(k), v))
                            .collect(),
                    ),
                ));
            }
        }
        JsonValue::Object(
            entries
                .into_iter()
                .map(|(k, v)| (String::from(k), v))
                .collect(),
        )
    }

    pub fn to_json_string(&self) -> Result<String, ProtoError> {
        to_json_string_strict(&self.to_json())
    }
}

fn validate_params(params: &JsonValue) -> Result<(), ProtoError> {
    if !matches!(params, JsonValue::Object(_) | JsonValue::Array(_)) {
        return Err(ProtoError::InvalidJsonRpc("params must be object or array"));
    }
    Ok(())
}

/// Parse one already-decoded JSON value as a strict JSON-RPC 2.0 frame.
pub fn parse_jsonrpc_frame(value: &JsonValue) -> Result<JsonRpcFrame, ProtoError> {
    value.reject_unknown_keys(&["jsonrpc", "id", "method", "params", "result", "error"])?;
    let Some(version) = value.get("jsonrpc").and_then(JsonValue::as_str) else {
        return Err(ProtoError::InvalidJsonRpc("missing jsonrpc"));
    };
    if version != JSONRPC_VERSION {
        return Err(ProtoError::InvalidJsonRpc("jsonrpc must be 2.0"));
    }
    if let Some(method_val) = value.get("method") {
        let Some(method) = method_val.as_str() else {
            return Err(ProtoError::InvalidJsonRpc("method must be string"));
        };
        if method.is_empty() || method.len() > MAX_RPC_METHOD_BYTES {
            return Err(ProtoError::InvalidJsonRpc("invalid method length"));
        }
        let params = match value.get("params") {
            Some(p) => {
                validate_params(p)?;
                Some(p.clone())
            }
            None => None,
        };
        if value.get("result").is_some() || value.get("error").is_some() {
            return Err(ProtoError::InvalidJsonRpc(
                "call frame must not have result/error",
            ));
        }
        match value.get("id") {
            None => Ok(JsonRpcFrame::Notification {
                method: String::from(method),
                params,
            }),
            Some(id_val) => {
                let id = JsonRpcId::from_json(id_val, false)?;
                Ok(JsonRpcFrame::Request(JsonRpcRequest {
                    id,
                    method: String::from(method),
                    params,
                }))
            }
        }
    } else {
        // Response or error frame: `id` is required; exactly one of `result`/`error`.
        let Some(id_val) = value.get("id") else {
            return Err(ProtoError::InvalidJsonRpc("response missing id"));
        };
        let id = JsonRpcId::from_json(id_val, true)?;
        let result = value.get("result");
        let error = value.get("error");
        if value.get("params").is_some() {
            return Err(ProtoError::InvalidJsonRpc("response must not have params"));
        }
        match (result, error) {
            (Some(res), None) => Ok(JsonRpcFrame::Response(JsonRpcResponse {
                id,
                result: res.clone(),
            })),
            (None, Some(err_val)) => {
                let Some(pairs) = err_val.as_object() else {
                    return Err(ProtoError::InvalidJsonRpc("error must be object"));
                };
                for (key, _) in pairs {
                    if !matches!(key.as_str(), "code" | "message" | "data") {
                        return Err(ProtoError::InvalidJsonRpc("unknown error field"));
                    }
                }
                let code = err_val
                    .get("code")
                    .and_then(JsonValue::as_i64)
                    .and_then(|v| i32::try_from(v).ok())
                    .ok_or(ProtoError::InvalidJsonRpc("invalid error code"))?;
                let message = err_val
                    .get("message")
                    .and_then(JsonValue::as_str)
                    .ok_or(ProtoError::InvalidJsonRpc("missing error message"))?;
                Ok(JsonRpcFrame::Error {
                    id,
                    error: JsonRpcErrorObject {
                        code,
                        message: String::from(message),
                        data: err_val.get("data").cloned(),
                    },
                })
            }
            _ => Err(ProtoError::InvalidJsonRpc(
                "exactly one of result/error required",
            )),
        }
    }
}

/// Parse JSON text into a single JSON-RPC 2.0 frame.
pub fn parse_jsonrpc_text(text: &str) -> Result<JsonRpcFrame, ProtoError> {
    let value = parse_json_strict(text)?;
    parse_jsonrpc_frame(&value)
}

/// Parse either a single JSON-RPC frame or a bounded batch array (1..=64 frames).
/// Returns the list of frames; an empty array or any invalid member fails closed.
pub fn parse_jsonrpc_batch(text: &str) -> Result<Vec<JsonRpcFrame>, ProtoError> {
    let value = parse_json_with_limits(text, JsonLimits::STRICT)?;
    match &value {
        JsonValue::Array(items) => {
            if items.is_empty() || items.len() > MAX_RPC_BATCH_FRAMES {
                return Err(ProtoError::InvalidJsonRpc("invalid batch size"));
            }
            let mut frames = Vec::with_capacity(items.len());
            for item in items {
                frames.push(parse_jsonrpc_frame(item)?);
            }
            Ok(frames)
        }
        _ => Ok(alloc::vec![parse_jsonrpc_frame(&value)?]),
    }
}
