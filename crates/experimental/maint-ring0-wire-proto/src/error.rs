//! Closed-set protocol error taxonomy mapping cleanly to JSON-RPC / MCP error codes.

use alloc::string::String;
use maint_ring0_abi::error::KernelErrorCode;

/// JSON-RPC 2.0 standard error codes.
pub const RPC_ERR_PARSE: i32 = -32700;
pub const RPC_ERR_INVALID_REQUEST: i32 = -32600;
pub const RPC_ERR_METHOD_NOT_FOUND: i32 = -32601;
pub const RPC_ERR_INVALID_PARAMS: i32 = -32602;
pub const RPC_ERR_INTERNAL: i32 = -32603;
/// MCP server error: request received before `initialize` completed.
pub const MCP_ERR_NOT_INITIALIZED: i32 = -32002;
/// MCP server error: governance/capability denial reported from Ring0.
pub const MCP_ERR_GOVERNANCE_DENIED: i32 = -32003;
/// MCP request cancelled (numeric or string id).
pub const MCP_ERR_REQUEST_CANCELLED: i32 = -32800;

/// Wire-protocol error type (deterministic, no panics).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtoError {
    Kernel(KernelErrorCode),
    JsonSyntax(&'static str),
    JsonDepthExceeded,
    JsonTooLarge,
    JsonDuplicateKey,
    JsonInvalidUtf8,
    JsonNonFinite,
    JsonTooManyKeys,
    JsonStringTooLong,
    JsonUnexpectedKey,
    JsonMissingField(&'static str),
    JsonTypeMismatch(&'static str),
    JsonOutOfRange(&'static str),
    InvalidJsonRpc(&'static str),
    UnsupportedProtocolVersion,
    InvalidParams(&'static str),
    InvalidCursor,
    PayloadEncode(KernelErrorCode),
    PayloadDecode(KernelErrorCode),
    PolicyReject(KernelErrorCode),
    ApprovalMalformed(&'static str),
    Transport(KernelErrorCode),
    NotInitialized,
}

impl From<KernelErrorCode> for ProtoError {
    fn from(code: KernelErrorCode) -> Self {
        Self::Kernel(code)
    }
}

impl ProtoError {
    /// Map this error to the deterministic JSON-RPC 2.0 / MCP error code.
    #[must_use]
    pub const fn json_rpc_code(&self) -> i32 {
        match self {
            Self::JsonSyntax(_)
            | Self::JsonDepthExceeded
            | Self::JsonTooLarge
            | Self::JsonDuplicateKey
            | Self::JsonInvalidUtf8
            | Self::JsonNonFinite
            | Self::JsonTooManyKeys
            | Self::JsonStringTooLong => RPC_ERR_PARSE,
            Self::InvalidJsonRpc(_) | Self::JsonUnexpectedKey => RPC_ERR_INVALID_REQUEST,
            Self::JsonMissingField(_)
            | Self::JsonTypeMismatch(_)
            | Self::JsonOutOfRange(_)
            | Self::InvalidParams(_)
            | Self::InvalidCursor
            | Self::UnsupportedProtocolVersion
            | Self::ApprovalMalformed(_) => RPC_ERR_INVALID_PARAMS,
            Self::NotInitialized => MCP_ERR_NOT_INITIALIZED,
            Self::PayloadEncode(_) | Self::PayloadDecode(_) | Self::PolicyReject(_) => {
                RPC_ERR_INVALID_PARAMS
            }
            Self::Kernel(code) => kernel_error_to_rpc(*code),
            Self::Transport(code) => match code {
                KernelErrorCode::EntropyUnavailable => RPC_ERR_INTERNAL,
                other => kernel_error_to_rpc(*other),
            },
        }
    }

    #[must_use]
    pub const fn json_rpc_message(&self) -> &'static str {
        match self {
            Self::JsonSyntax(_)
            | Self::JsonDepthExceeded
            | Self::JsonTooLarge
            | Self::JsonDuplicateKey
            | Self::JsonInvalidUtf8
            | Self::JsonNonFinite
            | Self::JsonTooManyKeys
            | Self::JsonStringTooLong => "Parse error",
            Self::InvalidJsonRpc(_) | Self::JsonUnexpectedKey => "Invalid Request",
            Self::UnsupportedProtocolVersion => "Unsupported protocol version",
            Self::NotInitialized => "Server not initialized",
            Self::Kernel(_) | Self::Transport(_) => "Kernel request failed",
            _ => "Invalid params",
        }
    }

    /// Stable machine-readable detail token for JSON-RPC `error.data.error`.
    #[must_use]
    pub fn detail_token(&self) -> String {
        match self {
            Self::Kernel(code)
            | Self::PayloadEncode(code)
            | Self::PayloadDecode(code)
            | Self::PolicyReject(code)
            | Self::Transport(code) => {
                alloc::format!("kernel.{:?}", code)
            }
            Self::JsonSyntax(msg)
            | Self::InvalidJsonRpc(msg)
            | Self::JsonMissingField(msg)
            | Self::JsonTypeMismatch(msg)
            | Self::JsonOutOfRange(msg)
            | Self::InvalidParams(msg)
            | Self::ApprovalMalformed(msg) => (*msg).into(),
            Self::JsonDepthExceeded => "json.depth".into(),
            Self::JsonTooLarge => "json.too_large".into(),
            Self::JsonDuplicateKey => "json.duplicate_key".into(),
            Self::JsonInvalidUtf8 => "json.invalid_utf8".into(),
            Self::JsonNonFinite => "json.non_finite".into(),
            Self::JsonTooManyKeys => "json.too_many_keys".into(),
            Self::JsonStringTooLong => "json.string_too_long".into(),
            Self::JsonUnexpectedKey => "json.unexpected_key".into(),
            Self::UnsupportedProtocolVersion => "mcp.unsupported_version".into(),
            Self::InvalidCursor => "params.invalid_cursor".into(),
            Self::NotInitialized => "mcp.not_initialized".into(),
        }
    }
}

const fn kernel_error_to_rpc(code: KernelErrorCode) -> i32 {
    match code {
        KernelErrorCode::UnknownOpcode | KernelErrorCode::ResourceNotFound => {
            RPC_ERR_METHOD_NOT_FOUND
        }
        KernelErrorCode::InternalCorruption | KernelErrorCode::EntropyUnavailable => {
            RPC_ERR_INTERNAL
        }
        KernelErrorCode::InvalidField
        | KernelErrorCode::InvalidLength
        | KernelErrorCode::InvalidUri
        | KernelErrorCode::InvalidCrc
        | KernelErrorCode::InvalidMagic
        | KernelErrorCode::UnsupportedVersion
        | KernelErrorCode::ReservedNonZero
        | KernelErrorCode::UnknownFlag
        | KernelErrorCode::InvalidTransfer
        | KernelErrorCode::BufferTooSmall
        | KernelErrorCode::InvalidRequest => RPC_ERR_INVALID_PARAMS,
        _ => MCP_ERR_GOVERNANCE_DENIED,
    }
}
