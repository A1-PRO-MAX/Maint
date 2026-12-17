//! JSON-RPC 2.0 framing over the strict JSON layer.

pub mod frame;

pub use frame::{
    JSONRPC_VERSION, JsonRpcErrorObject, JsonRpcFrame, JsonRpcId, JsonRpcRequest, JsonRpcResponse,
    parse_jsonrpc_batch, parse_jsonrpc_frame, parse_jsonrpc_text,
};
