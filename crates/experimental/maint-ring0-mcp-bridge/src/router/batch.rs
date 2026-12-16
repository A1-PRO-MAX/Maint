//! FrameBatch validation and atomicity helpers (validate all frames before any mutation).

use maint_ring0_wire_proto::{
    CancelId, CancelledParams, JsonRpcFrame, JsonValue, METHOD_CANCELLED, METHOD_INITIALIZE,
    METHOD_INITIALIZED, METHOD_LOGGING_SET_LEVEL, METHOD_PING, METHOD_RESOURCES_LIST,
    METHOD_RESOURCES_READ, METHOD_SHUTDOWN, METHOD_TOOLS_CALL, METHOD_TOOLS_LIST, ProtoError,
    parse_cancelled_params, parse_initialize_params, parse_log_level, parse_resource_read_params,
    parse_tool_call_params, parse_tools_list_params,
};

/// Validate one frame's method/params without mutating any session state.
pub fn prevalidate_frame(frame: &JsonRpcFrame) -> Result<(), ProtoError> {
    let (method, params) = match frame {
        JsonRpcFrame::Request(req) => (req.method.as_str(), req.params.as_ref()),
        JsonRpcFrame::Notification { method, params } => (method.as_str(), params.as_ref()),
        _ => return Ok(()),
    };
    match method {
        METHOD_INITIALIZE => {
            let _ = parse_initialize_params(params)?;
        }
        METHOD_INITIALIZED | METHOD_PING | METHOD_SHUTDOWN => {}
        METHOD_TOOLS_LIST | METHOD_RESOURCES_LIST => {
            let _ = parse_tools_list_params(params)?;
        }
        METHOD_TOOLS_CALL => {
            let _ = parse_tool_call_params(params)?;
        }
        METHOD_RESOURCES_READ => {
            let _ = parse_resource_read_params(params)?;
        }
        METHOD_LOGGING_SET_LEVEL => {
            let _ = parse_log_level(params)?;
        }
        METHOD_CANCELLED => {
            let _ = parse_cancelled_params(params)?;
        }
        _ => {
            return Err(ProtoError::Kernel(
                maint_ring0_abi::error::KernelErrorCode::UnknownOpcode,
            ));
        }
    }
    Ok(())
}

/// Prevalidate every frame in a batch; any invalid member rejects the whole batch.
pub fn prevalidate_batch(frames: &[JsonRpcFrame]) -> Result<(), ProtoError> {
    for frame in frames {
        prevalidate_frame(frame)?;
    }
    Ok(())
}

/// Collect valid cancellation ids from notification frames (bounded output).
pub fn collect_cancel_ids(frames: &[JsonRpcFrame]) -> Vec<CancelId> {
    let mut ids = Vec::new();
    for frame in frames {
        if let JsonRpcFrame::Notification { method, params } = frame
            && method == METHOD_CANCELLED
            && let Ok(CancelledParams { request_id, .. }) = parse_cancelled_params(params.as_ref())
            && !ids.contains(&request_id)
        {
            ids.push(request_id);
        }
    }
    ids
}

/// Validate that a batch does not mutate session repeatedly (duplicate initialize frames in
/// one batch are rejected before execution to keep atomic commit semantics deterministic).
pub fn reject_duplicate_initialize(frames: &[JsonRpcFrame]) -> Result<(), ProtoError> {
    let init_count = frames
        .iter()
        .filter(|f| matches!(f, JsonRpcFrame::Request(req) if req.method == METHOD_INITIALIZE))
        .count();
    if init_count > 1 {
        return Err(ProtoError::InvalidJsonRpc("duplicate initialize in batch"));
    }
    Ok(())
}

/// Build a JSON value representing an invalid-batch error data payload.
#[must_use]
pub fn invalid_batch_detail(err: &ProtoError) -> JsonValue {
    JsonValue::object(vec![
        ("error", JsonValue::string(err.detail_token())),
        ("reason", JsonValue::string("batch_rejected_atomically")),
    ])
}
