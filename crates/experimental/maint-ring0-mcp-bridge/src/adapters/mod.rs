//! Kernel-domain adapters forwarding validated MCP tool calls to Ring0ClientPort (no local
//! authoritative policy/capability state).
//!
//! Each adapter uses a distinct `RING0_DOMAIN_*` and stable `u32` `RING0_OP_*` encoded in
//! canonical TLV metadata tags (`RING0_TLV_TAG_TOOL_ID`, `RING0_TLV_TAG_OP_MODE`,
//! `RING0_TLV_TAG_APPROVAL_ID`), never colliding preview with `RING0_MCP_BUS_FLAG_CANCEL`.

pub mod gov_domain;
pub mod kern_ns;
pub mod plumber;
pub mod vfs;

use maint_ring0_abi::constants::{
    RING0_MCP_OP_TOOLS_CALL, RING0_OP_MODE_PREVIEW, RING0_TLV_TAG_APPROVAL_ID,
    RING0_TLV_TAG_OP_MODE, RING0_TLV_TAG_TOOL_ID,
};
use maint_ring0_abi::mcp_payload::{PayloadCursorV2, validate_args_tlv_v2};
use maint_ring0_abi::native_bus::OperationPhase;
use maint_ring0_abi::port::Ring0ClientPort;
use maint_ring0_wire_proto::{
    DecodedMcpReply, JsonValue, MAX_ARGS_JSON_BYTES, McpBusRequestMeta, ProtoError,
    action_payload_from_json, encode_tlv_items, hex_encode, invoke_mcp_bus,
};

/// Reserved kernel adapter domain names.
pub const ADAPTER_DOMAINS: [&str; 4] = ["kern.gov", "kern.ns", "kern.vfs", "kern.plumber"];

fn append_meta_tlv(
    base_tlv: &[u8],
    tool_id: u32,
    preview: bool,
    approval_id: Option<u64>,
) -> Result<Vec<u8>, ProtoError> {
    // Reject caller-supplied reserved metadata tags (`>= 0xFF00`) to prevent spoofing.
    let mut cur = PayloadCursorV2::new(base_tlv);
    let mut prev_tag = 0u16;
    let mut count = 0usize;
    while cur.remaining() > 0 {
        let tag = cur.read_u16_le().map_err(ProtoError::PayloadEncode)?;
        if tag == 0 || (count > 0 && tag <= prev_tag) || tag >= 0xFF00 {
            return Err(ProtoError::InvalidParams(
                "reserved or non-ascending tlv tag",
            ));
        }
        let len = usize::from(cur.read_u16_le().map_err(ProtoError::PayloadEncode)?);
        let _ = cur.read_bytes(len).map_err(ProtoError::PayloadEncode)?;
        prev_tag = tag;
        count += 1;
    }
    let mut out = Vec::with_capacity(base_tlv.len() + 32);
    out.extend_from_slice(base_tlv);
    let tool_bytes = tool_id.to_le_bytes();
    out.extend_from_slice(&encode_tlv_items(&[(RING0_TLV_TAG_TOOL_ID, &tool_bytes)])?);
    if preview {
        let mode_bytes = [RING0_OP_MODE_PREVIEW];
        out.extend_from_slice(&encode_tlv_items(&[(RING0_TLV_TAG_OP_MODE, &mode_bytes)])?);
    }
    if let Some(aid) = approval_id
        && aid != 0
    {
        let aid_bytes = aid.to_le_bytes();
        out.extend_from_slice(&encode_tlv_items(&[(
            RING0_TLV_TAG_APPROVAL_ID,
            &aid_bytes,
        )])?);
    }
    let _ = validate_args_tlv_v2(&out).map_err(ProtoError::PayloadEncode)?;
    Ok(out)
}

/// Build canonical TLV args with explicit `(domain_id, tool_id, op_mode, approval_id)` and
/// monotonic transport `request_id` (decoupled from `idempotency_key`), invoke Ring 0, and
/// project into a redacted `ToolCallOutcome` with honest `phase` / `mutated` state.
// ALLOW_REASON: explicit typed adapter dispatch arguments
#[allow(clippy::too_many_arguments)]
pub(crate) fn invoke_kernel_tool_outcome<P: Ring0ClientPort>(
    port: &mut P,
    session_badge: u64,
    request_id: u64,
    domain_id: u16,
    tool_id: u32,
    tool_name: &str,
    args: &JsonValue,
    allow_preview: bool,
) -> Result<crate::provider::ToolCallOutcome, ProtoError> {
    let is_preview = allow_preview
        && args
            .get("dryRun")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
    let reply = invoke_kernel_tool(
        port,
        session_badge,
        request_id,
        domain_id,
        tool_id,
        tool_name,
        args,
        allow_preview,
    )?;
    if !reply.is_ok() {
        return Err(ProtoError::Kernel(reply.kernel_error()));
    }
    Ok(crate::provider::ToolCallOutcome {
        content: vec![reply_to_content(&reply, is_preview)],
        is_error: false,
    })
}

/// Build canonical TLV args and invoke Ring 0 (returns raw validated reply).
// ALLOW_REASON: explicit typed adapter dispatch arguments
#[allow(clippy::too_many_arguments)]
pub(crate) fn invoke_kernel_tool<P: Ring0ClientPort>(
    port: &mut P,
    session_badge: u64,
    request_id: u64,
    domain_id: u16,
    tool_id: u32,
    tool_name: &str,
    args: &JsonValue,
    allow_preview: bool,
) -> Result<DecodedMcpReply, ProtoError> {
    if tool_name.is_empty() || tool_name.len() > 64 || tool_id == 0 {
        return Err(ProtoError::InvalidParams("tool name/id bounds"));
    }
    let mut allowed = vec![
        "uri",
        "preEtagHash",
        "idempotencyKey",
        "argsTlvHex",
        "approvalId",
    ];
    if allow_preview {
        allowed.push("dryRun");
    }
    args.reject_unknown_keys(&allowed)?;
    let uri_raw = args
        .get("uri")
        .and_then(JsonValue::as_str)
        .ok_or(ProtoError::JsonMissingField("uri"))?;
    let _canonical =
        maint_ring0_abi::uri::CanonicalUriV2::from_raw(uri_raw).map_err(ProtoError::Kernel)?;
    let pre_etag_hash = match args.get("preEtagHash") {
        None => 0,
        Some(v) => v
            .as_u64()
            .ok_or(ProtoError::JsonTypeMismatch("preEtagHash"))?,
    };
    let idempotency_key = match args.get("idempotencyKey") {
        None => 0,
        Some(v) => v
            .as_u64()
            .ok_or(ProtoError::JsonTypeMismatch("idempotencyKey"))?,
    };
    let approval_id = match args.get("approvalId") {
        None => None,
        Some(v) => Some(
            v.as_u64()
                .ok_or(ProtoError::JsonTypeMismatch("approvalId"))?,
        ),
    };
    let base_tlv = match args.get("argsTlvHex") {
        None => encode_tlv_items(&[(1u16, tool_name.as_bytes())])?,
        Some(v) => {
            let hex = v
                .as_str()
                .ok_or(ProtoError::JsonTypeMismatch("argsTlvHex"))?;
            let bytes = maint_ring0_wire_proto::hex_decode(hex)?;
            if bytes.len() > MAX_ARGS_JSON_BYTES {
                return Err(ProtoError::JsonOutOfRange("argsTlvHex"));
            }
            validate_args_tlv_v2(&bytes).map_err(ProtoError::PayloadEncode)?;
            bytes
        }
    };
    let is_preview = allow_preview
        && args
            .get("dryRun")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
    let args_tlv = append_meta_tlv(&base_tlv, tool_id, is_preview, approval_id)?;
    let payload_json = JsonValue::object(vec![
        ("uri", JsonValue::string(uri_raw)),
        ("preEtagHash", JsonValue::u64(pre_etag_hash)),
        ("idempotencyKey", JsonValue::u64(idempotency_key)),
        ("argsTlvHex", JsonValue::string(hex_encode(&args_tlv))),
    ]);
    let payload = action_payload_from_json(&payload_json)?;
    // Never set RING0_MCP_BUS_FLAG_CANCEL (bit 0) for preview; preview travels via TLV tag!
    let meta = McpBusRequestMeta {
        opcode: RING0_MCP_OP_TOOLS_CALL,
        flags: 0,
        schema_id: 0,
        domain_id,
        session_badge,
        request_id: request_id.max(1),
        policy_epoch: 0,
        budget_epoch: 0,
    };
    let frame = maint_ring0_wire_proto::encode_mcp_bus_request(&meta, &payload, &[])?;
    invoke_mcp_bus(port, &frame)
}

/// Project a kernel reply into a redacted MCP structured content object (u64 IDs as decimal
/// strings; honest `mutated: true | false | null`; zero nonce, capability-slot, or hash-byte
/// phase misinterpretation).
#[must_use]
pub(crate) fn reply_to_structured(reply: &DecodedMcpReply, is_preview: bool) -> JsonValue {
    let phase = if reply.is_ok() {
        if is_preview {
            OperationPhase::Previewed
        } else {
            OperationPhase::Applied
        }
    } else {
        match reply.kernel_error() {
            maint_ring0_abi::error::KernelErrorCode::ApprovalRequired => {
                OperationPhase::PendingApproval
            }
            maint_ring0_abi::error::KernelErrorCode::Suspended => OperationPhase::Unknown,
            _ => OperationPhase::Rejected,
        }
    };
    let phase_name = match phase {
        OperationPhase::Validated => "Validated",
        OperationPhase::Previewed => "Previewed",
        OperationPhase::PendingApproval => "PendingApproval",
        OperationPhase::Reserved => "Reserved",
        OperationPhase::Cancelled => "Cancelled",
        OperationPhase::Rejected => "Rejected",
        OperationPhase::Applied => "Applied",
        OperationPhase::Failed => "Failed",
        OperationPhase::Unknown => "Unknown",
    };
    let mutated = match phase.mutated_state() {
        Some(v) => JsonValue::Bool(v),
        None => JsonValue::Null,
    };
    JsonValue::object(vec![
        ("phase", JsonValue::string(phase_name)),
        ("mutated", mutated),
        ("statusCode", JsonValue::u64(u64::from(reply.status_code))),
        (
            "receiptSeq",
            JsonValue::string(reply.receipt_seq.to_string()),
        ),
        (
            "policyEpoch",
            JsonValue::string(reply.policy_epoch.to_string()),
        ),
    ])
}

/// Decode a kernel reply into a JSON tool result content item (bounded hex payload + phase).
#[must_use]
pub(crate) fn reply_to_content(reply: &DecodedMcpReply, is_preview: bool) -> JsonValue {
    JsonValue::object(vec![
        ("uri", JsonValue::string("kern://reply")),
        ("receiptSeq", JsonValue::u64(reply.receipt_seq)),
        ("payloadHex", JsonValue::string(hex_encode(&reply.payload))),
        ("statusCode", JsonValue::u64(u64::from(reply.status_code))),
        ("structuredContent", reply_to_structured(reply, is_preview)),
    ])
}
