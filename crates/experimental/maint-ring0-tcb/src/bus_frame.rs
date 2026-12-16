//! Bus frame codec helpers: header/frame validation, cap transfer parsing, reply encoding.

use maint_ring0_abi::arch_port::ArchPort;
use maint_ring0_abi::constants::{
    RING0_ABI_VERSION, RING0_MAX_CAP_TRANSFER_SLOTS, RING0_MAX_MCP_PAYLOAD_BYTES,
    RING0_MCP_BUS_FLAG_ALL, RING0_MCP_BUS_FLAG_APPROVAL_CHANNEL, RING0_MCP_REPLY_MAGIC,
};
use maint_ring0_abi::crypto::domain_hash;
use maint_ring0_abi::error::KernelErrorCode;
use maint_ring0_abi::mcp_bus::McpBusHeaderV2;
use maint_ring0_abi::mcp_payload::ElicitationRespondPayloadV2;
use maint_ring0_abi::mcp_reply::{CapTransferDescV2, McpReplyHeaderV2};
use maint_ring0_abi::native_bus::OperationPhase;

use crate::governance::approval::ApprovalEndpointProof;
use crate::state::KernelState;

/// Domain-separated SHA-256 of kernel-visible canonical TLV args.
#[must_use]
pub fn args_sha256(args_tlv: &[u8]) -> [u8; 32] {
    domain_hash(b"R0ARGS1", args_tlv)
}

#[must_use]
pub fn prefix16(hash: &[u8; 32]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out.copy_from_slice(&hash[..16]);
    out
}

/// Parse the 64-byte bus header and full frame directly (single header CRC + payload||caps CRC).
pub fn parse_frame(request: &[u8]) -> Result<(McpBusHeaderV2, &[u8], usize), KernelErrorCode> {
    let (header, payload, payload_end) = McpBusHeaderV2::parse_and_validate_frame(request)?;
    if (header.flags & !RING0_MCP_BUS_FLAG_ALL) != 0 {
        return Err(KernelErrorCode::UnknownFlag);
    }
    if header.cap_slots_count > RING0_MAX_CAP_TRANSFER_SLOTS {
        return Err(KernelErrorCode::InvalidTransfer);
    }
    if payload.len() > RING0_MAX_MCP_PAYLOAD_BYTES {
        return Err(KernelErrorCode::InvalidLength);
    }
    Ok((header, payload, payload_end))
}

/// Decode one out-of-band `CapTransferDescV2` at `caps_offset + index * 32` without re-serializing.
pub fn parse_cap_transfer(
    request: &[u8],
    caps_offset: usize,
    index: usize,
) -> Result<CapTransferDescV2, KernelErrorCode> {
    let start = caps_offset
        .checked_add(
            index
                .checked_mul(32)
                .ok_or(KernelErrorCode::InvalidLength)?,
        )
        .ok_or(KernelErrorCode::InvalidLength)?;
    let end = start
        .checked_add(32)
        .ok_or(KernelErrorCode::InvalidLength)?;
    let Some(slice) = request.get(start..end) else {
        return Err(KernelErrorCode::InvalidLength);
    };
    let mut buf = [0u8; 32];
    buf.copy_from_slice(slice);
    CapTransferDescV2::parse_and_validate(&buf)
}

/// Encode an `McpReplyHeaderV2` (with payload CRC) + payload + optional cap descriptors.
// ALLOW_REASON: explicit kernel binding fields without wrapping structs
#[allow(clippy::too_many_arguments)]
pub fn encode_reply(
    status_code: u16,
    flags: u16,
    domain_id: u16,
    schema_id: u16,
    request_id: u64,
    policy_epoch: u64,
    receipt_seq: u64,
    payload: &[u8],
    caps: &[CapTransferDescV2],
    audit_chain_prefix: u32,
    out: &mut [u8],
) -> Result<usize, KernelErrorCode> {
    if payload.len() > RING0_MAX_MCP_PAYLOAD_BYTES
        || caps.len() > usize::from(RING0_MAX_CAP_TRANSFER_SLOTS)
    {
        return Err(KernelErrorCode::InvalidLength);
    }
    let caps_bytes = caps.len() * 32;
    let total = 64usize
        .checked_add(payload.len())
        .and_then(|v| v.checked_add(caps_bytes))
        .ok_or(KernelErrorCode::InvalidLength)?;
    if out.len() < total {
        return Err(KernelErrorCode::BufferTooSmall);
    }
    let payload_crc32c = maint_ring0_abi::codec::crc32c_abi(payload);
    let hdr = McpReplyHeaderV2 {
        magic: RING0_MCP_REPLY_MAGIC,
        abi_version: RING0_ABI_VERSION,
        status_code,
        flags,
        schema_id,
        domain_id,
        cap_slots_count: caps.len() as u16,
        request_id,
        policy_epoch,
        receipt_seq,
        payload_len: payload.len() as u32,
        reserved0: 0,
        reserved1: 0,
        payload_crc32c,
        audit_chain_prefix,
        header_crc32c: 0,
        reserved2: 0,
    };
    // `to_le_bytes()` computes and seals `header_crc32c` in a single pass.
    out[..64].copy_from_slice(&hdr.to_le_bytes());
    out[64..64 + payload.len()].copy_from_slice(payload);
    let mut pos = 64 + payload.len();
    for cap in caps {
        out[pos..pos + 32].copy_from_slice(&cap.to_le_bytes());
        pos += 32;
    }
    Ok(pos)
}

#[must_use]
pub(crate) fn encode_receipt_body(
    phase: OperationPhase,
    status: KernelErrorCode,
    permit_id: u64,
) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0] = phase as u8;
    out[1] = 0;
    out[2..4].copy_from_slice(&status.as_u16().to_le_bytes());
    out[4..8].copy_from_slice(&0u32.to_le_bytes());
    out[8..16].copy_from_slice(&permit_id.to_le_bytes());
    out
}

pub(crate) fn dispatch_elicitation_respond<
    P: ArchPort,
    const CAPS: usize,
    const AUDIT: usize,
    const APPROVALS: usize,
>(
    state: &mut KernelState<P, CAPS, AUDIT, APPROVALS>,
    header: &McpBusHeaderV2,
    payload_bytes: &[u8],
    out_reply: &mut [u8],
) -> Result<usize, KernelErrorCode> {
    let Some(ep) = state.endpoints.find_by_badge(header.session_badge).copied() else {
        return Err(KernelErrorCode::PermissionDenied);
    };
    if !ep.can_approve()
        || (header.flags & RING0_MCP_BUS_FLAG_APPROVAL_CHANNEL) == 0
        || header.session_badge != state.approval_endpoint_badge()
    {
        return Err(KernelErrorCode::PermissionDenied);
    }
    let elicit = ElicitationRespondPayloadV2::parse(payload_bytes)?;
    if out_reply.len() < 64 + 16 {
        return Err(KernelErrorCode::BufferTooSmall);
    }
    if !state.audit.can_append() {
        return Err(KernelErrorCode::ReceiptSeqOverflow);
    }
    let proof = ApprovalEndpointProof::issue(ep.session_badge);
    let profile_sha = state.policy.sha256();
    let now_tick = state.tick();
    if let Err(err) = state
        .approvals
        .respond_payload(&proof, &elicit, &profile_sha, now_tick)
    {
        return Err(state.audit_reject(
            header.domain_id,
            u32::from(header.opcode),
            err,
            state.policy.epoch(),
            prefix16(&elicit.bound_args_sha256),
            prefix16(&elicit.bound_uri_sha256),
        ));
    }
    let (seq, mac) = state.record_audit(
        header.domain_id,
        u32::from(header.opcode),
        1,
        KernelErrorCode::Ok,
        state.policy.epoch(),
        prefix16(&elicit.bound_args_sha256),
        prefix16(&elicit.bound_uri_sha256),
    )?;
    let body = encode_receipt_body(
        OperationPhase::Applied,
        KernelErrorCode::Ok,
        elicit.approval_id,
    );
    let caps: [CapTransferDescV2; 0] = [];
    encode_reply(
        KernelErrorCode::Ok as u16,
        RING0_MCP_BUS_FLAG_APPROVAL_CHANNEL,
        header.domain_id,
        header.schema_id,
        header.request_id,
        state.policy.epoch(),
        seq,
        &body,
        &caps,
        u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]),
        out_reply,
    )
}
