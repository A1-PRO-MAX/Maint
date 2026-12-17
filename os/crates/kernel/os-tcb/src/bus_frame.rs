//! Bus frame codec helpers and `Ring0ClientPort` framed dispatcher delegating to `dispatch_native`.

use os_abi::arch_port::ArchPort;
use os_abi::constants::{
    RING0_ABI_VERSION, RING0_MAX_CAP_TRANSFER_SLOTS, RING0_MAX_MCP_PAYLOAD_BYTES,
    RING0_MCP_BUS_FLAG_APPROVAL_CHANNEL, RING0_MCP_BUS_FLAG_CANCEL, RING0_MCP_OP_CANCEL_NOTIFY,
    RING0_MCP_OP_ELICITATION_RESPOND, RING0_MCP_REPLY_MAGIC, RING0_NATIVE_INLINE_PAYLOAD_MAX,
    RING0_OP_MODE_EXECUTE, RING0_OP_MODE_PREVIEW, RING0_OP_MODE_QUERY_RECEIPT,
};
use os_abi::error::KernelErrorCode;
use os_abi::mcp_bus::McpBusHeaderV2;
use os_abi::mcp_payload::{ActionPayloadViewV2, ElicitationRespondPayloadV2};
use os_abi::mcp_reply::{CapTransferDescV2, McpReplyHeaderV2};
use os_abi::native_bus::{
    ApprovalAuthority, FrontendKind, NativeCapRef, NativeOpKind, NativePrincipalRole,
    NativeRequestV2, OperationPhase,
};
use os_abi::tlv::parse_dispatch_tlv_meta;

use crate::dispatch_native::{NativeDispatchOpts, args_sha256, prefix16};
use crate::endpoint_ctx::{EndpointRole, RegisteredEndpoint};
use crate::governance::approval::ApprovalEndpointProof;
use crate::state::{AuditRecordInput, KernelState};

/// Header metadata for [`encode_reply`].
#[derive(Debug, Clone, Copy)]
pub struct ReplyFrameMeta {
    pub status_code: u16,
    pub flags: u16,
    pub domain_id: u16,
    pub schema_id: u16,
    pub request_id: u64,
    pub policy_epoch: u64,
    pub receipt_seq: u64,
    pub audit_chain_prefix: u32,
}

/// Parse the 64-byte bus header and full frame directly (single header CRC + payload||caps CRC).
pub fn parse_frame(request: &[u8]) -> Result<(McpBusHeaderV2, &[u8], usize), KernelErrorCode> {
    McpBusHeaderV2::parse_and_validate_frame(request)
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
pub fn encode_reply(
    meta: &ReplyFrameMeta,
    payload: &[u8],
    caps: &[CapTransferDescV2],
    out: &mut [u8],
) -> Result<usize, KernelErrorCode> {
    if payload.len() > RING0_MAX_MCP_PAYLOAD_BYTES
        || caps.len() > usize::from(RING0_MAX_CAP_TRANSFER_SLOTS)
    {
        return Err(KernelErrorCode::InvalidLength);
    }
    let total = 64usize
        .checked_add(payload.len())
        .and_then(|v| v.checked_add(caps.len() * 32))
        .ok_or(KernelErrorCode::InvalidLength)?;
    if out.len() < total {
        return Err(KernelErrorCode::BufferTooSmall);
    }
    let payload_crc32c = os_abi::codec::crc32c_abi(payload);
    let hdr = McpReplyHeaderV2 {
        magic: RING0_MCP_REPLY_MAGIC,
        abi_version: RING0_ABI_VERSION,
        status_code: meta.status_code,
        flags: meta.flags,
        schema_id: meta.schema_id,
        domain_id: meta.domain_id,
        cap_slots_count: caps.len() as u16,
        request_id: meta.request_id,
        policy_epoch: meta.policy_epoch,
        receipt_seq: meta.receipt_seq,
        payload_len: payload.len() as u32,
        reserved0: 0,
        reserved1: 0,
        payload_crc32c,
        audit_chain_prefix: meta.audit_chain_prefix,
        header_crc32c: 0,
        reserved2: 0,
    };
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
    if out_reply.len() < 80 {
        return Err(KernelErrorCode::BufferTooSmall);
    }
    if !state.audit.can_append() {
        return Err(KernelErrorCode::ReceiptSeqOverflow);
    }
    let proof = ApprovalEndpointProof::issue(ep.session_badge);
    let profile_sha = state.policy.sha256();
    let now_tick = state.tick();
    let args_pfx = prefix16(&elicit.bound_args_sha256);
    let uri_pfx = prefix16(&elicit.bound_uri_sha256);
    if let Err(err) = state
        .approvals
        .respond_payload(&proof, &elicit, &profile_sha, now_tick)
    {
        return Err(state.audit_reject_raw(
            header.domain_id,
            u32::from(header.opcode),
            err,
            state.policy.epoch(),
            args_pfx,
            uri_pfx,
        ));
    }
    let (seq, mac) = state.record_audit(AuditRecordInput {
        domain_id: header.domain_id,
        manifest_id: u32::from(header.opcode),
        decision: 1,
        error_code: KernelErrorCode::Ok,
        policy_epoch: state.policy.epoch(),
        args_prefix: args_pfx,
        uri_prefix: uri_pfx,
    })?;
    let body = encode_receipt_body(
        OperationPhase::Applied,
        KernelErrorCode::Ok,
        elicit.approval_id,
    );
    encode_reply(
        &ReplyFrameMeta {
            status_code: KernelErrorCode::Ok as u16,
            flags: RING0_MCP_BUS_FLAG_APPROVAL_CHANNEL,
            domain_id: header.domain_id,
            schema_id: header.schema_id,
            request_id: header.request_id,
            policy_epoch: state.policy.epoch(),
            receipt_seq: seq,
            audit_chain_prefix: u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]),
        },
        &body,
        &[],
        out_reply,
    )
}

impl<P: ArchPort, const CAPS: usize, const AUDIT: usize, const APPROVALS: usize>
    KernelState<P, CAPS, AUDIT, APPROVALS>
{
    /// Framed `Ring0ClientPort::invoke` entry delegating execution through `invoke_native_checked`.
    pub(crate) fn dispatch_port_frame(
        &mut self,
        request: &[u8],
        out_reply: &mut [u8],
    ) -> Result<usize, KernelErrorCode> {
        let (header, payload_bytes, caps_offset) = parse_frame(request)?;
        if header.opcode == RING0_MCP_OP_ELICITATION_RESPOND {
            return dispatch_elicitation_respond(self, &header, payload_bytes, out_reply);
        }
        let payload = ActionPayloadViewV2::parse_parts(payload_bytes)?;
        let meta = parse_dispatch_tlv_meta(payload.args_tlv)?;
        let tool_id = meta.tool_id.unwrap_or_else(|| u32::from(header.opcode));
        let op_mode = meta.op_mode.unwrap_or(RING0_OP_MODE_EXECUTE);
        if !matches!(
            op_mode,
            RING0_OP_MODE_EXECUTE | RING0_OP_MODE_PREVIEW | RING0_OP_MODE_QUERY_RECEIPT
        ) {
            return Err(KernelErrorCode::InvalidField);
        }
        let manifest = match self.manifests.lookup(header.domain_id, tool_id) {
            Ok(m) => *m,
            Err(err) => {
                return Err(self.audit_reject_raw(
                    header.domain_id,
                    tool_id,
                    err,
                    header.policy_epoch,
                    [0; 16],
                    [0; 16],
                ));
            }
        };
        let args_pfx = prefix16(&args_sha256(payload.args_tlv));
        let uri_pfx = prefix16(&payload.uri.sha256());
        if payload.args_tlv.len() > usize::from(manifest.max_args_bytes)
            || payload.args_tlv.len() > RING0_NATIVE_INLINE_PAYLOAD_MAX
            || header.cap_slots_count > u16::from(manifest.max_cap_slots)
        {
            return Err(self.audit_reject_raw(
                header.domain_id,
                tool_id,
                KernelErrorCode::InvalidLength,
                header.policy_epoch,
                args_pfx,
                uri_pfx,
            ));
        }
        let (endpoint, expected_owner) =
            match self.endpoints.find_by_badge(header.session_badge).copied() {
                Some(ep) => {
                    if ep.can_approve() {
                        return Err(KernelErrorCode::PermissionDenied);
                    }
                    (ep, Some(ep.owner_domain_id))
                }
                None => {
                    if (header.flags & RING0_MCP_BUS_FLAG_APPROVAL_CHANNEL) != 0
                        || (self.approval_endpoint_badge() != 0
                            && header.session_badge == self.approval_endpoint_badge())
                    {
                        return Err(KernelErrorCode::PermissionDenied);
                    }
                    (
                        RegisteredEndpoint {
                            session_badge: header.session_badge,
                            owner_domain_id: 0,
                            role: EndpointRole::Caller,
                            principal_role: NativePrincipalRole::AiAgent,
                            frontend: FrontendKind::McpAdapter,
                            approval_authority: ApprovalAuthority::None,
                        },
                        None,
                    )
                }
            };
        if (header.flags & RING0_MCP_BUS_FLAG_CANCEL) != 0
            || header.opcode == RING0_MCP_OP_CANCEL_NOTIFY
        {
            return Err(self.audit_reject_raw(
                header.domain_id,
                tool_id,
                KernelErrorCode::InvalidRequest,
                header.policy_epoch,
                args_pfx,
                uri_pfx,
            ));
        }
        if out_reply.len() < 80 {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        let mut caps = [NativeCapRef::default(); RING0_MAX_CAP_TRANSFER_SLOTS as usize];
        let cap_count = usize::from(header.cap_slots_count);
        for (idx, dst) in caps.iter_mut().take(cap_count).enumerate() {
            let d = parse_cap_transfer(request, caps_offset, idx)?;
            *dst = NativeCapRef {
                slot: d.src_cspace_slot,
                generation: d.src_generation,
                rights_mask: d.rights_mask,
                object_kind: d.object_kind,
            };
        }
        let mut native_req = NativeRequestV2 {
            domain_id: header.domain_id,
            operation_id: tool_id,
            op_kind: match op_mode {
                RING0_OP_MODE_PREVIEW => NativeOpKind::Preview,
                RING0_OP_MODE_QUERY_RECEIPT => NativeOpKind::QueryReceipt,
                _ => NativeOpKind::Execute,
            },
            request_id: header.request_id,
            policy_epoch: header.policy_epoch,
            budget_epoch: header.budget_epoch,
            idempotency_key: payload.idempotency_key,
            expected_version: payload.pre_etag_hash,
            approval_id: meta.approval_id.unwrap_or(0),
            target_uri: payload.uri,
            cap_count: cap_count as u8,
            caps,
            args_len: payload.args_tlv.len() as u16,
            args_tlv: [0u8; RING0_NATIVE_INLINE_PAYLOAD_MAX],
        };
        native_req.args_tlv[..payload.args_tlv.len()].copy_from_slice(payload.args_tlv);

        if op_mode == RING0_OP_MODE_QUERY_RECEIPT && payload.idempotency_key == 0 {
            let body = encode_receipt_body(
                OperationPhase::Unknown,
                KernelErrorCode::ResourceNotFound,
                0,
            );
            return encode_reply(
                &ReplyFrameMeta {
                    status_code: KernelErrorCode::ResourceNotFound as u16,
                    flags: header.flags,
                    domain_id: header.domain_id,
                    schema_id: header.schema_id,
                    request_id: header.request_id,
                    policy_epoch: self.policy.epoch(),
                    receipt_seq: 0,
                    audit_chain_prefix: 0,
                },
                &body,
                &[],
                out_reply,
            );
        }

        let schema_prefix = manifest.schema_sha256;
        let reply = self.invoke_native_checked(
            endpoint,
            NativeDispatchOpts {
                expected_owner,
                require_mutating_idempotency_key: false,
                confirm_delivery: true,
            },
            &native_req,
            |permit| {
                let mut body = [0u8; 16];
                body[..8].copy_from_slice(&schema_prefix[..8]);
                body[8..16].copy_from_slice(&permit.permit_id.to_le_bytes());
                Ok((
                    payload.pre_etag_hash,
                    payload.pre_etag_hash.saturating_add(1),
                    body,
                    16,
                ))
            },
        )?;
        let body = if op_mode == RING0_OP_MODE_QUERY_RECEIPT {
            let permit_id = u64::from_le_bytes(reply.body[..8].try_into().unwrap_or([0; 8]));
            encode_receipt_body(reply.phase, reply.status, permit_id)
        } else if op_mode == RING0_OP_MODE_PREVIEW {
            encode_receipt_body(OperationPhase::Previewed, KernelErrorCode::Ok, 0)
        } else if reply.body_len >= 16 {
            let mut b = [0u8; 16];
            b.copy_from_slice(&reply.body[..16]);
            b
        } else {
            let mut b = [0u8; 16];
            b[..8].copy_from_slice(&schema_prefix[..8]);
            b[8..16].copy_from_slice(&reply.body[..8]);
            b
        };
        encode_reply(
            &ReplyFrameMeta {
                status_code: reply.status as u16,
                flags: header.flags,
                domain_id: header.domain_id,
                schema_id: header.schema_id,
                request_id: header.request_id,
                policy_epoch: reply.policy_epoch,
                receipt_seq: reply.receipt_seq,
                audit_chain_prefix: reply.audit_chain_prefix,
            },
            &body,
            &[],
            out_reply,
        )
    }
}
