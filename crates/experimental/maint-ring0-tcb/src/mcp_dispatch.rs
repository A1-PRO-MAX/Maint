//! Bus frame syscall dispatcher: opcode-first routing, full multi-slot capability validation,
//! preview/execute/query-receipt separation, pre-commit buffer/audit checks, and 184B approvals.

use maint_ring0_abi::constants::{
    RING0_MAX_CAP_TRANSFER_SLOTS, RING0_MCP_BUS_FLAG_APPROVAL_CHANNEL, RING0_MCP_BUS_FLAG_CANCEL,
    RING0_MCP_OP_CANCEL_NOTIFY, RING0_MCP_OP_ELICITATION_RESPOND, RING0_OP_MODE_EXECUTE,
    RING0_OP_MODE_PREVIEW, RING0_OP_MODE_QUERY_RECEIPT, RING0_PRINCIPAL_AI_AGENT_MCP,
};
use maint_ring0_abi::error::KernelErrorCode;
use maint_ring0_abi::mcp_payload::{ActionPayloadViewV2, parse_dispatch_tlv_meta};
use maint_ring0_abi::mcp_reply::CapTransferDescV2;
use maint_ring0_abi::native_bus::{NativeCapRef, OperationPhase};

use crate::bus_frame::encode_receipt_body;
pub use crate::bus_frame::{args_sha256, encode_reply, parse_cap_transfer, parse_frame, prefix16};
use crate::dispatch_native::{compute_intent_sha256, validate_all_cap_slots};
use crate::governance::gate::{ChargeVector, GateRequest, evaluate_and_mint_with_uri_hash};
use crate::governance::receipt::{IdempotencyCheck, ReceiptEntry, ReceiptKey};
use crate::mcp_bus::{manifest_is_destructive, manifest_requires_elicitation};
use crate::state::KernelState;

impl<P: maint_ring0_abi::ArchPort, const CAPS: usize, const AUDIT: usize, const APPROVALS: usize>
    KernelState<P, CAPS, AUDIT, APPROVALS>
{
    pub(crate) fn audit_reject(
        &mut self,
        domain_id: u16,
        tool_id: u32,
        err: KernelErrorCode,
        epoch: u64,
        args_pfx: [u8; 16],
        uri_pfx: [u8; 16],
    ) -> KernelErrorCode {
        let _ = self.record_audit(domain_id, tool_id, 0, err, epoch, args_pfx, uri_pfx);
        err
    }

    /// Bus syscall entry: opcode-first routing -> validate all caps -> pre-check buffers/audit ->
    /// gate -> consume permit -> reply/audit encoding.
    pub(crate) fn dispatch_mcp(
        &mut self,
        request: &[u8],
        out_reply: &mut [u8],
    ) -> Result<usize, KernelErrorCode> {
        let (header, payload_bytes, caps_offset) = parse_frame(request)?;
        if header.opcode == RING0_MCP_OP_ELICITATION_RESPOND {
            return crate::bus_frame::dispatch_elicitation_respond(
                self,
                &header,
                payload_bytes,
                out_reply,
            );
        }
        let payload = ActionPayloadViewV2::parse_parts(payload_bytes)?;
        let tlv_meta = parse_dispatch_tlv_meta(payload.args_tlv)?;
        let tool_id = match tlv_meta.tool_id {
            Some(0) => return Err(KernelErrorCode::InvalidField),
            Some(explicit) => explicit,
            None => u32::from(header.opcode),
        };
        let op_mode = tlv_meta.op_mode.unwrap_or(RING0_OP_MODE_EXECUTE);
        if !matches!(
            op_mode,
            RING0_OP_MODE_EXECUTE | RING0_OP_MODE_PREVIEW | RING0_OP_MODE_QUERY_RECEIPT
        ) {
            return Err(KernelErrorCode::InvalidField);
        }
        let approval_id = tlv_meta.approval_id.and_then(|id| (id != 0).then_some(id));

        let manifest = match self.manifests.lookup(header.domain_id, tool_id).copied() {
            Ok(m) => m,
            Err(err) => {
                return Err(self.audit_reject(
                    header.domain_id,
                    tool_id,
                    err,
                    header.policy_epoch,
                    [0; 16],
                    [0; 16],
                ));
            }
        };
        let args_hash = args_sha256(payload.args_tlv);
        let uri_hash = payload.uri.sha256();
        let args_pfx = prefix16(&args_hash);
        let uri_pfx = prefix16(&uri_hash);
        if payload.args_tlv.len() > usize::from(manifest.max_args_bytes)
            || header.cap_slots_count > u16::from(manifest.max_cap_slots)
        {
            return Err(self.audit_reject(
                header.domain_id,
                tool_id,
                KernelErrorCode::InvalidLength,
                header.policy_epoch,
                args_pfx,
                uri_pfx,
            ));
        }
        // Authenticate principal strictly from registered endpoint (never trust wire flags).
        let (principal_kind, expected_owner) =
            if let Some(ep) = self.endpoints.find_by_badge(header.session_badge) {
                if ep.can_approve() {
                    return Err(KernelErrorCode::PermissionDenied);
                }
                (ep.policy_principal_kind()?, Some(ep.owner_domain_id))
            } else {
                if (header.flags & RING0_MCP_BUS_FLAG_APPROVAL_CHANNEL) != 0
                    || (self.approval_endpoint_badge() != 0
                        && header.session_badge == self.approval_endpoint_badge())
                {
                    return Err(KernelErrorCode::PermissionDenied);
                }
                (RING0_PRINCIPAL_AI_AGENT_MCP, None)
            };

        // Cancellation frames terminate without executing side effects.
        if (header.flags & RING0_MCP_BUS_FLAG_CANCEL) != 0
            || header.opcode == RING0_MCP_OP_CANCEL_NOTIFY
        {
            return Err(self.audit_reject(
                header.domain_id,
                tool_id,
                KernelErrorCode::InvalidRequest,
                header.policy_epoch,
                args_pfx,
                uri_pfx,
            ));
        }

        let key = ReceiptKey {
            boot_generation: self.boot_generation(),
            session_badge: header.session_badge,
            domain_id: header.domain_id,
            tool_id,
            uri_sha256: uri_hash,
            idempotency_key: payload.idempotency_key,
        };
        let caps_empty: [CapTransferDescV2; 0] = [];
        if op_mode == RING0_OP_MODE_QUERY_RECEIPT {
            if out_reply.len() < 64 + 16 {
                return Err(KernelErrorCode::BufferTooSmall);
            }
            let (phase, status, seq, prefix, permit_id) = match self.receipts.lookup(&key) {
                Some(r) => (
                    r.phase,
                    r.status,
                    r.receipt_seq,
                    r.audit_chain_prefix,
                    r.permit_id,
                ),
                None => (
                    OperationPhase::Unknown,
                    KernelErrorCode::ResourceNotFound,
                    0,
                    0,
                    0,
                ),
            };
            let body = encode_receipt_body(phase, status, permit_id);
            return encode_reply(
                status as u16,
                0,
                header.domain_id,
                header.schema_id,
                header.request_id,
                self.policy.epoch(),
                seq,
                &body,
                &caps_empty,
                prefix,
                out_reply,
            );
        }

        // Validate ALL out-of-band capability slots before touching budget/approval/permit.
        let mut cap_refs = [NativeCapRef::default(); RING0_MAX_CAP_TRANSFER_SLOTS as usize];
        let cap_count = usize::from(header.cap_slots_count);
        for (idx, slot) in cap_refs.iter_mut().take(cap_count).enumerate() {
            let desc = parse_cap_transfer(request, caps_offset, idx)?;
            *slot = NativeCapRef {
                slot: desc.src_cspace_slot,
                generation: desc.src_generation,
                rights_mask: desc.rights_mask,
                object_kind: desc.object_kind,
            };
        }
        let cap_live = match validate_all_cap_slots(
            &self.cspace,
            &cap_refs[..cap_count],
            expected_owner,
            &manifest,
        ) {
            Ok(v) => v,
            Err(err) => {
                return Err(self.audit_reject(
                    header.domain_id,
                    tool_id,
                    err,
                    self.policy.epoch(),
                    args_pfx,
                    uri_pfx,
                ));
            }
        };

        let is_preview = op_mode == RING0_OP_MODE_PREVIEW;
        let intent = if !is_preview && payload.idempotency_key != 0 {
            compute_intent_sha256(&args_hash, payload.pre_etag_hash, op_mode)
        } else {
            [0u8; 32]
        };
        if !is_preview && payload.idempotency_key != 0 {
            match self.receipts.check_idempotency(&key, &intent) {
                IdempotencyCheck::Fresh => {}
                IdempotencyCheck::Conflict => {
                    return Err(self.audit_reject(
                        header.domain_id,
                        tool_id,
                        KernelErrorCode::ApprovalConflict,
                        self.policy.epoch(),
                        args_pfx,
                        uri_pfx,
                    ));
                }
                IdempotencyCheck::Replay(existing) => {
                    let body =
                        encode_receipt_body(existing.phase, existing.status, existing.permit_id);
                    return encode_reply(
                        existing.status as u16,
                        0,
                        header.domain_id,
                        header.schema_id,
                        header.request_id,
                        self.policy.epoch(),
                        existing.receipt_seq,
                        &body,
                        &caps_empty,
                        existing.audit_chain_prefix,
                        out_reply,
                    );
                }
            }
        }

        // Pre-check reply buffer capacity, audit capacity, and receipt capacity BEFORE charging.
        if out_reply.len() < 64 + 16 {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        if !self.audit.can_append() {
            return Err(KernelErrorCode::ReceiptSeqOverflow);
        }
        if !is_preview && payload.idempotency_key != 0 && !self.receipts.can_record(&key) {
            return Err(KernelErrorCode::QuotaExceeded);
        }

        let destructive = manifest_is_destructive(&manifest);
        let gate_req = GateRequest {
            session_badge: header.session_badge,
            domain_id: header.domain_id,
            manifest_id: tool_id,
            principal_kind,
            required_tier: manifest.required_tier,
            destructive,
            requires_elicitation: manifest_requires_elicitation(&manifest),
            target_uri: &payload.uri,
            args_sha256: args_hash,
            charge: ChargeVector {
                targets: 1,
                bytes: payload.args_tlv.len() as u64,
                deletes: u64::from(destructive),
                subprocesses: 0,
            },
            cap_live,
            dry_run: is_preview,
            approval_id,
        };
        let now_tick = self.tick();
        let permit = match evaluate_and_mint_with_uri_hash(
            &self.policy,
            &mut self.approvals,
            &mut self.budget,
            now_tick,
            &mut self.next_permit_id,
            &gate_req,
            uri_hash,
        ) {
            Ok(permit) => permit,
            Err(err) => {
                return Err(self.audit_reject(
                    header.domain_id,
                    tool_id,
                    err,
                    self.policy.epoch(),
                    args_pfx,
                    uri_pfx,
                ));
            }
        };

        if is_preview {
            let (seq, mac) = self.record_audit(
                header.domain_id,
                tool_id,
                1,
                KernelErrorCode::Ok,
                self.policy.epoch(),
                args_pfx,
                uri_pfx,
            )?;
            let prefix = u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]);
            let body = encode_receipt_body(OperationPhase::Previewed, KernelErrorCode::Ok, 0);
            drop(permit);
            return encode_reply(
                KernelErrorCode::Ok as u16,
                0,
                header.domain_id,
                header.schema_id,
                header.request_id,
                self.policy.epoch(),
                seq,
                &body,
                &caps_empty,
                prefix,
                out_reply,
            );
        }

        let receipt = match permit.consume_for_execution_checked_hash(
            header.domain_id,
            tool_id,
            &args_hash,
            &uri_hash,
            self.policy.epoch(),
            now_tick,
            cap_live,
        ) {
            Ok(receipt) => receipt,
            Err(err) => {
                return Err(self.audit_reject(
                    header.domain_id,
                    tool_id,
                    err,
                    self.policy.epoch(),
                    args_pfx,
                    uri_pfx,
                ));
            }
        };

        let mut reply_payload = [0u8; 16];
        reply_payload[..8].copy_from_slice(&manifest.schema_sha256[..8]);
        reply_payload[8..16].copy_from_slice(&receipt.permit_id.to_le_bytes());
        let (seq, mac) = self.record_audit(
            header.domain_id,
            tool_id,
            1,
            KernelErrorCode::Ok,
            self.policy.epoch(),
            args_pfx,
            uri_pfx,
        )?;
        let prefix = u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]);
        if payload.idempotency_key != 0 {
            self.receipts.record(ReceiptEntry {
                key,
                intent_sha256: intent,
                phase: OperationPhase::Applied,
                status: KernelErrorCode::Ok,
                receipt_seq: seq,
                audit_chain_prefix: prefix,
                approval_id: approval_id.unwrap_or(0),
                permit_id: receipt.permit_id,
                rev_before: payload.pre_etag_hash,
                rev_after: payload.pre_etag_hash.saturating_add(1),
                delivery_confirmed: true,
                updated_tick: now_tick,
            })?;
        }
        encode_reply(
            KernelErrorCode::Ok as u16,
            0,
            header.domain_id,
            header.schema_id,
            header.request_id,
            self.policy.epoch(),
            seq,
            &reply_payload,
            &caps_empty,
            prefix,
            out_reply,
        )
    }
}
