//! Native receipt lookup and cancellation state-machine helpers for `KernelState`
//! (`#![no_std]`, zero-alloc, `#![forbid(unsafe_code)]`).

use os_abi::arch_port::ArchPort;
use os_abi::error::KernelErrorCode;
use os_abi::native_bus::{NativeReplyV2, NativeRequestV2, OperationPhase};

use crate::dispatch_native::compute_intent_sha256;
use crate::governance::receipt::{ReceiptEntry, ReceiptKey};
use crate::state::KernelState;

pub(crate) struct NativeCancelCtx {
    pub(crate) key: ReceiptKey,
    pub(crate) args_hash: [u8; 32],
    pub(crate) args_pfx: [u8; 16],
    pub(crate) uri_pfx: [u8; 16],
}

impl<P: ArchPort, const CAPS: usize, const AUDIT: usize, const APPROVALS: usize>
    KernelState<P, CAPS, AUDIT, APPROVALS>
{
    /// Read-only `NativeOpKind::QueryReceipt` lookup; never consumes budget or triggers side effects.
    pub(crate) fn handle_native_query_receipt(
        &self,
        req: &NativeRequestV2,
        session_badge: u64,
        mut reply: NativeReplyV2,
    ) -> Result<NativeReplyV2, KernelErrorCode> {
        if req.idempotency_key == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let key = ReceiptKey {
            boot_generation: self.boot_generation(),
            session_badge,
            domain_id: req.domain_id,
            tool_id: req.operation_id,
            uri_sha256: req.target_uri.sha256(),
            idempotency_key: req.idempotency_key,
        };
        let Some(found) = self.receipts.lookup(&key).copied() else {
            reply.phase = OperationPhase::Unknown;
            reply.status = KernelErrorCode::ResourceNotFound;
            return Ok(reply);
        };
        reply.status = found.status;
        reply.phase = found.phase;
        reply.receipt_seq = found.receipt_seq;
        reply.audit_chain_prefix = found.audit_chain_prefix;
        reply.approval_id = found.approval_id;
        reply.version_before = found.rev_before;
        reply.version_after = found.rev_after;
        reply.delivery_confirmed = found.delivery_confirmed;
        reply.body[..8].copy_from_slice(&found.permit_id.to_le_bytes());
        Ok(reply)
    }

    /// Handle `NativeOpKind::Cancel` idempotently and fail-closed: committed receipts never
    /// report `Cancelled`, and full unconfirmed receipt tables reject before mutating audit state.
    pub(crate) fn handle_native_cancel(
        &mut self,
        req: &NativeRequestV2,
        ctx: NativeCancelCtx,
        mut reply: NativeReplyV2,
    ) -> Result<NativeReplyV2, KernelErrorCode> {
        if req.idempotency_key != 0 {
            if let Some(existing) = self.receipts.lookup(&ctx.key).copied() {
                if existing.phase != OperationPhase::Cancelled {
                    let _ = self.record_audit(crate::state::AuditRecordInput {
                        domain_id: req.domain_id,
                        manifest_id: req.operation_id,
                        decision: 0,
                        error_code: KernelErrorCode::ApprovalConflict,
                        policy_epoch: self.policy.epoch(),
                        args_prefix: ctx.args_pfx,
                        uri_prefix: ctx.uri_pfx,
                    })?;
                    reply.status = KernelErrorCode::ApprovalConflict;
                } else {
                    reply.status = existing.status;
                }
                reply.phase = existing.phase;
                reply.receipt_seq = existing.receipt_seq;
                reply.audit_chain_prefix = existing.audit_chain_prefix;
                reply.approval_id = existing.approval_id;
                reply.version_before = existing.rev_before;
                reply.version_after = existing.rev_after;
                reply.delivery_confirmed = existing.delivery_confirmed;
                return Ok(reply);
            }
            if !self.receipts.can_record(&ctx.key) {
                return Err(KernelErrorCode::QuotaExceeded);
            }
        }
        if !self.audit.can_append() {
            return Err(KernelErrorCode::ReceiptSeqOverflow);
        }
        let (seq, mac) = self.record_audit(crate::state::AuditRecordInput {
            domain_id: req.domain_id,
            manifest_id: req.operation_id,
            decision: 0,
            error_code: KernelErrorCode::InvalidRequest,
            policy_epoch: self.policy.epoch(),
            args_prefix: ctx.args_pfx,
            uri_prefix: ctx.uri_pfx,
        })?;
        let prefix = u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]);
        if req.idempotency_key != 0 {
            self.receipts.record(ReceiptEntry {
                key: ctx.key,
                intent_sha256: compute_intent_sha256(&ctx.args_hash, req.expected_version, 2),
                phase: OperationPhase::Cancelled,
                status: KernelErrorCode::InvalidRequest,
                receipt_seq: seq,
                audit_chain_prefix: prefix,
                approval_id: req.approval_id,
                permit_id: 0,
                rev_before: req.expected_version,
                rev_after: req.expected_version,
                delivery_confirmed: true,
                updated_tick: self.tick(),
            })?;
        }
        reply.status = KernelErrorCode::InvalidRequest;
        reply.phase = OperationPhase::Cancelled;
        reply.receipt_seq = seq;
        reply.audit_chain_prefix = prefix;
        Ok(reply)
    }
}
