//! Protocol-independent Native Capability Bus V2 dispatcher inside Ring 0 TCB.
//!
//! Validates every capability transfer slot, authenticates strictly from kernel-registered
//! endpoints, enforces idempotency receipts, and executes commits only after permit consumption.

use os_abi::arch_port::ArchPort;
use os_abi::audit::fast_summary16;
use os_abi::bus_frame::OperationManifestV2;
use os_abi::constants::RING0_TIER_T0_READ_ONLY;
use os_abi::crypto::{Sha256, domain_hash};
use os_abi::error::KernelErrorCode;
use os_abi::native_bus::{
    NativeCapRef, NativeOpKind, NativeReplyV2, NativeRequestV2, OperationPhase,
};

use crate::cspace::CapSpace;
use crate::endpoint_ctx::{RegisteredEndpoint, TrustedEndpointHandle};
use crate::governance::gate::{
    ChargeVector, GateRequest, PermitReceipt, evaluate_and_mint_with_uri_hash,
};
use crate::governance::receipt::{IdempotencyCheck, ReceiptEntry, ReceiptKey};
use crate::manifest::{
    manifest_is_destructive, manifest_is_public_discovery, manifest_is_read_only,
    manifest_required_cap_rights, manifest_requires_elicitation,
};
use crate::state::{AuditRecordInput, KernelState};

/// Domain-separated SHA-256 of kernel-visible canonical TLV args.
#[must_use]
pub fn args_sha256(args_tlv: &[u8]) -> [u8; 32] {
    domain_hash(b"R0ARGS1", args_tlv)
}

/// First 16 bytes of a 32-byte digest for compact audit summaries.
#[must_use]
pub fn prefix16(hash: &[u8; 32]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out.copy_from_slice(&hash[..16]);
    out
}

/// Dispatch options distinguishing native endpoint-bound calls from MCP port-frame adapters.
#[derive(Debug, Clone, Copy)]
pub(crate) struct NativeDispatchOpts {
    pub(crate) expected_owner: Option<u32>,
    pub(crate) require_mutating_idempotency_key: bool,
    pub(crate) confirm_delivery: bool,
}

/// Compute deterministic intent hash binding args, expected CAS version, and mode (1 SHA-256 block).
#[must_use]
pub fn compute_intent_sha256(args_hash: &[u8; 32], expected_version: u64, mode: u8) -> [u8; 32] {
    let mut buf = [0u8; 50];
    buf[0..9].copy_from_slice(b"R0INTENT1");
    buf[9..41].copy_from_slice(args_hash);
    buf[41..49].copy_from_slice(&expected_version.to_le_bytes());
    buf[49] = mode;
    let mut h = Sha256::new();
    h.update(&buf);
    h.finalize()
}

/// Validate EVERY capability reference carried by a request; if ANY slot fails (including
/// secondary slots after slot 0), the entire frame is rejected fail-closed.
pub(crate) fn validate_all_cap_slots<const CAPS: usize>(
    cspace: &CapSpace<CAPS, CAPS>,
    caps: &[NativeCapRef],
    expected_owner_domain: Option<u32>,
    manifest: &OperationManifestV2,
) -> Result<bool, KernelErrorCode> {
    if caps.len() > usize::from(manifest.max_cap_slots) {
        return Err(KernelErrorCode::InvalidTransfer);
    }
    if caps.is_empty() {
        return if manifest_is_public_discovery(manifest) {
            Ok(true)
        } else {
            Err(KernelErrorCode::PermissionDenied)
        };
    }
    let required_primary = manifest_required_cap_rights(manifest);
    for (idx, cap) in caps.iter().enumerate() {
        cap.validate()?;
        let Some(entry) = cspace.lookup_hot(cap.slot, cap.generation) else {
            return Err(KernelErrorCode::InvalidGeneration);
        };
        if entry.kind != cap.object_kind {
            return Err(KernelErrorCode::InvalidObjectKind);
        }
        if let Some(owner) = expected_owner_domain
            && entry.owner_domain_id != owner
        {
            return Err(KernelErrorCode::OwnerMismatch);
        }
        if (entry.rights & cap.rights_mask) != cap.rights_mask {
            return Err(KernelErrorCode::InvalidRights);
        }
        if idx == 0 && manifest.required_tier != RING0_TIER_T0_READ_ONLY {
            let has_required = (cap.rights_mask & required_primary) == required_primary
                && (entry.rights & required_primary) == required_primary;
            if !has_required {
                return Err(KernelErrorCode::InvalidRights);
            }
        }
    }
    Ok(true)
}

impl<P: ArchPort, const CAPS: usize, const AUDIT: usize, const APPROVALS: usize>
    KernelState<P, CAPS, AUDIT, APPROVALS>
{
    /// First-class protocol-independent native dispatch (Ring 0 <-> Ring 1 / Ring 2).
    ///
    /// Executes without any JSON-RPC or MCP framing. `commit_fn` runs ONLY after linear
    /// permit consumption, audit pre-check, and receipt pre-check succeed.
    pub fn invoke_native_with_commit(
        &mut self,
        caller: TrustedEndpointHandle,
        req: &NativeRequestV2,
        commit_fn: impl FnOnce(&PermitReceipt) -> Result<(u64, u64, [u8; 16], usize), KernelErrorCode>,
    ) -> Result<NativeReplyV2, KernelErrorCode> {
        req.validate()?;
        let endpoint = *self.endpoints.authenticate(caller)?;
        if endpoint.can_approve() {
            // Approver endpoints may ONLY answer approvals, never execute caller actions.
            return Err(KernelErrorCode::PermissionDenied);
        }
        self.invoke_native_checked(
            endpoint,
            NativeDispatchOpts {
                expected_owner: Some(endpoint.owner_domain_id),
                require_mutating_idempotency_key: true,
                confirm_delivery: false,
            },
            req,
            commit_fn,
        )
    }

    /// Single shared TCB execution pipeline used by both native callers and framed client ports.
    pub(crate) fn invoke_native_checked(
        &mut self,
        endpoint: RegisteredEndpoint,
        opts: NativeDispatchOpts,
        req: &NativeRequestV2,
        commit_fn: impl FnOnce(&PermitReceipt) -> Result<(u64, u64, [u8; 16], usize), KernelErrorCode>,
    ) -> Result<NativeReplyV2, KernelErrorCode> {
        let manifest = *self.manifests.lookup(req.domain_id, req.operation_id)?;
        let args_slice = req.args_slice();
        if args_slice.len() > usize::from(manifest.max_args_bytes) {
            return Err(KernelErrorCode::InvalidLength);
        }
        let mut reply = NativeReplyV2::empty(req.domain_id, req.operation_id, req.request_id);
        reply.policy_epoch = self.policy.epoch();

        // QueryReceipt: read-only, never consumes budget/approval or re-executes side effects.
        if req.op_kind == NativeOpKind::QueryReceipt {
            return self.handle_native_query_receipt(req, endpoint.session_badge, reply);
        }

        let is_preview = req.op_kind == NativeOpKind::Preview;
        let is_cancel = req.op_kind == NativeOpKind::Cancel;
        let requires_crypto_hash = is_cancel
            || (!is_preview && req.idempotency_key != 0)
            || manifest.required_tier != RING0_TIER_T0_READ_ONLY
            || manifest_requires_elicitation(&manifest);
        let (args_hash, uri_hash, args_pfx, uri_pfx) = if requires_crypto_hash {
            let ah = args_sha256(args_slice);
            let uh = req.target_uri.sha256();
            (ah, uh, prefix16(&ah), prefix16(&uh))
        } else {
            (
                [0u8; 32],
                [0u8; 32],
                fast_summary16(b"R0ARG-T0", args_slice),
                fast_summary16(b"R0URI-T0", req.target_uri.as_bytes()),
            )
        };
        let key = ReceiptKey {
            boot_generation: self.boot_generation(),
            session_badge: endpoint.session_badge,
            domain_id: req.domain_id,
            tool_id: req.operation_id,
            uri_sha256: uri_hash,
            idempotency_key: req.idempotency_key,
        };

        // Cancel: inspect receipt BEFORE auditing/recording so committed work never reports
        // Cancelled, and fail closed if the cancellation fence receipt cannot be stored.
        if is_cancel {
            return self.handle_native_cancel(
                req,
                crate::dispatch_native_receipt::NativeCancelCtx {
                    key,
                    args_hash,
                    args_pfx,
                    uri_pfx,
                },
                reply,
            );
        }

        let is_mutating_exec =
            req.op_kind == NativeOpKind::Execute && !manifest_is_read_only(&manifest);
        if opts.require_mutating_idempotency_key && is_mutating_exec && req.idempotency_key == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let principal_kind = endpoint.policy_principal_kind()?;
        let intent = if !is_preview && req.idempotency_key != 0 {
            compute_intent_sha256(&args_hash, req.expected_version, u8::from(is_preview))
        } else {
            [0u8; 32]
        };

        // Idempotency replay / conflict check before budget, approval, or commit.
        if !is_preview && req.idempotency_key != 0 {
            match self.receipts.check_idempotency(&key, &intent) {
                IdempotencyCheck::Fresh => {}
                IdempotencyCheck::Conflict => {
                    return Err(self.audit_reject_raw(
                        req.domain_id,
                        req.operation_id,
                        KernelErrorCode::ApprovalConflict,
                        self.policy.epoch(),
                        args_pfx,
                        uri_pfx,
                    ));
                }
                IdempotencyCheck::Replay(existing) => {
                    reply.status = existing.status;
                    reply.phase = existing.phase;
                    reply.receipt_seq = existing.receipt_seq;
                    reply.audit_chain_prefix = existing.audit_chain_prefix;
                    reply.approval_id = existing.approval_id;
                    reply.version_before = existing.rev_before;
                    reply.version_after = existing.rev_after;
                    reply.delivery_confirmed = existing.delivery_confirmed;
                    reply.body[..8].copy_from_slice(&existing.permit_id.to_le_bytes());
                    return Ok(reply);
                }
            }
        }

        // Validate ALL capability transfer slots before gate evaluation.
        let caps_slice = &req.caps[..usize::from(req.cap_count)];
        let cap_live = match validate_all_cap_slots(
            &self.cspace,
            caps_slice,
            opts.expected_owner,
            &manifest,
        ) {
            Ok(v) => v,
            Err(err) => {
                return Err(self.audit_reject_raw(
                    req.domain_id,
                    req.operation_id,
                    err,
                    self.policy.epoch(),
                    args_pfx,
                    uri_pfx,
                ));
            }
        };

        // Pre-check audit & receipt capacity BEFORE charging budget or consuming approval.
        if !self.audit.can_append() {
            return Err(KernelErrorCode::ReceiptSeqOverflow);
        }
        if !is_preview && req.idempotency_key != 0 && !self.receipts.can_record(&key) {
            return Err(KernelErrorCode::QuotaExceeded);
        }

        let destructive = manifest_is_destructive(&manifest);
        let gate_req = GateRequest {
            session_badge: endpoint.session_badge,
            domain_id: req.domain_id,
            manifest_id: req.operation_id,
            principal_kind,
            required_tier: manifest.required_tier,
            destructive,
            requires_elicitation: manifest_requires_elicitation(&manifest),
            target_uri: &req.target_uri,
            args_sha256: args_hash,
            charge: ChargeVector {
                targets: 1,
                bytes: args_slice.len() as u64,
                deletes: u64::from(destructive),
                subprocesses: 0,
            },
            cap_live,
            dry_run: is_preview,
            approval_id: (req.approval_id != 0).then_some(req.approval_id),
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
            Ok(p) => p,
            Err(err) => {
                return Err(self.audit_reject_raw(
                    req.domain_id,
                    req.operation_id,
                    err,
                    self.policy.epoch(),
                    args_pfx,
                    uri_pfx,
                ));
            }
        };

        // Preview returns structured plan without consuming execution permit, budget, or approval.
        if is_preview {
            let (seq, mac) = self.record_audit(AuditRecordInput {
                domain_id: req.domain_id,
                manifest_id: req.operation_id,
                decision: 1,
                error_code: KernelErrorCode::Ok,
                policy_epoch: self.policy.epoch(),
                args_prefix: args_pfx,
                uri_prefix: uri_pfx,
            })?;
            let prefix = u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]);
            reply.status = KernelErrorCode::Ok;
            reply.phase = OperationPhase::Previewed;
            reply.receipt_seq = seq;
            reply.audit_chain_prefix = prefix;
            reply.version_before = req.expected_version;
            reply.version_after = req.expected_version;
            reply.delivery_confirmed = true;
            // Explicitly drop PlanOnly permit (non-executable).
            drop(permit);
            return Ok(reply);
        }

        // Consume linear permit BEFORE any side effect.
        let receipt = match permit.consume_for_execution_checked_hash(
            req.domain_id,
            req.operation_id,
            &args_hash,
            &uri_hash,
            self.policy.epoch(),
            now_tick,
            cap_live,
        ) {
            Ok(r) => r,
            Err(err) => {
                return Err(self.audit_reject_raw(
                    req.domain_id,
                    req.operation_id,
                    err,
                    self.policy.epoch(),
                    args_pfx,
                    uri_pfx,
                ));
            }
        };

        let (rev_before, rev_after, body_preview, body_len) = match commit_fn(&receipt) {
            Ok(v) => v,
            Err(err) => {
                let (seq, mac) = self.record_audit(AuditRecordInput {
                    domain_id: req.domain_id,
                    manifest_id: req.operation_id,
                    decision: 0,
                    error_code: err,
                    policy_epoch: self.policy.epoch(),
                    args_prefix: args_pfx,
                    uri_prefix: uri_pfx,
                })?;
                let fail_phase = if err == KernelErrorCode::Suspended {
                    OperationPhase::Unknown
                } else {
                    OperationPhase::Failed
                };
                if req.idempotency_key != 0 {
                    let _ = self.receipts.record(ReceiptEntry {
                        key,
                        intent_sha256: intent,
                        phase: fail_phase,
                        status: err,
                        receipt_seq: seq,
                        audit_chain_prefix: u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]),
                        approval_id: req.approval_id,
                        permit_id: receipt.permit_id,
                        rev_before: req.expected_version,
                        rev_after: req.expected_version,
                        delivery_confirmed: false,
                        updated_tick: now_tick,
                    });
                }
                return Err(err);
            }
        };

        let (seq, mac) = self.record_audit(AuditRecordInput {
            domain_id: req.domain_id,
            manifest_id: req.operation_id,
            decision: 1,
            error_code: KernelErrorCode::Ok,
            policy_epoch: self.policy.epoch(),
            args_prefix: args_pfx,
            uri_prefix: uri_pfx,
        })?;
        let prefix = u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]);
        if req.idempotency_key != 0 {
            self.receipts.record(ReceiptEntry {
                key,
                intent_sha256: intent,
                phase: OperationPhase::Applied,
                status: KernelErrorCode::Ok,
                receipt_seq: seq,
                audit_chain_prefix: prefix,
                approval_id: req.approval_id,
                permit_id: receipt.permit_id,
                rev_before,
                rev_after,
                delivery_confirmed: opts.confirm_delivery,
                updated_tick: now_tick,
            })?;
        }
        let copy_len = body_len.min(body_preview.len());
        reply.status = KernelErrorCode::Ok;
        reply.phase = OperationPhase::Applied;
        reply.receipt_seq = seq;
        reply.audit_chain_prefix = prefix;
        reply.approval_id = req.approval_id;
        reply.version_before = rev_before;
        reply.version_after = rev_after;
        reply.delivery_confirmed = opts.confirm_delivery;
        reply.body[..copy_len].copy_from_slice(&body_preview[..copy_len]);
        reply.body_len = copy_len as u16;
        Ok(reply)
    }
}
