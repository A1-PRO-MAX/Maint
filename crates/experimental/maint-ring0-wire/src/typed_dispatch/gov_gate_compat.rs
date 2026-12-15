//! String-ledger audit bridge (`Ring0GovernanceGate::evaluate_binary_request`) retained alongside
//! the zero-allocation numeric fast path (`evaluate_binary_request_zero_alloc`).

use alloc::borrow::ToOwned;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use maint_governance_core::{
    ApprovalFlags, BlastRadiusBudget, CapBinding, ExposureTier, GovernanceErrorCode,
    GovernanceLedgerPort, KernelGovernancePdp, KernelPolicyPort, KernelRequest, MonotonicClockPort,
    OcapRequestMeta, PrincipalContext,
};
use maint_ring0_abi::{
    CAP_KIND_FID_9P, GOV_FLAG_ALLOW_EMPTY_TARGETS, GOV_FLAG_APPROVE, GOV_FLAG_DESTRUCTIVE,
    GOV_FLAG_DRY_RUN, GOV_FLAG_ENFORCE_ZERO_PTY, GOV_FLAG_SESSION_APPROVED, GovRequestDescV1,
    GovVerdictDescV1,
};

use super::gov_gate::{
    Ring0GovernanceGate, decode_hex_prefix, principal_kind_from_u8, tier_from_u8,
};
use crate::frame::{CAP_RIGHT_READ, CAP_RIGHT_WRITE};

impl Ring0GovernanceGate {
    /// Evaluate a zero-JSON Ring 0 [`GovRequestDescV1`] emitting full string-ledger receipts.
    pub fn evaluate_binary_request(
        &mut self,
        req: &GovRequestDescV1,
        target_uri: Option<&str>,
        ledger: &dyn GovernanceLedgerPort,
        clock: &dyn MonotonicClockPort,
    ) -> GovVerdictDescV1 {
        let seq = self.next_receipt_seq();
        if !req.validate() {
            return self.make_verdict(GovernanceErrorCode::InvalidPolicy, seq, 0, 0, [0u8; 16]);
        }
        let Some(required_tier) = tier_from_u8(req.required_tier) else {
            return self.make_verdict(GovernanceErrorCode::TierDenied, seq, 0, 0, [0u8; 16]);
        };
        let Some(session_max_tier) = tier_from_u8(req.session_max_tier) else {
            return self.make_verdict(GovernanceErrorCode::TierDenied, seq, 0, 0, [0u8; 16]);
        };
        let Some(principal_kind) = principal_kind_from_u8(req.principal_kind) else {
            return self.make_verdict(GovernanceErrorCode::InvalidPolicy, seq, 0, 0, [0u8; 16]);
        };
        let effective_max_tier = self
            .active_policy()
            .principal_ceiling(principal_kind)
            .map_or(session_max_tier, |c| session_max_tier.min(c.max_tier));
        let cap_binding = if req.target_cap_id != 0 {
            let min_rights = if required_tier == ExposureTier::T0ReadOnly {
                CAP_RIGHT_READ
            } else {
                CAP_RIGHT_WRITE
            };
            let Ok(slot) = self.cap_table().validate_by_id(
                req.target_cap_id,
                req.target_cap_gen,
                CAP_RIGHT_READ | CAP_RIGHT_WRITE,
                min_rights,
            ) else {
                return self.make_verdict(
                    GovernanceErrorCode::PermitCapRevoked,
                    seq,
                    0,
                    0,
                    [0u8; 16],
                );
            };
            Some(CapBinding {
                cap_id: slot.cap_id,
                generation: slot.generation,
                revocation_epoch: slot.revocation_epoch,
                rights_mask: min_rights,
            })
        } else {
            None
        };

        let decision_id = format!("r0gov-{seq:08}");
        let op_id = format!("r0op-{}", req.req_seq);
        let trace_id = format!("r0sess-{:016x}", req.session_id_hash);
        let action_name = format!("r0.dom{}.op{}", req.domain_id, req.op_code);
        let target_uris: Vec<String> = match target_uri {
            Some(u) if !u.is_empty() => alloc::vec![u.to_owned()],
            _ => Vec::new(),
        };
        let args_hex = bytes32_to_hex(&req.args_sha256);
        let pre_etag = (req.precondition_etag_hash != 0)
            .then(|| format!("{:016x}", req.precondition_etag_hash));
        let act_etag =
            (req.actual_etag_hash != 0).then(|| format!("{:016x}", req.actual_etag_hash));

        let gov_req = KernelRequest {
            decision_id: &decision_id,
            op_id: &op_id,
            trace_id: &trace_id,
            action_name: &action_name,
            required_tier,
            session_max_tier: effective_max_tier,
            req_flags: ApprovalFlags {
                dry_run: (req.req_flags & GOV_FLAG_DRY_RUN) != 0,
                approve: (req.req_flags & GOV_FLAG_APPROVE) != 0,
            },
            session_flags: ApprovalFlags {
                dry_run: false,
                approve: (req.req_flags & GOV_FLAG_SESSION_APPROVED) != 0,
            },
            target_uris: &target_uris,
            destructive: (req.req_flags & GOV_FLAG_DESTRUCTIVE) != 0,
            requires_safelist: true,
        };
        let mut budget = BlastRadiusBudget {
            max_targets: usize::try_from(req.budget.max_targets).unwrap_or(usize::MAX),
            max_bytes: req.budget.max_bytes,
            max_deletes: usize::try_from(req.budget.max_deletes).unwrap_or(usize::MAX),
            max_subprocesses: req.budget.max_subprocesses,
        };
        if let Some(ceiling) = self.active_policy().principal_ceiling(principal_kind) {
            budget.max_targets = budget.max_targets.min(ceiling.max_budget.max_targets);
            budget.max_bytes = budget.max_bytes.min(ceiling.max_budget.max_bytes);
            budget.max_deletes = budget.max_deletes.min(ceiling.max_budget.max_deletes);
            budget.max_subprocesses = budget
                .max_subprocesses
                .min(ceiling.max_budget.max_subprocesses);
        }
        let meta = OcapRequestMeta {
            principal: PrincipalContext {
                principal_id: format!("r0p-{:016x}", req.principal_id_hash),
                kind: principal_kind,
                session_id: Some(trace_id.clone()),
                delegated_from: None,
                delegation_depth: 0,
            },
            budget,
            args_sha256: Some(&args_hex),
            precondition_etag: pre_etag.as_deref(),
            actual_etag: act_etag.as_deref(),
            estimated_bytes: req.estimated_bytes,
            estimated_deletes: req.estimated_deletes as usize,
            requested_subprocesses: req.requested_subprocesses,
            enforce_zero_pty: self.active_policy().profile.enforce_zero_pty
                || (req.req_flags & GOV_FLAG_ENFORCE_ZERO_PTY) != 0,
            allow_empty_targets: (req.req_flags & GOV_FLAG_ALLOW_EMPTY_TARGETS) != 0,
            cap_binding,
            permit_ttl_secs: Some(self.active_policy().profile.default_permit_ttl_secs),
        };

        match KernelGovernancePdp::authorize(self.active_policy(), ledger, clock, &gov_req, &meta) {
            Ok(permit) => {
                let expires_tick = u64::try_from(permit.expires_at_epoch_secs()).unwrap_or(0);
                match permit.consume_for_execution_checked(
                    &action_name,
                    Some(&args_hex),
                    target_uri,
                    clock,
                    Some(self.cap_table()),
                ) {
                    Ok(_) => {
                        let epoch_u32 =
                            u32::try_from(self.active_policy().policy_epoch).unwrap_or(1);
                        let permit_cap = self
                            .cap_table_mut()
                            .mint_root_id(
                                req.target_uri_hash,
                                req.estimated_bytes,
                                if required_tier == ExposureTier::T0ReadOnly {
                                    CAP_RIGHT_READ
                                } else {
                                    CAP_RIGHT_READ | CAP_RIGHT_WRITE
                                },
                                req.domain_id,
                                epoch_u32,
                                CAP_KIND_FID_9P,
                            )
                            .map(|(id, _)| id)
                            .unwrap_or(0);
                        let mut head = [0u8; 16];
                        decode_hex_prefix(&self.active_policy().policy_fingerprint(), &mut head);
                        self.make_verdict(
                            GovernanceErrorCode::Ok,
                            seq,
                            permit_cap,
                            expires_tick,
                            head,
                        )
                    }
                    Err(e) => self.make_verdict(e.error_code(), seq, 0, 0, [0u8; 16]),
                }
            }
            Err(e) => self.make_verdict(e.error_code(), seq, 0, 0, [0u8; 16]),
        }
    }
}

fn bytes32_to_hex(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}
