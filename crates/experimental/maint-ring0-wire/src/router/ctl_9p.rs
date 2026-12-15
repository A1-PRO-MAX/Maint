//! Plan 9 synthetic `/ctl` transactional write dispatcher with mandatory linear [`KernelPermit`].

use alloc::borrow::ToOwned;
use alloc::format;
use alloc::vec::Vec;
use maint_governance_core::{
    ApprovalFlags, ExposureTier, IdempotencyLookup, KernelGovernancePdp, KernelRequest,
    OcapRequestMeta, canonical_args_sha256, scoped_idempotency_key,
};
use serde_json::{Value, json};

use super::{DispatchEnv, KernelMcpRouter};
use crate::frame::{KernelWireError, KernelWireFrame};
use crate::namespace::{MountFlags, NamespaceMountTable, canonicalize_kernel_uri};

impl KernelMcpRouter {
    pub(super) fn dispatch_write_ctl(
        &mut self,
        req_id: &str,
        params: &Value,
        env: &DispatchEnv<'_>,
    ) -> Result<Vec<KernelWireFrame>, KernelWireError> {
        let uri = params
            .get("uri")
            .and_then(Value::as_str)
            .ok_or_else(|| KernelWireError::InvalidParams("missing `uri`".to_owned()))?;
        let canon = canonicalize_kernel_uri(uri)
            .map_err(|e| KernelWireError::NamespaceDenied(format!("{e}")))?;
        if !canon.ends_with("/ctl") {
            return Err(KernelWireError::InvalidParams(format!(
                "resources/write_ctl requires a synthetic `/ctl` URI, got `{canon}`"
            )));
        }
        let mounted = env
            .session
            .namespace
            .resolve(&canon, MountFlags::WRITE_CTL)
            .map_err(|e| KernelWireError::NamespaceDenied(format!("{e}")))?
            .cloned();
        let effective_uri = mounted.as_ref().map_or_else(
            || canon.clone(),
            |b| NamespaceMountTable::rewrite_uri_for_binding(&canon, b),
        );
        let provider_idx = if let Some(ref b) = mounted {
            self.providers
                .iter()
                .position(|p| p.domain_id() == b.provider_domain)
        } else {
            self.resource_index
                .get(&effective_uri)
                .copied()
                .or_else(|| {
                    let scheme = effective_uri
                        .split_once("://")
                        .map(|(s, _)| s)
                        .unwrap_or("");
                    self.providers.iter().position(|p| {
                        p.domain_id() == scheme
                            || p.list_resources()
                                .iter()
                                .any(|r| effective_uri.starts_with(r.uri.trim_end_matches('*')))
                    })
                })
        }
        .ok_or_else(|| KernelWireError::ResourceNotFound(effective_uri.clone()))?;

        let payload = params.get("payload").cloned().unwrap_or_else(|| json!({}));
        let dry_run = params
            .get("dryRun")
            .and_then(Value::as_bool)
            .unwrap_or(env.session.default_dry_run);
        let approve = params
            .get("approve")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let destructive = params
            .get("destructive")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let canonical_payload = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_owned());
        let args_sha = canonical_args_sha256(&effective_uri, &canonical_payload);

        let idem_key = params
            .get("idempotencyKey")
            .and_then(Value::as_str)
            .map(|raw| {
                scoped_idempotency_key(
                    &env.session.principal.principal_id,
                    &env.session.session_id,
                    &effective_uri,
                    raw,
                )
            });
        if let Some(ref ik) = idem_key {
            match self.idempotency.lookup(ik, &args_sha) {
                IdempotencyLookup::Fresh => {}
                IdempotencyLookup::Replay(receipt) => {
                    return Ok(alloc::vec![KernelWireFrame::Response {
                        id: req_id.to_owned(),
                        result: Some(json!({
                            "idempotentReplay": true,
                            "receipt": receipt,
                        })),
                        error: None,
                    }]);
                }
                IdempotencyLookup::Conflict {
                    key,
                    prior_args_sha256,
                } => {
                    return Err(KernelWireError::IdempotencyConflict(format!(
                        "idempotency key `{key}` already used with args hash `{prior_args_sha256}`"
                    )));
                }
            }
        }

        self.decision_seq = self.decision_seq.saturating_add(1);
        let decision_id = format!("kctl-{:06}", self.decision_seq);
        let target_uris = alloc::vec![effective_uri.clone()];
        let gov_req = KernelRequest {
            decision_id: &decision_id,
            op_id: req_id,
            trace_id: &env.session.session_id,
            action_name: &effective_uri,
            required_tier: ExposureTier::T1Reversible,
            session_max_tier: env.session.max_tier,
            req_flags: ApprovalFlags { dry_run, approve },
            session_flags: ApprovalFlags {
                dry_run: false,
                approve: env.session.session_approved,
            },
            target_uris: &target_uris,
            destructive,
            requires_safelist: true,
        };
        let meta = OcapRequestMeta {
            principal: env.session.principal.clone(),
            budget: env.session.active_budget,
            args_sha256: Some(&args_sha),
            precondition_etag: params.get("preconditionEtag").and_then(Value::as_str),
            actual_etag: params.get("actualEtag").and_then(Value::as_str),
            estimated_bytes: 0,
            estimated_deletes: usize::from(destructive),
            requested_subprocesses: 0,
            enforce_zero_pty: env.session.enforce_zero_pty,
            allow_empty_targets: false,
            cap_binding: None,
            permit_ttl_secs: None,
        };
        let permit =
            KernelGovernancePdp::authorize(env.policy, env.ledger, env.clock, &gov_req, &meta)
                .map_err(|e| KernelWireError::GovernanceDenied(format!("{e}")))?;

        let permit_did = permit.decision_id().to_owned();
        let out = self.providers[provider_idx].write_ctl(
            &effective_uri,
            &payload,
            env.session,
            permit,
        )?;
        if let Some(ik) = idem_key {
            self.idempotency.record(
                ik,
                args_sha,
                maint_governance_core::KernelConsumedReceipt {
                    decision_id: permit_did,
                    op_id: req_id.to_owned(),
                    action_name: effective_uri.clone(),
                    principal_id: env.session.principal.principal_id.clone(),
                    consumed_epoch_secs: env.clock.now_epoch_secs(),
                },
            );
        }
        Ok(alloc::vec![KernelWireFrame::Response {
            id: req_id.to_owned(),
            result: Some(json!({
                "structuredContent": out.structured,
                "capHandle": out.cap_handle,
                "resourceUri": out.resource_uri.unwrap_or(effective_uri),
            })),
            error: None,
        }])
    }
}
