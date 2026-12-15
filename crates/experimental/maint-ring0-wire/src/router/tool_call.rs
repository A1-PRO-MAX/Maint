//! Governed `tools/call` pre-dispatch middleware with namespace canonicalization,
//! idempotency deduplication, fail-closed elicitation, and linear [`KernelPermit`] minting.

use alloc::borrow::ToOwned;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use maint_governance_core::{
    ApprovalFlags, ExposureTier, IdempotencyLookup, KernelGovernancePdp, KernelRequest,
    OcapRequestMeta, canonical_args_sha256, scoped_idempotency_key,
};
use serde_json::{Value, json};

use super::{DispatchEnv, KernelMcpRouter};
use crate::frame::{KernelWireError, KernelWireFrame};
use crate::namespace::{MountFlags, canonicalize_kernel_uri};

impl KernelMcpRouter {
    pub(super) fn dispatch_tool_call(
        &mut self,
        req_id: &str,
        params: &Value,
        env: &mut DispatchEnv<'_>,
    ) -> Result<Vec<KernelWireFrame>, KernelWireError> {
        let tool_name = params
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| KernelWireError::InvalidParams("missing tool `name`".to_owned()))?;
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));

        if matches!(
            tool_name,
            "ns.stat" | "ns.bind" | "ns.mount" | "ns.unmount" | "ns.rfork"
        ) {
            return self.dispatch_builtin_kern_ns(req_id, tool_name, &args, env);
        }

        let session = &*env.session;
        let policy = env.policy;
        let ledger = env.ledger;
        let clock = env.clock;

        let (provider_idx, spec) = self
            .tool_index
            .get(tool_name)
            .map(|rt| (rt.provider_idx, rt.spec.clone()))
            .ok_or_else(|| KernelWireError::ToolNotFound(tool_name.to_owned()))?;

        if !session
            .namespace
            .allows_domain(&spec.domain, MountFlags::EXEC_TOOL)
        {
            return Err(KernelWireError::NamespaceDenied(format!(
                "domain `{}` is not mounted for tool `{tool_name}`",
                spec.domain
            )));
        }

        let mut target_uris: Vec<String> = Vec::new();
        if let Some(u) = args.get("targetUri").and_then(Value::as_str) {
            target_uris.push(u.to_owned());
        }
        if let Some(arr) = args.get("targetUris").and_then(Value::as_array) {
            for v in arr {
                if let Some(u) = v.as_str() {
                    target_uris.push(u.to_owned());
                }
            }
        }
        let required_ns_flags = if spec.required_tier == ExposureTier::T0ReadOnly {
            MountFlags::READ
        } else {
            MountFlags::EXEC_TOOL
        };
        for raw_uri in &mut target_uris {
            let canon = canonicalize_kernel_uri(raw_uri)
                .map_err(|e| KernelWireError::NamespaceDenied(format!("{e}")))?;
            session
                .namespace
                .resolve(&canon, required_ns_flags)
                .map_err(|e| KernelWireError::NamespaceDenied(format!("{e}")))?;
            *raw_uri = canon;
        }

        let canonical_args = serde_json::to_string(&args).unwrap_or_else(|_| "{}".to_owned());
        let args_sha = canonical_args_sha256(tool_name, &canonical_args);
        let business_sha = canonical_business_args_sha256(tool_name, &args);
        let business_sha_bytes = parse_hex_32(&business_sha).unwrap_or([0u8; 32]);

        let idem_key = args
            .get("idempotencyKey")
            .and_then(Value::as_str)
            .map(|raw| {
                scoped_idempotency_key(
                    &session.principal.principal_id,
                    &session.session_id,
                    tool_name,
                    raw,
                )
            });
        if let Some(ref ik) = idem_key {
            match self.idempotency.lookup(ik, &business_sha) {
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

        let permit_opt = if spec.required_tier != ExposureTier::T0ReadOnly {
            let dry_run = args
                .get("dryRun")
                .and_then(Value::as_bool)
                .unwrap_or(session.default_dry_run);
            let approve = args
                .get("approve")
                .and_then(Value::as_bool)
                .unwrap_or(false);

            if spec.requires_elicitation && !dry_run && approve {
                if !session.supports_elicitation {
                    return Err(KernelWireError::GovernanceDenied(format!(
                        "tool `{tool_name}` requires interactive elicitation which this session does not support"
                    )));
                }
                let elic_id = args
                    .get("elicitationId")
                    .and_then(Value::as_str)
                    .map_or_else(|| format!("elic-{tool_name}-{req_id}"), str::to_owned);
                let now_u64 = u64::try_from(clock.now_epoch_secs()).unwrap_or(0);
                if self
                    .elicitation_queue
                    .consume_approved(&elic_id, business_sha_bytes, now_u64)
                    .is_err()
                {
                    let nonce = derive_elicitation_nonce(
                        &elic_id,
                        &session.session_id,
                        &business_sha_bytes,
                        self.decision_seq,
                        now_u64,
                    );
                    self.elicitation_queue
                        .enqueue(
                            &elic_id,
                            req_id,
                            &session.session_id,
                            tool_name,
                            business_sha_bytes,
                            nonce,
                            now_u64,
                            30,
                        )
                        .map_err(|e| KernelWireError::GovernanceDenied(format!("{e}")))?;
                    return Err(KernelWireError::ElicitationRequired {
                        elicitation_id: elic_id,
                        action: tool_name.to_owned(),
                    });
                }
            }

            self.decision_seq = self.decision_seq.saturating_add(1);
            let decision_id = format!("kgov-{:06}", self.decision_seq);
            let pre_etag = args.get("preconditionEtag").and_then(Value::as_str);
            let act_etag = args.get("actualEtag").and_then(Value::as_str);
            let est_bytes = args
                .get("estimatedBytes")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let est_deletes = args
                .get("estimatedDeletes")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or_else(|| usize::from(spec.destructive));
            let req_subprocs = args
                .get("requestedSubprocesses")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(0);

            let gov_req = KernelRequest {
                decision_id: &decision_id,
                op_id: req_id,
                trace_id: &session.session_id,
                action_name: tool_name,
                required_tier: spec.required_tier,
                session_max_tier: session.max_tier,
                req_flags: ApprovalFlags { dry_run, approve },
                session_flags: ApprovalFlags {
                    dry_run: false,
                    approve: session.session_approved,
                },
                target_uris: &target_uris,
                destructive: spec.destructive,
                requires_safelist: true,
            };
            let meta = OcapRequestMeta {
                principal: session.principal.clone(),
                budget: session.active_budget,
                args_sha256: Some(&args_sha),
                precondition_etag: pre_etag,
                actual_etag: act_etag,
                estimated_bytes: est_bytes,
                estimated_deletes: est_deletes,
                requested_subprocesses: req_subprocs,
                enforce_zero_pty: session.enforce_zero_pty,
                allow_empty_targets: !spec.destructive,
                cap_binding: None,
                permit_ttl_secs: None,
            };
            let permit = KernelGovernancePdp::authorize(policy, ledger, clock, &gov_req, &meta)
                .map_err(|e| KernelWireError::GovernanceDenied(format!("{e}")))?;
            Some(permit)
        } else {
            None
        };

        let permit_decision_id = permit_opt.as_ref().map(|p| p.decision_id().to_owned());
        let output =
            self.providers[provider_idx].call_tool(tool_name, &args, session, permit_opt)?;

        if let (Some(ik), Some(did)) = (idem_key, permit_decision_id) {
            self.idempotency.record(
                ik,
                business_sha,
                maint_governance_core::KernelConsumedReceipt {
                    decision_id: did,
                    op_id: req_id.to_owned(),
                    action_name: tool_name.to_owned(),
                    principal_id: session.principal.principal_id.clone(),
                    consumed_epoch_secs: clock.now_epoch_secs(),
                },
            );
        }

        let mut frames = Vec::new();
        if let Some(ref handle) = output.cap_handle {
            frames.push(KernelWireFrame::CapabilityTransfer {
                handle: handle.clone(),
                owner_domain: spec.domain,
            });
        }
        frames.push(KernelWireFrame::Response {
            id: req_id.to_owned(),
            result: Some(json!({
                "structuredContent": output.structured,
                "capHandle": output.cap_handle,
                "resourceUri": output.resource_uri,
            })),
            error: None,
        });
        Ok(frames)
    }
}

fn canonical_business_args_sha256(tool_name: &str, args: &Value) -> String {
    let stripped = if let Some(obj) = args.as_object() {
        let mut clean = serde_json::Map::with_capacity(obj.len());
        for (k, v) in obj {
            if !matches!(
                k.as_str(),
                "elicitationId" | "idempotencyKey" | "preconditionEtag" | "actualEtag"
            ) {
                clean.insert(k.clone(), v.clone());
            }
        }
        Value::Object(clean)
    } else {
        args.clone()
    };
    let canonical = serde_json::to_string(&stripped).unwrap_or_else(|_| "{}".to_owned());
    canonical_args_sha256(tool_name, &canonical)
}

fn derive_elicitation_nonce(
    elic_id: &str,
    session_id: &str,
    args_sha: &[u8; 32],
    seq: u64,
    now_u64: u64,
) -> [u8; 16] {
    let input = format!(
        "nonce|{}|{}|{}|{}|{}",
        elic_id,
        session_id,
        encode_hex_bytes(args_sha),
        seq,
        now_u64
    );
    let hex = canonical_args_sha256("elicitation.nonce", &input);
    let mut out = [0u8; 16];
    if let Some(full) = parse_hex_32(&hex) {
        out.copy_from_slice(&full[..16]);
    }
    out
}

pub(super) fn encode_hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

pub(super) fn parse_hex_32(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

pub(super) fn parse_hex_16(hex: &str) -> Option<[u8; 16]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
