//! Built-in Plan 9 `kern.ns` per-task namespace operations (`ns.stat`, `ns.rfork`, `ns.bind`,
//! `ns.mount`, `ns.unmount`) enforcing zero ambient authority and `CAP_RIGHT_MAP` attenuation.

use alloc::borrow::ToOwned;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use maint_governance_core::{
    ApprovalFlags, ExposureTier, KernelGovernancePdp, KernelRequest, OcapRequestMeta,
};
use serde_json::{Value, json};

use super::{DispatchEnv, KernelMcpRouter};
use crate::frame::{CAP_RIGHT_MAP, KernelWireError, KernelWireFrame};
use crate::namespace::{ForkNamespaceMode, MountBinding, MountFlags, MountOrder};

impl KernelMcpRouter {
    pub(super) fn dispatch_builtin_kern_ns(
        &mut self,
        req_id: &str,
        tool_name: &str,
        args: &Value,
        env: &mut DispatchEnv<'_>,
    ) -> Result<Vec<KernelWireFrame>, KernelWireError> {
        if !env
            .session
            .namespace
            .allows_domain("kern.ns", MountFlags::EXEC_TOOL)
        {
            return Err(KernelWireError::NamespaceDenied(
                "domain `kern.ns` is not mounted with EXEC_TOOL".to_owned(),
            ));
        }
        match tool_name {
            "ns.stat" => Ok(alloc::vec![KernelWireFrame::Response {
                id: req_id.to_owned(),
                result: Some(json!({
                    "structuredContent": {
                        "unrestricted": env.session.namespace.unrestricted,
                        "bindings": env.session.namespace.bindings,
                    }
                })),
                error: None,
            }]),
            "ns.rfork" => {
                let mode = match args
                    .get("mode")
                    .and_then(Value::as_str)
                    .unwrap_or("clone_empty")
                {
                    "clone_attenuated" => {
                        let allowed_prefixes: Vec<String> = args
                            .get("allowedPrefixes")
                            .and_then(Value::as_array)
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                                    .collect()
                            })
                            .unwrap_or_default();
                        let max_flags = MountFlags::from_bits_truncate(
                            args.get("maxFlags")
                                .and_then(Value::as_u64)
                                .and_then(|v| u32::try_from(v).ok())
                                .unwrap_or(MountFlags::READ.bits()),
                        );
                        ForkNamespaceMode::CloneAttenuated {
                            allowed_prefixes,
                            max_flags,
                        }
                    }
                    "clone_empty" => ForkNamespaceMode::CloneEmpty,
                    other => {
                        return Err(KernelWireError::InvalidParams(format!(
                            "invalid rfork mode `{other}`"
                        )));
                    }
                };
                let derived = env.session.namespace.rfork(&mode);
                Ok(alloc::vec![KernelWireFrame::Response {
                    id: req_id.to_owned(),
                    result: Some(json!({
                        "structuredContent": {
                            "namespace": derived,
                        }
                    })),
                    error: None,
                }])
            }
            "ns.bind" | "ns.mount" => self.dispatch_ns_bind(req_id, tool_name, args, env),
            "ns.unmount" => self.dispatch_ns_unmount(req_id, tool_name, args, env),
            _ => Err(KernelWireError::ToolNotFound(tool_name.to_owned())),
        }
    }

    fn dispatch_ns_bind(
        &mut self,
        req_id: &str,
        tool_name: &str,
        args: &Value,
        env: &mut DispatchEnv<'_>,
    ) -> Result<Vec<KernelWireFrame>, KernelWireError> {
        let prefix = args
            .get("mountPrefix")
            .and_then(Value::as_str)
            .ok_or_else(|| KernelWireError::InvalidParams("missing `mountPrefix`".to_owned()))?;
        let domain = args
            .get("providerDomain")
            .and_then(Value::as_str)
            .ok_or_else(|| KernelWireError::InvalidParams("missing `providerDomain`".to_owned()))?;
        let target_root = args
            .get("targetRoot")
            .and_then(Value::as_str)
            .unwrap_or("/");
        let order = match args
            .get("order")
            .and_then(Value::as_str)
            .unwrap_or("replace")
        {
            "before" => MountOrder::Before,
            "after" => MountOrder::After,
            _ => MountOrder::Replace,
        };
        let flags = MountFlags::from_bits_truncate(
            args.get("flags")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(MountFlags::READ.bits()),
        );
        let cap_id_opt = args.get("capId").and_then(Value::as_u64);
        let cap_gen = args
            .get("capGeneration")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0);
        let authorized_by_cap = cap_id_opt.is_some_and(|cid| {
            self.cap_table
                .validate_by_id(cid, cap_gen, CAP_RIGHT_MAP, CAP_RIGHT_MAP)
                .is_ok()
        });
        if !env.session.namespace.subsumes_binding(prefix, flags) && !authorized_by_cap {
            return Err(KernelWireError::NamespaceDenied(format!(
                "ns.bind refused for `{prefix}`: neither subsumed by existing namespace nor backed by live CAP_RIGHT_MAP handle"
            )));
        }
        self.authorize_ns_mutation(req_id, tool_name, prefix, args, env)?;
        env.session
            .namespace
            .bind(MountBinding {
                mount_prefix: prefix.to_owned(),
                provider_domain: domain.to_owned(),
                target_root: target_root.to_owned(),
                order,
                flags,
                cap_id: cap_id_opt,
            })
            .map_err(|e| KernelWireError::NamespaceDenied(format!("{e}")))?;
        Ok(alloc::vec![KernelWireFrame::Response {
            id: req_id.to_owned(),
            result: Some(json!({ "structuredContent": { "bound": true, "mountPrefix": prefix } })),
            error: None,
        }])
    }

    fn dispatch_ns_unmount(
        &mut self,
        req_id: &str,
        tool_name: &str,
        args: &Value,
        env: &mut DispatchEnv<'_>,
    ) -> Result<Vec<KernelWireFrame>, KernelWireError> {
        let prefix = args
            .get("mountPrefix")
            .and_then(Value::as_str)
            .ok_or_else(|| KernelWireError::InvalidParams("missing `mountPrefix`".to_owned()))?;
        self.authorize_ns_mutation(req_id, tool_name, prefix, args, env)?;
        let removed = env
            .session
            .namespace
            .unmount(prefix)
            .map_err(|e| KernelWireError::NamespaceDenied(format!("{e}")))?;
        Ok(alloc::vec![KernelWireFrame::Response {
            id: req_id.to_owned(),
            result: Some(
                json!({ "structuredContent": { "unmounted": removed, "mountPrefix": prefix } })
            ),
            error: None,
        }])
    }

    fn authorize_ns_mutation(
        &mut self,
        req_id: &str,
        tool_name: &str,
        prefix: &str,
        args: &Value,
        env: &DispatchEnv<'_>,
    ) -> Result<(), KernelWireError> {
        let dry_run = args
            .get("dryRun")
            .and_then(Value::as_bool)
            .unwrap_or(env.session.default_dry_run);
        let approve = args
            .get("approve")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        self.decision_seq = self.decision_seq.saturating_add(1);
        let decision_id = format!("kns-{:06}", self.decision_seq);
        let target_uris = alloc::vec![prefix.to_owned()];
        let gov_req = KernelRequest {
            decision_id: &decision_id,
            op_id: req_id,
            trace_id: &env.session.session_id,
            action_name: tool_name,
            required_tier: ExposureTier::T1Reversible,
            session_max_tier: env.session.max_tier,
            req_flags: ApprovalFlags { dry_run, approve },
            session_flags: ApprovalFlags {
                dry_run: false,
                approve: env.session.session_approved,
            },
            target_uris: &target_uris,
            destructive: false,
            requires_safelist: true,
        };
        let meta = OcapRequestMeta {
            principal: env.session.principal.clone(),
            budget: env.session.active_budget,
            args_sha256: None,
            precondition_etag: None,
            actual_etag: None,
            estimated_bytes: 0,
            estimated_deletes: 0,
            requested_subprocesses: 0,
            enforce_zero_pty: env.session.enforce_zero_pty,
            allow_empty_targets: false,
            cap_binding: None,
            permit_ttl_secs: None,
        };
        let permit =
            KernelGovernancePdp::authorize(env.policy, env.ledger, env.clock, &gov_req, &meta)
                .map_err(|e| KernelWireError::GovernanceDenied(format!("{e}")))?;
        let _receipt = permit
            .consume_for_execution(tool_name, None, None, env.clock)
            .map_err(|e| KernelWireError::GovernanceDenied(format!("{e}")))?;
        Ok(())
    }
}
