//! Built-in `#![no_std]` `kern.gov` Plan 9 synthetic typed 9P-MCP domain provider exposing
//! strict four-file control semantics (`kern.gov://policy/{status,ctl,event,clone}`) and
//! isomorphic structured governance tools (`gov.{presets,inspect,plan_apply,apply,rollback}`).

use alloc::borrow::ToOwned;
use alloc::format;
use alloc::vec::Vec;
use maint_governance_core::{
    GovernanceErrorCode, GovernanceKernelProfileV1, GovernancePolicyCompiler, GovernancePresetId,
};
use maint_ring0_abi::{
    CAP_KIND_FID_9P, DIAG_SEV_INFO, RUSTOS_ABI_VERSION_V1, STRUCT_DIAG_MAGIC, StructuredDiagFrameV1,
};

use super::gov_gate::Ring0GovernanceGate;
use crate::frame::CAP_RIGHT_READ;

/// Built-in `#![no_std]` `kern.gov` MCP domain provider enforcing strict Plan 9 synthetic
/// control files (`status`, `ctl`, `event`, `clone`) with Zero-PTY structured output.
pub struct GovernanceControlDomainProvider {
    gate: Ring0GovernanceGate,
    last_commit_tick: u64,
}

impl GovernanceControlDomainProvider {
    #[must_use]
    pub fn from_preset(preset: GovernancePresetId, cap_capacity: usize) -> Self {
        Self {
            gate: Ring0GovernanceGate::from_preset(preset, cap_capacity),
            last_commit_tick: 0,
        }
    }

    #[must_use]
    pub fn gate(&self) -> &Ring0GovernanceGate {
        &self.gate
    }

    #[must_use]
    pub fn gate_mut(&mut self) -> &mut Ring0GovernanceGate {
        &mut self.gate
    }

    fn status_json(&self) -> serde_json::Value {
        let pol = self.gate.active_policy();
        serde_json::json!({
            "ok": true,
            "errorCode": GovernanceErrorCode::Ok,
            "errorCodeNum": GovernanceErrorCode::Ok.as_u16(),
            "policyEpoch": pol.policy_epoch,
            "policySha256": pol.policy_sha256,
            "preconditionEtag": pol.policy_sha256,
            "profileId": pol.profile.profile_id,
            "enforceZeroPty": pol.profile.enforce_zero_pty,
            "failClosedLedger": pol.profile.fail_closed_ledger,
            "ruleCount": pol.profile.protected_uri_prefixes.len()
                + pol.profile.allowed_mutation_uri_prefixes.len()
                + pol.profile.namespace_bindings.len(),
            "profile": pol.profile,
        })
    }

    fn latest_event_diag_frame(&self) -> StructuredDiagFrameV1 {
        let mut frame = StructuredDiagFrameV1 {
            magic: STRUCT_DIAG_MAGIC,
            abi_version: RUSTOS_ABI_VERSION_V1,
            op_code: 0x0503,
            error_code: GovernanceErrorCode::Ok.as_u16(),
            severity: DIAG_SEV_INFO,
            reserved_0: 0,
            domain_id: 5,
            monotonic_tick: self.last_commit_tick,
            trace_id_hash: self.gate.active_policy().policy_epoch,
            payload_cap_id: 0,
            inline_kv_hash: self.gate.receipt_seq(),
            seq: self.gate.receipt_seq(),
            diag_crc32c: 0,
            reserved_1: 0,
        };
        frame.seal();
        frame
    }
}

impl crate::router::McpDomainProvider for GovernanceControlDomainProvider {
    fn domain_id(&self) -> &str {
        "kern.gov"
    }

    fn list_tools(&self) -> Vec<crate::router::McpToolSpec> {
        super::gov_specs::build_gov_tool_specs()
    }

    fn list_resources(&self) -> Vec<crate::router::McpResourceSpec> {
        super::gov_specs::build_gov_resource_specs()
    }

    fn call_tool(
        &mut self,
        tool_name: &str,
        args: &serde_json::Value,
        _session: &crate::frame::SessionCapabilities,
        permit: Option<maint_governance_core::KernelPermit>,
    ) -> Result<crate::router::McpDomainToolOutput, crate::frame::KernelWireError> {
        match tool_name {
            "gov.presets" => {
                let presets: Vec<serde_json::Value> = GovernancePresetId::ALL
                    .into_iter()
                    .map(|p| {
                        let prof = GovernanceKernelProfileV1::from_preset(p);
                        serde_json::json!({
                            "id": p.as_str(),
                            "policySha256": maint_governance_core::compute_profile_fingerprint(&prof),
                            "profile": prof,
                        })
                    })
                    .collect();
                Ok(crate::router::McpDomainToolOutput {
                    structured: serde_json::json!({
                        "ok": true,
                        "errorCode": GovernanceErrorCode::Ok,
                        "errorCodeNum": GovernanceErrorCode::Ok.as_u16(),
                        "presets": presets,
                    }),
                    cap_handle: None,
                    resource_uri: Some("kern.gov://policy/status".to_owned()),
                })
            }
            "gov.inspect" => Ok(crate::router::McpDomainToolOutput {
                structured: self.status_json(),
                cap_handle: None,
                resource_uri: Some("kern.gov://policy/status".to_owned()),
            }),
            "gov.plan_apply" | "gov.apply" => {
                let candidate = parse_candidate_profile(args)?;
                let cur_sha = self.gate.active_policy().policy_sha256.clone();
                if let Some(exp) = args
                    .get("preconditionEtag")
                    .and_then(serde_json::Value::as_str)
                    && exp.trim() != cur_sha
                {
                    return Ok(crate::router::McpDomainToolOutput {
                        structured: serde_json::json!({
                            "ok": false,
                            "errorCode": GovernanceErrorCode::PreconditionMismatch,
                            "errorCodeNum": GovernanceErrorCode::PreconditionMismatch.as_u16(),
                            "preconditionEtag": cur_sha,
                        }),
                        cap_handle: None,
                        resource_uri: None,
                    });
                }
                if tool_name == "gov.plan_apply" {
                    let next_epoch = self.gate.active_policy().policy_epoch.saturating_add(1);
                    return match GovernancePolicyCompiler::compile(&candidate, next_epoch) {
                        Ok(c) => Ok(crate::router::McpDomainToolOutput {
                            structured: serde_json::json!({
                                "ok": true,
                                "errorCode": GovernanceErrorCode::Ok,
                                "errorCodeNum": GovernanceErrorCode::Ok.as_u16(),
                                "dryRun": true,
                                "mutated": false,
                                "epochAfter": next_epoch,
                                "policySha256After": c.policy_sha256,
                                "warnings": c.warnings,
                            }),
                            cap_handle: None,
                            resource_uri: None,
                        }),
                        Err(violations) => Ok(crate::router::McpDomainToolOutput {
                            structured: serde_json::json!({
                                "ok": false,
                                "errorCode": GovernanceErrorCode::InvalidPolicy,
                                "errorCodeNum": GovernanceErrorCode::InvalidPolicy.as_u16(),
                                "dryRun": true,
                                "mutated": false,
                                "violations": violations,
                            }),
                            cap_handle: None,
                            resource_uri: None,
                        }),
                    };
                }
                if permit.is_none() {
                    return Err(crate::frame::KernelWireError::GovernanceDenied(
                        "gov.apply requires a linear KernelPermit".to_owned(),
                    ));
                }
                self.last_commit_tick = self.last_commit_tick.saturating_add(1);
                match self.gate.apply_profile(&candidate, self.last_commit_tick) {
                    Ok(commit) => Ok(crate::router::McpDomainToolOutput {
                        structured: serde_json::json!({
                            "ok": true,
                            "errorCode": GovernanceErrorCode::Ok,
                            "errorCodeNum": GovernanceErrorCode::Ok.as_u16(),
                            "mutated": true,
                            "policyEpoch": commit.policy_epoch,
                            "policySha256": self.gate.active_policy().policy_sha256,
                            "preconditionEtag": self.gate.active_policy().policy_sha256,
                        }),
                        cap_handle: None,
                        resource_uri: Some("kern.gov://policy/status".to_owned()),
                    }),
                    Err(violations) => Ok(crate::router::McpDomainToolOutput {
                        structured: serde_json::json!({
                            "ok": false,
                            "errorCode": GovernanceErrorCode::InvalidPolicy,
                            "errorCodeNum": GovernanceErrorCode::InvalidPolicy.as_u16(),
                            "mutated": false,
                            "violations": violations,
                        }),
                        cap_handle: None,
                        resource_uri: None,
                    }),
                }
            }
            "gov.rollback" => {
                if permit.is_none() {
                    return Err(crate::frame::KernelWireError::GovernanceDenied(
                        "gov.rollback requires a linear KernelPermit".to_owned(),
                    ));
                }
                self.last_commit_tick = self.last_commit_tick.saturating_add(1);
                match self.gate.rollback_lkg(self.last_commit_tick) {
                    Some(commit) => Ok(crate::router::McpDomainToolOutput {
                        structured: serde_json::json!({
                            "ok": true,
                            "errorCode": GovernanceErrorCode::Ok,
                            "errorCodeNum": GovernanceErrorCode::Ok.as_u16(),
                            "mutated": true,
                            "policyEpoch": commit.policy_epoch,
                            "policySha256": self.gate.active_policy().policy_sha256,
                            "preconditionEtag": self.gate.active_policy().policy_sha256,
                        }),
                        cap_handle: None,
                        resource_uri: Some("kern.gov://policy/status".to_owned()),
                    }),
                    None => Ok(crate::router::McpDomainToolOutput {
                        structured: serde_json::json!({
                            "ok": false,
                            "errorCode": GovernanceErrorCode::PreconditionMismatch,
                            "errorCodeNum": GovernanceErrorCode::PreconditionMismatch.as_u16(),
                            "mutated": false,
                        }),
                        cap_handle: None,
                        resource_uri: None,
                    }),
                }
            }
            other => Err(crate::frame::KernelWireError::ToolNotFound(
                other.to_owned(),
            )),
        }
    }

    fn read_resource(
        &self,
        uri: &str,
        _session: &crate::frame::SessionCapabilities,
    ) -> Result<crate::frame::ResourcePayload, crate::frame::KernelWireError> {
        match uri {
            "kern.gov://policy/status" => {
                let text = serde_json::to_string(&self.status_json()).unwrap_or_default();
                Ok(crate::frame::ResourcePayload::Text(text))
            }
            "kern.gov://policy/event" => {
                let frame = self.latest_event_diag_frame();
                Ok(crate::frame::ResourcePayload::Blob(
                    frame.to_le_bytes().to_vec(),
                ))
            }
            "kern.gov://policy/clone" => {
                let info = serde_json::json!({
                    "ok": true,
                    "plan9Clone": true,
                    "policyEpoch": self.gate.active_policy().policy_epoch,
                    "attenuatedRights": CAP_RIGHT_READ,
                    "capKind": CAP_KIND_FID_9P,
                    "zeroPty": true,
                });
                Ok(crate::frame::ResourcePayload::Text(
                    serde_json::to_string(&info).unwrap_or_default(),
                ))
            }
            _ => Err(crate::frame::KernelWireError::ResourceNotFound(
                uri.to_owned(),
            )),
        }
    }

    fn write_ctl(
        &mut self,
        uri: &str,
        payload: &serde_json::Value,
        _session: &crate::frame::SessionCapabilities,
        _permit: maint_governance_core::KernelPermit,
    ) -> Result<crate::router::McpDomainToolOutput, crate::frame::KernelWireError> {
        if uri != "kern.gov://policy/ctl" {
            return Err(crate::frame::KernelWireError::ResourceNotFound(
                uri.to_owned(),
            ));
        }
        self.last_commit_tick = self.last_commit_tick.saturating_add(1);
        let is_rollback = payload
            .as_str()
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("rollback"))
            || payload
                .get("action")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|s| s.eq_ignore_ascii_case("rollback"));
        if is_rollback {
            return match self.gate.rollback_lkg(self.last_commit_tick) {
                Some(commit) => Ok(crate::router::McpDomainToolOutput {
                    structured: serde_json::json!({
                        "ok": true,
                        "errorCode": GovernanceErrorCode::Ok,
                        "policyEpoch": commit.policy_epoch,
                        "policySha256": self.gate.active_policy().policy_sha256,
                    }),
                    cap_handle: None,
                    resource_uri: Some("kern.gov://policy/status".to_owned()),
                }),
                None => Err(crate::frame::KernelWireError::InvalidParams(
                    "no LKG snapshot available for rollback".to_owned(),
                )),
            };
        }
        let candidate = parse_ctl_profile(payload)?;
        let commit = self
            .gate
            .apply_profile(&candidate, self.last_commit_tick)
            .map_err(|v| {
                crate::frame::KernelWireError::GovernanceDenied(format!(
                    "governance profile rejected ({} violations)",
                    v.len()
                ))
            })?;
        Ok(crate::router::McpDomainToolOutput {
            structured: serde_json::json!({
                "ok": true,
                "errorCode": GovernanceErrorCode::Ok,
                "policyEpoch": commit.policy_epoch,
                "policySha256": self.gate.active_policy().policy_sha256,
            }),
            cap_handle: None,
            resource_uri: Some("kern.gov://policy/status".to_owned()),
        })
    }
}

fn parse_candidate_profile(
    args: &serde_json::Value,
) -> Result<GovernanceKernelProfileV1, crate::frame::KernelWireError> {
    if let Some(prof_v) = args.get("govProfile") {
        serde_json::from_value::<GovernanceKernelProfileV1>(prof_v.clone()).map_err(|e| {
            crate::frame::KernelWireError::InvalidParams(format!("invalid govProfile: {e}"))
        })
    } else if let Some(preset_s) = args.get("govPreset").and_then(serde_json::Value::as_str) {
        let preset = GovernancePresetId::parse(preset_s).ok_or_else(|| {
            crate::frame::KernelWireError::InvalidParams(format!("unknown govPreset `{preset_s}`"))
        })?;
        Ok(GovernanceKernelProfileV1::from_preset(preset))
    } else {
        Err(crate::frame::KernelWireError::InvalidParams(
            "requires govPreset or govProfile".to_owned(),
        ))
    }
}

fn parse_ctl_profile(
    payload: &serde_json::Value,
) -> Result<GovernanceKernelProfileV1, crate::frame::KernelWireError> {
    if let Some(s) = payload.as_str() {
        let trimmed = s.trim();
        if let Some(preset_name) = trimmed.strip_prefix("preset=") {
            let preset = GovernancePresetId::parse(preset_name).ok_or_else(|| {
                crate::frame::KernelWireError::InvalidParams(format!(
                    "unknown preset `{preset_name}`"
                ))
            })?;
            return Ok(GovernanceKernelProfileV1::from_preset(preset));
        }
        serde_json::from_str::<GovernanceKernelProfileV1>(trimmed).map_err(|e| {
            crate::frame::KernelWireError::InvalidParams(format!(
                "invalid ctl governance profile JSON: {e}"
            ))
        })
    } else if let Some(preset_name) = payload.get("govPreset").and_then(serde_json::Value::as_str) {
        let preset = GovernancePresetId::parse(preset_name).ok_or_else(|| {
            crate::frame::KernelWireError::InvalidParams(format!("unknown preset `{preset_name}`"))
        })?;
        Ok(GovernanceKernelProfileV1::from_preset(preset))
    } else {
        serde_json::from_value::<GovernanceKernelProfileV1>(payload.clone()).map_err(|e| {
            crate::frame::KernelWireError::InvalidParams(format!(
                "invalid ctl governance profile payload: {e}"
            ))
        })
    }
}
