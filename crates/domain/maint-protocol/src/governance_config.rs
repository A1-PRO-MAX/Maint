//! Strict typed wire contracts & JSON Schema 2020-12 definitions for rapid AI-Agent
//! configuration of the Host Governance Kernel (`gov.presets`, `gov.inspect`,
//! `gov.plan_apply`, `gov.apply`, `gov.rollback`).

use maint_core::config::catalog::{
    GOV_PROFILE_ID_MAX_LEN, MAX_DELEGATION_DEPTH, MAX_KERNEL_PERMIT_TTL_SEC,
};
use maint_governance_core::{
    GovernanceErrorCode, GovernancePresetId, SecurityGovernanceProfileV4,
    compute_profile_fingerprint,
};
use serde::Serialize;
use serde_json::{Value, json};

/// Canonical Open Bus HTTP Server identity header value (protocol-layer SSOT).
pub const OPEN_BUS_SERVER_NAME: &str = maint_core::config::catalog::OPEN_BUS_SERVER_NAME;

/// Maximum bounded byte size for MCP `resources/read` payloads (protocol-layer SSOT).
pub const MAX_MCP_RESOURCE_BYTES: usize = maint_core::config::catalog::MAX_MCP_RESOURCE_BYTES;

/// Single built-in governance preset metadata entry returned by `gov.presets`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GovernancePresetDescriptor {
    pub id: &'static str,
    pub deny_agent_subprocesses: bool,
    pub fail_closed_ledger: bool,
    pub default_permit_ttl_secs: i64,
    pub max_delegation_depth: u8,
    pub policy_sha256: String,
    pub profile: SecurityGovernanceProfileV4,
}

/// Typed payload for `control.gov.presets` (`maint.control.gov.presets.v4`).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GovernancePresetsPayload {
    pub ok: bool,
    pub error_code: GovernanceErrorCode,
    pub error_code_num: u16,
    pub schema_version: u32,
    pub presets: Vec<GovernancePresetDescriptor>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_schema: Option<Value>,
}

/// Build typed data payload for `gov.presets` including the compiled JSON Schema 2020-12.
#[must_use]
pub fn build_governance_presets_data(include_schema: bool) -> GovernancePresetsPayload {
    let presets: Vec<GovernancePresetDescriptor> = GovernancePresetId::ALL
        .into_iter()
        .map(|preset| {
            let profile = SecurityGovernanceProfileV4::from_preset(preset);
            let policy_sha256 = compute_profile_fingerprint(&profile);
            GovernancePresetDescriptor {
                id: preset.as_str(),
                deny_agent_subprocesses: profile.deny_agent_subprocesses,
                fail_closed_ledger: profile.fail_closed_ledger,
                default_permit_ttl_secs: profile.default_permit_ttl_secs,
                max_delegation_depth: profile.max_delegation_depth,
                policy_sha256,
                profile,
            }
        })
        .collect();
    GovernancePresetsPayload {
        ok: true,
        error_code: GovernanceErrorCode::Ok,
        error_code_num: GovernanceErrorCode::Ok.as_u16(),
        schema_version: 4,
        presets,
        profile_schema: include_schema.then(governance_profile_json_schema),
    }
}

/// Deterministic payload for `maint_control_plane(action="gov.presets")`.
#[must_use]
pub fn build_governance_presets_payload() -> Value {
    maint_core::to_json_value(build_governance_presets_data(false)).unwrap_or_else(|_| json!({}))
}

/// Strict `additionalProperties: false` JSON Schema 2020-12 for `SecurityGovernanceProfileV4`
/// suitable for LLM constrained decoding (structured outputs).
#[must_use]
pub fn governance_profile_json_schema() -> Value {
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "SecurityGovernanceProfileV4",
        "type": "object",
        "additionalProperties": false,
        "required": [
            "schemaVersion",
            "profileId",
            "denyAgentSubprocesses",
            "failClosedLedger",
            "defaultPermitTtlSecs",
            "maxDelegationDepth",
            "principalCeilings",
            "protectedUriPrefixes",
            "allowedMutationUriPrefixes"
        ],
        "properties": {
            "schemaVersion": { "type": "integer", "const": 4 },
            "profileId": { "type": "string", "minLength": 1, "maxLength": GOV_PROFILE_ID_MAX_LEN },
            "denyAgentSubprocesses": { "type": "boolean" },
            "failClosedLedger": { "type": "boolean" },
            "defaultPermitTtlSecs": { "type": "integer", "minimum": 1, "maximum": MAX_KERNEL_PERMIT_TTL_SEC },
            "maxDelegationDepth": { "type": "integer", "minimum": 0, "maximum": MAX_DELEGATION_DEPTH },
            "principalCeilings": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["kind", "maxTier", "maxBudget", "requireElicitationForT2", "allowSubprocesses"],
                    "properties": {
                        "kind": { "type": "string", "enum": ["human_cli", "ai_agent_mcp", "daemon_user", "daemon_sys", "kernel_service"] },
                        "maxTier": { "type": "string", "enum": ["T0_READ_ONLY", "T1_REVERSIBLE", "T2_ELEVATED"] },
                        "maxBudget": {
                            "type": "object",
                            "additionalProperties": false,
                            "required": ["maxTargets", "maxBytes", "maxDeletes", "maxSubprocesses"],
                            "properties": {
                                "maxTargets": { "type": "integer", "minimum": 0 },
                                "maxBytes": { "type": "integer", "minimum": 0 },
                                "maxDeletes": { "type": "integer", "minimum": 0 },
                                "maxSubprocesses": { "type": "integer", "minimum": 0 }
                            }
                        },
                        "requireElicitationForT2": { "type": "boolean" },
                        "allowSubprocesses": { "type": "boolean" }
                    }
                }
            },
            "protectedUriPrefixes": { "type": "array", "minItems": 1, "items": { "type": "string", "minLength": 1 } },
            "allowedMutationUriPrefixes": { "type": "array", "items": { "type": "string", "minLength": 1 } },
            "namespaceBindings": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["mountPrefix", "providerDomain", "readOnly"],
                    "properties": {
                        "mountPrefix": { "type": "string", "minLength": 1 },
                        "providerDomain": { "type": "string", "minLength": 1 },
                        "readOnly": { "type": "boolean" }
                    }
                }
            }
        }
    })
}
