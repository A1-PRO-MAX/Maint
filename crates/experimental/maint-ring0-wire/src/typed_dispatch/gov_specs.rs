//! Static tool and Plan 9 synthetic resource descriptors for the `kern.gov` domain provider.

use alloc::borrow::ToOwned;
use alloc::vec::Vec;
use maint_governance_core::ExposureTier;

use crate::router::{McpResourceSpec, McpToolSpec};

pub(super) fn build_gov_tool_specs() -> Vec<McpToolSpec> {
    let out_schema = serde_json::json!({ "type": "object" });
    alloc::vec![
        McpToolSpec {
            name: "gov.presets".to_owned(),
            domain: "kern.gov".to_owned(),
            title: "List Governance Presets".to_owned(),
            description: "List verified Ring 1 governance presets.".to_owned(),
            required_tier: ExposureTier::T0ReadOnly,
            destructive: false,
            requires_elicitation: false,
            input_schema: serde_json::json!({"type":"object","additionalProperties":false,"properties":{}}),
            output_schema: out_schema.clone(),
        },
        McpToolSpec {
            name: "gov.inspect".to_owned(),
            domain: "kern.gov".to_owned(),
            title: "Inspect Governance Policy".to_owned(),
            description: "Inspect active Ring 1 compiled governance profile and ETag.".to_owned(),
            required_tier: ExposureTier::T0ReadOnly,
            destructive: false,
            requires_elicitation: false,
            input_schema: serde_json::json!({"type":"object","additionalProperties":false,"properties":{}}),
            output_schema: out_schema.clone(),
        },
        McpToolSpec {
            name: "gov.plan_apply".to_owned(),
            domain: "kern.gov".to_owned(),
            title: "Plan Governance Policy".to_owned(),
            description: "Dry-run compile and validate a candidate governance profile.".to_owned(),
            required_tier: ExposureTier::T0ReadOnly,
            destructive: false,
            requires_elicitation: false,
            input_schema: serde_json::json!({"type":"object","properties":{"govPreset":{"type":"string"},"govProfile":{"type":"object"},"preconditionEtag":{"type":"string"}}}),
            output_schema: out_schema.clone(),
        },
        McpToolSpec {
            name: "gov.apply".to_owned(),
            domain: "kern.gov".to_owned(),
            title: "Apply Governance Policy".to_owned(),
            description: "Atomically commit a compiled Ring 1 governance profile with CAS ETag."
                .to_owned(),
            required_tier: ExposureTier::T1Reversible,
            destructive: false,
            requires_elicitation: false,
            input_schema: serde_json::json!({"type":"object","properties":{"govPreset":{"type":"string"},"govProfile":{"type":"object"},"preconditionEtag":{"type":"string"},"dryRun":{"type":"boolean"},"approve":{"type":"boolean"}}}),
            output_schema: out_schema.clone(),
        },
        McpToolSpec {
            name: "gov.rollback".to_owned(),
            domain: "kern.gov".to_owned(),
            title: "Rollback Governance Policy".to_owned(),
            description: "Atomically roll back Ring 1 governance policy to LKG snapshot."
                .to_owned(),
            required_tier: ExposureTier::T1Reversible,
            destructive: false,
            requires_elicitation: false,
            input_schema: serde_json::json!({"type":"object","properties":{"dryRun":{"type":"boolean"},"approve":{"type":"boolean"}}}),
            output_schema: out_schema,
        },
    ]
}

pub(super) fn build_gov_resource_specs() -> Vec<McpResourceSpec> {
    alloc::vec![
        McpResourceSpec {
            uri: "kern.gov://policy/status".to_owned(),
            name: "gov_policy_status".to_owned(),
            description: "Active Ring 1 compiled governance profile and policy epoch.".to_owned(),
            mime_type: "application/json".to_owned(),
        },
        McpResourceSpec {
            uri: "kern.gov://policy/ctl".to_owned(),
            name: "gov_policy_ctl".to_owned(),
            description: "Strictly typed transactional control file for Ring 1 governance commits."
                .to_owned(),
            mime_type: "application/json".to_owned(),
        },
        McpResourceSpec {
            uri: "kern.gov://policy/event".to_owned(),
            name: "gov_policy_event".to_owned(),
            description: "Zero-PTY structured governance diagnostic event frame.".to_owned(),
            mime_type: "application/vnd.maint.diag-frame-v1".to_owned(),
        },
        McpResourceSpec {
            uri: "kern.gov://policy/clone".to_owned(),
            name: "gov_policy_clone".to_owned(),
            description:
                "Plan 9 session clone endpoint minting an attenuated read-only policy handle."
                    .to_owned(),
            mime_type: "application/json".to_owned(),
        },
    ]
}
