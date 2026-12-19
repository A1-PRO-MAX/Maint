use super::JSON_SCHEMA_DRAFT_2020_12;
use serde_json::{Value, json};

/// Draft 2020-12 JSON Schema for `catalog-overrides.local.json` (`maint_core::config::CatalogOverridesDoc`).
#[must_use]
pub fn catalog_overrides_json_schema() -> Value {
    json!({
        "$schema": JSON_SCHEMA_DRAFT_2020_12,
        "title": "MaintCatalogOverridesConfig",
        "description": "Sparse host-local overrides layered on top of built-in agent, proxy, rule, and elevation catalogs.",
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "schema": { "type": "integer", "const": 1, "description": "Catalog overrides schema version" },
            "updated": { "type": "string", "description": "Last modification date" },
            "agentCatalog": {
                "type": "object",
                "additionalProperties": false,
                "description": "Agent workspace adapter and gateway overrides",
                "properties": {
                    "adapters": { "type": "array", "items": { "type": "object", "additionalProperties": true }, "description": "Additional or overridden agent adapter specs" },
                    "gateways": { "type": "array", "items": { "type": "object", "additionalProperties": true }, "description": "Additional gateway interop profiles" },
                    "disable_adapters": { "type": "array", "items": { "type": "string" }, "description": "Built-in adapter IDs to disable" },
                    "disable_gateways": { "type": "array", "items": { "type": "string" }, "description": "Built-in gateway IDs to disable" },
                    "default_noise_keywords": { "type": "array", "items": { "type": "string" }, "description": "Extra transcript noise keywords" },
                    "default_boilerplate_markers": { "type": "array", "items": { "type": "string" }, "description": "Extra transcript boilerplate markers" },
                    "default_artifact_prefixes": { "type": "array", "items": { "type": "string" }, "description": "Extra artifact path prefixes" }
                }
            },
            "governanceMatrix": {
                "type": "object",
                "additionalProperties": false,
                "description": "Host audit constraint and declarative rule overrides",
                "properties": {
                    "constraints": { "type": "array", "items": { "type": "object", "additionalProperties": true }, "description": "Constraint specification overrides" },
                    "declarativeRules": { "type": "array", "items": { "type": "object", "additionalProperties": true }, "description": "Custom declarative metric constraint rules" }
                }
            },
            "elevationRegistry": {
                "type": "object",
                "additionalProperties": false,
                "description": "Access tier mapping and elevated script allowlist overrides",
                "properties": {
                    "tiers": { "type": "object", "additionalProperties": true, "description": "Operation tier overrides" },
                    "adminScripts": { "type": "array", "items": { "type": "string" }, "description": "Allowlisted elevated maintenance scripts" }
                }
            },
            "proxyStacks": {
                "type": "object",
                "additionalProperties": false,
                "description": "Network proxy stack template overrides",
                "properties": {
                    "disable_ids": { "type": "array", "items": { "type": "string" }, "description": "Built-in proxy stack IDs to disable" },
                    "stacks": { "type": "array", "items": { "type": "object", "additionalProperties": true }, "description": "Custom proxy stack definitions" }
                }
            },
            "cleanCatalog": {
                "type": "object",
                "additionalProperties": false,
                "description": "Cleanup rule pack enable/disable toggles",
                "properties": {
                    "disabledPacks": { "type": "array", "items": { "type": "string" }, "description": "Built-in cleanup pack IDs to disable" },
                    "disabledRules": { "type": "array", "items": { "type": "string" }, "description": "Built-in cleanup rule IDs to disable" },
                    "enablePacks": { "type": "array", "items": { "type": "string" }, "description": "Optional cleanup pack IDs to enable" }
                }
            },
            "servicePauseAllowlist": { "type": "array", "items": { "type": "string" }, "description": "Services permitted to pause during maintenance" },
            "portAppRules": { "type": "array", "items": { "type": "object", "additionalProperties": true }, "description": "Process-to-port-category classification overrides" },
            "toolchainProbes": { "type": "array", "items": { "type": "object", "additionalProperties": true }, "description": "Custom runtime toolchain timezone probes" }
        }
    })
}

/// Draft 2020-12 JSON Schema for `third-party-extensions.json` (`maint_core::third_party::ThirdPartyExtensionsDoc`).
#[must_use]
pub fn third_party_extensions_json_schema() -> Value {
    json!({
        "$schema": JSON_SCHEMA_DRAFT_2020_12,
        "title": "MaintThirdPartyExtensionsConfig",
        "description": "User-scoped optional scheduled tasks, companion supervisors, and network stacks.",
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "schema": { "type": "integer", "const": 1, "description": "Third-party extensions schema version" },
            "third_party_tasks": {
                "type": "array",
                "description": "User-scoped optional scheduled tasks",
                "items": {
                    "type": "object",
                    "additionalProperties": true,
                    "properties": {
                        "id": { "type": "string", "minLength": 1, "description": "Unique task identifier" },
                        "enabled": { "type": "boolean", "description": "Enable task management" }
                    }
                }
            },
            "third_party_companions": {
                "type": "array",
                "description": "User-scoped optional companion supervisors",
                "items": {
                    "type": "object",
                    "additionalProperties": true,
                    "properties": {
                        "id": { "type": "string", "minLength": 1, "description": "Unique companion identifier" },
                        "enabled": { "type": "boolean", "description": "Enable companion supervision" }
                    }
                }
            },
            "network_stacks": {
                "type": "array",
                "description": "User-scoped optional network stack specs",
                "items": {
                    "type": "object",
                    "additionalProperties": true,
                    "properties": {
                        "id": { "type": "string", "minLength": 1, "description": "Unique network stack identifier" },
                        "enabled": { "type": "boolean", "description": "Enable network stack rules" }
                    }
                }
            }
        }
    })
}

/// Draft 2020-12 JSON Schema for `docs-contract.json` (`maint_core::config::DocsContractCfg`).
#[must_use]
pub fn docs_contract_json_schema() -> Value {
    json!({
        "$schema": JSON_SCHEMA_DRAFT_2020_12,
        "title": "MaintDocsContractConfig",
        "description": "Repository documentation verification budgets, required files, and retired port checks.",
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "schema": { "type": "integer", "minimum": 1, "description": "Documentation contract schema version" },
            "lineBudgets": {
                "type": "object",
                "additionalProperties": { "type": "integer", "minimum": 1 },
                "description": "Maximum allowed line counts keyed by relative doc path"
            },
            "requiredDocs": {
                "type": "array",
                "items": { "type": "string", "minLength": 1 },
                "description": "Required documentation paths that must exist"
            },
            "checkRetiredPorts": { "type": "boolean", "description": "Reject retired port numbers in docs" },
            "requireVerificationDates": { "type": "boolean", "description": "Require verification date headers in docs" },
            "historyFile": { "type": "string", "description": "Changelog or release history file path" }
        }
    })
}
