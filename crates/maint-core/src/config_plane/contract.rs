//! Declarative configuration contract validation, unified LKG snapshots, and RFC 6902-style semantic diffs.

use crate::config::OutPaths;
use crate::config::catalog_overrides::CatalogOverridesDoc;
use crate::config::logging_cfg::LoggingPolicy;
use crate::config::network_cfg::NetworkConfig;
use crate::config::policy::Policy;
use crate::error::Result;
use crate::sync::{read_json_no_bom, write_atomic_utf8};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};

/// Single contract violation detected during declarative pre-activation validation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ContractViolation {
    pub pointer: String,
    pub code: String,
    pub severity: String,
    pub message: String,
}

/// Result of validating a target configuration document against Maint's declarative contract invariants.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ContractValidationReport {
    pub ok: bool,
    pub target: String,
    pub schema_version: String,
    pub violations: Vec<ContractViolation>,
}

impl ContractValidationReport {
    #[must_use]
    pub fn from_violations(
        target: &str,
        schema_version: String,
        violations: Vec<ContractViolation>,
    ) -> Self {
        let has_error = violations.iter().any(|v| v.severity == "ERROR");
        Self {
            ok: !has_error,
            target: target.to_owned(),
            schema_version,
            violations,
        }
    }
}

/// Validate core `Policy` safety & bounds invariants before hot-reload activation.
#[must_use]
pub fn validate_policy_contract(policy: &Policy) -> ContractValidationReport {
    let mut violations = Vec::new();
    if policy.version.trim().is_empty() {
        violations.push(ContractViolation {
            pointer: "/version".to_owned(),
            code: "E_EMPTY_VERSION".to_owned(),
            severity: "WARN".to_owned(),
            message: "policy.version is empty (default baseline)".to_owned(),
        });
    }
    if policy.clean_behavior.quarantine_plan_ttl_days == 0 {
        violations.push(ContractViolation {
            pointer: "/clean_behavior/quarantine_plan_ttl_days".to_owned(),
            code: "E_ZERO_TTL".to_owned(),
            severity: "WARN".to_owned(),
            message: "quarantine_plan_ttl_days=0 will be clamped to 1 day".to_owned(),
        });
    }
    if policy.thresholds.resolved_m1_healthy_gb() < policy.thresholds.resolved_m1_full_gb() {
        violations.push(ContractViolation {
            pointer: "/thresholds".to_owned(),
            code: "E_THRESHOLD_INVERSION".to_owned(),
            severity: "ERROR".to_owned(),
            message: "m1_healthy_gb must be >= m1_full_gb".to_owned(),
        });
    }
    if policy.autogc.watermark_red_gb > 0.0
        && policy.autogc.watermark_yellow_gb > 0.0
        && policy.autogc.watermark_yellow_gb < policy.autogc.watermark_red_gb
    {
        violations.push(ContractViolation {
            pointer: "/autogc".to_owned(),
            code: "E_WATERMARK_INVERSION".to_owned(),
            severity: "ERROR".to_owned(),
            message: "autogc.watermark_yellow_gb must be >= watermark_red_gb".to_owned(),
        });
    }
    ContractValidationReport::from_violations("policy", policy.version.clone(), violations)
}

/// Validate `NetworkConfig` structural invariants before hot-reload activation.
#[must_use]
pub fn validate_network_contract(net: &NetworkConfig) -> ContractValidationReport {
    let mut violations = Vec::new();
    let (upstream_port, bridge_port) = net
        .ports
        .resolve_proxy_ports(&net.profile.upstream_role, &net.profile.bridge_role);
    if net.profile.enabled && bridge_port == 0 {
        violations.push(ContractViolation {
            pointer: "/profile/bridge_role".to_owned(),
            code: "E_INVALID_PORT".to_owned(),
            severity: "ERROR".to_owned(),
            message: "resolved bridge port must be > 0 when network.profile.enabled=true"
                .to_owned(),
        });
    }
    if net.profile.enabled && bridge_port > 0 && bridge_port == upstream_port {
        violations.push(ContractViolation {
            pointer: "/profile/upstream_role".to_owned(),
            code: "E_PORT_LOOP".to_owned(),
            severity: "ERROR".to_owned(),
            message: "resolved bridge_port and upstream_port must not be identical".to_owned(),
        });
    }
    ContractValidationReport::from_violations("network", net.schema.to_string(), violations)
}

/// Validate `LoggingPolicy` retention & telemetry bounds before hot-reload activation.
#[must_use]
pub fn validate_observability_contract(obs: &LoggingPolicy) -> ContractValidationReport {
    let mut violations = Vec::new();
    if obs.max_file_bytes < 64 * 1024 {
        violations.push(ContractViolation {
            pointer: "/maxFileBytes".to_owned(),
            code: "E_SMALL_ROTATION_SIZE".to_owned(),
            severity: "ERROR".to_owned(),
            message: "maxFileBytes must be >= 65536 (64 KiB)".to_owned(),
        });
    }
    if obs.keep_archives == 0 {
        violations.push(ContractViolation {
            pointer: "/keepArchives".to_owned(),
            code: "E_ZERO_ARCHIVES".to_owned(),
            severity: "WARN".to_owned(),
            message: "keepArchives=0 disables rotated log archive retention".to_owned(),
        });
    }
    ContractValidationReport::from_violations("observability", obs.schema.to_string(), violations)
}

/// Validate sparse `CatalogOverridesDoc` including declarative `RuleEvalIR` constraints.
#[must_use]
pub fn validate_catalog_overrides_contract(doc: &CatalogOverridesDoc) -> ContractValidationReport {
    let mut violations = Vec::new();
    if let Some(ref gm) = doc.governance_matrix {
        for (idx, rule) in gm.declarative_rules.iter().enumerate() {
            if rule.id.trim().is_empty() {
                violations.push(ContractViolation {
                    pointer: format!("/governanceMatrix/declarativeRules/{idx}/id"),
                    code: "E_EMPTY_RULE_ID".to_owned(),
                    severity: "ERROR".to_owned(),
                    message: "declarative constraint rule id must not be empty".to_owned(),
                });
            }
            if rule.metric_key.trim().is_empty() {
                violations.push(ContractViolation {
                    pointer: format!("/governanceMatrix/declarativeRules/{idx}/metricKey"),
                    code: "E_EMPTY_METRIC_KEY".to_owned(),
                    severity: "ERROR".to_owned(),
                    message: format!("declarative rule `{}` missing metricKey", rule.id),
                });
            }
            if !rule.fail_threshold.is_finite() {
                violations.push(ContractViolation {
                    pointer: format!("/governanceMatrix/declarativeRules/{idx}/failThreshold"),
                    code: "E_NON_FINITE_THRESHOLD".to_owned(),
                    severity: "ERROR".to_owned(),
                    message: format!(
                        "declarative rule `{}` failThreshold must be finite",
                        rule.id
                    ),
                });
            }
        }
    }
    ContractValidationReport::from_violations(
        "catalog-overrides",
        doc.schema.to_string(),
        violations,
    )
}

/// Canonical LKG snapshot path for a config target under `<out_dir>/state/config-lkg/<target>.lkg.json`.
#[must_use]
pub fn config_lkg_path(out_dir: &Path, target_id: &str) -> PathBuf {
    let safe_id: String = target_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    OutPaths::new(out_dir)
        .state_dir()
        .join("config-lkg")
        .join(format!("{safe_id}.lkg.json"))
}

/// Persist an atomic Last-Known-Good (LKG) snapshot of a validated configuration target.
pub fn save_config_lkg_snapshot<T: Serialize>(
    out_dir: &Path,
    target_id: &str,
    value: &T,
) -> Result<PathBuf> {
    let p = config_lkg_path(out_dir, target_id);
    let mut text = crate::to_pretty_json(value)?;
    text.push('\n');
    write_atomic_utf8(&p, &text)?;
    Ok(p)
}

/// Load the Last-Known-Good (LKG) snapshot for a configuration target if present and valid.
#[must_use]
pub fn load_config_lkg_snapshot<T: serde::de::DeserializeOwned>(
    out_dir: &Path,
    target_id: &str,
) -> Option<T> {
    let p = config_lkg_path(out_dir, target_id);
    if !p.is_file() {
        return None;
    }
    read_json_no_bom::<T>(&p).ok()
}

/// RFC 6902-style semantic difference entry emitted by [`compute_json_patch_diff`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ConfigDiffEntry {
    pub op: String,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after: Option<Value>,
}

fn escape_pointer_token(tok: &str) -> String {
    tok.replace('~', "~0").replace('/', "~1")
}

fn diff_recursive(prefix: &str, before: &Value, after: &Value, out: &mut Vec<ConfigDiffEntry>) {
    if before == after {
        return;
    }
    match (before, after) {
        (Value::Object(bm), Value::Object(am)) => {
            let mut keys: Vec<&String> = bm.keys().chain(am.keys()).collect();
            keys.sort();
            keys.dedup();
            for k in keys {
                let ptr = format!("{prefix}/{}", escape_pointer_token(k));
                match (bm.get(k), am.get(k)) {
                    (Some(bv), Some(av)) => diff_recursive(&ptr, bv, av, out),
                    (None, Some(av)) => out.push(ConfigDiffEntry {
                        op: "add".to_owned(),
                        path: ptr,
                        before: None,
                        after: Some(av.clone()),
                    }),
                    (Some(bv), None) => out.push(ConfigDiffEntry {
                        op: "remove".to_owned(),
                        path: ptr,
                        before: Some(bv.clone()),
                        after: None,
                    }),
                    (None, None) => {}
                }
            }
        }
        _ => out.push(ConfigDiffEntry {
            op: "replace".to_owned(),
            path: if prefix.is_empty() {
                "/".to_owned()
            } else {
                prefix.to_owned()
            },
            before: Some(before.clone()),
            after: Some(after.clone()),
        }),
    }
}

/// Compute a deterministic RFC 6902-style semantic diff between two JSON configuration documents.
#[must_use]
pub fn compute_json_patch_diff(before: &Value, after: &Value) -> Vec<ConfigDiffEntry> {
    let mut out = Vec::new();
    diff_recursive("", before, after, &mut out);
    out
}

/// Validate an RFC 6901 JSON Pointer string and return a structured [`ContractViolation`] on syntax errors.
#[must_use]
pub fn check_pointer_contract(pointer: &str) -> Option<ContractViolation> {
    if !pointer.is_empty() && !pointer.starts_with('/') {
        return Some(ContractViolation {
            pointer: pointer.to_owned(),
            code: "E_INVALID_POINTER".to_owned(),
            severity: "ERROR".to_owned(),
            message: "RFC 6901 JSON Pointer must be empty or start with `/`".to_owned(),
        });
    }
    let bytes = pointer.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'~' && !matches!(bytes.get(idx + 1), Some(b'0' | b'1')) {
            return Some(ContractViolation {
                pointer: pointer.to_owned(),
                code: "E_INVALID_POINTER".to_owned(),
                severity: "ERROR".to_owned(),
                message: "RFC 6901 escape `~` must be followed by `0` or `1`".to_owned(),
            });
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn default_policy_and_observability_pass_contract_validation() {
        let p = Policy::default();
        assert!(validate_policy_contract(&p).ok);
        let obs = LoggingPolicy::default();
        assert!(validate_observability_contract(&obs).ok);
        let net = NetworkConfig::default();
        assert!(validate_network_contract(&net).ok);
    }

    #[test]
    fn network_contract_rejects_port_loop_when_enabled() {
        let mut net = NetworkConfig::default();
        net.profile.enabled = true;
        net.profile.upstream_role = "up".to_owned();
        net.profile.bridge_role = "br".to_owned();
        net.ports.roles.insert(
            "up".to_owned(),
            crate::config::PortRole {
                port: 7897,
                ..Default::default()
            },
        );
        net.ports.roles.insert(
            "br".to_owned(),
            crate::config::PortRole {
                port: 7897,
                ..Default::default()
            },
        );
        let rep = validate_network_contract(&net);
        assert!(!rep.ok);
        assert!(rep.violations.iter().any(|v| v.code == "E_PORT_LOOP"));
    }

    #[test]
    fn json_patch_diff_detects_add_replace_remove_and_lkg_roundtrips() {
        let a = json!({ "clean": { "ttl": 7, "legacy": true }, "mode": "safe" });
        let b = json!({ "clean": { "ttl": 14, "extra": "x" }, "mode": "safe" });
        let diff = compute_json_patch_diff(&a, &b);
        assert_eq!(diff.len(), 3);
        assert!(
            diff.iter()
                .any(|d| d.op == "add" && d.path == "/clean/extra")
        );
        assert!(
            diff.iter()
                .any(|d| d.op == "remove" && d.path == "/clean/legacy")
        );
        assert!(
            diff.iter()
                .any(|d| d.op == "replace" && d.path == "/clean/ttl")
        );

        if let Ok(td) = tempfile::tempdir() {
            let saved = save_config_lkg_snapshot(td.path(), "policy", &b);
            assert!(saved.is_ok());
            let loaded: Option<Value> = load_config_lkg_snapshot(td.path(), "policy");
            assert_eq!(loaded, Some(b));
        }
    }
}
