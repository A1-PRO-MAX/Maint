//! Cedar-inspired 3-valued Kleene policy algebra & static conflict/shadowing analyzer.
//!
//! Evaluates policy rules with fail-closed `Deny > Indeterminate > Allow` (Forbid-Overrides-Permit)
//! semantics and detects policy contradictions or shadowed prefixes before configuration activation.

use maint_core::config::{DeclarativeConstraintRule, Policy};
pub use maint_governance_core::PolicyEffect;
use maint_primitives::strings;
use serde::Serialize;
use std::collections::BTreeSet;

/// Static conflict or shadowing diagnostic discovered prior to policy activation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyConflictFinding {
    pub code: &'static str,
    pub severity: &'static str,
    pub pointer: String,
    pub message: String,
}

/// Static policy conflict analysis summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyConflictReport {
    pub ok: bool,
    pub errors: usize,
    pub warnings: usize,
    pub findings: Vec<PolicyConflictFinding>,
}

/// Statically analyze [`Policy`] and optional declarative rules for contradictions, shadowing, and inversions.
#[must_use]
pub fn analyze_policy_conflicts(
    policy: &Policy,
    declarative_rules: &[DeclarativeConstraintRule],
) -> PolicyConflictReport {
    let mut findings = Vec::new();

    // 1. Check protected_prefixes hygiene & duplicate shadowing
    let mut seen_prot = BTreeSet::new();
    for (idx, raw) in policy.protected_prefixes.iter().enumerate() {
        let norm = raw.trim().replace('/', "\\").to_ascii_lowercase();
        if norm.is_empty() {
            findings.push(PolicyConflictFinding {
                code: strings::GOV_CODE_EMPTY_PROTECTED_PREFIX,
                severity: strings::RULE_SEVERITY_ERROR,
                pointer: format!("/protected_prefixes/{idx}"),
                message: "empty entry in protected_prefixes weakens mutation safelist".to_owned(),
            });
            continue;
        }
        if !seen_prot.insert(norm) {
            findings.push(PolicyConflictFinding {
                code: strings::GOV_CODE_DUPLICATE_PROTECTED_PREFIX,
                severity: strings::RULE_SEVERITY_WARN,
                pointer: format!("/protected_prefixes/{idx}"),
                message: format!("duplicate protected_prefix `{raw}` is shadowed"),
            });
        }
    }

    // 2. Check threshold & watermark inversions
    if policy.thresholds.resolved_m1_healthy_gb() < policy.thresholds.resolved_m1_full_gb() {
        findings.push(PolicyConflictFinding {
            code: strings::GOV_CODE_THRESHOLD_INVERSION,
            severity: strings::RULE_SEVERITY_ERROR,
            pointer: "/thresholds".to_owned(),
            message: "m1_healthy_gb must be >= m1_full_gb".to_owned(),
        });
    }
    if policy.autogc.watermark_red_gb > 0.0
        && policy.autogc.watermark_yellow_gb > 0.0
        && policy.autogc.watermark_yellow_gb < policy.autogc.watermark_red_gb
    {
        findings.push(PolicyConflictFinding {
            code: strings::GOV_CODE_WATERMARK_INVERSION,
            severity: strings::RULE_SEVERITY_ERROR,
            pointer: "/autogc".to_owned(),
            message: "autogc.watermark_yellow_gb must be >= watermark_red_gb".to_owned(),
        });
    }

    // 3. Check AutoGC custom path rules shadowed by protected_prefixes
    for (idx, rule) in policy.registered_autogc_paths.iter().enumerate() {
        if !rule.enabled {
            continue;
        }
        if let maint_core::rules::PathOriginSpec::Absolute { ref path } = rule.origin {
            let target_p = std::path::Path::new(path);
            if !path.trim().is_empty() && policy.ensure_unprotected(target_p).is_err() {
                findings.push(PolicyConflictFinding {
                    code: strings::GOV_CODE_AUTOGC_SHADOWED_BY_PROTECTED,
                    severity: strings::RULE_SEVERITY_WARN,
                    pointer: format!("/registered_autogc_paths/{idx}"),
                    message: format!(
                        "AutoGC rule `{}` target `{path}` is shadowed by protected_prefixes (Deny overrides Allow)",
                        rule.id
                    ),
                });
            }
        }
    }

    // 4. Check declarative constraint rule duplicate IDs & invalid thresholds
    let mut seen_rules = BTreeSet::new();
    for (idx, rule) in declarative_rules.iter().enumerate() {
        let id_low = rule.id.trim().to_ascii_lowercase();
        if id_low.is_empty() {
            findings.push(PolicyConflictFinding {
                code: strings::GOV_CODE_EMPTY_RULE_ID,
                severity: strings::RULE_SEVERITY_ERROR,
                pointer: format!("/governanceMatrix/declarativeRules/{idx}/id"),
                message: "declarative rule id must not be empty".to_owned(),
            });
        } else if !seen_rules.insert(id_low) {
            findings.push(PolicyConflictFinding {
                code: strings::GOV_CODE_DUPLICATE_RULE_ID,
                severity: strings::RULE_SEVERITY_ERROR,
                pointer: format!("/governanceMatrix/declarativeRules/{idx}/id"),
                message: format!("duplicate declarative constraint rule id `{}`", rule.id),
            });
        }
        if !rule.fail_threshold.is_finite() {
            findings.push(PolicyConflictFinding {
                code: strings::GOV_CODE_NON_FINITE_THRESHOLD,
                severity: strings::RULE_SEVERITY_ERROR,
                pointer: format!("/governanceMatrix/declarativeRules/{idx}/failThreshold"),
                message: format!("rule `{}` failThreshold must be finite", rule.id),
            });
        }
    }

    let errors = findings
        .iter()
        .filter(|finding| finding.severity == strings::RULE_SEVERITY_ERROR)
        .count();
    let warnings = findings
        .iter()
        .filter(|finding| finding.severity == strings::RULE_SEVERITY_WARN)
        .count();
    PolicyConflictReport {
        ok: errors == 0,
        errors,
        warnings,
        findings,
    }
}
