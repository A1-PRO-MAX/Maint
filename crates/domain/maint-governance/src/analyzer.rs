//! Cedar-inspired 3-valued Kleene policy algebra & static conflict/shadowing analyzer.
//!
//! Evaluates policy rules with fail-closed `Deny > Indeterminate > Allow` (Forbid-Overrides-Permit)
//! semantics and detects policy contradictions or shadowed prefixes before configuration activation.

use maint_core::config::{DeclarativeConstraintRule, Policy};
use maint_core::config_plane::validate_policy_contract;
pub use maint_governance_core::PolicyEffect;
use maint_primitives::{PathStyle, strings};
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

fn normalize_prefix_for_style(raw: &str, style: PathStyle) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let stripped = if style.sep == '\\' {
        trimmed
            .strip_prefix(r"\\?\")
            .or_else(|| trimmed.strip_prefix("//?/"))
            .unwrap_or(trimmed)
    } else {
        trimmed
    };
    let mut out = String::with_capacity(stripped.len());
    for ch in stripped.chars() {
        let mapped = if style.alt_sep == Some(ch) {
            style.sep
        } else if !style.case_sensitive {
            ch.to_ascii_lowercase()
        } else {
            ch
        };
        out.push(mapped);
    }
    while out.len() > 1 && out.ends_with(style.sep) {
        if style.sep == '\\' && out.len() == 3 && out.as_bytes()[1] == b':' {
            break;
        }
        out.pop();
    }
    out
}

/// Statically analyze [`Policy`] and optional declarative rules for contradictions, shadowing, and inversions.
#[must_use]
pub fn analyze_policy_conflicts(
    policy: &Policy,
    declarative_rules: &[DeclarativeConstraintRule],
) -> PolicyConflictReport {
    let mut findings = Vec::new();
    let style = PathStyle::for_separator(std::path::MAIN_SEPARATOR);

    // 1. Check protected_prefixes hygiene & duplicate shadowing
    let mut seen_prot = BTreeSet::new();
    for (idx, raw) in policy.protected_prefixes.iter().enumerate() {
        let entry_style = if style.case_sensitive {
            PathStyle::for_path_hint(raw, std::path::MAIN_SEPARATOR)
        } else {
            style
        };
        let norm = normalize_prefix_for_style(raw, entry_style);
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

    // 2. Reuse `maint-core::config_plane::validate_policy_contract` for threshold & watermark inversions
    let contract_report = validate_policy_contract(policy);
    for violation in contract_report.violations {
        if violation.severity != strings::RULE_SEVERITY_ERROR {
            continue;
        }
        let code = match violation.code.as_str() {
            "E_THRESHOLD_INVERSION" => strings::GOV_CODE_THRESHOLD_INVERSION,
            "E_WATERMARK_INVERSION" => strings::GOV_CODE_WATERMARK_INVERSION,
            _ => continue,
        };
        findings.push(PolicyConflictFinding {
            code,
            severity: strings::RULE_SEVERITY_ERROR,
            pointer: violation.pointer,
            message: violation.message,
        });
    }

    // 3. Check storage reclaim custom path rules shadowed by protected_prefixes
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
                        "storage reclaim rule `{}` target `{path}` is shadowed by protected_prefixes (Deny overrides Allow)",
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
