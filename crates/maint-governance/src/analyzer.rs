//! Cedar-inspired 3-valued Kleene policy algebra & static conflict/shadowing analyzer.
//!
//! Evaluates policy rules with fail-closed `Deny > Indeterminate > Allow` (Forbid-Overrides-Permit)
//! semantics and detects policy contradictions or shadowed prefixes before configuration activation.

use maint_core::config::{DeclarativeConstraintRule, Policy};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// 3-valued Kleene authorization algebra (`Deny` strictly dominates `Allow` and `Indeterminate`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PolicyEffect {
    Allow,
    Deny,
    Indeterminate,
}

impl PolicyEffect {
    /// Compose two policy verdicts under Forbid-Overrides-Permit (monotonic fail-closed lattice).
    #[must_use]
    pub const fn combine_forbid_overrides(self, other: Self) -> Self {
        match (self, other) {
            (Self::Deny, _) | (_, Self::Deny) => Self::Deny,
            (Self::Indeterminate, _) | (_, Self::Indeterminate) => Self::Indeterminate,
            (Self::Allow, Self::Allow) => Self::Allow,
        }
    }

    /// True ONLY when explicitly allowed (fail-closed: `Indeterminate` evaluates to deny).
    #[must_use]
    pub const fn is_explicit_allow(self) -> bool {
        matches!(self, Self::Allow)
    }
}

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
                code: "GOV_EMPTY_PROTECTED_PREFIX",
                severity: "ERROR",
                pointer: format!("/protected_prefixes/{idx}"),
                message: "empty entry in protected_prefixes weakens mutation safelist".to_owned(),
            });
            continue;
        }
        if !seen_prot.insert(norm) {
            findings.push(PolicyConflictFinding {
                code: "GOV_DUPLICATE_PROTECTED_PREFIX",
                severity: "WARN",
                pointer: format!("/protected_prefixes/{idx}"),
                message: format!("duplicate protected_prefix `{raw}` is shadowed"),
            });
        }
    }

    // 2. Check threshold & watermark inversions
    if policy.thresholds.resolved_m1_healthy_gb() < policy.thresholds.resolved_m1_full_gb() {
        findings.push(PolicyConflictFinding {
            code: "GOV_THRESHOLD_INVERSION",
            severity: "ERROR",
            pointer: "/thresholds".to_owned(),
            message: "m1_healthy_gb must be >= m1_full_gb".to_owned(),
        });
    }
    if policy.autogc.watermark_red_gb > 0.0
        && policy.autogc.watermark_yellow_gb > 0.0
        && policy.autogc.watermark_yellow_gb < policy.autogc.watermark_red_gb
    {
        findings.push(PolicyConflictFinding {
            code: "GOV_WATERMARK_INVERSION",
            severity: "ERROR",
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
                    code: "GOV_AUTOGC_SHADOWED_BY_PROTECTED",
                    severity: "WARN",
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
                code: "GOV_EMPTY_RULE_ID",
                severity: "ERROR",
                pointer: format!("/governanceMatrix/declarativeRules/{idx}/id"),
                message: "declarative rule id must not be empty".to_owned(),
            });
        } else if !seen_rules.insert(id_low) {
            findings.push(PolicyConflictFinding {
                code: "GOV_DUPLICATE_RULE_ID",
                severity: "ERROR",
                pointer: format!("/governanceMatrix/declarativeRules/{idx}/id"),
                message: format!("duplicate declarative constraint rule id `{}`", rule.id),
            });
        }
        if !rule.fail_threshold.is_finite() {
            findings.push(PolicyConflictFinding {
                code: "GOV_NON_FINITE_THRESHOLD",
                severity: "ERROR",
                pointer: format!("/governanceMatrix/declarativeRules/{idx}/failThreshold"),
                message: format!("rule `{}` failThreshold must be finite", rule.id),
            });
        }
    }

    let errors = findings.iter().filter(|f| f.severity == "ERROR").count();
    let warnings = findings.iter().filter(|f| f.severity == "WARN").count();
    PolicyConflictReport {
        ok: errors == 0,
        errors,
        warnings,
        findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kleene_forbid_overrides_lattice_is_associative_and_fail_closed() {
        let all = [
            PolicyEffect::Allow,
            PolicyEffect::Deny,
            PolicyEffect::Indeterminate,
        ];
        for a in all {
            for b in all {
                assert_eq!(
                    a.combine_forbid_overrides(b),
                    b.combine_forbid_overrides(a),
                    "must be commutative"
                );
                if a == PolicyEffect::Deny || b == PolicyEffect::Deny {
                    assert_eq!(a.combine_forbid_overrides(b), PolicyEffect::Deny);
                }
                for c in all {
                    assert_eq!(
                        a.combine_forbid_overrides(b).combine_forbid_overrides(c),
                        a.combine_forbid_overrides(b.combine_forbid_overrides(c)),
                        "must be associative"
                    );
                }
            }
        }
        assert!(PolicyEffect::Allow.is_explicit_allow());
        assert!(!PolicyEffect::Deny.is_explicit_allow());
        assert!(!PolicyEffect::Indeterminate.is_explicit_allow());
    }

    #[test]
    fn static_analyzer_detects_shadowed_protected_and_duplicate_rules() {
        let mut pol = Policy {
            protected_prefixes: vec![r"C:\Windows".to_owned(), r"c:/windows".to_owned()],
            ..Default::default()
        };
        pol.thresholds.m1_healthy_gb = 10.0;
        pol.thresholds.m1_full_gb = 20.0;
        let rep = analyze_policy_conflicts(&pol, &[]);
        assert!(!rep.ok);
        assert!(
            rep.findings
                .iter()
                .any(|f| f.code == "GOV_DUPLICATE_PROTECTED_PREFIX")
        );
        assert!(
            rep.findings
                .iter()
                .any(|f| f.code == "GOV_THRESHOLD_INVERSION")
        );
    }
}
