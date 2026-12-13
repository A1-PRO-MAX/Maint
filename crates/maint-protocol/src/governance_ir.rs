//! Declarative Governance Rule IR contract bindings to [`crate::operation_ir::OPERATION_REGISTRY`].

pub use maint_core::config::{
    AuditMetricBag, CompareOp, DeclarativeConstraintRule, evaluate_declarative_rule,
};

use crate::operation_ir::OPERATION_REGISTRY;

/// Validate that every declarative governance rule's optional `remediation_op_id`
/// resolves to a registered operation inside [`OPERATION_REGISTRY`].
#[must_use]
pub fn validate_declarative_rule_bindings(rules: &[DeclarativeConstraintRule]) -> Vec<String> {
    let mut errors = Vec::new();
    for rule in rules {
        if rule.id.trim().is_empty() {
            errors.push("declarative rule has empty id".to_owned());
        }
        if rule.metric_key.trim().is_empty() {
            errors.push(format!(
                "declarative rule `{}` has empty metricKey",
                rule.id
            ));
        }
        if let Some(op_id) = rule.remediation_op_id.as_deref().map(str::trim)
            && !op_id.is_empty()
            && !OPERATION_REGISTRY.iter().any(|d| d.id == op_id)
        {
            errors.push(format!(
                "declarative rule `{}` references unknown remediationOpId `{op_id}`",
                rule.id
            ));
        }
    }
    errors
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declarative_rule_binding_validates_known_and_rejects_unknown_op_id() {
        let good = DeclarativeConstraintRule {
            id: "CON-CUSTOM-QUARANTINE".to_owned(),
            metric_key: "quarantine.total_mb".to_owned(),
            op: CompareOp::Lte,
            warn_threshold: Some(1024.0),
            fail_threshold: 2048.0,
            severity: "S2_MEDIUM".to_owned(),
            action_tier: "T1_USER_AUTO_SAFE".to_owned(),
            remediation_op_id: Some("remediate.purge_quarantine".to_owned()),
            description: "Keep quarantine footprint bounded".to_owned(),
        };
        assert!(validate_declarative_rule_bindings(std::slice::from_ref(&good)).is_empty());

        let mut bad = good;
        bad.remediation_op_id = Some("remediate.does_not_exist".to_owned());
        let errs = validate_declarative_rule_bindings(&[bad]);
        assert_eq!(errs.len(), 1);
        assert!(errs[0].contains("does_not_exist"));
    }
}
