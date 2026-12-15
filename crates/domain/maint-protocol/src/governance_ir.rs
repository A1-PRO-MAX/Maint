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
