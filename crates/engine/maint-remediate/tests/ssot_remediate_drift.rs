#![cfg(feature = "full-scanners")]

use maint_core::config::Policy;
use maint_observe::clean_catalog::{BUILTIN_SAFE_CLEAN_RULE_IDS, effective_registered_rules};
use std::collections::BTreeSet;

#[test]
fn cleanup_rules_ssot_matches_clean_catalog() {
    let pol = Policy::default();
    let known_rule_ids: BTreeSet<String> = effective_registered_rules(&pol)
        .into_iter()
        .map(|r| r.id)
        .collect();
    let expected_ids: Vec<(&str, &str)> = maint_remediate::clean::CLEANUP_RULES
        .iter()
        .map(|r| (r.id, r.action_tier))
        .collect();
    assert_eq!(
        expected_ids.as_slice(),
        BUILTIN_SAFE_CLEAN_RULE_IDS,
        "maint_remediate::clean::CLEANUP_RULES drifted from maint_observe::clean_catalog::BUILTIN_SAFE_CLEAN_RULE_IDS"
    );
    for rule in maint_remediate::clean::CLEANUP_RULES {
        assert_eq!(
            rule.action_tier,
            maint_core::config::catalog::ACCESS_TIER_REVERSIBLE_LOCAL
        );
        if !matches!(rule.id, "os.user_temp" | "storage.workspace_caches") {
            assert!(
                known_rule_ids.contains(rule.id),
                "CLEANUP_RULES category `{}` missing from clean_catalog::effective_registered_rules",
                rule.id
            );
        }
    }
}
