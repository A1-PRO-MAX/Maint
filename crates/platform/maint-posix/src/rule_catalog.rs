use maint_core::strings::ApprovalMode;

#[derive(Debug, Default, Clone, Copy)]
pub struct PosixRuleCatalogPort;

impl maint_core::PlatformRuleCatalogPort for PosixRuleCatalogPort {
    fn is_supported(&self) -> bool {
        true
    }

    fn builtin_clean_rules(&self) -> Vec<maint_core::RegisteredRuleSpec> {
        vec![
            maint_core::RegisteredRuleSpec {
                id: "posix.os_temp_aged".to_owned(),
                zone_id: maint_core::ZONE_OS_TEMP.to_owned(),
                name: "POSIX /tmp aged files".to_owned(),
                origin: Some(maint_core::PathOriginSpec::Anchor {
                    anchor: maint_core::SemanticAnchor::SystemTemp,
                    rel: String::new(),
                }),
                matcher: maint_core::RuleMatcherSpec::AgedEntries {
                    min_age_days: 7,
                    exclude_regex: String::new(),
                    stale_swap_vhdx_hours: None,
                },
                approval: ApprovalMode::PolicyRule.as_str().to_owned(),
                action_tier: maint_core::config::catalog::ACCESS_TIER_REVERSIBLE_LOCAL.to_owned(),
                cleanable: true,
                min_report_bytes: 1_048_576,
                note: "Aged entries under POSIX SystemTemp".to_owned(),
                ..Default::default()
            },
            maint_core::RegisteredRuleSpec {
                id: "posix.xdg_user_cache".to_owned(),
                zone_id: maint_core::ZONE_CACHES_BLINDSPOT.to_owned(),
                name: "XDG User Cache".to_owned(),
                origin: Some(maint_core::PathOriginSpec::Anchor {
                    anchor: maint_core::SemanticAnchor::UserCache,
                    rel: String::new(),
                }),
                matcher: maint_core::RuleMatcherSpec::DirSize,
                approval: ApprovalMode::ExplicitApprove.as_str().to_owned(),
                action_tier: maint_core::config::catalog::ACCESS_TIER_ELEVATED_SYSTEM.to_owned(),
                cleanable: false,
                min_report_bytes: 16 * 1_048_576,
                note: "XDG_CACHE_HOME footprint audit".to_owned(),
                ..Default::default()
            },
        ]
    }
}
