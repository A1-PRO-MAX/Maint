use maint_core::rules::{PathOriginSpec, RegisteredRuleSpec, RuleMatcherSpec, SemanticAnchor};

/// Compile-time zero-heap path origin descriptor converted lazily into [`PathOriginSpec`].
#[derive(Debug, Clone, Copy)]
pub enum StaticPathOrigin {
    SystemRoot(&'static str),
    UserData(&'static str),
    UserDataLow(&'static str),
    UserConfig(&'static str),
    SystemData(&'static str),
    UserHome(&'static str),
    DevRoot(&'static str),
    ToolCache {
        key: &'static str,
        fallback: Option<&'static StaticPathOrigin>,
        sub: &'static str,
    },
}

impl StaticPathOrigin {
    #[inline(never)]
    pub(super) fn to_spec(self) -> PathOriginSpec {
        match self {
            Self::SystemRoot(rel) => PathOriginSpec::Anchor {
                anchor: SemanticAnchor::SystemRoot,
                rel: rel.to_owned(),
            },
            Self::UserData(rel) => PathOriginSpec::Anchor {
                anchor: SemanticAnchor::UserData,
                rel: rel.to_owned(),
            },
            Self::UserDataLow(rel) => {
                let trimmed = rel.trim_start_matches(['\\', '/']);
                let combined = if trimmed.is_empty() {
                    "AppData/LocalLow".to_owned()
                } else {
                    format!("AppData/LocalLow/{trimmed}")
                };
                PathOriginSpec::Anchor {
                    anchor: SemanticAnchor::UserHome,
                    rel: combined,
                }
            }
            Self::UserConfig(rel) => PathOriginSpec::Anchor {
                anchor: SemanticAnchor::UserConfig,
                rel: rel.to_owned(),
            },
            Self::SystemData(rel) => PathOriginSpec::Anchor {
                anchor: SemanticAnchor::SystemData,
                rel: rel.to_owned(),
            },
            Self::UserHome(rel) => PathOriginSpec::Anchor {
                anchor: SemanticAnchor::UserHome,
                rel: rel.to_owned(),
            },
            Self::DevRoot(rel) => PathOriginSpec::Anchor {
                anchor: SemanticAnchor::DevWorkspace,
                rel: rel.to_owned(),
            },
            Self::ToolCache { key, fallback, sub } => PathOriginSpec::ToolCache {
                key: key.to_owned(),
                fallback: fallback.map(|fb| Box::new(fb.to_spec())),
                sub: sub.to_owned(),
            },
        }
    }
}

/// Compile-time zero-heap rule matcher descriptor converted lazily into [`RuleMatcherSpec`].
#[derive(Debug, Clone, Copy)]
pub enum StaticRuleMatcher {
    DirSize,
    AgedEntries {
        min_age_days: u32,
        exclude_regex: &'static str,
        stale_swap_vhdx_hours: Option<u32>,
    },
    KeepNewestSubdirs {
        keep: usize,
    },
    VersionedSubdirs {
        regex: &'static str,
        min_count: usize,
        clean_obsolete: bool,
        numeric_tail: bool,
    },
    AgedLogsAndBackups {
        extensions: &'static [&'static str],
        min_size_bytes: u64,
        min_age_days: u32,
        exclude_path_regex: &'static str,
    },
    RecycleBinQuery,
}

impl StaticRuleMatcher {
    #[inline(never)]
    pub(super) fn to_spec(self) -> RuleMatcherSpec {
        match self {
            Self::DirSize => RuleMatcherSpec::DirSize,
            Self::AgedEntries {
                min_age_days,
                exclude_regex,
                stale_swap_vhdx_hours,
            } => RuleMatcherSpec::AgedEntries {
                min_age_days,
                exclude_regex: exclude_regex.to_owned(),
                stale_swap_vhdx_hours,
            },
            Self::KeepNewestSubdirs { keep } => RuleMatcherSpec::KeepNewestSubdirs { keep },
            Self::VersionedSubdirs {
                regex,
                min_count,
                clean_obsolete,
                numeric_tail,
            } => RuleMatcherSpec::VersionedSubdirs {
                regex: regex.to_owned(),
                min_count,
                clean_obsolete,
                numeric_tail,
                readonly_patterns: Vec::new(),
            },
            Self::AgedLogsAndBackups {
                extensions,
                min_size_bytes,
                min_age_days,
                exclude_path_regex,
            } => RuleMatcherSpec::AgedLogsAndBackups {
                extensions: extensions.iter().map(|s| (*s).to_owned()).collect(),
                min_size_bytes,
                min_age_days,
                exclude_path_regex: exclude_path_regex.to_owned(),
            },
            Self::RecycleBinQuery => RuleMatcherSpec::RecycleBinQuery,
        }
    }
}

/// Typed approval policy semantics mapped 1:1 to canonical wire tags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CleanRuleApproval {
    Always,
    Never,
    PolicyRule,
    ExplicitApprove,
    ReportOnly,
}

impl CleanRuleApproval {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Always => "always",
            Self::Never => "never",
            Self::PolicyRule => "policy_rule",
            Self::ExplicitApprove => "explicit_approve",
            Self::ReportOnly => "report_only",
        }
    }
}

/// Compile-time `const` clean rule descriptor (`0` startup heap allocations / `.text` drop glue).
#[derive(Debug, Clone, Copy)]
pub struct StaticCleanRule {
    pub id: &'static str,
    pub zone_id: &'static str,
    pub name: &'static str,
    pub pack: &'static str,
    pub is_core_os: bool,
    pub origin: Option<StaticPathOrigin>,
    pub matcher: StaticRuleMatcher,
    pub approval: &'static str,
    pub action_tier: &'static str,
    pub elevate: bool,
    pub cleanable: bool,
    pub use_phys: bool,
    pub min_report_bytes: u64,
    pub trigger_gib: Option<f64>,
    pub lock_procs: &'static [&'static str],
    pub requires_capabilities: &'static [&'static str],
    pub detect_paths: &'static [StaticPathOrigin],
    pub service_deps: &'static [&'static str],
    pub note: &'static str,
    pub enabled: bool,
}

pub(super) const DEFAULT_STATIC_RULE: StaticCleanRule = StaticCleanRule {
    id: "",
    zone_id: maint_core::rules::ZONE_CACHES_BLINDSPOT,
    name: "",
    pack: "optional",
    is_core_os: false,
    origin: None,
    matcher: StaticRuleMatcher::DirSize,
    approval: CleanRuleApproval::Never.as_str(),
    action_tier: maint_core::config::catalog::ACCESS_TIER_REVERSIBLE_LOCAL,
    elevate: false,
    cleanable: false,
    use_phys: false,
    min_report_bytes: 0,
    trigger_gib: None,
    lock_procs: &[],
    requires_capabilities: &[],
    detect_paths: &[],
    service_deps: &[],
    note: "",
    enabled: true,
};

impl StaticCleanRule {
    /// Materialize a dynamic [`RegisteredRuleSpec`] through a single shared out-of-line helper.
    #[inline(never)]
    #[must_use]
    pub fn to_registered_spec(&self) -> RegisteredRuleSpec {
        RegisteredRuleSpec {
            id: self.id.to_owned(),
            zone_id: self.zone_id.to_owned(),
            name: self.name.to_owned(),
            origin: self.origin.map(StaticPathOrigin::to_spec),
            matcher: self.matcher.to_spec(),
            approval: self.approval.to_owned(),
            action_tier: self.action_tier.to_owned(),
            elevate: self.elevate,
            cleanable: self.cleanable,
            use_phys: self.use_phys,
            min_report_bytes: self.min_report_bytes,
            trigger_gb: self.trigger_gib,
            lock_procs: self.lock_procs.iter().map(|s| (*s).to_owned()).collect(),
            requires_capabilities: self
                .requires_capabilities
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            detect_paths: self
                .detect_paths
                .iter()
                .copied()
                .map(StaticPathOrigin::to_spec)
                .collect(),
            service_deps: self.service_deps.iter().map(|s| (*s).to_owned()).collect(),
            note: self.note.to_owned(),
            enabled: self.enabled,
        }
    }
}
