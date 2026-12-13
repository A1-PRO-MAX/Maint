use maint_core::config::{CleanCatalogOverrideCfg, Policy};
use maint_core::rules::{
    HostPathEnv, PathOriginSpec, RecognitionZoneSpec, RegisteredRuleSpec, RuleMatcherSpec,
    merge_rule_specs, merge_zone_specs, resolve_origin_path,
};
use maint_win32::{WinKnownFolder, resolve_known_folder_path};
use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;

/// Build [`HostPathEnv`] once per scan/clean pass using live env dirs, `SHGetKnownFolderPath` fallbacks, and SSOT toolchain cache overrides.
#[must_use]
pub fn build_host_path_env(policy: &Policy) -> HostPathEnv {
    let resolve_env_or_known = |env_key: &str, kf: WinKnownFolder| -> PathBuf {
        std::env::var(env_key)
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| resolve_known_folder_path(kf))
            .unwrap_or_default()
    };
    let sys_drv = policy.resolved_system_drive();
    let sys_root = std::env::var("SystemRoot")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| resolve_known_folder_path(WinKnownFolder::Windows))
        .unwrap_or_else(|| PathBuf::from(format!(r"{sys_drv}\Windows")));
    let prog_data = std::env::var("ProgramData")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| resolve_known_folder_path(WinKnownFolder::ProgramData))
        .unwrap_or_else(|| PathBuf::from(format!(r"{sys_drv}\ProgramData")));
    let home = resolve_env_or_known("USERPROFILE", WinKnownFolder::Profile);
    let local_app_low = {
        let env_or_kf = resolve_env_or_known("LOCALAPPDATALOW", WinKnownFolder::LocalAppDataLow);
        if !env_or_kf.as_os_str().is_empty() {
            env_or_kf
        } else if !home.as_os_str().is_empty() {
            home.join(r"AppData\LocalLow")
        } else {
            PathBuf::new()
        }
    };
    let mut env = HostPathEnv {
        home,
        local_app: resolve_env_or_known("LOCALAPPDATA", WinKnownFolder::LocalAppData),
        local_app_low,
        app_data: resolve_env_or_known("APPDATA", WinKnownFolder::RoamingAppData),
        program_data: prog_data,
        sys_root,
        sys_drive: sys_drv,
        dev_root: policy.resolved_dev_drive(),
        env_vars: BTreeMap::new(),
        tool_cache_paths: crate::discovery::probe_tool_cache_paths(),
    };
    env.populate_tool_cache_from_env();
    env
}

mod resolvers;
mod rules_apps;
mod rules_core;
mod rules_system;

pub use rules_apps::OPTIONAL_APP_RULES;
pub use rules_core::CORE_OS_RULES;
pub use rules_system::OPTIONAL_EXT_RULES;

#[cfg(feature = "full-scanners")]
pub use resolvers::discover_rustup_tmp_roots_with_env;
pub use resolvers::{
    ToolchainStoreDirs, resolve_toolchain_store_dirs_with_env,
    resolve_toolchain_store_roots_with_env,
};

/// Compile-time zero-heap path origin descriptor converted lazily into [`PathOriginSpec`].
#[derive(Debug, Clone, Copy)]
pub enum StaticPathOrigin {
    WindowsDir(&'static str),
    LocalAppData(&'static str),
    LocalAppDataLow(&'static str),
    AppData(&'static str),
    ProgramData(&'static str),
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
    fn to_spec(self) -> PathOriginSpec {
        match self {
            Self::WindowsDir(rel) => PathOriginSpec::WindowsDir {
                rel: rel.to_owned(),
            },
            Self::LocalAppData(rel) => PathOriginSpec::LocalAppData {
                rel: rel.to_owned(),
            },
            Self::LocalAppDataLow(rel) => PathOriginSpec::LocalAppDataLow {
                rel: rel.to_owned(),
            },
            Self::AppData(rel) => PathOriginSpec::AppData {
                rel: rel.to_owned(),
            },
            Self::ProgramData(rel) => PathOriginSpec::ProgramData {
                rel: rel.to_owned(),
            },
            Self::UserHome(rel) => PathOriginSpec::UserHome {
                rel: rel.to_owned(),
            },
            Self::DevRoot(rel) => PathOriginSpec::DevRoot {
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
    fn to_spec(self) -> RuleMatcherSpec {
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
    pub trigger_gb: Option<f64>,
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
    approval: "否",
    action_tier: "T1_USER_AUTO_SAFE",
    elevate: false,
    cleanable: false,
    use_phys: false,
    min_report_bytes: 0,
    trigger_gb: None,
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
            trigger_gb: self.trigger_gb,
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

/// Iterate every built-in static rule descriptor (`CORE_OS_RULES` followed by optional ecosystem packs).
pub fn all_static_clean_rules() -> impl Iterator<Item = &'static StaticCleanRule> {
    CORE_OS_RULES
        .iter()
        .chain(OPTIONAL_APP_RULES.iter())
        .chain(OPTIONAL_EXT_RULES.iter())
}

/// Return `true` when `rule` is active under `CleanCatalogOverrideCfg` (`CORE_OS_RULES` are always active).
#[must_use]
pub fn is_static_rule_enabled_for_overrides(
    rule: &StaticCleanRule,
    ov: Option<&CleanCatalogOverrideCfg>,
) -> bool {
    if !rule.enabled {
        return false;
    }
    if rule.is_core_os {
        return true;
    }
    let Some(cfg) = ov else {
        return true;
    };
    if cfg
        .disabled_packs
        .iter()
        .any(|p| p.trim().eq_ignore_ascii_case(rule.pack))
    {
        return false;
    }
    if cfg.disabled_rules.iter().any(|d| {
        let trimmed = d.trim();
        !trimmed.is_empty()
            && (trimmed.eq_ignore_ascii_case(rule.id) || trimmed.eq_ignore_ascii_case(rule.name))
    }) {
        return false;
    }
    if !cfg.enable_packs.is_empty()
        && !cfg
            .enable_packs
            .iter()
            .any(|p| p.trim().eq_ignore_ascii_case(rule.pack))
    {
        return false;
    }
    true
}

/// Borrow the cached built-in declarative rule specs (`OnceLock`-backed; materialized once via shared converter).
#[must_use]
pub fn builtin_registered_rules_slice() -> &'static [RegisteredRuleSpec] {
    static BUILTIN_RULES: std::sync::OnceLock<Vec<RegisteredRuleSpec>> = std::sync::OnceLock::new();
    BUILTIN_RULES
        .get_or_init(|| {
            all_static_clean_rules()
                .map(StaticCleanRule::to_registered_spec)
                .collect()
        })
        .as_slice()
}

fn builtin_enabled_registered_rules_slice() -> &'static [RegisteredRuleSpec] {
    builtin_registered_rules_slice()
}

/// Unified built-in declarative rule specs (`CleanerML`-inspired SSOT covering OS temp, Dev Drive, and blindspots).
#[must_use]
pub fn builtin_registered_rules() -> Vec<RegisteredRuleSpec> {
    builtin_registered_rules_slice().to_vec()
}

/// Effective recognition zones merging built-in defaults with `policy.registered_zones`.
#[must_use]
pub fn effective_recognition_zones(policy: &Policy) -> Vec<RecognitionZoneSpec> {
    merge_zone_specs(&policy.scan_zones, &policy.registered_zones)
}

/// Effective rules merging built-in catalog + internalized manual rules with `policy.registered_rules`.
#[must_use]
pub fn effective_registered_rules(policy: &Policy) -> Vec<RegisteredRuleSpec> {
    effective_registered_rules_with_overrides(policy, None)
}

/// Effective rules honoring both `policy.registered_rules` and `catalog-overrides.local.json` `cleanCatalog` switches.
#[must_use]
pub fn effective_registered_rules_with_overrides(
    policy: &Policy,
    ov: Option<&CleanCatalogOverrideCfg>,
) -> Vec<RegisteredRuleSpec> {
    let ov_active = ov.is_some_and(|c| {
        !c.disabled_packs.is_empty() || !c.disabled_rules.is_empty() || !c.enable_packs.is_empty()
    });
    if !ov_active {
        if policy.registered_rules.is_empty() {
            return builtin_enabled_registered_rules_slice().to_vec();
        }
        return merge_rule_specs(builtin_registered_rules(), &policy.registered_rules);
    }
    let filtered_base: Vec<RegisteredRuleSpec> = all_static_clean_rules()
        .filter(|r| is_static_rule_enabled_for_overrides(r, ov))
        .map(StaticCleanRule::to_registered_spec)
        .collect();
    if policy.registered_rules.is_empty() {
        filtered_base
    } else {
        merge_rule_specs(filtered_base, &policy.registered_rules)
    }
}

/// Zero-clone read-only view of effective rules when no custom `policy.registered_rules` overlay is present.
#[must_use]
pub fn effective_registered_rules_cow(
    policy: &Policy,
) -> std::borrow::Cow<'static, [RegisteredRuleSpec]> {
    if policy.registered_rules.is_empty() {
        std::borrow::Cow::Borrowed(builtin_enabled_registered_rules_slice())
    } else {
        std::borrow::Cow::Owned(effective_registered_rules(policy))
    }
}

/// Visit effective enabled rules without cloning built-in [`RegisteredRuleSpec`] payloads.
pub fn visit_effective_registered_rules(policy: &Policy, f: impl FnMut(&RegisteredRuleSpec)) {
    visit_effective_registered_rules_with_overrides(policy, None, f);
}

/// Visit effective enabled rules honoring optional `cleanCatalog` pack/rule filters without extra clones when unconfigured.
pub fn visit_effective_registered_rules_with_overrides(
    policy: &Policy,
    ov: Option<&CleanCatalogOverrideCfg>,
    mut f: impl FnMut(&RegisteredRuleSpec),
) {
    let ov_active = ov.is_some_and(|c| {
        !c.disabled_packs.is_empty() || !c.disabled_rules.is_empty() || !c.enable_packs.is_empty()
    });
    if ov_active {
        for r in effective_registered_rules_with_overrides(policy, ov) {
            f(&r);
        }
        return;
    }
    let custom = &policy.registered_rules;
    let base = builtin_registered_rules_slice();
    if custom.is_empty() {
        for r in builtin_enabled_registered_rules_slice() {
            f(r);
        }
        return;
    }
    let mut matched_custom = vec![false; custom.len()];
    for br in base {
        let mut override_idx: Option<usize> = None;
        for (i, cr) in custom.iter().enumerate() {
            if cr.id.trim().is_empty() || cr.name.trim().is_empty() {
                continue;
            }
            if br.id.eq_ignore_ascii_case(&cr.id) && br.name.eq_ignore_ascii_case(&cr.name) {
                override_idx = Some(i);
            }
        }
        match override_idx {
            Some(idx) => {
                matched_custom[idx] = true;
                if custom[idx].enabled {
                    f(&custom[idx]);
                }
            }
            None if br.enabled => f(br),
            None => {}
        }
    }
    for (i, cr) in custom.iter().enumerate() {
        if !matched_custom[i]
            && cr.enabled
            && !cr.id.trim().is_empty()
            && !cr.name.trim().is_empty()
        {
            f(cr);
        }
    }
}

/// Canonical built-in `T1_USER_AUTO_SAFE` imperative cleanup category IDs mirrored 1:1 with `maint_remediate::clean::CLEANUP_RULES`.
pub const BUILTIN_SAFE_CLEAN_RULE_IDS: &[(&str, &str)] = &[
    ("A1", "T1_USER_AUTO_SAFE"),
    ("A3", "T1_USER_AUTO_SAFE"),
    ("A4", "T1_USER_AUTO_SAFE"),
    ("A5", "T1_USER_AUTO_SAFE"),
    ("A8", "T1_USER_AUTO_SAFE"),
    ("A10", "T1_USER_AUTO_SAFE"),
    ("A12", "T1_USER_AUTO_SAFE"),
    ("A13", "T1_USER_AUTO_SAFE"),
    ("B4", "T1_USER_AUTO_SAFE"),
    ("A15", "T1_USER_AUTO_SAFE"),
];

/// Complete ordered list of `T1_USER_AUTO_SAFE` cleanup categories combining imperative rules and declarative catalog rules.
#[must_use]
pub fn all_t1_safe_clean_categories(policy: &Policy) -> Vec<String> {
    let mut ids: Vec<String> = Vec::new();
    for &(id, tier) in BUILTIN_SAFE_CLEAN_RULE_IDS {
        if tier == "T1_USER_AUTO_SAFE" && !ids.iter().any(|x| x == id) {
            ids.push(id.to_owned());
        }
    }
    for id in default_safe_clean_categories(policy) {
        if !ids.iter().any(|x| x == &id) {
            ids.push(id);
        }
    }
    ids
}

/// Default safe auto-clean categories (`T1_USER_AUTO_SAFE`, `cleanable = true`) resolved from [`effective_registered_rules`].
#[must_use]
pub fn default_safe_clean_categories(policy: &Policy) -> Vec<String> {
    let mut ids: Vec<String> = Vec::new();
    visit_effective_registered_rules(policy, |rule| {
        if rule.cleanable
            && rule.action_tier == "T1_USER_AUTO_SAFE"
            && !rule.id.trim().is_empty()
            && !ids.iter().any(|x| x == &rule.id)
        {
            ids.push(rule.id.clone());
        }
    });
    if ids.is_empty() {
        vec!["A1".to_owned(), "A3".to_owned()]
    } else {
        ids
    }
}

#[inline]
#[must_use]
pub fn resolve_rule_origin_opt(ori: &PathOriginSpec, env: &HostPathEnv) -> Option<PathBuf> {
    resolve_origin_path(ori, env)
}

/// Build dynamic blindspot directory skip-list from all active zones & resolved rules so custom zones never double-count.
#[must_use]
pub fn collect_blindspot_skip_names(
    zones: &[RecognitionZoneSpec],
    rules: &[RegisteredRuleSpec],
    env: &HostPathEnv,
) -> HashSet<String> {
    let mut skip = HashSet::new();
    for z in zones {
        for s in &z.blindspot_skip_names {
            let clean = s.trim().to_ascii_lowercase();
            if !clean.is_empty() {
                skip.insert(clean);
            }
        }
    }
    for r in rules {
        if let Some(origin) = &r.origin
            && let Some(resolved) = resolve_origin_path(origin, env)
        {
            for base in [&env.home, &env.local_app, &env.app_data] {
                if !base.as_os_str().is_empty()
                    && let Ok(rel) = resolved.strip_prefix(base)
                    && let Some(first) = rel.components().next()
                {
                    let seg = first.as_os_str().to_string_lossy().to_ascii_lowercase();
                    if !seg.is_empty() && seg != ".local" {
                        skip.insert(seg);
                    }
                }
            }
        }
    }
    skip
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_catalog_entries_are_well_formed_and_consistent() {
        for &(id, tier) in BUILTIN_SAFE_CLEAN_RULE_IDS {
            assert_eq!(tier, "T1_USER_AUTO_SAFE");
            assert!(!id.is_empty());
        }
        let builtin = builtin_registered_rules();
        assert!(builtin.len() >= 22);
        for r in &builtin {
            assert!(!r.id.is_empty());
            assert!(!r.name.is_empty());
            assert!(matches!(
                r.action_tier.as_str(),
                "T0_REPORT" | "T1_USER_AUTO_SAFE" | "T2_CONFIRM" | "T3_ELEVATED"
            ));
        }
        let cat_ids: HashSet<&str> = builtin.iter().map(|r| r.id.as_str()).collect();
        assert!(cat_ids.contains("A1"));
        assert!(cat_ids.contains("A3"));
        assert!(cat_ids.contains("B2"));
        assert!(cat_ids.contains("B4"));

        let edge_root = builtin.iter().find(|r| r.name == "浏览器/CEF缓存: Edge");
        assert_eq!(edge_root.map(|r| r.action_tier.as_str()), Some("T0_REPORT"));
        let edge_cache = builtin
            .iter()
            .find(|r| r.name == "Edge 磁盘缓存 (Cache_Data)");
        assert_eq!(
            edge_cache.map(|r| r.action_tier.as_str()),
            Some("T2_CONFIRM")
        );
        assert!(builtin.iter().any(|r| r.name.contains("D3DSCache")));
        assert!(builtin.iter().any(|r| r.name.contains("CrashDumps")));
        assert!(builtin.iter().any(|r| r.name.contains("Bun")));
        assert!(builtin.iter().any(|r| r.name.contains("NuGet")));

        assert!(!CORE_OS_RULES.is_empty());
        assert!(CORE_OS_RULES.iter().all(|r| r.is_core_os));
        assert!(
            OPTIONAL_APP_RULES
                .iter()
                .chain(OPTIONAL_EXT_RULES.iter())
                .all(|r| !r.is_core_os)
        );
        let ov = CleanCatalogOverrideCfg {
            disabled_packs: vec!["core_os".to_owned(), "gpu_nvidia".to_owned()],
            disabled_rules: vec![
                "A1".to_owned(),
                "Bun 离线包缓存 (.bun\\install\\cache)".to_owned(),
            ],
            enable_packs: Vec::new(),
        };
        let filtered = effective_registered_rules_with_overrides(&Policy::default(), Some(&ov));
        assert!(filtered.iter().any(|r| r.name == r"系统 Windows\Temp"));
        assert!(!filtered.iter().any(|r| r.name == "NVIDIA GLCache"));
        assert!(!filtered.iter().any(|r| r.name.contains("Bun")));
    }
}
