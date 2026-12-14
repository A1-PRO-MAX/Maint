//! OS-agnostic agent adapter path expansion and policy catalog resolution.

use maint_core::config::{
    AdapterOverrideSpec, AgentAdapterSpec, Policy, default_agent_catalog_doc,
};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Expand an adapter store/rollout path containing `%APPDATA%`, `~/`, or environment variables.
#[must_use]
pub fn expand_adapter_path(raw: &str, home: &Path, roam_app: &Path) -> PathBuf {
    let trimmed = raw.trim();
    if trimmed.contains("%APPDATA%") || trimmed.contains("%appdata%") {
        let rep = trimmed
            .replace("%APPDATA%", &roam_app.to_string_lossy())
            .replace("%appdata%", &roam_app.to_string_lossy());
        return maint_core::expand_home_and_env(&rep, home);
    }
    maint_core::expand_home_and_env(trimmed, home)
}

fn apply_adapter_overrides(
    adapters: &mut Vec<AgentAdapterSpec>,
    overrides: &BTreeMap<String, AdapterOverrideSpec>,
) {
    if overrides.is_empty() {
        return;
    }
    adapters.retain_mut(|ad| {
        let Some((_, ov)) = overrides
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(&ad.id))
        else {
            return true;
        };
        if ov.enabled == Some(false) {
            return false;
        }
        if let Some(en) = ov.enabled {
            ad.enabled = en;
        }
        if let Some(lzx) = ov.lzx_compress_enabled {
            ad.lzx_compress_enabled = lzx;
        }
        if let Some(d) = ov.archive_compact_days {
            ad.archive_compact_days = d;
        }
        if let Some(d) = ov.archive_prune_days {
            ad.archive_prune_days = d;
        }
        if let Some(d) = ov.log_prune_days {
            ad.log_prune_days = d;
        }
        if let Some(ref comp) = ov.compression {
            ad.compression = Some(comp.clone());
        }
        if !ov.reclaim_rule_overrides.is_empty() {
            ad.reclaim_rules.retain_mut(|rule| {
                let Some((_, r_ov)) = ov
                    .reclaim_rule_overrides
                    .iter()
                    .find(|(rk, _)| rk.eq_ignore_ascii_case(&rule.id))
                else {
                    return true;
                };
                if r_ov.enabled == Some(false) {
                    return false;
                }
                if let Some(age) = r_ov.min_age_days {
                    rule.min_age_days = age;
                }
                if let Some(bytes) = r_ov.min_bytes {
                    rule.min_bytes = bytes;
                }
                if let Some(safe) = r_ov.safe_auto {
                    rule.safe_auto = safe;
                }
                if let Some(req_d) = r_ov.require_distilled_backup {
                    rule.require_distilled_backup = req_d;
                }
                if let Some(ref ak) = r_ov.action_kind {
                    rule.action_kind = ak.clone();
                }
                if let Some(ref excl) = r_ov.exclude_globs {
                    rule.exclude_globs = excl.clone();
                }
                true
            });
        }
        for extra in &ov.extra_reclaim_rules {
            if let Some(slot) = ad
                .reclaim_rules
                .iter_mut()
                .find(|r| r.id.eq_ignore_ascii_case(&extra.id))
            {
                *slot = extra.clone();
            } else {
                ad.reclaim_rules.push(extra.clone());
            }
        }
        true
    });
}

/// Resolve active agent adapters strictly from `policy.agent_adapters` when non-empty,
/// or automatically discover present built-in catalog adapters under `session_governance.adapter_discovery_mode = "auto_present_readonly"`.
#[must_use]
pub fn resolve_effective_adapters_for_home(
    policy: Option<&Policy>,
    home: &Path,
    roam_app: &Path,
    main_dir: Option<&Path>,
) -> Vec<AgentAdapterSpec> {
    let cat_doc = main_dir
        .and_then(|d| maint_core::cached_agent_catalog(d).ok())
        .map(|arc| (*arc).clone())
        .unwrap_or_else(|| default_agent_catalog_doc().clone());
    let configured = policy.map(|p| p.agent_adapters.as_slice()).unwrap_or(&[]);
    let mut out: Vec<AgentAdapterSpec> = if !configured.is_empty() {
        configured
            .iter()
            .filter(|a| a.enabled)
            .cloned()
            .map(|mut a| {
                if let Some(base) = cat_doc
                    .adapters
                    .iter()
                    .find(|d| d.id.eq_ignore_ascii_case(&a.id))
                {
                    if a.parser.is_none() {
                        a.parser = base.parser.clone();
                    }
                    if a.compression.is_none() {
                        a.compression = base.compression.clone();
                    }
                    if a.reclaim_rules.is_empty() {
                        a.reclaim_rules = base.reclaim_rules.clone();
                    }
                }
                a
            })
            .collect()
    } else {
        let auto_present = policy.is_none_or(|p| p.session_governance.is_auto_present_readonly());
        if !auto_present || home.as_os_str().is_empty() {
            return Vec::new();
        }
        cat_doc
            .adapters
            .into_iter()
            .filter(|ad| {
                ad.enabled
                    && ad
                        .store_paths
                        .iter()
                        .chain(ad.archive_dirs.iter())
                        .any(|raw| expand_adapter_path(raw, home, roam_app).exists())
            })
            .collect()
    };

    if let Some(pol) = policy {
        apply_adapter_overrides(&mut out, &pol.session_governance.adapter_overrides);
    }
    out
}

/// Resolve the active platform's `(user_home, user_config_dir)` without cross-OS env fallbacks.
#[must_use]
pub(crate) fn host_user_and_config_dirs() -> (PathBuf, PathBuf) {
    #[cfg(windows)]
    {
        let home = std::env::var("USERPROFILE")
            .map(PathBuf::from)
            .unwrap_or_default();
        let roam = std::env::var("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|_| home.join("AppData").join("Roaming"));
        (home, roam)
    }
    #[cfg(not(windows))]
    {
        let home = std::env::var("HOME").map(PathBuf::from).unwrap_or_default();
        let config = std::env::var("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| home.join(".config"));
        (home, config)
    }
}

/// Resolve active agent adapters from `policy.agent_adapters` (or auto-present host catalog).
#[must_use]
pub fn resolve_effective_adapters(policy: Option<&Policy>) -> Vec<AgentAdapterSpec> {
    let (home, roam) = host_user_and_config_dirs();
    resolve_effective_adapters_for_home(policy, &home, &roam, None)
}
