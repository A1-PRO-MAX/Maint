mod specs;
mod sync;

pub use specs::{remove_network_stack_spec, run_net_stacks_env, upsert_network_stack_spec};
pub use sync::{
    run_net_stacks_diff, run_net_stacks_rollback_gen, run_net_stacks_status, run_net_stacks_sync,
};

use maint_core::config::{NetworkConfig, Policy, expand_env_vars};
use maint_core::network_stacks::{
    NetworkLkgEntry, NetworkProcessAliasSpec, NetworkRuleProvenance, NetworkSnapshotDiff,
    NetworkStackConflict, NetworkStacksDoc, ResolvedCompanionNetwork, load_admin_network_stacks,
    merge_network_stacks,
};
use maint_core::platform_dto::ProcessAliasSyncItem;
use maint_core::third_party::load_third_party_extensions;
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetStackSummaryRow {
    pub id: String,
    pub owner: String,
    pub scope: String,
    pub enabled: bool,
    pub optional: bool,
    pub priority: i32,
    pub mode: String,
    pub effective_process_names: Vec<String>,
    pub process_aliases: Vec<NetworkProcessAliasSpec>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetStacksReport {
    pub ok: bool,
    pub action: String,
    pub dry_run: bool,
    pub persisted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub storage_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_profile_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_profile_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lkg_profile_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compiled_sha256: Option<String>,
    pub in_sync: bool,
    pub profile_updated: bool,
    pub stacks: Vec<NetStackSummaryRow>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub provenance: Vec<NetworkRuleProvenance>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub conflicts: Vec<NetworkStackConflict>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub merge_warnings: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub alias_sync: Vec<ProcessAliasSyncItem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_env: Option<ResolvedCompanionNetwork>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hot_reload_signaled: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diff: Option<NetworkSnapshotDiff>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub lkg_history: Vec<NetworkLkgEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compiled_generation: Option<u64>,
}

fn expand_candidate_path(raw: &str, proxy_root: &Path, setup_dir: &Path) -> Option<PathBuf> {
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    let rep = t
        .replace("%PROXY_SETUP%", &setup_dir.display().to_string())
        .replace("%PROXY_ROOT%", &proxy_root.display().to_string());
    let exp = expand_env_vars(&rep);
    (!exp.trim().is_empty()).then(|| PathBuf::from(exp.trim()))
}

pub fn load_merged_network_stacks(
    main_dir: &Path,
    out_dir: &Path,
) -> (NetworkStacksDoc, BTreeSet<String>, Vec<String>) {
    let admin = load_admin_network_stacks(main_dir);
    let admin_ids: BTreeSet<String> = admin
        .stacks
        .iter()
        .map(|s| s.id.trim().to_ascii_lowercase())
        .collect();
    let ext = load_third_party_extensions(out_dir);
    let (merged, warnings) = merge_network_stacks(&admin, &ext.network_stacks);
    (merged, admin_ids, warnings)
}

pub fn resolve_policy_upstream_port(net_cfg: &NetworkConfig) -> u16 {
    net_cfg.resolve_proxy_ports().0
}

pub fn resolve_active_and_base_profiles(
    main_dir: &Path,
    net_cfg: &NetworkConfig,
    merged: &NetworkStacksDoc,
) -> (Option<PathBuf>, Option<PathBuf>) {
    let setup_dir = net_cfg.resolved_proxy_setup_dir_in(main_dir);
    let proxy_root = if net_cfg.profile.proxy_root.trim().is_empty() {
        setup_dir
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| setup_dir.clone())
    } else {
        PathBuf::from(expand_env_vars(net_cfg.profile.proxy_root.trim()))
    };

    let active_opt = net_cfg
        .profile
        .supervisor_policy
        .bridge_profile_candidates
        .iter()
        .filter_map(|raw| expand_candidate_path(raw, &proxy_root, &setup_dir))
        .find(|p| p.is_file())
        .or_else(|| {
            net_cfg
                .profile
                .supervisor_policy
                .bridge_profile_candidates
                .first()
                .and_then(|raw| expand_candidate_path(raw, &proxy_root, &setup_dir))
        });

    let base_opt = if !merged.base_profile_path.trim().is_empty() {
        expand_candidate_path(&merged.base_profile_path, &proxy_root, &setup_dir)
    } else if let Some(ref active) = active_opt {
        let base_sidecar = PathBuf::from(format!("{}.base", active.display()));
        if base_sidecar.is_file() {
            Some(base_sidecar)
        } else if active.is_file() {
            Some(active.clone())
        } else {
            None
        }
    } else {
        None
    };

    (active_opt, base_opt)
}

pub(super) fn lkg_sidecar_path(active: &Path) -> PathBuf {
    PathBuf::from(format!("{}.lkg", active.display()))
}

pub(super) fn base_sidecar_path(active: &Path) -> PathBuf {
    PathBuf::from(format!("{}.base", active.display()))
}

pub(super) fn build_stack_rows(
    doc: &NetworkStacksDoc,
    admin_ids: &BTreeSet<String>,
) -> Vec<NetStackSummaryRow> {
    let mut rows: Vec<NetStackSummaryRow> = doc
        .stacks
        .iter()
        .map(|s| {
            let scope = if admin_ids.contains(&s.id.trim().to_ascii_lowercase()) {
                "admin"
            } else {
                "user"
            };
            let mode = match s.mode {
                maint_core::NetworkRouteMode::DirectFirst => "direct_first",
                maint_core::NetworkRouteMode::ProxyFirst => "proxy_first",
                maint_core::NetworkRouteMode::DirectOnly => "direct_only",
                maint_core::NetworkRouteMode::Custom => "custom",
            };
            NetStackSummaryRow {
                id: s.id.clone(),
                owner: s.resolved_owner().to_owned(),
                scope: scope.to_owned(),
                enabled: s.enabled,
                optional: s.optional,
                priority: s.priority,
                mode: mode.to_owned(),
                effective_process_names: s.effective_rule_process_names(),
                process_aliases: s.process_aliases.clone(),
            }
        })
        .collect();
    rows.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
    rows
}

pub(super) fn signal_daemons_reload(main_dir: &Path, policy: &Policy) -> Value {
    crate::config::signal_daemons_reload_json(main_dir, policy)
}

pub(super) fn active_opt_ref_str(
    merged: &NetworkStacksDoc,
    main_dir: &Path,
    net_cfg: &NetworkConfig,
) -> Option<String> {
    let (active_opt, _) = resolve_active_and_base_profiles(main_dir, net_cfg, merged);
    active_opt.map(|p| lkg_sidecar_path(&p).display().to_string())
}
