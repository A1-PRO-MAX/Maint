use super::{
    NetStacksReport, build_stack_rows, load_merged_network_stacks, resolve_policy_upstream_port,
    run_net_stacks_status, signal_daemons_reload,
};
use crate::governance_gate::{OpsMutationGateReq, authorize_ops_mutation_with_policy_req};
use anyhow::Result;
use maint_core::AccessTier;
use maint_core::config::{NetworkConfig, OutPaths, Policy};
use maint_core::network_stacks::{
    NetworkStackSpec, load_admin_network_stacks, resolve_companion_network_env,
    save_admin_network_stacks_local, validate_network_stack_spec,
};
use maint_core::third_party::{load_third_party_extensions, save_third_party_extensions};
use std::path::Path;

pub fn upsert_network_stack_spec(
    main_dir: &Path,
    out_dir: &Path,
    policy: &Policy,
    net_cfg: &NetworkConfig,
    spec: NetworkStackSpec,
    user_scope: bool,
    dry_run: bool,
) -> Result<NetStacksReport> {
    validate_network_stack_spec(&spec, user_scope)?;
    let (storage_path, persisted) = if user_scope {
        let mut ext = load_third_party_extensions(out_dir);
        ext.network_stacks
            .retain(|s| !s.id.eq_ignore_ascii_case(&spec.id));
        ext.network_stacks.push(spec);
        let p = OutPaths::new(out_dir).third_party_extensions();
        if !dry_run {
            let _receipt = authorize_ops_mutation_with_policy_req(
                policy,
                Some(out_dir),
                OpsMutationGateReq {
                    ctx: None,
                    action_name: "net_stacks.register",
                    required_tier: AccessTier::ReversibleLocal,
                    approve: true,
                    target_paths: std::slice::from_ref(&p),
                    requires_safelist: false,
                },
            )?;
            save_third_party_extensions(out_dir, &ext)?;
        }
        (p, !dry_run)
    } else {
        let mut doc = load_admin_network_stacks(main_dir);
        doc.stacks.retain(|s| !s.id.eq_ignore_ascii_case(&spec.id));
        doc.stacks.push(spec);
        let p = maint_core::HomePaths::new(main_dir).network_local();
        if !dry_run {
            let _receipt = authorize_ops_mutation_with_policy_req(
                policy,
                Some(out_dir),
                OpsMutationGateReq {
                    ctx: None,
                    action_name: "net_stacks.register",
                    required_tier: AccessTier::ElevatedSystem,
                    approve: true,
                    target_paths: std::slice::from_ref(&p),
                    requires_safelist: false,
                },
            )?;
            save_admin_network_stacks_local(main_dir, &doc)?;
        }
        (p, !dry_run)
    };
    let hot_reload = (!dry_run).then(|| signal_daemons_reload(main_dir, policy));
    let mut rep = run_net_stacks_status(main_dir, out_dir, net_cfg)?;
    rep.action = "register".to_owned();
    rep.dry_run = dry_run;
    rep.persisted = persisted;
    rep.storage_path = Some(storage_path.display().to_string());
    rep.hot_reload_signaled = hot_reload;
    Ok(rep)
}

pub fn remove_network_stack_spec(
    main_dir: &Path,
    out_dir: &Path,
    policy: &Policy,
    net_cfg: &NetworkConfig,
    id: &str,
    user_scope: bool,
    dry_run: bool,
) -> Result<NetStacksReport> {
    let target = id.trim();
    let (storage_path, existed, persisted) = if user_scope {
        let mut ext = load_third_party_extensions(out_dir);
        let before = ext.network_stacks.len();
        ext.network_stacks
            .retain(|s| !s.id.eq_ignore_ascii_case(target));
        let changed = ext.network_stacks.len() != before;
        let p = OutPaths::new(out_dir).third_party_extensions();
        if changed && !dry_run {
            let _receipt = authorize_ops_mutation_with_policy_req(
                policy,
                Some(out_dir),
                OpsMutationGateReq {
                    ctx: None,
                    action_name: "net_stacks.remove",
                    required_tier: AccessTier::ReversibleLocal,
                    approve: true,
                    target_paths: std::slice::from_ref(&p),
                    requires_safelist: false,
                },
            )?;
            save_third_party_extensions(out_dir, &ext)?;
        }
        (p, changed, changed && !dry_run)
    } else {
        let mut doc = load_admin_network_stacks(main_dir);
        let before = doc.stacks.len();
        doc.stacks.retain(|s| !s.id.eq_ignore_ascii_case(target));
        let changed = doc.stacks.len() != before;
        let p = maint_core::HomePaths::new(main_dir).network_local();
        if changed && !dry_run {
            let _receipt = authorize_ops_mutation_with_policy_req(
                policy,
                Some(out_dir),
                OpsMutationGateReq {
                    ctx: None,
                    action_name: "net_stacks.remove",
                    required_tier: AccessTier::ElevatedSystem,
                    approve: true,
                    target_paths: std::slice::from_ref(&p),
                    requires_safelist: false,
                },
            )?;
            save_admin_network_stacks_local(main_dir, &doc)?;
        }
        (p, changed, changed && !dry_run)
    };
    let hot_reload = persisted.then(|| signal_daemons_reload(main_dir, policy));
    let mut rep = run_net_stacks_status(main_dir, out_dir, net_cfg)?;
    rep.ok = existed;
    rep.action = "remove".to_owned();
    rep.dry_run = dry_run;
    rep.persisted = persisted;
    rep.storage_path = Some(storage_path.display().to_string());
    rep.hot_reload_signaled = hot_reload;
    Ok(rep)
}

pub fn run_net_stacks_env(
    main_dir: &Path,
    out_dir: &Path,
    net_cfg: &NetworkConfig,
    id: &str,
) -> Result<NetStacksReport> {
    let (merged, admin_ids, merge_warnings) = load_merged_network_stacks(main_dir, out_dir);
    let upstream_port = resolve_policy_upstream_port(net_cfg);
    let resolved = resolve_companion_network_env(id, upstream_port, &merged);
    Ok(NetStacksReport {
        ok: resolved.is_some(),
        action: "env".to_owned(),
        dry_run: true,
        persisted: false,
        storage_path: None,
        active_profile_path: None,
        base_profile_path: None,
        lkg_profile_path: None,
        active_sha256: None,
        compiled_sha256: None,
        in_sync: true,
        profile_updated: false,
        stacks: build_stack_rows(&merged, &admin_ids),
        provenance: Vec::new(),
        conflicts: Vec::new(),
        merge_warnings,
        alias_sync: Vec::new(),
        resolved_env: resolved,
        hot_reload_signaled: None,
        diff: None,
        lkg_history: Vec::new(),
        compiled_generation: None,
    })
}
