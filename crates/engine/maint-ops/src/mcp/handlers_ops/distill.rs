#[cfg(windows)]
use super::remediate::MaintainArgs;
#[cfg(windows)]
use crate::mcp::{DispatchErr, ToolRpcErr, cached_policy_or_default, map_error_envelope};
#[cfg(windows)]
use maint_remediate::plan_engine::{SessionLifecyclePlanOpts, run_session_lifecycle_op};
#[cfg(windows)]
use maint_remediate::sessions_pipeline::{
    SessionLifecycleOpts, UnifiedPipelineOpts, run_session_lifecycle_tick, run_unified_pipeline,
};
#[cfg(windows)]
use serde_json::{Value, json};
#[cfg(windows)]
use std::path::{Path, PathBuf};

#[cfg(windows)]
pub(super) fn handle_distill_action(
    parsed: MaintainArgs,
    main_dir: &Path,
    out_dir: &Path,
    allow_mut: bool,
) -> std::result::Result<Value, DispatchErr> {
    let mode = parsed.mode.as_deref().unwrap_or("audit");
    let policy = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .map(|s| s.policy)
        .unwrap_or_else(|_| cached_policy_or_default(main_dir));
    if matches!(mode, "export-ir" | "seal" | "restore") {
        let sources: Vec<PathBuf> = parsed
            .sources
            .unwrap_or_default()
            .into_iter()
            .map(PathBuf::from)
            .collect();
        let res = run_session_lifecycle_op(&SessionLifecyclePlanOpts {
            out_dir,
            policy: &policy,
            mode,
            agent: parsed.agent.as_deref(),
            session_id: parsed.session_id.as_deref(),
            archive_id: parsed.archive_id.as_deref(),
            query: parsed.query.as_deref(),
            sources: &sources,
            allow_mut,
        })?;
        return Ok(res);
    }
    if parsed.lifecycle_auto.unwrap_or(false)
        || parsed.agents.as_ref().is_some_and(|a| !a.is_empty())
        || parsed
            .reclaim_categories
            .as_ref()
            .is_some_and(|c| !c.is_empty())
        || parsed.include_l1_compact.is_some()
        || parsed.include_l4_seal.is_some()
        || parsed.sync_memory_bridge.is_some()
        || parsed.subagent_gc_mode.is_some()
        || parsed.subagent_min_age_days.is_some()
        || parsed.backfill_fts_limit.is_some()
        || parsed.force_interval.unwrap_or(false)
    {
        let mut agents = parsed.agents.unwrap_or_default();
        if agents.is_empty()
            && let Some(a) = parsed
                .agent
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            agents.push(a.to_owned());
        }
        let reclaim_cats = parsed.reclaim_categories.unwrap_or_default();
        let lifecycle_auto = parsed.lifecycle_auto.unwrap_or(false);
        let home = maint_core::host_user_dirs().home;
        let mtx = maint_core::sync::named_mutex_key(maint_core::config::catalog::IPC_MUTEX_DISTILL);
        let rep = crate::services::with_named_mutex(&mtx, 15_000, || {
            run_session_lifecycle_tick(&SessionLifecycleOpts {
                main_dir,
                home: &home,
                out_dir,
                policy: &policy,
                dry_run: !allow_mut,
                approve: allow_mut,
                lifecycle_auto,
                force_interval: parsed.force_interval.unwrap_or(false),
                skip_gateway: parsed.skip_gateway.unwrap_or(false),
                full_ledger_sync: parsed.full_ledger_sync.unwrap_or(false),
                skip_ledger_write: false,
                mode_override: parsed.mode.as_deref(),
                target_agents: &agents,
                reclaim_categories: &reclaim_cats,
                include_l1_compact: parsed.include_l1_compact,
                include_l4_seal: parsed.include_l4_seal,
                sync_memory_bridge: parsed.sync_memory_bridge,
                subagent_gc_mode_override: parsed.subagent_gc_mode.as_deref(),
                subagent_min_age_override: parsed.subagent_min_age_days,
                backfill_fts_limit: parsed.backfill_fts_limit,
            })
        })?;
        return maint_core::to_json_value(rep)
            .map_err(|e| DispatchErr::Tool(ToolRpcErr::new(map_error_envelope(e.into()))));
    }
    let eff_mode = match mode {
        "audit" => mode,
        "distill" | "clean" => {
            if allow_mut {
                mode
            } else {
                "audit"
            }
        }
        other => {
            return Err(DispatchErr::Protocol(
                -32602,
                format!("unknown maint_remediate(distill) mode `{other}`"),
            ));
        }
    };
    let home = maint_core::host_user_dirs().home;
    let mtx = maint_core::sync::named_mutex_key(maint_core::config::catalog::IPC_MUTEX_DISTILL);
    let rep = crate::services::with_named_mutex(&mtx, 15_000, || {
        run_unified_pipeline(&UnifiedPipelineOpts {
            mode: eff_mode,
            home: &home,
            out_dir,
            policy_cfg: &policy.agent_storage_governance,
            main_dir: Some(main_dir),
            policy: Some(&policy),
            skip_gateway: parsed.skip_gateway.unwrap_or(false),
            usage_csv_file: None,
            full_ledger_sync: parsed.full_ledger_sync.unwrap_or(false),
        })
    })?;
    let mut val = maint_core::to_json_value(rep)
        .map_err(|e| DispatchErr::Tool(ToolRpcErr::new(map_error_envelope(e.into()))))?;
    if let Some(obj) = val.as_object_mut()
        && let Some(paths) = obj.get("lzxPendingPaths").and_then(Value::as_array)
    {
        let count = paths.len();
        obj.insert("lzxPendingCount".to_owned(), json!(count));
        obj.remove("lzxPendingPaths");
    }
    Ok(val)
}
