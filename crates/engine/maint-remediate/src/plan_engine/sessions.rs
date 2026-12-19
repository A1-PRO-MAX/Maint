use crate::sessions_pipeline::{UnifiedPipelineOpts, run_unified_pipeline};
use maint_core::OutPaths;
use maint_core::UtcTimestamp;
use maint_core::config::Policy;
use maint_core::config::catalog::{ACCESS_TIER_ELEVATED_SYSTEM, ACCESS_TIER_REVERSIBLE_LOCAL};
use maint_core::error::{MaintError, Result};
use maint_sessions::archive::{
    SealColdSessionOpts, SealedArchiveReceipt, restore_cold_session, seal_cold_session,
};
use maint_sessions::catalog::{
    export_normalized_ir_jsonl, list_active_cold_candidates, open_sessions_catalog_readonly,
    resolve_session_source_paths, search_sessions_fts,
};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};

use super::builder::PlanStep;
use super::{
    PLAN_KIND_LZX_COMPRESS, PLAN_KIND_QUARANTINE_CLEAN, PLAN_KIND_SEAL_COLD_ARCHIVE,
    PLAN_KIND_XPRESS4K_COMPRESS,
};

pub struct SessionLifecyclePlanOpts<'a> {
    pub mode: &'a str,
    pub out_dir: &'a Path,
    pub policy: &'a Policy,
    pub agent: Option<&'a str>,
    pub session_id: Option<&'a str>,
    pub archive_id: Option<&'a str>,
    pub query: Option<&'a str>,
    pub sources: &'a [PathBuf],
    pub allow_mut: bool,
}

pub(super) fn parse_seal_action_id<'a>(
    action_id: &'a str,
    fallback_id: &'a str,
) -> (&'a str, &'a str) {
    let trimmed = action_id.strip_prefix("seal:").unwrap_or(action_id);
    if let Some((agent, sid)) = trimmed.split_once(':') {
        let a = if agent.trim().is_empty() {
            "unknown"
        } else {
            agent.trim()
        };
        let s = if sid.trim().is_empty() {
            fallback_id
        } else {
            sid.trim()
        };
        (a, s)
    } else {
        ("unknown", fallback_id)
    }
}

pub(super) fn append_session_plan_steps(
    main_dir: &Path,
    out_dir: &Path,
    policy: &Policy,
    include_cold_seal: Option<bool>,
    reclaim_categories: &[String],
    steps: &mut Vec<PlanStep>,
    next_idx: &mut usize,
) {
    let home = maint_core::host_user_dirs().home;
    let Ok(summary) = run_unified_pipeline(&UnifiedPipelineOpts {
        mode: "audit",
        home: &home,
        out_dir,
        policy_cfg: &policy.agent_storage_governance,
        main_dir: Some(main_dir),
        policy: Some(policy),
        skip_gateway: true,
        usage_csv_file: None,
        full_ledger_sync: false,
    }) else {
        return;
    };

    let cat_match = |cat: &str| -> bool {
        reclaim_categories.is_empty()
            || reclaim_categories
                .iter()
                .any(|c| c.eq_ignore_ascii_case(cat))
    };
    let already_targeted = |existing: &[PlanStep], path: &str| -> bool {
        existing
            .iter()
            .any(|s| s.target_path.eq_ignore_ascii_case(path))
    };

    for cand in &summary.reclaim_candidates {
        if !cat_match(&cand.rule_id) || already_targeted(steps, &cand.path) {
            continue;
        }
        let p = Path::new(&cand.path);
        if cand.action_kind == PLAN_KIND_QUARANTINE_CLEAN && cand.safe_auto {
            if policy.ensure_safe_to_delete_tree(p).is_err() {
                continue;
            }
            steps.push(PlanStep {
                step_id: format!("S{:03}", *next_idx),
                kind: PLAN_KIND_QUARANTINE_CLEAN.to_owned(),
                tier: ACCESS_TIER_REVERSIBLE_LOCAL.to_owned(),
                action_id: cand.rule_id.clone(),
                target_path: cand.path.clone(),
                estimated_mb: cand.mb.max(0.01),
                safe_auto: true,
            });
            *next_idx += 1;
        } else if cand.action_kind == PLAN_KIND_SEAL_COLD_ARCHIVE
            && include_cold_seal.unwrap_or(policy.session_governance.archive_vault.enabled)
            && policy.ensure_unprotected(p).is_ok()
        {
            let sid = p
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| format!("cand-{}", *next_idx));
            steps.push(PlanStep {
                step_id: format!("S{:03}", *next_idx),
                kind: PLAN_KIND_SEAL_COLD_ARCHIVE.to_owned(),
                tier: ACCESS_TIER_ELEVATED_SYSTEM.to_owned(),
                action_id: format!("seal:{}:{sid}", cand.agent),
                target_path: cand.path.clone(),
                estimated_mb: cand.mb.max(0.01),
                safe_auto: false,
            });
            *next_idx += 1;
        }
    }

    if reclaim_categories.is_empty() || cat_match("wof") {
        for path_str in &summary.lzx_pending_paths {
            if already_targeted(steps, path_str) {
                continue;
            }
            let p = Path::new(path_str);
            if policy.ensure_unprotected(p).is_err() || !p.is_file() {
                continue;
            }
            let is_sqlite = p.extension().and_then(|e| e.to_str()).is_some_and(|e| {
                matches!(e.to_ascii_lowercase().as_str(), "db" | "sqlite" | "sqlite3")
            });
            let logical_mb = fs::metadata(p)
                .map(|m| ((m.len() as f64 * 0.45 / 1_048_576.0) * 100.0).round() / 100.0)
                .unwrap_or(0.01)
                .max(0.01);
            steps.push(PlanStep {
                step_id: format!("S{:03}", *next_idx),
                kind: if is_sqlite {
                    PLAN_KIND_XPRESS4K_COMPRESS.to_owned()
                } else {
                    PLAN_KIND_LZX_COMPRESS.to_owned()
                },
                tier: ACCESS_TIER_REVERSIBLE_LOCAL.to_owned(),
                action_id: if is_sqlite {
                    "wof.sqlite.xpress4k".to_owned()
                } else {
                    "wof.session.lzx".to_owned()
                },
                target_path: path_str.clone(),
                estimated_mb: logical_mb,
                safe_auto: true,
            });
            *next_idx += 1;
        }
    }

    if include_cold_seal.unwrap_or(policy.session_governance.archive_vault.enabled) {
        let min_cold_secs =
            i64::from(policy.session_governance.archive_vault.min_cold_days.max(7)) * 86_400;
        let cutoff_ts = UtcTimestamp::now()
            .timestamp()
            .saturating_sub(min_cold_secs);
        if let Ok(con) = open_sessions_catalog_readonly(out_dir)
            && let Ok(rows) = list_active_cold_candidates(&con, 64)
        {
            for row in rows {
                if already_targeted(steps, &row.source_path) {
                    continue;
                }
                let parsed_ts = row
                    .last_modified_ts
                    .parse::<f64>()
                    .ok()
                    .filter(|v| v.is_finite() && *v > 0.0)
                    .map(|v| v.round() as i64)
                    .or_else(|| {
                        maint_core::parse_rfc3339(&row.last_modified_ts).map(|dt| dt.timestamp())
                    })
                    .unwrap_or(i64::MAX);
                if parsed_ts > cutoff_ts {
                    continue;
                }
                let p = Path::new(&row.source_path);
                if !p.exists() || policy.ensure_unprotected(p).is_err() {
                    continue;
                }
                steps.push(PlanStep {
                    step_id: format!("S{:03}", *next_idx),
                    kind: PLAN_KIND_SEAL_COLD_ARCHIVE.to_owned(),
                    tier: ACCESS_TIER_ELEVATED_SYSTEM.to_owned(),
                    action_id: format!("seal:{}:{}", row.agent, row.session_id),
                    target_path: row.source_path,
                    estimated_mb: row.logical_mb.max(0.01),
                    safe_auto: false,
                });
                *next_idx += 1;
            }
        }
    }
}

/// Shared CLI & MCP dispatcher for session catalog FTS5 search, IR export, Level 4 seal, and lossless restore.
pub fn run_session_lifecycle_op(opts: &SessionLifecyclePlanOpts<'_>) -> Result<Value> {
    if let Some(q) = opts.query.map(str::trim).filter(|s| !s.is_empty()) {
        let con = open_sessions_catalog_readonly(opts.out_dir)?;
        let hits = search_sessions_fts(&con, q, opts.agent, 50)?;
        return Ok(json!({
            "ok": true,
            "mode": "search",
            "query": q,
            "agent": opts.agent,
            "count": hits.len(),
            "hits": hits,
        }));
    }
    match opts.mode {
        "export-ir" => {
            let con = open_sessions_catalog_readonly(opts.out_dir)?;
            let ir_path = OutPaths::new(opts.out_dir).sessions_ir_jsonl();
            let count = export_normalized_ir_jsonl(&con, &ir_path)?;
            Ok(json!({
                "ok": true,
                "mode": "export-ir",
                "irPath": ir_path.display().to_string(),
                "exportedRows": count,
            }))
        }
        "seal" => {
            let sid = opts
                .session_id
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    MaintError::InvalidConfig("seal mode requires `sessionId`".to_owned())
                })?;
            let (resolved_agent, resolved_sources) = if opts.sources.is_empty() {
                let con = open_sessions_catalog_readonly(opts.out_dir)?;
                resolve_session_source_paths(&con, sid, opts.agent)?
            } else {
                (
                    opts.agent.unwrap_or("unknown").to_owned(),
                    opts.sources.to_vec(),
                )
            };
            if resolved_sources.is_empty() {
                return Err(MaintError::InvalidConfig(format!(
                    "no existing source files resolved for session `{sid}`"
                )));
            }
            for p in &resolved_sources {
                opts.policy.ensure_unprotected(p)?;
            }
            if !opts.allow_mut {
                return Ok(json!({
                    "ok": true,
                    "mode": "seal",
                    "dryRun": true,
                    "status": "REQUIRES_APPROVE_AND_NO_DRYRUN",
                    "agent": resolved_agent,
                    "sessionId": sid,
                    "sources": resolved_sources.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
                }));
            }
            let op_id = maint_core::new_op_id("seal");
            let _receipt = crate::authorize_remediate_and_consume(
                None,
                opts.policy,
                Some(opts.out_dir),
                &maint_governance::GovernanceRequest {
                    op_id: &op_id,
                    action_name: "sessions.seal",
                    required_tier: maint_core::AccessTier::ReversibleLocal,
                    dry_run: false,
                    approve: true,
                    target_paths: &resolved_sources,
                    requires_safelist: true,
                    requires_delete_tree_guard: false,
                },
            )?;
            let receipt: SealedArchiveReceipt = seal_cold_session(
                &SealColdSessionOpts {
                    out_dir: opts.out_dir,
                    agent: &resolved_agent,
                    session_id: sid,
                    sources: &resolved_sources,
                    cfg: &opts.policy.session_governance.archive_vault,
                    remove_originals: true,
                    verify_after_seal: true,
                },
                |p| opts.policy.is_protected_path(p),
            )?;
            Ok(maint_core::to_json_value(receipt)?)
        }
        "restore" => {
            let aid = opts
                .archive_id
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    MaintError::InvalidConfig("restore mode requires `archiveId`".to_owned())
                })?;
            if opts.allow_mut {
                let op_id = maint_core::new_op_id("restore");
                let _receipt = crate::authorize_remediate_and_consume(
                    None,
                    opts.policy,
                    Some(opts.out_dir),
                    &maint_governance::GovernanceRequest {
                        op_id: &op_id,
                        action_name: "sessions.restore",
                        required_tier: maint_core::AccessTier::ReversibleLocal,
                        dry_run: false,
                        approve: true,
                        target_paths: &[],
                        requires_safelist: true,
                        requires_delete_tree_guard: false,
                    },
                )?;
            }
            let receipt = restore_cold_session(opts.out_dir, aid, !opts.allow_mut, true, |p| {
                opts.policy.is_protected_path(p)
            })?;
            Ok(maint_core::to_json_value(receipt)?)
        }
        other => Err(MaintError::InvalidConfig(format!(
            "unsupported session lifecycle mode `{other}`"
        ))),
    }
}
