use super::{DeployOpts, detect_target_toolchain};
use crate::uac_worker::SyncPair;
use maint_core::capabilities::{build_upgrade_ssot_files, init_maint_home};
use maint_core::config::catalog;
use maint_core::sync::{read_json_no_bom, read_utf8_no_bom, write_atomic_utf8};
use maint_core::{
    DeploymentLedgerEntry, SemVer3, append_deployment_ledger_jsonl, parse_deployment_ledger,
    render_deployments_index_markdown,
};
use maint_observe::discovery::probe_capabilities;
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

pub(super) fn stage_configs_and_overlays(
    opts: &DeployOpts,
    stage_dir: &Path,
    stage_cfg: &Path,
    sync_pairs: &mut Vec<SyncPair>,
    deploy_warnings: &mut Vec<String>,
) -> anyhow::Result<()> {
    let mut cap = probe_capabilities(Some(stage_dir), opts.out_dir_override.as_deref());
    cap.maint_home = opts.target_home.display().to_string();
    if cap.out_dir.trim().is_empty() {
        cap.out_dir = maint_core::config::catalog::default_out_dir_expr().to_owned();
    }
    if !opts.target_home.join(catalog::REL_POLICY_JSON).is_file() {
        let _ = init_maint_home(stage_dir, &cap, true)?;
        for cfg_name in catalog::CORE_CONFIG_FILES {
            sync_pairs.push(SyncPair {
                src: stage_cfg.join(cfg_name).display().to_string(),
                dst: opts
                    .target_home
                    .join(catalog::REL_CONFIG_DIR)
                    .join(cfg_name)
                    .display()
                    .to_string(),
            });
        }
        let overlay_has_local = opts
            .site_overlay_dir
            .as_ref()
            .is_some_and(|d| d.join(catalog::FILE_POLICY_LOCAL_JSON).is_file());
        if !overlay_has_local && stage_cfg.join(catalog::FILE_POLICY_LOCAL_JSON).is_file() {
            sync_pairs.push(SyncPair {
                src: stage_cfg
                    .join(catalog::FILE_POLICY_LOCAL_JSON)
                    .display()
                    .to_string(),
                dst: opts
                    .target_home
                    .join(catalog::REL_POLICY_LOCAL_JSON)
                    .display()
                    .to_string(),
            });
        }
    } else {
        let ssot_plan = build_upgrade_ssot_files(stage_dir, &opts.target_home, &cap)?;
        for (rel_dst, staged_src) in ssot_plan.staged_files {
            sync_pairs.push(SyncPair {
                src: staged_src.display().to_string(),
                dst: opts.target_home.join(rel_dst).display().to_string(),
            });
        }
        deploy_warnings.extend(ssot_plan.warnings);
    }

    if let Some(ref ov_dir) = opts.site_overlay_dir
        && ov_dir.is_dir()
    {
        for ov_name in catalog::SITE_OVERLAY_FILES {
            let src_p = ov_dir.join(ov_name);
            if src_p.is_file() {
                let dst_rel = if ov_name.ends_with(".json") {
                    format!("{}\\{ov_name}", catalog::REL_CONFIG_DIR)
                } else {
                    (*ov_name).to_owned()
                };
                sync_pairs.push(SyncPair {
                    src: src_p.display().to_string(),
                    dst: opts.target_home.join(dst_rel).display().to_string(),
                });
            }
        }
    }

    if opts.with_statistics || opts.without_statistics {
        let enable_stats = opts.with_statistics && !opts.without_statistics;
        let target_local = opts
            .target_home
            .join(catalog::REL_LOGGING_POLICY_LOCAL_JSON);
        let stage_local = stage_cfg.join(catalog::FILE_LOGGING_POLICY_LOCAL_JSON);
        let mut base_ov = if stage_local.is_file() {
            read_json_no_bom(&stage_local).unwrap_or_else(|_| json!({}))
        } else if target_local.is_file() {
            read_json_no_bom(&target_local).unwrap_or_else(|_| json!({}))
        } else {
            json!({})
        };
        maint_core::config::merge_json_overlay(
            &mut base_ov,
            json!({
                "telemetryDigest": {
                    "enabled": enable_stats,
                    "scheduled_weekly_digest": enable_stats,
                }
            }),
        );
        fs::create_dir_all(stage_cfg)?;
        write_atomic_utf8(
            &stage_local,
            &format!("{}\n", maint_core::to_pretty_json(&base_ov)?),
        )?;
        let dst_local = target_local.display().to_string();
        if !sync_pairs
            .iter()
            .any(|p| p.dst.eq_ignore_ascii_case(&dst_local))
        {
            sync_pairs.push(SyncPair {
                src: stage_local.display().to_string(),
                dst: dst_local,
            });
        }
    }
    Ok(())
}

pub(super) struct DeployLedgerSyncInput<'a> {
    pub opts: &'a DeployOpts,
    pub stage_releases: &'a Path,
    pub op_id: &'a str,
    pub prev_deployed_version: Option<String>,
    pub maint_ver: SemVer3,
    pub source_git_commit: String,
    pub need_restart: bool,
    pub artifact_sha256s: BTreeMap<String, String>,
}

pub(super) fn append_deploy_ledger_to_sync(
    input: DeployLedgerSyncInput<'_>,
    sync_pairs: &mut Vec<SyncPair>,
) -> anyhow::Result<()> {
    let DeployLedgerSyncInput {
        opts,
        stage_releases,
        op_id,
        prev_deployed_version,
        maint_ver,
        source_git_commit,
        need_restart,
        artifact_sha256s,
    } = input;
    let ledger_entry = DeploymentLedgerEntry {
        schema: 1,
        deployed_at_utc: maint_core::now_iso_utc(),
        op_id: op_id.to_owned(),
        previous_deployed_version: prev_deployed_version,
        version: maint_ver.to_string(),
        source_git_commit,
        git_tag: format!("v{maint_ver}"),
        toolchain: detect_target_toolchain().to_owned(),
        target_home: opts.target_home.display().to_string(),
        restart_daemons: need_restart,
        artifact_sha256s,
        dossier_file: format!("v{maint_ver}.md"),
    };
    let existing_ledger = read_utf8_no_bom(&opts.target_home.join(catalog::REL_DEPLOYMENT_LEDGER))
        .unwrap_or_default();
    let next_ledger = append_deployment_ledger_jsonl(&existing_ledger, &ledger_entry)?;
    let parsed_entries = parse_deployment_ledger(&next_ledger)?;
    let index_md = render_deployments_index_markdown(&parsed_entries);

    let stage_ledger = stage_releases.join(catalog::FILE_DEPLOYMENTS_JSONL);
    let stage_index = stage_releases.join(catalog::FILE_DEPLOYMENTS_README);
    write_atomic_utf8(&stage_ledger, &next_ledger)?;
    write_atomic_utf8(&stage_index, &index_md)?;
    sync_pairs.push(SyncPair {
        src: stage_ledger.display().to_string(),
        dst: opts
            .target_home
            .join(catalog::REL_DEPLOYMENT_LEDGER)
            .display()
            .to_string(),
    });
    sync_pairs.push(SyncPair {
        src: stage_index.display().to_string(),
        dst: opts
            .target_home
            .join(catalog::REL_DEPLOYMENTS_README)
            .display()
            .to_string(),
    });
    Ok(())
}
