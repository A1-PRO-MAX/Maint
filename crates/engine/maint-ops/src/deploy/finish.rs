use super::rollback::run_deploy_rollback;
use super::uac_exec::{
    DeployAuditRecord, execute_staged_uac_plan, is_dir_writable_probe, record_deploy_audit,
    run_verify_prod_out_of_process,
};
use super::{DeployOpts, DeployReport};
use crate::uac_worker::UacPlan;
use maint_core::MaintError;
use maint_core::config::catalog;
use maint_core::discovery::resolve_out_dir_from_home;
use maint_win32::hidden_command;
use std::path::PathBuf;

pub(super) struct FinishDeployCtx<'a> {
    pub opts: &'a DeployOpts,
    pub pol_cfg: &'a maint_core::Policy,
    pub source_bin_dir: &'a PathBuf,
    pub src_maint: &'a PathBuf,
    pub op_id: String,
    pub stamp: String,
    pub maint_ver: maint_core::SemVer3,
    pub prev_deployed_version: Option<String>,
    pub has_resident_daemons: bool,
    pub binaries_changed: bool,
    pub notify_hot_reload: bool,
    pub plan: UacPlan,
    pub deploy_warnings: Vec<String>,
}

pub(super) fn finish_deploy_execution(
    mut ctx: FinishDeployCtx<'_>,
) -> anyhow::Result<DeployReport> {
    let opts = ctx.opts;
    let eff_out_dir =
        resolve_out_dir_from_home(&opts.target_home, opts.out_dir_override.as_deref());
    if ctx.binaries_changed {
        ctx.deploy_warnings
            .extend(maint_sessions::usage_ledger::checkpoint_canonical_wal_stores(&eff_out_dir));
    }

    let needs_uac = ctx.plan.restart_daemons
        || ctx.plan.optimize_dev_drive_defender
        || !ctx.plan.git_commits.is_empty()
        || (ctx.plan.install_tasks && ctx.plan.install_elevated_tasks)
        || !is_dir_writable_probe(&opts.target_home);
    let timeout_sec = ctx.pol_cfg.deploy_pipeline.resolved_uac_timeout_sec();
    let shadow_hint = ctx
        .pol_cfg
        .deploy_pipeline
        .use_shadow_uac_worker
        .then_some(ctx.src_maint.as_path());
    let uac_res = execute_staged_uac_plan(
        &ctx.plan,
        "maint_uac_deploy",
        &ctx.stamp,
        needs_uac,
        timeout_sec,
        shadow_hint,
    );

    let can_auto_rollback = !opts.no_auto_rollback
        && ctx.pol_cfg.deploy_pipeline.auto_rollback_on_verify_fail
        && opts
            .target_home
            .join(catalog::REL_LAST_GOOD_BACKUP)
            .join(catalog::REL_BIN_DIR)
            .join(catalog::BIN_MAINT_EXE)
            .is_file();

    let uac = match uac_res {
        Ok(u) if u.ok => u,
        Ok(u) => {
            let err_msg = u.errors.join("; ");
            let rb_ok = can_auto_rollback
                && run_deploy_rollback(
                    &opts.target_home,
                    opts.out_dir_override.as_deref(),
                    None,
                    false,
                )
                .is_ok();
            record_deploy_audit(
                &opts.target_home,
                opts.out_dir_override.as_deref(),
                &DeployAuditRecord {
                    schema: 1,
                    ts: maint_core::now_iso_utc(),
                    op_id: ctx.op_id.clone(),
                    action: "deploy_uac_error".to_owned(),
                    version: Some(ctx.maint_ver.to_string()),
                    rolled_back: Some(rb_ok),
                    errors: Some(err_msg.clone()),
                    ..Default::default()
                },
            );
            return Err(MaintError::ExternalCommand {
                cmd: "uac-batch(deploy)".to_owned(),
                exit_code: 1,
                stderr: format!("{err_msg} (autoRollback={rb_ok})"),
            }
            .into());
        }
        Err(e) => {
            if can_auto_rollback {
                let _ = run_deploy_rollback(
                    &opts.target_home,
                    opts.out_dir_override.as_deref(),
                    None,
                    false,
                );
            }
            return Err(e);
        }
    };

    let deployed_maint = opts
        .target_home
        .join(catalog::REL_BIN_DIR)
        .join(catalog::BIN_MAINT_EXE);
    match hidden_command(&deployed_maint)
        .args(["--home"])
        .arg(&opts.target_home)
        .args(["schema", "audit"])
        .output()
    {
        Ok(o) if o.status.success() => {}
        Ok(o) => {
            let stderr_s = String::from_utf8_lossy(&o.stderr).trim().to_owned();
            let rb_ok = can_auto_rollback
                && run_deploy_rollback(
                    &opts.target_home,
                    opts.out_dir_override.as_deref(),
                    None,
                    false,
                )
                .is_ok();
            return Err(MaintError::ExternalCommand {
                cmd: format!("{} schema audit", deployed_maint.display()),
                exit_code: o.status.code().unwrap_or(-1),
                stderr: format!("{stderr_s} (autoRollback={rb_ok})"),
            }
            .into());
        }
        Err(e) => {
            if can_auto_rollback {
                let _ = run_deploy_rollback(
                    &opts.target_home,
                    opts.out_dir_override.as_deref(),
                    None,
                    false,
                );
            }
            return Err(MaintError::Io(e).into());
        }
    }

    let snap_after = maint_core::config_plane::global_config_plane_pool()
        .force_reload(&opts.target_home)
        .ok();
    let pol_after = snap_after
        .as_ref()
        .map(|s| s.policy.clone())
        .unwrap_or_default();
    let net_after = snap_after
        .as_ref()
        .map(|s| s.network.clone())
        .unwrap_or_default();
    let verify = run_verify_prod_out_of_process(
        &deployed_maint,
        &opts.target_home,
        opts.out_dir_override.as_deref(),
        ctx.has_resident_daemons,
        ctx.has_resident_daemons && net_after.profile.enabled,
    )?;

    let mut rolled_back = false;
    if !verify.ok
        && !opts.no_auto_rollback
        && pol_after.deploy_pipeline.auto_rollback_on_verify_fail
        && opts
            .target_home
            .join(catalog::REL_LAST_GOOD_BACKUP)
            .join(catalog::REL_BIN_DIR)
            .join(catalog::BIN_MAINT_EXE)
            .is_file()
        && run_deploy_rollback(
            &opts.target_home,
            opts.out_dir_override.as_deref(),
            None,
            false,
        )
        .is_ok()
    {
        rolled_back = true;
    }

    record_deploy_audit(
        &opts.target_home,
        opts.out_dir_override.as_deref(),
        &DeployAuditRecord {
            schema: 1,
            ts: maint_core::now_iso_utc(),
            op_id: ctx.op_id,
            action: if ctx.notify_hot_reload {
                "l1_hot_reload".to_owned()
            } else {
                "l2_deploy".to_owned()
            },
            version: Some(ctx.maint_ver.to_string()),
            previous_deployed_version: ctx.prev_deployed_version,
            target_home: Some(opts.target_home.display().to_string()),
            hot_reloaded: Some(ctx.notify_hot_reload),
            rolled_back: Some(rolled_back),
            verify_ok: Some(verify.ok),
            verify_asserts: Some(verify.asserts),
            verify_errors: Some(verify.errors.clone()),
            ..Default::default()
        },
    );

    Ok(DeployReport {
        ok: verify.ok,
        dry_run: false,
        target_home: opts.target_home.display().to_string(),
        source_bin_dir: ctx.source_bin_dir.display().to_string(),
        hot_reloaded: ctx.notify_hot_reload,
        rolled_back,
        plan: ctx.plan,
        uac: Some(uac),
        verify: Some(verify),
        warnings: ctx.deploy_warnings,
    })
}
