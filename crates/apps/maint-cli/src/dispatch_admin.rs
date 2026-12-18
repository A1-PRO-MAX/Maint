use crate::args::{Cmd, ConfigCmd, DohCmd, GovCmd, ManualCmd, NetStacksCmd, ReleasesCmd, TasksCmd};
use crate::dispatch_agent::resolve_setup_dir;
use crate::protocol::{CliOutputFormat, effective_output_format, print_value};
use maint_core::discovery::MaintHomeResolution;
use maint_core::sync::write_atomic_utf8;
use maint_ops::config::{
    ConfigPatchReq, config_domains, config_get, config_inventory, config_patch_or_set,
    config_reset_overlay, config_schema_summary, config_split_local,
};
use maint_ops::config_doctor::config_doctor;
use maint_ops::deploy::{DeployOpts, run_deploy, run_releases_list, run_releases_show};
use maint_ops::manual::{run_manual_archive, run_manual_log, run_manual_snapshot};
use maint_ops::net_stacks::{
    remove_network_stack_spec, run_net_stacks_diff, run_net_stacks_env,
    run_net_stacks_rollback_gen, run_net_stacks_status, run_net_stacks_sync,
    upsert_network_stack_spec,
};
use maint_ops::services::{
    ControlPlaneService, DohServiceAction, HostOpsRuntime, ObserveService, RemediateService,
    parse_volume_scan_backend,
    remediate_api::dedup::{DedupExecutionMode, DedupOpts},
    resolve_gov_profile_input, run_doh_service_action, run_harden_service, run_token_ledger_sync,
    signal_daemons_reload,
};
use maint_ops::tasks::{
    TaskControlOp, run_task_control, run_task_register_scoped, run_task_unregister_scoped,
    run_tasks_install_with_opts, run_tasks_status_filtered, run_tasks_uninstall_with_opts,
};
use maint_ops::uac_worker::{self, GitCommitSpec, UacPlan};
use maint_ops::verify::{VerifyProdOpts, run_verify_prod};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};

pub(crate) struct AdminDispatchCtx<'a> {
    pub main_dir: &'a Path,
    pub out_dir: PathBuf,
    pub out_dir_override: Option<PathBuf>,
    pub home_res: &'a MaintHomeResolution,
    pub g_fmt: Option<CliOutputFormat>,
    pub g_agent: bool,
    pub g_stream: bool,
    pub g_dry: bool,
    pub g_approve: bool,
    pub g_quiet: bool,
}

pub(crate) fn dispatch_admin_cmd(cmd: Cmd, ctx: AdminDispatchCtx<'_>) -> anyhow::Result<i32> {
    let AdminDispatchCtx {
        main_dir,
        out_dir,
        out_dir_override,
        home_res,
        g_fmt,
        g_agent,
        g_stream,
        g_dry,
        g_approve,
        g_quiet,
    } = ctx;
    let out_fmt = effective_output_format(g_fmt, g_agent);
    let _ = home_res;
    let cfg_snap_opt = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .ok();
    let policy_opt = cfg_snap_opt
        .as_ref()
        .map(|s| std::sync::Arc::clone(&s.policy));
    let net_opt = cfg_snap_opt
        .as_ref()
        .map(|s| std::sync::Arc::clone(&s.network));

    match cmd {
        Cmd::SyncMemoryBridge {
            apply,
            all_repos,
            wake_gpu,
            max_insert,
        } => {
            let policy = maint_core::config_plane::global_config_plane_pool()
                .snapshot_for(main_dir)?
                .policy;
            let res = maint_ops::services::observe_api::session_lifecycle::run_memory_bridge_sync(
                main_dir,
                &out_dir,
                &policy,
                (apply || g_approve) && !g_dry,
                all_repos,
                wake_gpu,
                max_insert as usize,
            )?;
            if !g_quiet {
                if res.skipped {
                    print_value(
                        &serde_json::from_str::<Value>(&res.stdout)
                            .unwrap_or_else(|_| json!({"ok":true,"status":res.status})),
                        Some(g_fmt.unwrap_or(CliOutputFormat::Jsonl)),
                    )?;
                } else if matches!(g_fmt, Some(CliOutputFormat::Json | CliOutputFormat::Jsonl)) {
                    if let Some(ref rep) = res.report {
                        print_value(rep, g_fmt)?;
                    } else if !res.stdout.trim().is_empty() {
                        println!("{}", res.stdout.trim());
                    }
                } else if !res.stdout.trim().is_empty() {
                    println!("{}", res.stdout.trim());
                }
            }
            if !res.ok && !res.stderr.trim().is_empty() {
                maint_core::redaction::write_sanitized_stderr_line("", res.stderr.trim());
            }
            Ok(if res.ok { 0 } else { 1 })
        }
        Cmd::NetVerify { setup_dir } => {
            let sdir = resolve_setup_dir(setup_dir, net_opt.as_deref(), main_dir);
            let mut exec_ctx = maint_core::ExecutionContext::batch_readonly(None, None);
            let rep = HostOpsRuntime.net_verify(&mut exec_ctx, &sdir, main_dir)?;
            let failed = rep.get("failedCount").and_then(Value::as_u64).unwrap_or(0);
            print_value(&rep, out_fmt)?;
            Ok(if failed == 0 { 0 } else { 10 })
        }
        Cmd::NetStacks { action } => dispatch_net_stacks_cmd(
            action, main_dir, &out_dir, out_fmt, g_dry, g_approve, g_quiet,
        ),
        Cmd::TzProbe { deep, setup_dir } => {
            let sdir = resolve_setup_dir(setup_dir, net_opt.as_deref(), main_dir);
            let mut exec_ctx = maint_core::ExecutionContext::batch_readonly(None, None);
            let rep = HostOpsRuntime.tz_probe(&mut exec_ctx, &sdir, main_dir, &out_dir, deep)?;
            let conflict = rep.get("ok").and_then(Value::as_bool) == Some(false);
            print_value(&rep, out_fmt)?;
            Ok(if conflict { 10 } else { 0 })
        }
        Cmd::DocsVerify { setup_dir } => {
            let sdir = resolve_setup_dir(setup_dir, net_opt.as_deref(), main_dir);
            let mut exec_ctx = maint_core::ExecutionContext::batch_readonly(None, None);
            let rep = HostOpsRuntime.docs_verify(&mut exec_ctx, &sdir, main_dir)?;
            print_value(&rep, out_fmt)?;
            let failed = rep.get("failedCount").and_then(Value::as_u64).unwrap_or(0);
            Ok(if failed == 0 { 0 } else { 10 })
        }
        Cmd::Doh { action } => dispatch_doh_cmd(
            action,
            main_dir,
            &out_dir,
            net_opt.as_deref(),
            g_fmt,
            out_fmt,
            g_quiet,
        ),
        Cmd::Harden => {
            let msgs = run_harden_service(net_opt.as_deref())?;
            print_value(&msgs, out_fmt)?;
            Ok(0)
        }
        Cmd::TokenLedger { csv, full_sync } => dispatch_token_ledger_cmd(
            csv, full_sync, main_dir, &out_dir, out_fmt, g_dry, g_approve,
        ),
        Cmd::UacWorker { plan } => {
            let done = uac_worker::run_uac_worker(&plan)?;
            print_value(&done, Some(g_fmt.unwrap_or(CliOutputFormat::Jsonl)))?;
            Ok(if done.ok { 0 } else { 1 })
        }
        Cmd::UacBatch(args) => {
            let crate::args::UacBatchCliArgs {
                plan,
                timeout_sec,
                sys_temp,
                win_update,
                nvidia_cache,
                vss_check,
                vhdx_path,
                remove_tasks,
                uninstall_msi_codes,
                prune_dead_hklm,
                optimize_dev_drive_defender,
                tune_memory_agent,
                system_hygiene,
                proxy_hardening,
                enable_long_paths,
                git_commit_msg,
                manual_log_note,
            } = *args;
            let resolved_timeout = timeout_sec.unwrap_or_else(|| {
                maint_core::config_plane::global_config_plane_pool()
                    .snapshot_for(main_dir)
                    .map_or(
                        maint_core::config::catalog::DEFAULT_UAC_BATCH_TIMEOUT_SEC as u32,
                        |s| s.policy.deploy_pipeline.resolved_uac_timeout_sec(),
                    )
            });
            if let Some(plan_path) = plan {
                if g_dry {
                    let val: Value = maint_core::sync::read_json_no_bom(&plan_path)?;
                    print_value(&val, out_fmt)?;
                    return Ok(0);
                }
                let done = uac_worker::launch_uac_batch(&plan_path, resolved_timeout)?;
                print_value(&done, out_fmt)?;
                Ok(if done.ok { 0 } else { 1 })
            } else {
                let stamp = maint_core::utc_compact_iso_stamp();
                let mut git_commits = Vec::new();
                if let Some(msg) = git_commit_msg.filter(|m| !m.trim().is_empty()) {
                    git_commits.push(GitCommitSpec {
                        repo_dir: main_dir.display().to_string(),
                        message: msg,
                        add_all: true,
                    });
                }
                let built = UacPlan {
                    schema: 2,
                    op_id: format!("uac-{stamp}"),
                    main_dir: main_dir.display().to_string(),
                    sys_temp,
                    win_update,
                    nvidia_cache,
                    remove_tasks,
                    uninstall_msi_codes,
                    prune_dead_hklm,
                    vss_check,
                    optimize_dev_drive_defender,
                    tune_memory_agent,
                    system_hygiene,
                    vhdx_paths: vhdx_path,
                    proxy_hardening,
                    enable_long_paths,
                    manual_log_note,
                    git_commits,
                    ..Default::default()
                };
                if g_dry {
                    print_value(&built, out_fmt)?;
                    return Ok(0);
                }
                let tmp_plan = std::env::temp_dir().join(format!("maint_uac_plan_{stamp}.json"));
                write_atomic_utf8(
                    &tmp_plan,
                    &format!("{}\n", maint_core::to_pretty_json(&built)?),
                )?;
                let res = uac_worker::launch_uac_batch(&tmp_plan, resolved_timeout);
                let _ = fs::remove_file(&tmp_plan);
                let _ = fs::remove_file(tmp_plan.with_extension("done"));
                let done = res?;
                print_value(&done, out_fmt)?;
                Ok(if done.ok { 0 } else { 1 })
            }
        }
        Cmd::VerifyProd {
            expect_daemons,
            expect_network_proxy,
        } => {
            let rep = run_verify_prod(&VerifyProdOpts {
                main_dir: main_dir.to_owned(),
                out_dir_override,
                expect_daemons,
                expect_network_proxy,
            })?;
            if g_fmt.is_some() || g_agent {
                print_value(&rep, out_fmt)?;
            } else if rep.ok {
                println!(
                    "PROD_VERIFY_PASS home={} asserts={} logsBytes={}",
                    rep.home, rep.asserts, rep.logs_bytes
                );
            } else {
                for err in &rep.errors {
                    maint_core::redaction::write_sanitized_stderr_line("", err);
                }
                println!(
                    "PROD_VERIFY_FAIL home={} asserts={} errors={}",
                    rep.home,
                    rep.asserts,
                    rep.errors.len()
                );
            }
            Ok(if rep.ok { 0 } else { 10 })
        }
        Cmd::Deploy {
            source_bin_dir,
            from_archive,
            from_release,
            target,
            site_overlay_dir,
            git_commit_msg,
            include_memory_bridge,
            optimize_dev_drive_defender,
            install_tasks,
            include_elevated_tasks,
            with_statistics,
            without_statistics,
            rollback,
            rollback_gen,
            force_restart_daemons,
            no_auto_rollback,
            ignore_pending_reboot,
        } => {
            let rep = run_deploy(&DeployOpts {
                source_bin_dir,
                from_archive,
                from_release,
                target_home: target.unwrap_or_else(|| main_dir.to_owned()),
                out_dir_override,
                site_overlay_dir,
                git_commit_msg,
                include_memory_bridge,
                optimize_dev_drive_defender,
                install_tasks,
                include_elevated_tasks,
                with_statistics,
                without_statistics,
                rollback,
                rollback_gen,
                force_restart_daemons,
                no_auto_rollback,
                ignore_pending_reboot,
                dry_run: g_dry,
            })?;
            if g_fmt.is_some() || g_agent || rep.dry_run {
                print_value(&rep, out_fmt)?;
            } else if let Some(ref v) = rep.verify {
                if v.ok {
                    println!(
                        "PROD_VERIFY_PASS home={} asserts={} logsBytes={}",
                        v.home, v.asserts, v.logs_bytes
                    );
                    println!(
                        "DEPLOY_PROD_PASS target={} hotReloaded={} rolledBack={}",
                        rep.target_home, rep.hot_reloaded, rep.rolled_back
                    );
                } else {
                    for err in &v.errors {
                        maint_core::redaction::write_sanitized_stderr_line("", err);
                    }
                    println!(
                        "PROD_VERIFY_FAIL home={} asserts={} errors={}",
                        v.home,
                        v.asserts,
                        v.errors.len()
                    );
                    println!(
                        "DEPLOY_PROD_FAIL target={} rolledBack={}",
                        rep.target_home, rep.rolled_back
                    );
                }
            } else {
                println!(
                    "DEPLOY_PROD_PASS target={} hotReloaded={} rolledBack={}",
                    rep.target_home, rep.hot_reloaded, rep.rolled_back
                );
            }
            Ok(if rep.ok { 0 } else { 1 })
        }
        Cmd::Tasks { action } => dispatch_tasks_cmd(
            action,
            main_dir,
            policy_opt.as_deref().cloned().unwrap_or_default(),
            out_fmt,
            g_dry,
            g_approve,
        ),
        Cmd::Config { action } => {
            let pol = policy_opt.unwrap_or_default();
            let out = match action {
                ConfigCmd::Inventory => config_inventory(main_dir)?,
                ConfigCmd::Domains => config_domains(main_dir, &out_dir)?,
                ConfigCmd::Get {
                    target,
                    domain,
                    pointer,
                    view,
                } => config_get(
                    main_dir,
                    target.as_deref(),
                    domain.as_deref(),
                    pointer.as_deref(),
                    &view,
                )?,
                ConfigCmd::Patch {
                    target,
                    domain,
                    pointer,
                    json_value,
                    replace_objects,
                } => {
                    let parsed_val: Value = serde_json::from_str(&json_value)
                        .unwrap_or_else(|_| Value::String(json_value.clone()));
                    let rep = config_patch_or_set(ConfigPatchReq {
                        main_dir,
                        target_opt: target.as_deref(),
                        domain_opt: domain.as_deref(),
                        pointer_opt: pointer.as_deref(),
                        value: parsed_val,
                        merge_objects: !replace_objects,
                        dry_run: g_dry,
                        approve: g_approve,
                    })?;
                    if rep
                        .get("persisted")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                    {
                        signal_daemons_reload(&pol);
                    }
                    rep
                }
                ConfigCmd::ResetOverlay {
                    target,
                    domain,
                    pointer,
                } => {
                    let rep = config_reset_overlay(
                        main_dir,
                        target.as_deref(),
                        domain.as_deref(),
                        pointer.as_deref(),
                        g_dry,
                        g_approve,
                    )?;
                    if rep
                        .get("persisted")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                    {
                        signal_daemons_reload(&pol);
                    }
                    rep
                }
                ConfigCmd::Schema { target, domain } => {
                    config_schema_summary(main_dir, target.as_deref(), domain.as_deref())?
                }
                ConfigCmd::SplitLocal {} => {
                    let rep = config_split_local(main_dir, g_dry, g_approve)?;
                    if rep
                        .get("persisted")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                    {
                        signal_daemons_reload(&pol);
                    }
                    rep
                }
                ConfigCmd::Doctor { fix } => {
                    let rep = config_doctor(main_dir, &out_dir, fix, g_approve && !g_dry)?;
                    if rep
                        .get("persisted")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                    {
                        signal_daemons_reload(&pol);
                    }
                    rep
                }
            };
            print_value(&out, out_fmt)?;
            Ok(0)
        }
        Cmd::Dedup {
            path,
            min_kb,
            refs_clone,
            ntfs_hardlink,
            mode,
            ignore_hw_guard,
            scan_backend,
        } => {
            let pol = policy_opt.unwrap_or_default();
            let exec_mode = if ntfs_hardlink {
                DedupExecutionMode::NtfsImmutableHardlink
            } else if refs_clone {
                DedupExecutionMode::RefsClone
            } else {
                match mode.trim().to_ascii_lowercase().as_str() {
                    "dry_run" | "dry-run" => DedupExecutionMode::DryRun,
                    "refs_clone" | "refs" => DedupExecutionMode::RefsClone,
                    "ntfs_immutable_hardlink" | "ntfs_hardlink" | "hardlink" => {
                        DedupExecutionMode::NtfsImmutableHardlink
                    }
                    _ => DedupExecutionMode::AutoByVolume,
                }
            };
            let has_mut_intent =
                refs_clone || ntfs_hardlink || exec_mode != DedupExecutionMode::DryRun;
            let eff_dry = g_dry || !g_approve || !has_mut_intent;
            let scan_root = path
                .or_else(|| pol.resolved_dev_drive())
                .unwrap_or_else(|| main_dir.to_owned());
            let backend = parse_volume_scan_backend(&scan_backend);
            let dedup_opts = DedupOpts {
                root: scan_root,
                min_kb,
                refs_clone: exec_mode == DedupExecutionMode::RefsClone,
                execution_mode: if eff_dry {
                    DedupExecutionMode::DryRun
                } else {
                    exec_mode
                },
                dry_run: eff_dry,
                ignore_hw_guard,
                cache_dir: Some(maint_core::OutPaths::new(&out_dir).state_dir()),
                scan_backend: backend,
                max_groups_reported: 50,
            };
            let exp = maint_core::ExposurePolicy {
                tier: if eff_dry {
                    maint_core::ExposureTier::T0ReadOnly
                } else {
                    maint_core::ExposureTier::T1Reversible
                },
                dry_run: eff_dry,
                approve: g_approve,
                ..Default::default()
            };
            if g_stream && !g_quiet {
                let stdout = std::io::stdout();
                let mut sink = maint_core::NdjsonWriterSink::new(
                    stdout.lock(),
                    maint_core::new_op_id("dedup"),
                );
                let mut exec_ctx =
                    maint_core::ExecutionContext::enter(None, None, None, exp, Some(&mut sink));
                let _rep = HostOpsRuntime.run_dedup(&mut exec_ctx, &pol, &dedup_opts)?;
                drop(exec_ctx);
                let _ = sink.flush();
            } else {
                let mut exec_ctx = maint_core::ExecutionContext::enter(None, None, None, exp, None);
                let rep = HostOpsRuntime.run_dedup(&mut exec_ctx, &pol, &dedup_opts)?;
                print_value(&rep, out_fmt)?;
            }
            Ok(0)
        }
        Cmd::Releases { action } => match action {
            ReleasesCmd::List => {
                let rep = run_releases_list(main_dir, &out_dir)?;
                print_value(&rep, out_fmt)?;
                Ok(0)
            }
            ReleasesCmd::Show { version } => {
                let rep = run_releases_show(main_dir, version.as_deref())?;
                if matches!(g_fmt, Some(CliOutputFormat::Md | CliOutputFormat::Human)) {
                    if let Some(md) = rep.get("markdown").and_then(Value::as_str) {
                        println!("{md}");
                    }
                } else {
                    print_value(&rep, out_fmt)?;
                }
                Ok(0)
            }
        },
        Cmd::Manual { kind } => {
            dispatch_manual_cmd(kind, main_dir, &out_dir, out_fmt, g_dry, g_approve, g_quiet)
        }
        Cmd::Gov { action } => dispatch_gov_cmd(
            action, main_dir, &out_dir, out_fmt, g_dry, g_approve, g_quiet,
        ),
        _ => Ok(2),
    }
}

#[inline(never)]
fn dispatch_gov_cmd(
    action: GovCmd,
    main_dir: &Path,
    out_dir: &Path,
    output_format: Option<CliOutputFormat>,
    global_dry_run: bool,
    global_approve: bool,
    global_quiet: bool,
) -> anyhow::Result<i32> {
    let effective_dry_run = global_dry_run || !global_approve;
    let is_readonly = matches!(
        action,
        GovCmd::Presets | GovCmd::Inspect | GovCmd::PlanApply { .. }
    );
    let mut exec_ctx = maint_core::ExecutionContext::enter(
        None,
        None,
        None,
        maint_core::ExposurePolicy {
            tier: if is_readonly || effective_dry_run {
                maint_core::ExposureTier::T0ReadOnly
            } else {
                maint_core::ExposureTier::T1Reversible
            },
            dry_run: is_readonly || effective_dry_run,
            approve: !is_readonly && global_approve,
            ..Default::default()
        },
        None,
    );
    let response_value = match action {
        GovCmd::Presets => HostOpsRuntime.gov_presets(&mut exec_ctx)?,
        GovCmd::Inspect => HostOpsRuntime.gov_inspect(&mut exec_ctx, main_dir, out_dir)?,
        GovCmd::PlanApply {
            preset,
            profile_file,
            profile_json,
            precondition_etag,
        } => {
            let candidate = resolve_gov_profile_input(
                preset.as_deref(),
                profile_file.as_deref(),
                profile_json.as_deref(),
            )?;
            HostOpsRuntime.gov_plan_apply(
                &mut exec_ctx,
                main_dir,
                out_dir,
                &candidate,
                precondition_etag.as_deref(),
            )?
        }
        GovCmd::Apply {
            preset,
            profile_file,
            profile_json,
            precondition_etag,
        } => {
            let candidate = resolve_gov_profile_input(
                preset.as_deref(),
                profile_file.as_deref(),
                profile_json.as_deref(),
            )?;
            HostOpsRuntime.gov_apply(
                &mut exec_ctx,
                main_dir,
                out_dir,
                &candidate,
                precondition_etag.as_deref(),
            )?
        }
        GovCmd::Rollback { generation } => {
            HostOpsRuntime.gov_rollback(&mut exec_ctx, main_dir, out_dir, generation)?
        }
    };
    if !global_quiet {
        print_value(&response_value, output_format)?;
    }
    Ok(0)
}

#[inline(never)]
fn dispatch_net_stacks_cmd(
    action: NetStacksCmd,
    main_dir: &Path,
    out_dir: &Path,
    out_fmt: Option<CliOutputFormat>,
    g_dry: bool,
    g_approve: bool,
    g_quiet: bool,
) -> anyhow::Result<i32> {
    let snap = maint_core::config_plane::global_config_plane_pool().snapshot_for(main_dir)?;
    let policy = &snap.policy;
    let net_cfg = &snap.network;
    let rep = match action {
        NetStacksCmd::Status => run_net_stacks_status(main_dir, out_dir, net_cfg)?,
        NetStacksCmd::Register {
            spec_json,
            spec_file,
            user_scope,
        } => {
            let raw = if let Some(inline) = spec_json {
                inline
            } else if let Some(fp) = spec_file {
                std::fs::read_to_string(&fp)?
            } else {
                return Err(maint_core::MaintError::InvalidConfig(
                    "net-stacks register requires --spec-json or --spec-file".to_owned(),
                )
                .into());
            };
            let spec: maint_core::network_stacks::NetworkStackSpec = serde_json::from_str(&raw)?;
            upsert_network_stack_spec(
                main_dir,
                out_dir,
                policy,
                net_cfg,
                spec,
                user_scope,
                g_dry || !g_approve,
            )?
        }
        NetStacksCmd::Remove { id, user_scope } => remove_network_stack_spec(
            main_dir,
            out_dir,
            policy,
            net_cfg,
            &id,
            user_scope,
            g_dry || !g_approve,
        )?,
        NetStacksCmd::Sync { rollback } => run_net_stacks_sync(
            main_dir, out_dir, policy, net_cfg, g_dry, g_approve, rollback,
        )?,
        NetStacksCmd::Diff => run_net_stacks_diff(main_dir, out_dir, net_cfg)?,
        NetStacksCmd::Rollback { generation } => run_net_stacks_rollback_gen(
            main_dir, out_dir, policy, net_cfg, generation, g_dry, g_approve,
        )?,
        NetStacksCmd::Env { id } => run_net_stacks_env(main_dir, out_dir, net_cfg, &id)?,
    };
    if !g_quiet {
        print_value(&rep, out_fmt)?;
    }
    Ok(if rep.ok { 0 } else { 10 })
}

#[inline(never)]
fn dispatch_doh_cmd(
    action: DohCmd,
    main_dir: &Path,
    out_dir: &Path,
    net_opt: Option<&maint_core::config::NetworkConfig>,
    g_fmt: Option<CliOutputFormat>,
    out_fmt: Option<CliOutputFormat>,
    g_quiet: bool,
) -> anyhow::Result<i32> {
    let svc_act = match action {
        DohCmd::Check { setup_dir } => DohServiceAction::Check { setup_dir },
        DohCmd::Ensure { setup_dir } => DohServiceAction::Ensure {
            setup_dir,
            quiet: g_quiet,
        },
        DohCmd::Apply {
            server,
            secondary,
            template,
            setup_dir,
        } => DohServiceAction::Apply {
            server,
            secondary,
            template,
            setup_dir,
        },
        DohCmd::Restore { full, setup_dir } => DohServiceAction::Restore {
            full,
            quiet: g_quiet,
            setup_dir,
        },
        DohCmd::Nudge { setup_dir } => DohServiceAction::Nudge {
            quiet: g_quiet,
            setup_dir,
        },
        DohCmd::Status { setup_dir } => DohServiceAction::Status { setup_dir },
    };
    let res = run_doh_service_action(svc_act, main_dir, out_dir, net_opt)?;
    if let Some(payload) = res.payload {
        let fmt = if res.compact_default {
            Some(g_fmt.unwrap_or(CliOutputFormat::Jsonl))
        } else {
            out_fmt
        };
        print_value(&payload, fmt)?;
    }
    Ok(res.exit_code)
}

#[inline(never)]
fn dispatch_token_ledger_cmd(
    csv: Option<PathBuf>,
    full_sync: bool,
    main_dir: &Path,
    out_dir: &Path,
    out_fmt: Option<CliOutputFormat>,
    g_dry: bool,
    g_approve: bool,
) -> anyhow::Result<i32> {
    let rep = run_token_ledger_sync(csv, full_sync, main_dir, out_dir, g_dry, g_approve)?;
    print_value(&rep, out_fmt)?;
    Ok(0)
}

#[inline(never)]
fn dispatch_tasks_cmd(
    action: TasksCmd,
    main_dir: &Path,
    pol: maint_core::config::Policy,
    out_fmt: Option<CliOutputFormat>,
    g_dry: bool,
    g_approve: bool,
) -> anyhow::Result<i32> {
    let rep = match action {
        TasksCmd::Status {
            target,
            include_elevated,
            include_digest_task,
        } => run_tasks_status_filtered(
            main_dir,
            &pol,
            include_elevated,
            include_digest_task,
            target.as_deref(),
        )?,
        TasksCmd::Install {
            include_elevated,
            include_digest_task,
        } => run_tasks_install_with_opts(
            main_dir,
            &pol,
            include_elevated,
            include_digest_task,
            g_dry,
        )?,
        TasksCmd::Uninstall {
            include_elevated,
            include_digest_task,
        } => run_tasks_uninstall_with_opts(
            main_dir,
            &pol,
            include_elevated,
            include_digest_task,
            g_dry,
        )?,
        TasksCmd::Register {
            spec_json,
            spec_file,
            register_elevation,
            user_scope,
            optional,
            owner,
            log_component,
        } => {
            let raw = if let Some(inline) = spec_json {
                inline
            } else if let Some(fp) = spec_file {
                std::fs::read_to_string(&fp)?
            } else {
                return Err(maint_core::error::MaintError::InvalidConfig(
                    "tasks register requires --spec-json or --spec-file".to_owned(),
                )
                .into());
            };
            let mut spec: maint_core::config::ScheduledTaskTemplateSpec =
                serde_json::from_str(&raw)?;
            if optional {
                spec.optional = true;
            }
            if let Some(o) = owner {
                spec.owner = o;
            }
            if let Some(lc) = log_component {
                spec.log_component = lc;
            }
            run_task_register_scoped(
                main_dir,
                None,
                &pol,
                spec,
                register_elevation,
                user_scope,
                g_dry || !g_approve,
            )?
        }
        TasksCmd::Unregister {
            target,
            keep_config,
            user_scope,
        } => run_task_unregister_scoped(
            main_dir,
            None,
            &pol,
            &target,
            !keep_config,
            user_scope,
            g_dry || !g_approve,
        )?,
        TasksCmd::Run { target } => {
            run_task_control(main_dir, &pol, &target, TaskControlOp::Run, g_dry)?
        }
        TasksCmd::Stop { target } => {
            run_task_control(main_dir, &pol, &target, TaskControlOp::Stop, g_dry)?
        }
        TasksCmd::Enable { target } => {
            run_task_control(main_dir, &pol, &target, TaskControlOp::Enable, g_dry)?
        }
        TasksCmd::Disable { target } => {
            run_task_control(main_dir, &pol, &target, TaskControlOp::Disable, g_dry)?
        }
    };
    print_value(&rep, out_fmt)?;
    Ok(if rep.ok { 0 } else { 1 })
}

#[inline(never)]
fn dispatch_manual_cmd(
    kind: ManualCmd,
    main_dir: &Path,
    out_dir: &Path,
    out_fmt: Option<CliOutputFormat>,
    g_dry: bool,
    g_approve: bool,
    g_quiet: bool,
) -> anyhow::Result<i32> {
    let val = match kind {
        ManualCmd::Log {
            agent,
            sections,
            reclaim,
            note,
        } => {
            let eff_agent = agent.unwrap_or_else(|| {
                maint_core::cached_agent_catalog(main_dir)
                    .ok()
                    .and_then(|cat| cat.adapters.first().map(|a| a.label.clone()))
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| "Agent".to_owned())
            });
            run_manual_log(
                main_dir,
                out_dir,
                &eff_agent,
                &sections,
                &reclaim,
                &note,
                g_approve && !g_dry,
            )?
        }
        ManualCmd::Snapshot => run_manual_snapshot(main_dir, out_dir, g_approve && !g_dry)?,
        ManualCmd::Archive { keep_latest } => {
            run_manual_archive(main_dir, out_dir, keep_latest, g_approve && !g_dry)?
        }
    };
    if !g_quiet {
        print_value(&val, out_fmt)?;
    }
    Ok(0)
}
