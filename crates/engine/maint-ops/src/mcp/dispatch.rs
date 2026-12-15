use super::*;

#[derive(Default)]
struct PathCollisionsArgs {
    max_groups: Option<usize>,
}
impl FromJsonArgs for PathCollisionsArgs {
    fn from_json_args(a: &JsonArgs<'_>) -> std::result::Result<Self, DispatchErr> {
        Ok(Self {
            max_groups: a.opt_usize("maxGroups")?,
        })
    }
}

#[derive(Default)]
struct EventLogArgs {
    hours: Option<u32>,
}
impl FromJsonArgs for EventLogArgs {
    fn from_json_args(a: &JsonArgs<'_>) -> std::result::Result<Self, DispatchErr> {
        Ok(Self {
            hours: a.opt_u32("hours")?,
        })
    }
}

#[derive(Default)]
struct DedupArgs {
    path: Option<String>,
    min_kb: Option<u64>,
    limit: Option<usize>,
}
impl FromJsonArgs for DedupArgs {
    fn from_json_args(a: &JsonArgs<'_>) -> std::result::Result<Self, DispatchErr> {
        Ok(Self {
            path: a.opt_str("path")?,
            min_kb: a.opt_u64("minKb")?,
            limit: a.opt_usize("limit")?,
        })
    }
}

#[derive(Default)]
struct NetVerifyArgs {
    setup_dir: Option<String>,
}
impl FromJsonArgs for NetVerifyArgs {
    fn from_json_args(a: &JsonArgs<'_>) -> std::result::Result<Self, DispatchErr> {
        Ok(Self {
            setup_dir: a.opt_str("setupDir")?,
        })
    }
}

#[derive(Default)]
pub(super) struct TzProbeArgs {
    pub setup_dir: Option<String>,
    pub deep: bool,
}
impl FromJsonArgs for TzProbeArgs {
    fn from_json_args(a: &JsonArgs<'_>) -> std::result::Result<Self, DispatchErr> {
        Ok(Self {
            setup_dir: a.opt_str("setupDir")?,
            deep: a.bool_or("deep", false)?,
        })
    }
}

#[derive(Default)]
struct VerifyProdArgs {
    expect_daemons: Option<bool>,
    expect_network_proxy: Option<bool>,
}
impl FromJsonArgs for VerifyProdArgs {
    fn from_json_args(a: &JsonArgs<'_>) -> std::result::Result<Self, DispatchErr> {
        Ok(Self {
            expect_daemons: a.opt_bool("expectDaemons")?,
            expect_network_proxy: a.opt_bool("expectNetworkProxy")?,
        })
    }
}

#[derive(Default)]
struct ContextArgs {
    force_refresh: Option<bool>,
}
impl FromJsonArgs for ContextArgs {
    fn from_json_args(a: &JsonArgs<'_>) -> std::result::Result<Self, DispatchErr> {
        Ok(Self {
            force_refresh: a.opt_bool("forceRefresh")?,
        })
    }
}

#[derive(Default)]
struct TasksStatusArgs {
    target: Option<String>,
    include_elevated: Option<bool>,
    include_digest_task: Option<bool>,
}
impl FromJsonArgs for TasksStatusArgs {
    fn from_json_args(a: &JsonArgs<'_>) -> std::result::Result<Self, DispatchErr> {
        Ok(Self {
            target: a.opt_str("target")?,
            include_elevated: a.opt_bool("includeElevated")?,
            include_digest_task: a.opt_bool("includeDigestTask")?,
        })
    }
}

#[derive(Default)]
struct TasksManageArgs {
    target: Option<String>,
    task: Option<Value>,
    register_elevation: Option<bool>,
    remove_config: Option<bool>,
    user_scope: Option<bool>,
    optional: Option<bool>,
    owner: Option<String>,
    log_component: Option<String>,
    include_elevated: Option<bool>,
    include_digest_task: Option<bool>,
    dry_run: Option<bool>,
    approve: Option<bool>,
}
impl FromJsonArgs for TasksManageArgs {
    fn from_json_args(a: &JsonArgs<'_>) -> std::result::Result<Self, DispatchErr> {
        Ok(Self {
            target: a.opt_str("target")?,
            task: a.opt_val("task"),
            register_elevation: a.opt_bool("registerElevation")?,
            remove_config: a.opt_bool("removeConfig")?,
            user_scope: a.opt_bool("userScope")?,
            optional: a.opt_bool("optional")?,
            owner: a.opt_str("owner")?,
            log_component: a.opt_str("logComponent")?,
            include_elevated: a.opt_bool("includeElevated")?,
            include_digest_task: a.opt_bool("includeDigestTask")?,
            dry_run: a.opt_bool("dryRun")?,
            approve: a.opt_bool("approve")?,
        })
    }
}

#[derive(Default)]
struct AuditArgs {
    cached_only: Option<bool>,
    scope: Option<String>,
    no_wsl: Option<bool>,
    include_context: Option<bool>,
    all_zones: Option<bool>,
}
impl FromJsonArgs for AuditArgs {
    fn from_json_args(a: &JsonArgs<'_>) -> std::result::Result<Self, DispatchErr> {
        Ok(Self {
            cached_only: a.opt_bool("cachedOnly")?,
            scope: a.opt_str("scope")?,
            no_wsl: a.opt_bool("noWsl")?,
            include_context: a.opt_bool("includeContext")?,
            all_zones: a.opt_bool("allZones")?,
        })
    }
}

#[derive(Default)]
#[cfg_attr(not(windows), derive(Debug))]
struct PlanArgs {
    target: Option<String>,
    categories: Option<Vec<String>>,
    reclaim_categories: Option<Vec<String>>,
    include_cold_seal: Option<bool>,
    dedup_root: Option<String>,
    dedup_min_kb: Option<u64>,
    dedup_mode: Option<String>,
    summary_only: Option<bool>,
    max_steps: Option<u64>,
}
impl FromJsonArgs for PlanArgs {
    fn from_json_args(a: &JsonArgs<'_>) -> std::result::Result<Self, DispatchErr> {
        Ok(Self {
            target: a.opt_str("target")?,
            categories: a.opt_str_vec("categories")?,
            reclaim_categories: a.opt_str_vec("reclaimCategories")?,
            include_cold_seal: a.opt_bool("includeColdSeal")?,
            dedup_root: a.opt_str("dedupRoot")?,
            dedup_min_kb: a.opt_u64("dedupMinKb")?,
            dedup_mode: a.opt_str("dedupMode")?,
            summary_only: a.opt_bool("summaryOnly")?,
            max_steps: a.opt_u64("maxSteps")?,
        })
    }
}

#[derive(Default)]
struct PlanPathActionArgs {
    plan_path: Option<String>,
    approve: Option<bool>,
    dry_run: Option<bool>,
}
impl FromJsonArgs for PlanPathActionArgs {
    fn from_json_args(a: &JsonArgs<'_>) -> std::result::Result<Self, DispatchErr> {
        Ok(Self {
            plan_path: a.opt_str("planPath")?,
            approve: a.opt_bool("approve")?,
            dry_run: a.opt_bool("dryRun")?,
        })
    }
}

#[derive(Default)]
struct DryApproveArgs {
    dry_run: Option<bool>,
    approve: Option<bool>,
}
impl FromJsonArgs for DryApproveArgs {
    fn from_json_args(a: &JsonArgs<'_>) -> std::result::Result<Self, DispatchErr> {
        Ok(Self {
            dry_run: a.opt_bool("dryRun")?,
            approve: a.opt_bool("approve")?,
        })
    }
}

#[derive(Default)]
struct InspectArgs {
    target: Option<String>,
    action: Option<String>,
    inspect_action: Option<String>,
}
impl FromJsonArgs for InspectArgs {
    fn from_json_args(a: &JsonArgs<'_>) -> std::result::Result<Self, DispatchErr> {
        Ok(Self {
            target: a.opt_str("target")?,
            action: a.opt_str("action")?,
            inspect_action: a.opt_str("inspectAction")?,
        })
    }
}

#[derive(Default)]
struct SetupDirArgs {
    setup_dir: Option<String>,
}
impl FromJsonArgs for SetupDirArgs {
    fn from_json_args(a: &JsonArgs<'_>) -> std::result::Result<Self, DispatchErr> {
        Ok(Self {
            setup_dir: a.opt_str("setupDir")?,
        })
    }
}

#[derive(Default)]
struct ReleasesArgs {
    action: Option<String>,
    version: Option<String>,
}
impl FromJsonArgs for ReleasesArgs {
    fn from_json_args(a: &JsonArgs<'_>) -> std::result::Result<Self, DispatchErr> {
        Ok(Self {
            action: a.opt_str("action")?,
            version: a.opt_str("version")?,
        })
    }
}

fn exec_path_collisions(a: PathCollisionsArgs) -> std::result::Result<Value, DispatchErr> {
    serialize_tool_result(crate::services::scan_path_executable_collisions(
        a.max_groups.unwrap_or(20),
    ))
}

fn exec_eventlog(a: EventLogArgs) -> std::result::Result<Value, DispatchErr> {
    serialize_tool_result(crate::services::query_recent_system_events(
        a.hours.unwrap_or(168),
        20,
    ))
}

fn exec_dedup(
    a: DedupArgs,
    main_dir: &Path,
    out_dir: &Path,
    exec_ctx: &mut ExecutionContext<'_>,
) -> std::result::Result<Value, DispatchErr> {
    exec_ctx.check_cancelled("maint_observe:dedup")?;
    let raw_path = a
        .path
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| DispatchErr::Protocol(-32602, "missing path".to_owned()))?;
    let pol = cached_policy_or_default(main_dir);
    let mut val = serialize_tool_result(maint_remediate::dedup::run_dedup_with_sink(
        &pol,
        &maint_remediate::dedup::DedupOpts {
            root: PathBuf::from(raw_path),
            min_kb: a.min_kb.unwrap_or(64),
            refs_clone: false,
            dry_run: true,
            ignore_hw_guard: false,
            cache_dir: Some(maint_core::OutPaths::new(out_dir).state_dir()),
            ..Default::default()
        },
        exec_ctx.sink_mut(),
    )?)?;
    let limit = a.limit.unwrap_or(100);
    if let Some(obj) = val.as_object_mut() {
        let total_groups = obj
            .get("groups")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        obj.insert("totalGroups".to_owned(), json!(total_groups));
        if limit > 0 && total_groups > limit {
            if let Some(arr) = obj.get_mut("groups").and_then(Value::as_array_mut) {
                arr.truncate(limit);
            }
            obj.insert("groupsTruncated".to_owned(), json!(true));
        }
    }
    Ok(val)
}

fn exec_context(
    a: ContextArgs,
    main_dir: &Path,
    out_dir: &Path,
) -> std::result::Result<Value, DispatchErr> {
    let pol = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)?
        .policy;
    let home = maint_core::host_user_dirs().home;
    let built = invoke_context_audit(
        &home,
        out_dir,
        main_dir,
        &pol,
        a.force_refresh.unwrap_or(false),
        "mcp",
    )?;
    serde_json::from_str::<Value>(&built.agent_summary_json)
        .map_err(|e| DispatchErr::Tool(ToolRpcErr::new(map_error_envelope(e.into()))))
}

fn exec_net_verify(
    a: NetVerifyArgs,
    main_dir: &Path,
    _out_dir: &Path,
) -> std::result::Result<Value, DispatchErr> {
    let net_cfg = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .map(|s| (*s.network).clone())
        .unwrap_or_default();
    let sdir = resolve_setup_dir(a.setup_dir.map(PathBuf::from), Some(&net_cfg), main_dir);
    Ok(maint_observe::facade::probe_net_verify(&sdir, main_dir)?)
}

pub(super) fn exec_tz_probe(
    a: TzProbeArgs,
    main_dir: &Path,
    out_dir: &Path,
) -> std::result::Result<Value, DispatchErr> {
    let net_cfg = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .map(|s| (*s.network).clone())
        .unwrap_or_default();
    let sdir = resolve_setup_dir(a.setup_dir.map(PathBuf::from), Some(&net_cfg), main_dir);
    Ok(maint_observe::facade::probe_tz_status(
        &sdir, main_dir, out_dir, a.deep,
    ))
}

fn exec_tasks_status(
    a: TasksStatusArgs,
    main_dir: &Path,
    _out_dir: &Path,
) -> std::result::Result<Value, DispatchErr> {
    let pol = cached_policy_or_default(main_dir);
    serialize_tool_result(run_tasks_status_filtered(
        main_dir,
        &pol,
        a.include_elevated.unwrap_or(true),
        a.include_digest_task.unwrap_or(false),
        a.target.as_deref(),
    )?)
}

fn handle_tasks_control_action(
    action: &str,
    args: &Value,
    main_dir: &Path,
    default_dry_run: bool,
) -> std::result::Result<Value, DispatchErr> {
    let a: TasksManageArgs = parse_typed_args(args)?;
    let pol = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .map(|s| s.policy)
        .unwrap_or_else(|_| cached_policy_or_default(main_dir));
    let dry_run = a.dry_run.unwrap_or(default_dry_run);
    let approve = a.approve.unwrap_or(false);
    let eff_dry = dry_run || !approve;
    let inc_elev = a.include_elevated.unwrap_or(false);
    let inc_digest = a.include_digest_task.unwrap_or(false);

    match action {
        "status" => serialize_tool_result(run_tasks_status_filtered(
            main_dir,
            &pol,
            true,
            inc_digest,
            a.target.as_deref(),
        )?),
        "register" => {
            let tv = a.task.as_ref().ok_or_else(|| {
                DispatchErr::Protocol(-32602, "missing `task` object for register".to_owned())
            })?;
            let mut spec: maint_core::config::ScheduledTaskTemplateSpec =
                maint_core::config::parse_json_value(tv)?;
            if a.optional.unwrap_or(false) {
                spec.optional = true;
            }
            if let Some(o) = a.owner {
                spec.owner = o;
            }
            if let Some(lc) = a.log_component {
                spec.log_component = lc;
            }
            serialize_tool_result(run_task_register_scoped(
                main_dir,
                None,
                &pol,
                spec,
                a.register_elevation.unwrap_or(false),
                a.user_scope.unwrap_or(false),
                eff_dry,
            )?)
        }
        "unregister" => {
            let target = a.target.as_deref().ok_or_else(|| {
                DispatchErr::Protocol(-32602, "missing `target` for unregister".to_owned())
            })?;
            serialize_tool_result(run_task_unregister_scoped(
                main_dir,
                None,
                &pol,
                target,
                a.remove_config.unwrap_or(true),
                a.user_scope.unwrap_or(false),
                eff_dry,
            )?)
        }
        "run" | "stop" | "enable" | "disable" => {
            let target = a.target.as_deref().ok_or_else(|| {
                DispatchErr::Protocol(-32602, format!("missing `target` for `{action}`"))
            })?;
            let op = match action {
                "run" => TaskControlOp::Run,
                "stop" => TaskControlOp::Stop,
                "enable" => TaskControlOp::Enable,
                _ => TaskControlOp::Disable,
            };
            serialize_tool_result(run_task_control(main_dir, &pol, target, op, eff_dry)?)
        }
        "install_all" => serialize_tool_result(run_tasks_install_with_opts(
            main_dir, &pol, inc_elev, inc_digest, eff_dry,
        )?),
        "uninstall_all" => serialize_tool_result(run_tasks_uninstall_with_opts(
            main_dir, &pol, inc_elev, inc_digest, eff_dry,
        )?),
        other => Err(DispatchErr::Protocol(
            -32602,
            format!("unknown tasks control-plane action `{other}`"),
        )),
    }
}

fn exec_verify_prod(
    a: VerifyProdArgs,
    main_dir: &Path,
    out_dir: &Path,
) -> std::result::Result<Value, DispatchErr> {
    serialize_tool_result(run_verify_prod(&VerifyProdOpts {
        main_dir: main_dir.to_path_buf(),
        out_dir_override: Some(out_dir.to_path_buf()),
        expect_daemons: a.expect_daemons.unwrap_or(false),
        expect_network_proxy: a.expect_network_proxy.unwrap_or(false),
    })?)
}

fn is_tool_exposed(name: &str, ctx: &McpExposureContext) -> bool {
    match name {
        "maint_observe" | "maint_telemetry" | "maint_remediate" => true,
        "maint_storage_policy" => ctx.expose_mutations,
        "maint_control_plane" => ctx.profile != McpExposureProfile::Core,
        "maint_extensions" => {
            if ctx.profile == McpExposureProfile::Core || ctx.extensions_exposure == "off" {
                return false;
            }
            if ctx.extensions_exposure == "full_only" && ctx.profile != McpExposureProfile::Full {
                return false;
            }
            ctx.expose_mutations || ctx.should_expose_extensions()
        }
        _ => false,
    }
}

fn resolve_tool_action<'a>(name: &str, args: &'a Value) -> &'a str {
    match name {
        "maint_observe" => args
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or_else(|| {
                if args.get("target").and_then(Value::as_str).is_some() {
                    "inspect"
                } else {
                    "audit"
                }
            }),
        "maint_remediate" => args.get("action").and_then(Value::as_str).unwrap_or("plan"),
        "maint_storage_policy" | "maint_extensions" => {
            args.get("action").and_then(Value::as_str).unwrap_or("list")
        }
        "maint_control_plane" => args
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("config.inventory"),
        _ => "",
    }
}

pub(super) fn dispatch_tool_call(
    name: &str,
    args: &Value,
    main_dir: &Path,
    out_dir: &Path,
    ctx: &McpExposureContext,
    exec_ctx: &mut ExecutionContext<'_>,
) -> std::result::Result<Value, DispatchErr> {
    if !is_tool_exposed(name, ctx) {
        return Err(DispatchErr::Protocol(
            -32601,
            format!("tool `{name}` is not exposed in active MCP profile/policy"),
        ));
    }
    let act = resolve_tool_action(name, args);
    if !act.is_empty()
        && let Err(msg) = maint_protocol::validate_clustered_action_args(name, act, args)
    {
        return Err(DispatchErr::Protocol(-32602, msg));
    }
    dispatch_tool_call_inner(name, act, args, main_dir, out_dir, ctx, exec_ctx)
}

fn dispatch_tool_call_inner(
    name: &str,
    action: &str,
    args: &Value,
    main_dir: &Path,
    out_dir: &Path,
    ctx: &McpExposureContext,
    exec_ctx: &mut ExecutionContext<'_>,
) -> std::result::Result<Value, DispatchErr> {
    exec_ctx.check_cancelled(name)?;
    match name {
        "maint_observe" => match action {
            "audit" => {
                let a: AuditArgs = parse_typed_args(args)?;
                if a.cached_only.unwrap_or(false) {
                    let p = OutPaths::new(out_dir).audit_latest_json();
                    let raw = super::resources::read_mcp_resource_bounded(&p, "application/json")
                        .map_err(|e| {
                        DispatchErr::Tool(ToolRpcErr::new(map_error_envelope(e.into())))
                    })?;
                    return serde_json::from_str::<Value>(&raw).map_err(|e| {
                        DispatchErr::Tool(ToolRpcErr::new(map_error_envelope(e.into())))
                    });
                }
                let scope_raw = a.scope.as_deref().unwrap_or("Quick");
                let scope = match scope_raw {
                    "Quick" => AuditScope::Quick,
                    "Full" => AuditScope::Full,
                    "Security" => AuditScope::Security,
                    "Network" => AuditScope::Network,
                    "Context" => AuditScope::Context,
                    other => {
                        return Err(DispatchErr::Protocol(
                            -32602,
                            format!("unknown maint_observe(audit) scope `{other}`"),
                        ));
                    }
                };
                let _ = exec_ctx.emit_progress(0, 1, "starting host audit");
                #[cfg(windows)]
                {
                    let res = run_audit_with_sink(
                        &AuditOpts {
                            main_dir,
                            out_dir_override: Some(out_dir),
                            scope,
                            no_wsl: a.no_wsl.unwrap_or(true),
                            quiet: true,
                            agent_summary: true,
                            include_context: a.include_context.unwrap_or(false),
                            all_zones: a.all_zones.unwrap_or(false),
                        },
                        exec_ctx.sink_mut(),
                    )?;
                    let _ = exec_ctx.emit_progress(1, 1, "completed host audit");
                    serde_json::from_str::<Value>(&res.agent_summary_json).map_err(|e| {
                        DispatchErr::Tool(ToolRpcErr::new(map_error_envelope(e.into())))
                    })
                }
                #[cfg(not(windows))]
                {
                    let _ = (a.no_wsl, a.include_context, a.all_zones, scope);
                    let budgets = maint_data::audit_dataset_budgets_full(main_dir, out_dir);
                    let hw = maint_observe::facade::build_portable_host_hardware_payload(
                        main_dir, out_dir,
                    );
                    let _ = exec_ctx.emit_progress(1, 1, "completed portable audit");
                    Ok(json!({
                        "ok": true,
                        "supported": true,
                        "scope": scope.as_str(),
                        "platform": maint_core::platform_ports().identity.id,
                        "datasetBudgetsCount": budgets.len(),
                        "hostTelemetry": hw,
                    }))
                }
            }
            "inspect" => {
                if ctx.profile == McpExposureProfile::Core {
                    return Err(DispatchErr::Protocol(
                        -32601,
                        "maint_observe action `inspect` requires standard or full MCP profile"
                            .to_owned(),
                    ));
                }
                let a: InspectArgs = parse_typed_args(args)?;
                let target = a
                    .target
                    .as_deref()
                    .ok_or_else(|| DispatchErr::Protocol(-32602, "missing target".to_owned()))?;
                if !dynamic_inspect_targets(ctx).contains(&target) {
                    return Err(DispatchErr::Protocol(
                        -32602,
                        format!("inspect target `{target}` is unavailable in current host context"),
                    ));
                }
                if target == "probe_candidate" {
                    let pol = maint_core::config_plane::global_config_plane_pool()
                        .snapshot_for(main_dir)?
                        .policy;
                    return super::handlers_config::execute_probe_candidate_args(args, &pol);
                }
                if target == "autogc_paths" {
                    let pol = maint_core::config_plane::global_config_plane_pool()
                        .snapshot_for(main_dir)?
                        .policy;
                    return super::handlers_config::execute_autogc_paths_args(args, &pol);
                }
                if target == "extensions" {
                    let act_raw = a
                        .inspect_action
                        .as_deref()
                        .or_else(|| {
                            a.action
                                .as_deref()
                                .filter(|x| *x != "inspect" && *x != "audit")
                        })
                        .unwrap_or("list");
                    let act = match act_raw {
                        "discover_optional" | "list" | "show" => act_raw,
                        other => {
                            return Err(DispatchErr::Protocol(
                                -32602,
                                format!(
                                    "unknown maint_observe(inspect, target=extensions) inspectAction `{other}`"
                                ),
                            ));
                        }
                    };
                    return handle_maint_extensions(
                        &json!({ "action": act }),
                        main_dir,
                        out_dir,
                        true,
                    );
                }
                dispatch_inspect_target(target, args, main_dir, out_dir, exec_ctx)
            }
            other => Err(DispatchErr::Protocol(
                -32602,
                format!("unknown maint_observe action `{other}`"),
            )),
        },
        "maint_telemetry" => handle_maint_reports(args, main_dir, out_dir, ctx),
        "maint_remediate" => {
            match action {
                "plan" => {
                    let a: PlanArgs = parse_typed_args(args)?;
                    let tgt_raw = a.target.as_deref().unwrap_or("clean");
                    let tgt = match tgt_raw {
                        "clean" => PlanTarget::Clean,
                        "autogc" => PlanTarget::Autogc,
                        "dedup" => PlanTarget::Dedup,
                        "sessions" => PlanTarget::Sessions,
                        "all" => PlanTarget::All,
                        other => {
                            return Err(DispatchErr::Protocol(
                                -32602,
                                format!("unknown maint_remediate(plan) target `{other}`"),
                            ));
                        }
                    };
                    let cats = a.categories.unwrap_or_default();
                    let reclaim_cats = a.reclaim_categories.unwrap_or_default();
                    let dedup_root_buf = a
                        .dedup_root
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|s| PathBuf::from(expand_env_vars(s)));
                    let summary_only = a.summary_only.unwrap_or(ctx.summary_only_plans);
                    let max_steps = a.max_steps.unwrap_or(25) as usize;
                    let default_temp_days = maint_core::config_plane::global_config_plane_pool()
                        .snapshot_for(main_dir)
                        .map_or(7, |s| s.policy.thresholds.resolved_a1_days());
                    exec_ctx.check_cancelled("maint_remediate:plan")?;
                    #[cfg(windows)]
                    {
                        let _ = exec_ctx.emit_progress(0, 2, "scanning remediation targets");
                        let plan = build_plan_from_scan_opts(&PlanBuildOpts {
                            main_dir,
                            out_dir,
                            target: tgt,
                            categories: &cats,
                            max_temp_days: default_temp_days,
                            include_cold_seal: a.include_cold_seal,
                            reclaim_categories: &reclaim_cats,
                            dedup_root: dedup_root_buf.as_deref(),
                            dedup_min_kb: a.dedup_min_kb,
                            dedup_mode: a.dedup_mode.as_deref(),
                        })?;
                        let _ = exec_ctx.emit_progress(2, 2, "remediation plan prepared");
                        let saved = OutPaths::new(out_dir)
                            .plans_dir()
                            .join(format!("{}.json", plan.plan_id));
                        let text = maint_core::to_pretty_json(&plan).map_err(|e| {
                            DispatchErr::Tool(ToolRpcErr::new(map_error_envelope(e.into())))
                        })?;
                        write_atomic_utf8(&saved, &format!("{text}\n"))?;
                        let est_mb: f64 = plan.steps.iter().map(|s| s.estimated_mb).sum();
                        if summary_only {
                            Ok(json!({
                                "ok": true,
                                "planPath": saved.display().to_string(),
                                "planId": plan.plan_id,
                                "expiresAtUtc": plan.expires_at_utc,
                                "stepCount": plan.steps.len(),
                                "estimatedMb": (est_mb * 100.0).round() / 100.0,
                                "previewSteps": plan.steps.iter().take(max_steps).collect::<Vec<_>>(),
                            }))
                        } else {
                            Ok(
                                json!({ "ok": true, "planPath": saved.display().to_string(), "plan": plan }),
                            )
                        }
                    }
                    #[cfg(not(windows))]
                    {
                        let _ = (
                            tgt,
                            cats,
                            reclaim_cats,
                            dedup_root_buf,
                            summary_only,
                            max_steps,
                            default_temp_days,
                            a.include_cold_seal,
                            a.dedup_min_kb,
                            a.dedup_mode,
                        );
                        Err(DispatchErr::Tool(ToolRpcErr::new(map_error_envelope(
                            MaintError::InvalidConfig(
                                "maint_remediate(plan) requires full-scanners platform adapter"
                                    .to_owned(),
                            )
                            .into(),
                        ))))
                    }
                }
                "apply_plan" => {
                    if !ctx.expose_mutations {
                        return Err(DispatchErr::Protocol(
                        -32601,
                        "mutating `maint_remediate(apply_plan)` is disabled (expose_mutation_tools=false)"
                            .to_owned(),
                    ));
                    }
                    let a: PlanPathActionArgs = parse_typed_args(args)?;
                    let plan_path = a.plan_path.as_deref().ok_or_else(|| {
                        DispatchErr::Protocol(-32602, "missing planPath".to_owned())
                    })?;
                    let approve = a.approve.unwrap_or(false);
                    let dry_run = a.dry_run.unwrap_or(!approve || ctx.default_dry_run);
                    #[cfg(windows)]
                    {
                        Ok(apply_plan_file(
                            Path::new(plan_path),
                            out_dir,
                            dry_run,
                            approve,
                        )?)
                    }
                    #[cfg(not(windows))]
                    {
                        let _ = (plan_path, dry_run, approve);
                        Err(DispatchErr::Tool(ToolRpcErr::new(map_error_envelope(
                            MaintError::InvalidConfig(
                                "maint_remediate(apply_plan) requires full-scanners platform adapter"
                                    .to_owned(),
                            )
                            .into(),
                        ))))
                    }
                }
                "rollback_plan" => {
                    if !ctx.expose_mutations {
                        return Err(DispatchErr::Protocol(
                        -32601,
                        "mutating `maint_remediate(rollback_plan)` is disabled (expose_mutation_tools=false)"
                            .to_owned(),
                    ));
                    }
                    let a: PlanPathActionArgs = parse_typed_args(args)?;
                    let plan_path = a.plan_path.as_deref().ok_or_else(|| {
                        DispatchErr::Protocol(-32602, "missing planPath".to_owned())
                    })?;
                    let dry_run = a.dry_run.unwrap_or(ctx.default_dry_run);
                    #[cfg(windows)]
                    {
                        Ok(rollback_plan_file(Path::new(plan_path), out_dir, dry_run)?)
                    }
                    #[cfg(not(windows))]
                    {
                        let _ = (plan_path, dry_run);
                        Err(DispatchErr::Tool(ToolRpcErr::new(map_error_envelope(
                            MaintError::InvalidConfig(
                                "maint_remediate(rollback_plan) requires full-scanners platform adapter"
                                    .to_owned(),
                            )
                            .into(),
                        ))))
                    }
                }
                "purge_quarantine" => {
                    if !ctx.expose_mutations {
                        return Err(DispatchErr::Protocol(
                        -32601,
                        "mutating `maint_remediate(purge_quarantine)` is disabled (expose_mutation_tools=false)"
                            .to_owned(),
                    ));
                    }
                    let approve = args
                        .get("approve")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let dry_run = args
                        .get("dryRun")
                        .and_then(Value::as_bool)
                        .unwrap_or(!approve || ctx.default_dry_run);
                    let eff_dry = dry_run || !approve;
                    let ttl_days = args
                        .get("olderThanDays")
                        .and_then(Value::as_u64)
                        .map(|v| (v.min(u64::from(u32::MAX)) as u32).max(1))
                        .unwrap_or_else(|| {
                            maint_core::config_plane::global_config_plane_pool()
                                .snapshot_for(main_dir)
                                .map_or(7, |s| {
                                    s.policy.clean_behavior.resolved_quarantine_plan_ttl_days()
                                })
                        });
                    #[cfg(windows)]
                    {
                        let rep = purge_expired_plan_quarantines(out_dir, ttl_days, eff_dry)?;
                        Ok(maint_core::to_json_value(rep).map_err(MaintError::from)?)
                    }
                    #[cfg(not(windows))]
                    {
                        let _ = (ttl_days, eff_dry);
                        Err(DispatchErr::Tool(ToolRpcErr::new(map_error_envelope(
                            MaintError::InvalidConfig(
                                "maint_remediate(purge_quarantine) requires full-scanners platform adapter"
                                    .to_owned(),
                            )
                            .into(),
                        ))))
                    }
                }
                "autogc" | "clean" | "dedup" | "governor" | "distill" => {
                    if !ctx.expose_mutations {
                        return Err(DispatchErr::Protocol(
                            -32601,
                            format!(
                                "mutating `maint_remediate({action})` is disabled (expose_mutation_tools=false)"
                            ),
                        ));
                    }
                    if ctx.workspace_role != maint_core::WorkspaceRoleScope::Full
                        && let Some(p) = args.get("path").and_then(Value::as_str)
                        && !ctx.workspace_role.allows_write_path(p)
                    {
                        return Err(DispatchErr::Tool(ToolRpcErr::new(map_error_envelope(
                            MaintError::InvalidConfig(format!(
                                "E_ROLE_SCOPE_FORBIDDEN: path `{p}` is read-only under workspace_role `{}`",
                                ctx.workspace_role.as_str()
                            ))
                            .into(),
                        ))));
                    }
                    handle_remediate_action(
                        action,
                        args,
                        main_dir,
                        out_dir,
                        ctx.default_dry_run,
                        exec_ctx,
                    )
                }
                other => Err(DispatchErr::Protocol(
                    -32602,
                    format!("unknown maint_remediate action `{other}`"),
                )),
            }
        }
        "maint_storage_policy" => handle_maint_storage_policy(args, main_dir, ctx.default_dry_run),
        "maint_control_plane" => {
            if let Some(sub) = action.strip_prefix("config.") {
                let doctor_fix =
                    sub == "doctor" && args.get("fix").and_then(Value::as_bool).unwrap_or(false);
                if !ctx.expose_mutations
                    && (matches!(sub, "set" | "patch" | "reset_overlay") || doctor_fix)
                {
                    return Err(DispatchErr::Protocol(
                        -32601,
                        "mutating `maint_control_plane(config.*)` actions are disabled (expose_mutation_tools=false)"
                            .to_owned(),
                    ));
                }
                return handle_config_control_action(sub, args, main_dir, ctx.default_dry_run);
            }
            if let Some(sub) = action.strip_prefix("net.") {
                if !ctx.expose_mutations
                    && !matches!(
                        sub,
                        "get"
                            | "list_presets"
                            | "get_stacks"
                            | "compile_diagnostics"
                            | "lkg_history"
                            | "diff_stacks"
                    )
                {
                    return Err(DispatchErr::Protocol(
                        -32601,
                        "mutating `maint_control_plane(net.*)` actions are disabled (expose_mutation_tools=false)"
                            .to_owned(),
                    ));
                }
                return handle_net_control_action(
                    sub,
                    args,
                    main_dir,
                    out_dir,
                    ctx.default_dry_run,
                );
            }
            if action == "daemon.status" {
                let mut val = build_daemon_status_payload(main_dir, out_dir);
                if let Some(obj) = val.as_object_mut() {
                    obj.insert("ok".to_owned(), json!(true));
                    obj.insert(
                        "binaryStale".to_owned(),
                        json!(super::detect_running_binary_stale()),
                    );
                }
                return Ok(val);
            }
            if action == "daemon.reload" {
                if !ctx.expose_mutations {
                    return Err(DispatchErr::Protocol(
                        -32601,
                        "mutating `maint_control_plane(daemon.reload)` is disabled (expose_mutation_tools=false)"
                            .to_owned(),
                    ));
                }
                let a: DryApproveArgs = parse_typed_args(args)?;
                let dry_run = a.dry_run.unwrap_or(ctx.default_dry_run);
                let approve = a.approve.unwrap_or(false);
                if dry_run || !approve {
                    return Ok(json!({
                        "ok": true,
                        "dryRun": true,
                        "status": "REQUIRES_APPROVE_AND_NO_DRYRUN",
                        "daemons": build_daemon_status_payload(main_dir, out_dir),
                    }));
                }
                return Ok(trigger_daemon_reload_and_verify(main_dir, out_dir)?);
            }
            if action == "peer.status" {
                return Ok(crate::services::probe_all_peers_telemetry(
                    main_dir, out_dir,
                ));
            }
            if action == "peer.dispatch" {
                let peer_id = args
                    .get("peerId")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| DispatchErr::Protocol(-32602, "missing peerId".to_owned()))?;
                let tool = args
                    .get("tool")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| DispatchErr::Protocol(-32602, "missing tool".to_owned()))?;
                let tool_args = args.get("toolArgs").cloned().unwrap_or_else(|| json!({}));
                let approve = args
                    .get("approve")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let dry_run = args
                    .get("dryRun")
                    .and_then(Value::as_bool)
                    .unwrap_or(!approve || ctx.default_dry_run);
                let is_ro = tool == "maint_observe"
                    || (tool == "maint_telemetry"
                        && !tool_args
                            .get("refresh")
                            .and_then(Value::as_bool)
                            .unwrap_or(false)
                        && !tool_args
                            .get("push")
                            .and_then(Value::as_bool)
                            .unwrap_or(false))
                    || (tool == "maint_remediate"
                        && tool_args
                            .get("action")
                            .and_then(Value::as_str)
                            .unwrap_or("plan")
                            == "plan");
                if !is_ro && !ctx.expose_mutations {
                    return Err(DispatchErr::Protocol(
                        -32601,
                        "mutating `maint_control_plane(peer.dispatch)` is disabled (expose_mutation_tools=false)"
                            .to_owned(),
                    ));
                }
                let idem_key = args.get("idempotencyKey").and_then(Value::as_str);
                let out = crate::services::dispatch_peer_mcp_call(
                    main_dir,
                    out_dir,
                    &crate::services::PeerDispatchReq {
                        peer_id,
                        tool,
                        tool_args,
                        dry_run,
                        approve,
                        idempotency_key: idem_key,
                    },
                    exec_ctx,
                )?;
                return Ok(out);
            }
            if action == "peer.wake" {
                if !ctx.expose_mutations {
                    return Err(DispatchErr::Protocol(
                        -32601,
                        "mutating `maint_control_plane(peer.wake)` is disabled (expose_mutation_tools=false)"
                            .to_owned(),
                    ));
                }
                let peer_id = args
                    .get("peerId")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| DispatchErr::Protocol(-32602, "missing peerId".to_owned()))?;
                let topic = args.get("topic").and_then(Value::as_str).unwrap_or("wake");
                let reason = args
                    .get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or("peer_async_wake");
                let urgency = args
                    .get("urgency")
                    .and_then(Value::as_str)
                    .unwrap_or("normal");
                let approve = args
                    .get("approve")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let dry_run = args
                    .get("dryRun")
                    .and_then(Value::as_bool)
                    .unwrap_or(!approve || ctx.default_dry_run);
                let idem_key = args.get("idempotencyKey").and_then(Value::as_str);
                let out = crate::services::wake_peer_node(
                    main_dir,
                    out_dir,
                    &crate::services::PeerWakeReq {
                        peer_id,
                        topic,
                        reason,
                        urgency,
                        dry_run,
                        approve,
                        idempotency_key: idem_key,
                    },
                    exec_ctx,
                )?;
                return Ok(out);
            }
            if action == "bus.wake" {
                if !ctx.expose_mutations {
                    return Err(DispatchErr::Protocol(
                        -32601,
                        "mutating `maint_control_plane(bus.wake)` is disabled (expose_mutation_tools=false)"
                            .to_owned(),
                    ));
                }
                let topic = args.get("topic").and_then(Value::as_str).unwrap_or("wake");
                let reason = args
                    .get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or("on_demand");
                let urgency = args
                    .get("urgency")
                    .and_then(Value::as_str)
                    .unwrap_or("normal");
                let approve = args
                    .get("approve")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let dry_run = args
                    .get("dryRun")
                    .and_then(Value::as_bool)
                    .unwrap_or(!approve || ctx.default_dry_run);
                if dry_run {
                    return Ok(json!({
                        "ok": true,
                        "dryRun": true,
                        "wouldWake": true,
                        "topic": topic,
                        "reason": reason,
                        "urgency": urgency,
                    }));
                }
                let out = crate::services::emit_local_wake_event(
                    main_dir,
                    out_dir,
                    "mcp.bus.wake",
                    topic,
                    reason,
                    urgency,
                )?;
                return Ok(out);
            }
            if action == "scope.check" {
                let target_path = args
                    .get("path")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| DispatchErr::Protocol(-32602, "missing path".to_owned()))?;
                let allowed = ctx.workspace_role.allows_write_path(target_path);
                return Ok(json!({
                    "ok": true,
                    "workspaceRole": ctx.workspace_role.as_str(),
                    "path": target_path,
                    "writeAllowed": allowed,
                    "readAllowed": true,
                }));
            }
            if let Some(sub) = action.strip_prefix("gov.") {
                let is_ro = matches!(sub, "presets" | "inspect" | "plan_apply");
                if !is_ro && !ctx.expose_mutations {
                    return Err(DispatchErr::Protocol(
                        -32601,
                        "mutating `maint_control_plane(gov.*)` actions are disabled (expose_mutation_tools=false)"
                            .to_owned(),
                    ));
                }
                return handle_gov_control_action(
                    sub,
                    args,
                    main_dir,
                    out_dir,
                    ctx.default_dry_run,
                );
            }
            if let Some(sub) = action.strip_prefix("tasks.") {
                if !ctx.expose_mutations && sub != "status" {
                    return Err(DispatchErr::Protocol(
                        -32601,
                        "mutating `maint_control_plane(tasks.*)` actions are disabled (expose_mutation_tools=false)"
                            .to_owned(),
                    ));
                }
                return handle_tasks_control_action(sub, args, main_dir, ctx.default_dry_run);
            }
            Err(DispatchErr::Protocol(
                -32602,
                format!("unknown maint_control_plane action `{action}`"),
            ))
        }
        "maint_extensions" => {
            if !ctx.expose_mutations
                && !matches!(
                    action,
                    "list"
                        | "show"
                        | "discover_optional"
                        | "probe_custom_markers"
                        | "list_companions"
                        | "companion_logs"
                        | "topology"
                        | "get_session_lifecycle"
                        | "list_session_presets"
                        | "preview_session_lifecycle"
                        | "get_subagent_gc"
                        | "preview_subagent_gc"
                )
            {
                return Err(DispatchErr::Protocol(
                    -32601,
                    "mutating `maint_extensions` actions are disabled (expose_mutation_tools=false)"
                        .to_owned(),
                ));
            }
            handle_maint_extensions(args, main_dir, out_dir, ctx.default_dry_run)
        }
        _ => Err(DispatchErr::Protocol(
            -32601,
            format!("unknown tool `{name}`"),
        )),
    }
}

fn dispatch_inspect_target(
    target: &str,
    args: &Value,
    main_dir: &Path,
    out_dir: &Path,
    exec_ctx: &mut ExecutionContext<'_>,
) -> std::result::Result<Value, DispatchErr> {
    exec_ctx.check_cancelled("maint_observe:inspect")?;
    match target {
        "capabilities" => Ok(build_capabilities_payload(main_dir, out_dir)),
        "telemetry" => Ok(maint_observe::facade::build_portable_host_hardware_payload(
            main_dir, out_dir,
        )),
        "peers" => Ok(crate::services::probe_all_peers_telemetry(
            main_dir, out_dir,
        )),
        "daemons" => {
            let mut val = build_daemon_status_payload(main_dir, out_dir);
            if let Some(obj) = val.as_object_mut() {
                obj.insert("ok".to_owned(), json!(true));
                obj.insert(
                    "binaryStale".to_owned(),
                    json!(super::detect_running_binary_stale()),
                );
            }
            Ok(val)
        }
        "tasks" => invoke_typed_ctx(args, main_dir, out_dir, exec_tasks_status),
        "context" => invoke_typed_ctx(args, main_dir, out_dir, exec_context),
        "dedup" => {
            let a: DedupArgs = parse_typed_args(args)?;
            exec_dedup(a, main_dir, out_dir, exec_ctx)
        }
        "path_collisions" => invoke_typed(args, exec_path_collisions),
        "eventlog" => invoke_typed(args, exec_eventlog),
        "docs_verify" => {
            let a: SetupDirArgs = parse_typed_args(args)?;
            let setup_dir = a.setup_dir.map(PathBuf::from);
            let net_cfg = maint_core::config_plane::global_config_plane_pool()
                .snapshot_for(main_dir)
                .map(|s| (*s.network).clone())
                .unwrap_or_default();
            let sdir = resolve_setup_dir(setup_dir, Some(&net_cfg), main_dir);
            #[cfg(windows)]
            {
                let rep = verify_docs_contract(&sdir, Some(main_dir))?;
                let mut val = serialize_tool_result(rep)?;
                if let Some(obj) = val.as_object_mut() {
                    let failed = obj.get("failedCount").and_then(Value::as_u64).unwrap_or(0);
                    obj.entry("ok".to_owned())
                        .or_insert_with(|| json!(failed == 0));
                }
                Ok(val)
            }
            #[cfg(not(windows))]
            {
                let _ = sdir;
                Ok(json!({
                    "ok": true,
                    "supported": false,
                    "failedCount": 0,
                    "platform": maint_core::platform_ports().identity.id,
                }))
            }
        }
        "token_ledger" => {
            let db_p = usage_ledger_db_path(out_dir);
            if !db_p.is_file() {
                return Ok(json!({
                    "ok": true,
                    "exists": false,
                    "ledgerPath": db_p.display().to_string(),
                }));
            }
            let con = open_ledger_readonly(&db_p)?;
            let built = build_token_analytics(
                &con,
                out_dir,
                IngestStats {
                    total_csv_rows: 0,
                    inserted_rows: 0,
                    window: None,
                },
                None,
            )?;
            Ok(json!({
                "ok": true,
                "exists": true,
                "ledgerPath": db_p.display().to_string(),
                "report": built.report,
            }))
        }
        "net" => invoke_typed_ctx(args, main_dir, out_dir, exec_net_verify),
        "doh_status" => {
            let a: SetupDirArgs = parse_typed_args(args)?;
            let setup_dir = a.setup_dir.map(PathBuf::from);
            let net_cfg = maint_core::config_plane::global_config_plane_pool()
                .snapshot_for(main_dir)
                .map(|s| (*s.network).clone())
                .unwrap_or_default();
            let sdir = resolve_setup_dir(setup_dir, Some(&net_cfg), main_dir);
            Ok(maint_observe::facade::probe_doh_status(&sdir, main_dir)?)
        }
        "tz_probe" => invoke_typed_ctx(args, main_dir, out_dir, exec_tz_probe),
        "verify_prod" => invoke_typed_ctx(args, main_dir, out_dir, exec_verify_prod),
        "releases" => {
            let a: ReleasesArgs = parse_typed_args(args)?;
            let act = a.action.as_deref().unwrap_or("list");
            match act {
                "list" => Ok(crate::deploy::run_releases_list(main_dir, out_dir)?),
                "show" => Ok(crate::deploy::run_releases_show(
                    main_dir,
                    a.version.as_deref(),
                )?),
                other => Err(DispatchErr::Protocol(
                    -32602,
                    format!("unknown maint_releases action `{other}`"),
                )),
            }
        }
        _ => Err(DispatchErr::Protocol(
            -32602,
            format!("unknown maint_observe(inspect) target `{target}`"),
        )),
    }
}
