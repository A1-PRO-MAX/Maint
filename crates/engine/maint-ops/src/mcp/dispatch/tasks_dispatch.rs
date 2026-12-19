use super::super::{cached_policy_or_default, parse_typed_args, serialize_tool_result};
use super::*;
use crate::tasks::{
    TaskControlOp, run_task_control, run_task_register_scoped, run_task_unregister_scoped,
    run_tasks_install_with_opts, run_tasks_status_filtered, run_tasks_uninstall_with_opts,
};
use maint_core::json_val::from_json_value;
use serde_json::Value;
use std::path::Path;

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

pub(super) fn handle_tasks_control_action(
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
                from_json_value(tv.clone())?;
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
