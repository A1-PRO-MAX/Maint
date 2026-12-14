//! Typed application service traits, runtime bootstrap, and facade boundaries owned by `maint-ops`.
//! Keeps transport frontends (`maint-cli`) strictly decoupled from `maint-win32`, `maint-sessions`,
//! `maint-observe`, and `maint-remediate`.

pub mod runtime;

pub use maint_observe as observe_api;
pub use maint_remediate as remediate_api;
pub use runtime::{
    DohServiceAction, DohServiceResult, HostOpsRuntime, cleanup_disabled_network_artifacts,
    decode_win_cli_bytes_with_codepages, init_host_runtime, is_current_process_admin,
    is_refs_volume_path, parse_volume_scan_backend, query_recent_system_events,
    read_latest_push_seq, run_doh_service_action, run_harden_service, run_token_ledger_sync,
    scan_path_executable_collisions, signal_daemons_reload, stop_requested,
    trigger_daemon_reload_and_verify, with_named_mutex,
};

use maint_core::config::Policy;
use maint_core::error::Result;
use maint_core::{ExecutionContext, ExposureTier};
use serde_json::Value;
use std::path::Path;

/// Standardized T0 read-only observation service boundary.
pub trait ObserveService: Send + Sync {
    fn capabilities(
        &self,
        ctx: &mut ExecutionContext<'_>,
        main_dir: &Path,
        out_dir: &Path,
    ) -> Result<Value>;

    fn net_verify(
        &self,
        ctx: &mut ExecutionContext<'_>,
        setup_dir: &Path,
        main_dir: &Path,
    ) -> Result<Value>;

    fn tz_probe(
        &self,
        ctx: &mut ExecutionContext<'_>,
        setup_dir: &Path,
        main_dir: &Path,
        out_dir: &Path,
        deep: bool,
    ) -> Result<Value>;

    fn docs_verify(
        &self,
        ctx: &mut ExecutionContext<'_>,
        setup_dir: &Path,
        main_dir: &Path,
    ) -> Result<maint_observe::audit::DocsVerifyReport>;

    fn daemon_status(
        &self,
        ctx: &mut ExecutionContext<'_>,
        main_dir: &Path,
        out_dir: &Path,
    ) -> Result<Value>;

    fn sample_live_memcache(
        &self,
        ctx: &mut ExecutionContext<'_>,
        main_dir: &Path,
    ) -> Result<Value>;
}

/// Standardized T1 reversible remediation service boundary.
pub trait RemediateService: Send + Sync {
    fn apply_plan(
        &self,
        ctx: &mut ExecutionContext<'_>,
        plan_path: &Path,
        out_dir: &Path,
    ) -> Result<Value>;

    fn rollback_plan(
        &self,
        ctx: &mut ExecutionContext<'_>,
        plan_path: &Path,
        out_dir: &Path,
    ) -> Result<Value>;

    fn run_dedup(
        &self,
        ctx: &mut ExecutionContext<'_>,
        pol: &Policy,
        opts: &maint_remediate::dedup::DedupOpts,
    ) -> Result<maint_remediate::dedup::DedupReport>;
}

/// Standardized T1/T2 control-plane service boundary.
pub trait ControlPlaneService: Send + Sync {
    fn daemon_reload(
        &self,
        ctx: &mut ExecutionContext<'_>,
        main_dir: &Path,
        out_dir: &Path,
    ) -> Result<Value>;

    fn config_domains(
        &self,
        ctx: &mut ExecutionContext<'_>,
        main_dir: &Path,
        out_dir: &Path,
    ) -> Result<Value>;

    fn config_inventory(&self, ctx: &mut ExecutionContext<'_>, main_dir: &Path) -> Result<Value>;
}

impl ObserveService for HostOpsRuntime {
    fn capabilities(
        &self,
        ctx: &mut ExecutionContext<'_>,
        main_dir: &Path,
        out_dir: &Path,
    ) -> Result<Value> {
        ctx.check_cancelled("observe.capabilities")?;
        Ok(crate::agent_ops::build_capabilities_payload(
            main_dir, out_dir,
        ))
    }

    fn net_verify(
        &self,
        ctx: &mut ExecutionContext<'_>,
        setup_dir: &Path,
        main_dir: &Path,
    ) -> Result<Value> {
        ctx.check_cancelled("observe.net_verify")?;
        maint_observe::facade::probe_net_verify(setup_dir, main_dir)
    }

    fn tz_probe(
        &self,
        ctx: &mut ExecutionContext<'_>,
        setup_dir: &Path,
        main_dir: &Path,
        out_dir: &Path,
        deep: bool,
    ) -> Result<Value> {
        ctx.check_cancelled("observe.tz_probe")?;
        Ok(maint_observe::facade::probe_tz_status(
            setup_dir, main_dir, out_dir, deep,
        ))
    }

    fn docs_verify(
        &self,
        ctx: &mut ExecutionContext<'_>,
        setup_dir: &Path,
        main_dir: &Path,
    ) -> Result<maint_observe::audit::DocsVerifyReport> {
        ctx.check_cancelled("observe.docs_verify")?;
        maint_observe::audit::verify_docs_contract(setup_dir, Some(main_dir))
    }

    fn daemon_status(
        &self,
        ctx: &mut ExecutionContext<'_>,
        main_dir: &Path,
        out_dir: &Path,
    ) -> Result<Value> {
        ctx.check_cancelled("observe.daemon_status")?;
        Ok(crate::agent_ops::build_daemon_status_payload(
            main_dir, out_dir,
        ))
    }

    fn sample_live_memcache(
        &self,
        ctx: &mut ExecutionContext<'_>,
        main_dir: &Path,
    ) -> Result<Value> {
        ctx.check_cancelled("observe.memcache_live")?;
        maint_observe::facade::sample_live_memcache_value(main_dir, "live")
    }
}

impl RemediateService for HostOpsRuntime {
    fn apply_plan(
        &self,
        ctx: &mut ExecutionContext<'_>,
        plan_path: &Path,
        out_dir: &Path,
    ) -> Result<Value> {
        ctx.check_cancelled("remediate.apply_plan")?;
        ctx.exposure
            .require_tier(ExposureTier::T1Reversible, "remediate.apply_plan")?;
        maint_remediate::plan_engine::apply_plan_file(
            plan_path,
            out_dir,
            ctx.exposure.dry_run,
            ctx.exposure.approve,
        )
    }

    fn rollback_plan(
        &self,
        ctx: &mut ExecutionContext<'_>,
        plan_path: &Path,
        out_dir: &Path,
    ) -> Result<Value> {
        ctx.check_cancelled("remediate.rollback_plan")?;
        ctx.exposure
            .require_tier(ExposureTier::T1Reversible, "remediate.rollback_plan")?;
        maint_remediate::plan_engine::rollback_plan_file(plan_path, out_dir, ctx.exposure.dry_run)
    }

    fn run_dedup(
        &self,
        ctx: &mut ExecutionContext<'_>,
        pol: &Policy,
        opts: &maint_remediate::dedup::DedupOpts,
    ) -> Result<maint_remediate::dedup::DedupReport> {
        ctx.check_cancelled("remediate.dedup")?;
        if !opts.dry_run {
            ctx.exposure
                .require_tier(ExposureTier::T1Reversible, "remediate.dedup")?;
            pol.require_mutation_safelist()?;
        }
        maint_remediate::dedup::run_dedup_with_sink(pol, opts, ctx.sink_mut())
    }
}

impl ControlPlaneService for HostOpsRuntime {
    fn daemon_reload(
        &self,
        ctx: &mut ExecutionContext<'_>,
        main_dir: &Path,
        out_dir: &Path,
    ) -> Result<Value> {
        ctx.check_cancelled("control.daemon.reload")?;
        ctx.exposure
            .require_tier(ExposureTier::T1Reversible, "control.daemon.reload")?;
        crate::agent_ops::trigger_daemon_reload_and_verify(main_dir, out_dir)
    }

    fn config_domains(
        &self,
        ctx: &mut ExecutionContext<'_>,
        main_dir: &Path,
        out_dir: &Path,
    ) -> Result<Value> {
        ctx.check_cancelled("control.config.domains")?;
        crate::config::config_domains(main_dir, out_dir)
    }

    fn config_inventory(&self, ctx: &mut ExecutionContext<'_>, main_dir: &Path) -> Result<Value> {
        ctx.check_cancelled("control.config.inventory")?;
        crate::config::config_inventory(main_dir)
    }
}
