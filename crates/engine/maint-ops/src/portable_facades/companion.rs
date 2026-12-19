use super::unsupported_err;
use crate::net_stacks::load_merged_network_stacks;
use maint_core::config::{CompanionSupervisorSpec, Policy};
use maint_core::third_party::{load_third_party_extensions, merge_user_extensions_into_policy};
use serde::Serialize;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub enum CompanionOp {
    Status {
        id: Option<String>,
        no_liveness: bool,
    },
    Register {
        spec_json: Option<String>,
        spec_file: Option<PathBuf>,
        user_scope: bool,
        optional: bool,
        owner: Option<String>,
        log_component: Option<String>,
    },
    Remove {
        id: String,
        user_scope: bool,
    },
    Logs {
        id: Option<String>,
        lines: usize,
        include_app_logs: bool,
        cluster_errors: bool,
        prune_app_logs: bool,
    },
    Pause {
        id: String,
        ttl_sec: u64,
        reason: Option<String>,
    },
    Resume {
        id: String,
    },
    Sync {
        id: Option<String>,
        wait_sec: u64,
        stop_if_dep_down: bool,
    },
    Stop {
        id: Option<String>,
    },
    Topology,
    CircuitReset {
        id: String,
    },
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CompanionReport {
    pub ok: bool,
    pub action: String,
    pub dry_run: bool,
    pub errors: Vec<String>,
}

pub fn pause_companion_spec(
    _main_dir: &Path,
    _out_dir: &Path,
    _policy: &Policy,
    _id: &str,
    _ttl_sec: u64,
    _reason: &str,
    _dry_run: bool,
) -> anyhow::Result<CompanionReport> {
    Err(unsupported_err("companion.pause").into())
}

pub fn resume_companion_spec(
    _main_dir: &Path,
    _out_dir: &Path,
    _policy: &Policy,
    _id: &str,
    _dry_run: bool,
) -> anyhow::Result<CompanionReport> {
    Err(unsupported_err("companion.resume").into())
}

pub fn upsert_companion_spec(
    _main_dir: &Path,
    _out_dir: &Path,
    _policy: &Policy,
    _spec: CompanionSupervisorSpec,
    _user_scope: bool,
    _dry_run: bool,
) -> anyhow::Result<CompanionReport> {
    Err(unsupported_err("companion.register").into())
}

pub fn remove_companion_spec(
    _main_dir: &Path,
    _out_dir: &Path,
    _policy: &Policy,
    _id: &str,
    _user_scope: bool,
    _dry_run: bool,
) -> anyhow::Result<CompanionReport> {
    Err(unsupported_err("companion.remove").into())
}

pub fn build_topology_report_value(
    main_dir: &Path,
    out_dir: &Path,
    policy: &Policy,
) -> anyhow::Result<Value> {
    let mut merged_pol = policy.clone();
    let ext_doc = load_third_party_extensions(out_dir);
    let _ = merge_user_extensions_into_policy(&mut merged_pol, &ext_doc);
    let (stacks, _, merge_warnings) = load_merged_network_stacks(main_dir, out_dir);
    let dag = maint_core::third_party::build_extension_topology(&merged_pol, &stacks)?;
    Ok(json!({
        "ok": true,
        "platform": maint_core::platform_ports().identity.id,
        "topology": dag,
        "mergeWarnings": merge_warnings,
    }))
}

pub fn reset_companion_circuit(
    _main_dir: &Path,
    _out_dir: &Path,
    _policy: &Policy,
    _id: &str,
    _dry_run: bool,
) -> anyhow::Result<CompanionReport> {
    Err(unsupported_err("companion.circuit_reset").into())
}

pub fn execute_companion_report(
    _action: CompanionOp,
    _main_dir: &Path,
    _out_dir: &Path,
    _policy: &Policy,
    _dry_run: bool,
    _approve: bool,
) -> anyhow::Result<CompanionReport> {
    Err(unsupported_err("companion").into())
}
