//! Non-Windows portable facades for Windows-specific admin/elevation/COM modules (`deploy`, `tasks`,
//! `uac_worker`, `verify`, `companion`) so `maint-ops` and `maint-cli` compile and pass Clippy/tests
//! cleanly on Linux, POSIX, and future custom Rust OSes while preserving full Windows API parity.

use maint_core::error::MaintError;

fn unsupported_err(feature: &str) -> MaintError {
    MaintError::InvalidConfig(format!(
        "{feature} requires a native Windows platform adapter (active platform: `{}`)",
        maint_core::platform_ports().identity.id
    ))
}

pub mod uac_worker {
    use super::unsupported_err;
    use maint_core::error::Result;
    use serde::{Deserialize, Serialize};
    use std::path::Path;

    #[derive(Debug, Clone, Serialize, Deserialize, Default)]
    #[serde(default)]
    pub struct GitCommitSpec {
        #[serde(rename = "repoDir")]
        pub repo_dir: String,
        pub message: String,
        #[serde(rename = "addAll")]
        pub add_all: bool,
    }

    #[derive(Debug, Clone, Serialize, Deserialize, Default)]
    #[serde(default)]
    pub struct SyncPair {
        pub src: String,
        pub dst: String,
    }

    #[derive(Debug, Clone, Serialize, Deserialize, Default)]
    #[serde(default)]
    pub struct UacPlan {
        pub schema: u32,
        #[serde(rename = "opId")]
        pub op_id: String,
        #[serde(rename = "mainDir")]
        pub main_dir: String,
        #[serde(rename = "outDirOverride", default)]
        pub out_dir_override: Option<String>,
        #[serde(rename = "sysTemp")]
        pub sys_temp: bool,
        #[serde(rename = "winUpdate")]
        pub win_update: bool,
        #[serde(rename = "nvidiaCache")]
        pub nvidia_cache: bool,
        #[serde(rename = "removeTasks")]
        pub remove_tasks: Vec<String>,
        #[serde(rename = "disableTasks")]
        pub disable_tasks: Vec<String>,
        #[serde(rename = "uninstallMsiCodes")]
        pub uninstall_msi_codes: Vec<String>,
        #[serde(rename = "pruneDeadHklm")]
        pub prune_dead_hklm: Vec<String>,
        #[serde(rename = "vssCheck")]
        pub vss_check: bool,
        #[serde(rename = "optimizeDevDriveDefender")]
        pub optimize_dev_drive_defender: bool,
        #[serde(rename = "extraExclusions")]
        pub extra_exclusions: Vec<String>,
        #[serde(rename = "tuneMemoryAgent")]
        pub tune_memory_agent: bool,
        #[serde(rename = "systemHygiene")]
        pub system_hygiene: bool,
        #[serde(rename = "vhdxPaths")]
        pub vhdx_paths: Vec<String>,
        #[serde(rename = "proxyHardening")]
        pub proxy_hardening: bool,
        #[serde(rename = "syncPairs")]
        pub sync_pairs: Vec<SyncPair>,
        #[serde(rename = "removeFiles")]
        pub remove_files: Vec<String>,
        #[serde(rename = "removeDirs")]
        pub remove_dirs: Vec<String>,
        #[serde(rename = "restartDaemons")]
        pub restart_daemons: bool,
        #[serde(rename = "notifyHotReload")]
        pub notify_hot_reload: bool,
        #[serde(rename = "backupDir", default)]
        pub backup_dir: Option<String>,
        #[serde(rename = "rollbackKeepGenerations", default)]
        pub rollback_keep_generations: usize,
        #[serde(rename = "isRollback", default)]
        pub is_rollback: bool,
        #[serde(rename = "installTasks")]
        pub install_tasks: bool,
        #[serde(rename = "installElevatedTasks")]
        pub install_elevated_tasks: bool,
        #[serde(rename = "installDigestTask", default)]
        pub install_digest_task: bool,
        #[serde(rename = "manualLogNote")]
        pub manual_log_note: Option<String>,
        #[serde(rename = "gitCommits")]
        pub git_commits: Vec<GitCommitSpec>,
        #[serde(rename = "dismComponentCleanup")]
        pub dism_component_cleanup: bool,
        #[serde(rename = "removeStaleDrivers")]
        pub remove_stale_drivers: Vec<String>,
        #[serde(rename = "quarantineOrphanMsi")]
        pub quarantine_orphan_msi: Vec<String>,
        #[serde(rename = "enableLongPaths")]
        pub enable_long_paths: bool,
        #[serde(rename = "ignorePendingReboot")]
        pub ignore_pending_reboot: bool,
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct UacDoneReport {
        pub ok: bool,
        #[serde(rename = "opId")]
        pub op_id: String,
        pub executed: Vec<String>,
        pub errors: Vec<String>,
        #[serde(rename = "reclaimedMb")]
        pub reclaimed_mb: f64,
        #[serde(rename = "finishedAt")]
        pub finished_at: String,
    }

    pub fn run_uac_worker(_plan_path: &Path) -> Result<UacDoneReport> {
        Err(unsupported_err("uac-worker"))
    }

    pub fn launch_uac_batch(_plan_path: &Path, _timeout_sec: u32) -> Result<UacDoneReport> {
        Err(unsupported_err("uac-batch"))
    }
}

pub mod verify {
    use serde::{Deserialize, Serialize};
    use std::path::PathBuf;

    #[derive(Debug, Clone)]
    pub struct VerifyProdOpts {
        pub main_dir: PathBuf,
        pub out_dir_override: Option<PathBuf>,
        pub expect_daemons: bool,
        pub expect_network_proxy: bool,
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct VerifyProdReport {
        pub ok: bool,
        pub home: String,
        pub asserts: usize,
        #[serde(rename = "logsBytes")]
        pub logs_bytes: usize,
        pub errors: Vec<String>,
    }

    pub fn run_verify_prod(opts: &VerifyProdOpts) -> anyhow::Result<VerifyProdReport> {
        Ok(VerifyProdReport {
            ok: false,
            home: opts.main_dir.display().to_string(),
            asserts: 0,
            logs_bytes: 0,
            errors: vec![format!(
                "verify-prod PE32+ verification requires Windows (active platform: `{}`)",
                maint_core::platform_ports().identity.id
            )],
        })
    }
}

pub mod deploy {
    use super::uac_worker::{UacDoneReport, UacPlan};
    use super::unsupported_err;
    use super::verify::VerifyProdReport;
    use maint_core::sync::{read_json_no_bom, read_utf8_no_bom};
    use maint_core::{HomePaths, SemVer3, parse_deployment_ledger};
    use serde::Serialize;
    use serde_json::{Value, json};
    use std::path::{Path, PathBuf};

    #[derive(Debug, Clone, Default)]
    pub struct DeployOpts {
        pub source_bin_dir: Option<PathBuf>,
        pub from_archive: Option<PathBuf>,
        pub from_release: Option<String>,
        pub target_home: PathBuf,
        pub out_dir_override: Option<PathBuf>,
        pub site_overlay_dir: Option<PathBuf>,
        pub git_commit_msg: Option<String>,
        pub include_devmem_bridge: bool,
        pub optimize_dev_drive_defender: bool,
        pub install_tasks: bool,
        pub include_elevated_tasks: bool,
        pub with_statistics: bool,
        pub without_statistics: bool,
        pub rollback: bool,
        pub rollback_gen: Option<String>,
        pub force_restart_daemons: bool,
        pub no_auto_rollback: bool,
        pub ignore_pending_reboot: bool,
        pub dry_run: bool,
    }

    #[derive(Debug, Clone, Serialize)]
    pub struct DeployReport {
        pub ok: bool,
        #[serde(rename = "dryRun")]
        pub dry_run: bool,
        #[serde(rename = "targetHome")]
        pub target_home: String,
        #[serde(rename = "sourceBinDir")]
        pub source_bin_dir: String,
        #[serde(rename = "hotReloaded")]
        pub hot_reloaded: bool,
        #[serde(rename = "rolledBack")]
        pub rolled_back: bool,
        pub plan: UacPlan,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub uac: Option<UacDoneReport>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub verify: Option<VerifyProdReport>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub warnings: Vec<String>,
    }

    pub fn run_deploy(_opts: &DeployOpts) -> anyhow::Result<DeployReport> {
        Err(unsupported_err("deploy").into())
    }

    pub fn run_releases_list(main_dir: &Path, _out_dir: &Path) -> anyhow::Result<Value> {
        let ledger_p = HomePaths::new(main_dir)
            .releases_dir()
            .join(maint_core::config::catalog::FILE_DEPLOYMENTS_JSONL);
        let entries = if ledger_p.is_file() {
            let raw = read_utf8_no_bom(&ledger_p)?;
            parse_deployment_ledger(&raw)?
        } else {
            Vec::new()
        };
        Ok(json!({
            "ok": true,
            "count": entries.len(),
            "entries": entries,
            "platform": maint_core::platform_ports().identity.id,
        }))
    }

    pub fn run_releases_show(main_dir: &Path, version_opt: Option<&str>) -> anyhow::Result<Value> {
        let ver = match version_opt.map(str::trim).filter(|s| !s.is_empty()) {
            Some(v) => SemVer3::parse_cli(v)?,
            None => SemVer3::parse_strict(env!("CARGO_PKG_VERSION"))?,
        };
        let hp_rel = HomePaths::new(main_dir).releases_dir();
        let prod_md = hp_rel.join(format!("v{ver}.md"));
        let prod_js = hp_rel.join(format!("v{ver}.manifest.json"));
        if prod_md.is_file() {
            let md = read_utf8_no_bom(&prod_md)?;
            let mf = read_json_no_bom::<Value>(&prod_js).ok();
            return Ok(json!({
                "ok": true,
                "version": ver.to_string(),
                "source": "deployed_home",
                "path": prod_md.display().to_string(),
                "markdown": md,
                "manifest": mf,
            }));
        }
        Err(maint_core::MaintError::InvalidConfig(format!(
            "release dossier for v{ver} not found under {}",
            hp_rel.display()
        ))
        .into())
    }
}

pub mod tasks {
    use super::unsupported_err;
    use maint_core::config::{Policy, ScheduledTaskTemplateSpec};
    use serde::Serialize;
    use std::path::Path;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum TaskControlOp {
        Run,
        Stop,
        Enable,
        Disable,
    }

    impl TaskControlOp {
        #[must_use]
        pub fn as_action(self) -> &'static str {
            match self {
                Self::Run => "run",
                Self::Stop => "stop",
                Self::Enable => "enable",
                Self::Disable => "disable",
            }
        }
    }

    #[derive(Debug, Clone, Serialize)]
    pub struct MaintTasksReport {
        pub ok: bool,
        pub action: String,
        #[serde(rename = "dryRun")]
        pub dry_run: bool,
        pub errors: Vec<String>,
    }

    pub fn run_tasks_status_filtered(
        _main_dir: &Path,
        _policy: &Policy,
        _include_elevated: bool,
        _include_digest_task: bool,
        _target_filter: Option<&str>,
    ) -> anyhow::Result<MaintTasksReport> {
        Ok(MaintTasksReport {
            ok: false,
            action: "status".to_owned(),
            dry_run: true,
            errors: vec![unsupported_err("tasks.status").to_string()],
        })
    }

    pub fn run_tasks_install_with_opts(
        _main_dir: &Path,
        _policy: &Policy,
        _include_elevated: bool,
        _include_digest_task: bool,
        _dry_run: bool,
    ) -> anyhow::Result<MaintTasksReport> {
        Err(unsupported_err("tasks.install").into())
    }

    pub fn run_tasks_uninstall_with_opts(
        _main_dir: &Path,
        _policy: &Policy,
        _include_elevated: bool,
        _include_digest_task: bool,
        _dry_run: bool,
    ) -> anyhow::Result<MaintTasksReport> {
        Err(unsupported_err("tasks.uninstall").into())
    }

    pub fn run_task_register_scoped(
        _main_dir: &Path,
        _out_dir_override: Option<&Path>,
        _policy: &Policy,
        _spec: ScheduledTaskTemplateSpec,
        _register_elevation: bool,
        _user_scope: bool,
        _dry_run: bool,
    ) -> anyhow::Result<MaintTasksReport> {
        Err(unsupported_err("tasks.register").into())
    }

    pub fn run_task_unregister_scoped(
        _main_dir: &Path,
        _out_dir_override: Option<&Path>,
        _policy: &Policy,
        _target: &str,
        _remove_config: bool,
        _user_scope: bool,
        _dry_run: bool,
    ) -> anyhow::Result<MaintTasksReport> {
        Err(unsupported_err("tasks.unregister").into())
    }

    pub fn run_task_control(
        _main_dir: &Path,
        _policy: &Policy,
        _target: &str,
        op: TaskControlOp,
        _dry_run: bool,
    ) -> anyhow::Result<MaintTasksReport> {
        Err(unsupported_err(op.as_action()).into())
    }
}

pub mod companion {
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
}
