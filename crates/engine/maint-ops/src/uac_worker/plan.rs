use super::git_ops::GitCommitSpec;
use serde::{Deserialize, Serialize};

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
