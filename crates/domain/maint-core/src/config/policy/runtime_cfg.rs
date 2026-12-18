use super::network_profile_cfg::non_empty_trimmed;
use super::*;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DaemonScheduleCfg {
    pub governor_interval_sec: u64,
    pub governor_idle_interval_sec: u64,
    pub governor_pressure_interval_sec: u64,
    pub geoip_poll_sec: u64,
    pub user_heartbeat_sec: u64,
    pub sys_heartbeat_sec: u64,
    pub poll_sleep_ms: u32,
    pub stable_poll_sleep_ms: u32,
    pub state_snapshot_interval_sec: u64,
    pub boot_spike_window_min: u64,
    pub boot_spike_interval_sec: u64,
    pub backoff_sec: Vec<u64>,
    pub circuit_break_after: u32,
    pub stable_polls_after_start: u32,
    pub port_down_grace_polls: u32,
    pub upstream_exit_grace_ms: u32,
    pub upstream_down_thresh_proc: u32,
    pub upstream_down_thresh_no_proc: u32,
    pub power_resume_wall_jump_sec: i64,
    pub bridge_bind_probe_attempts: u32,
    pub bridge_bind_probe_ms: u64,
    pub engine_error_chunk_bytes: usize,
    pub doh_guard_wait_ms: u32,
    pub user_daemon_task_name: String,
    pub task_watch_interval_sec: u64,
}

impl Default for DaemonScheduleCfg {
    fn default() -> Self {
        use crate::config::catalog::*;
        Self {
            governor_interval_sec: DEFAULT_DAEMON_GOV_INTERVAL_SEC,
            governor_idle_interval_sec: DEFAULT_DAEMON_IDLE_INTERVAL_SEC,
            governor_pressure_interval_sec: DEFAULT_DAEMON_PRESSURE_INTERVAL_SEC,
            geoip_poll_sec: DEFAULT_DAEMON_GEOIP_POLL_SEC,
            user_heartbeat_sec: DEFAULT_DAEMON_USER_HEARTBEAT_SEC,
            sys_heartbeat_sec: DEFAULT_DAEMON_SYS_HEARTBEAT_SEC,
            poll_sleep_ms: DEFAULT_DAEMON_POLL_SLEEP_MS,
            stable_poll_sleep_ms: DEFAULT_DAEMON_STABLE_POLL_SLEEP_MS,
            state_snapshot_interval_sec: DEFAULT_DAEMON_SNAPSHOT_INTERVAL_SEC,
            boot_spike_window_min: DEFAULT_DAEMON_BOOT_SPIKE_WINDOW_MIN,
            boot_spike_interval_sec: DEFAULT_DAEMON_BOOT_SPIKE_IV_SEC,
            backoff_sec: DEFAULT_DAEMON_BACKOFF_SEC.to_vec(),
            circuit_break_after: DEFAULT_DAEMON_CIRCUIT_BREAK_AFTER,
            stable_polls_after_start: DEFAULT_DAEMON_STABLE_POLLS_AFTER_START,
            port_down_grace_polls: DEFAULT_DAEMON_PORT_DOWN_GRACE_POLLS,
            upstream_exit_grace_ms: DEFAULT_DAEMON_UPSTREAM_EXIT_GRACE_MS,
            upstream_down_thresh_proc: DEFAULT_DAEMON_UPSTREAM_DOWN_THRESH_PROC,
            upstream_down_thresh_no_proc: DEFAULT_DAEMON_UPSTREAM_DOWN_THRESH_NO_PROC,
            power_resume_wall_jump_sec: DEFAULT_DAEMON_POWER_RESUME_WALL_JUMP_SEC,
            bridge_bind_probe_attempts: DEFAULT_DAEMON_BRIDGE_BIND_PROBE_ATTEMPTS,
            bridge_bind_probe_ms: DEFAULT_DAEMON_BRIDGE_BIND_PROBE_MS,
            engine_error_chunk_bytes: DEFAULT_DAEMON_ENGINE_ERROR_CHUNK_BYTES,
            doh_guard_wait_ms: DEFAULT_DAEMON_DOH_GUARD_WAIT_MS,
            user_daemon_task_name: TASK_PATH_RUNTIME_GOVERNOR.to_owned(),
            task_watch_interval_sec: RANGE_DAEMON_TASK_WATCH_INTERVAL_SEC.default,
        }
    }
}

impl DaemonScheduleCfg {
    /// Compute the adaptive governor cadence during the early cold-boot spike window.
    #[must_use]
    pub fn compute_boot_adaptive_interval_sec(
        boot_spike_win_sec: u64,
        up_sec_now: u64,
        boot_spike_iv: u64,
        recommended_sec: u64,
    ) -> u64 {
        if boot_spike_win_sec > 0 && up_sec_now <= boot_spike_win_sec {
            if up_sec_now <= crate::config::catalog::DEFAULT_DAEMON_GOV_INTERVAL_SEC {
                boot_spike_iv.min(recommended_sec)
            } else {
                boot_spike_iv.saturating_mul(3).min(recommended_sec)
            }
        } else {
            recommended_sec
        }
    }
    #[must_use]
    pub fn resolved_backoff_schedule(&self) -> Vec<u64> {
        if self.backoff_sec.is_empty() {
            crate::config::catalog::DEFAULT_DAEMON_BACKOFF_SEC.to_vec()
        } else {
            self.backoff_sec.clone()
        }
    }

    #[must_use]
    pub fn resolved_circuit_break_after(&self) -> u32 {
        or_pos_u32(
            self.circuit_break_after,
            crate::config::catalog::DEFAULT_DAEMON_CIRCUIT_BREAK_AFTER,
        )
    }

    #[must_use]
    pub fn resolved_stable_polls_after_start(&self) -> u32 {
        or_pos_u32(
            self.stable_polls_after_start,
            crate::config::catalog::DEFAULT_DAEMON_STABLE_POLLS_AFTER_START,
        )
    }

    #[must_use]
    pub fn resolved_sys_heartbeat_sec(&self) -> u64 {
        or_pos_u64(
            self.sys_heartbeat_sec,
            crate::config::catalog::DEFAULT_DAEMON_SYS_HEARTBEAT_SEC,
        )
    }

    #[must_use]
    pub fn resolved_poll_sleep_ms(&self) -> u32 {
        or_pos_u32(
            self.poll_sleep_ms,
            crate::config::catalog::DEFAULT_DAEMON_POLL_SLEEP_MS,
        )
    }

    #[must_use]
    pub fn resolved_stable_poll_sleep_ms(&self) -> u32 {
        or_pos_u32(
            self.stable_poll_sleep_ms,
            crate::config::catalog::DEFAULT_DAEMON_STABLE_POLL_SLEEP_MS,
        )
    }

    #[must_use]
    pub fn resolved_state_snapshot_interval_sec(&self) -> u64 {
        or_pos_u64(
            self.state_snapshot_interval_sec,
            crate::config::catalog::DEFAULT_DAEMON_SNAPSHOT_INTERVAL_SEC,
        )
    }

    #[must_use]
    pub fn resolved_port_down_grace_polls(&self) -> u32 {
        or_pos_u32(
            self.port_down_grace_polls,
            crate::config::catalog::DEFAULT_DAEMON_PORT_DOWN_GRACE_POLLS,
        )
    }

    #[must_use]
    pub fn resolved_upstream_exit_grace_ms(&self) -> u32 {
        or_pos_u32(
            self.upstream_exit_grace_ms,
            crate::config::catalog::DEFAULT_DAEMON_UPSTREAM_EXIT_GRACE_MS,
        )
    }

    #[must_use]
    pub fn resolved_upstream_down_thresh_proc(&self) -> u32 {
        or_pos_u32(
            self.upstream_down_thresh_proc,
            crate::config::catalog::DEFAULT_DAEMON_UPSTREAM_DOWN_THRESH_PROC,
        )
    }

    #[must_use]
    pub fn resolved_upstream_down_thresh_no_proc(&self) -> u32 {
        or_pos_u32(
            self.upstream_down_thresh_no_proc,
            crate::config::catalog::DEFAULT_DAEMON_UPSTREAM_DOWN_THRESH_NO_PROC,
        )
    }

    #[must_use]
    pub fn resolved_power_resume_wall_jump_sec(&self) -> i64 {
        if self.power_resume_wall_jump_sec > 0 {
            self.power_resume_wall_jump_sec
        } else {
            crate::config::catalog::DEFAULT_DAEMON_POWER_RESUME_WALL_JUMP_SEC
        }
    }

    #[must_use]
    pub fn resolved_bridge_bind_probe_attempts(&self) -> u32 {
        or_pos_u32(
            self.bridge_bind_probe_attempts,
            crate::config::catalog::DEFAULT_DAEMON_BRIDGE_BIND_PROBE_ATTEMPTS,
        )
    }

    #[must_use]
    pub fn resolved_bridge_bind_probe_ms(&self) -> u64 {
        or_pos_u64(
            self.bridge_bind_probe_ms,
            crate::config::catalog::DEFAULT_DAEMON_BRIDGE_BIND_PROBE_MS,
        )
    }

    #[must_use]
    pub fn resolved_engine_error_chunk_bytes(&self) -> usize {
        or_pos_usize(
            self.engine_error_chunk_bytes,
            crate::config::catalog::DEFAULT_DAEMON_ENGINE_ERROR_CHUNK_BYTES,
        )
    }

    #[must_use]
    pub fn resolved_doh_guard_wait_ms(&self) -> u32 {
        or_pos_u32(
            self.doh_guard_wait_ms,
            crate::config::catalog::DEFAULT_DAEMON_DOH_GUARD_WAIT_MS,
        )
    }

    #[must_use]
    pub fn resolved_user_daemon_task_name(&self) -> &str {
        non_empty_trimmed(
            &self.user_daemon_task_name,
            crate::config::catalog::TASK_PATH_RUNTIME_GOVERNOR,
        )
    }

    #[must_use]
    pub fn resolved_task_watch_interval_sec(&self) -> u64 {
        crate::config::catalog::RANGE_DAEMON_TASK_WATCH_INTERVAL_SEC
            .resolve(self.task_watch_interval_sec)
    }
}

pub const DEFAULT_USN_NOISE_SUBSTRINGS: &[&str] = &[
    "/cache_data",
    "/gpucache",
    "/dawngraphitecache",
    "/dawnwebgpucache",
    "/shadercache",
    "/code cache",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ScanZoneCfg {
    pub interleaved_enabled: bool,
    pub interleaved_max_zones_per_run: usize,
    pub os_temp_ttl_hours: f64,
    pub dev_drive_ttl_hours: f64,
    pub ai_agents_ttl_hours: f64,
    pub caches_blindspot_ttl_hours: f64,
    pub volume_delta_reprobe_gb: f64,
    pub defer_on_battery: bool,
    pub defer_on_active_fullscreen: bool,
    pub usn_noise_substrings: Vec<String>,
}

impl Default for ScanZoneCfg {
    fn default() -> Self {
        Self {
            interleaved_enabled: true,
            interleaved_max_zones_per_run: 1,
            os_temp_ttl_hours: 6.0,
            dev_drive_ttl_hours: 12.0,
            ai_agents_ttl_hours: 12.0,
            caches_blindspot_ttl_hours: 24.0,
            volume_delta_reprobe_gb: 0.5,
            defer_on_battery: true,
            defer_on_active_fullscreen: true,
            usn_noise_substrings: crate::pal::platform_ports()
                .profile
                .usn_noise_substrings()
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
        }
    }
}

impl ScanZoneCfg {
    /// Normalize configured USN dirty-prefix transient noise substrings to lowercase non-empty tokens.
    #[must_use]
    pub fn resolved_usn_noise_substrings(&self) -> Vec<String> {
        self.usn_noise_substrings
            .iter()
            .filter_map(|s| {
                let t = s.trim();
                (!t.is_empty()).then(|| t.to_ascii_lowercase())
            })
            .collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MemoryBridgeCfg {
    pub enabled: Option<bool>,
    pub kind: String,
    pub script_path: String,
    pub python_bin: String,
    pub timeout_sec: u64,
    pub min_signal_score: u32,
    pub max_insert_per_run: usize,
    pub projects_dir: String,
    pub core_repos: Vec<String>,
    pub noise_keywords: Vec<String>,
}

impl Default for MemoryBridgeCfg {
    fn default() -> Self {
        Self {
            enabled: None,
            kind: String::new(),
            script_path: String::new(),
            python_bin: "python".to_owned(),
            timeout_sec: 30,
            min_signal_score: 0,
            max_insert_per_run: 0,
            projects_dir: String::new(),
            core_repos: Vec::new(),
            noise_keywords: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct AgentAdapterSpec {
    pub id: String,
    pub kind: String,
    pub label: String,
    pub store_paths: Vec<String>,
    pub bin_paths: Vec<String>,
    pub db_rel: String,
    pub db_warn_mb: f64,
    pub extra_cache_dirs: Vec<String>,
    pub log_dirs: Vec<String>,
    pub log_prune_days: u32,
    pub worktree_dirs: Vec<String>,
    pub archive_dirs: Vec<String>,
    pub archive_compact_days: u32,
    pub archive_prune_days: u32,
    pub auth_rel_paths: Vec<String>,
    pub vendor_safelist_names: Vec<String>,
    pub lzx_compress_enabled: bool,
    pub rollout_rel: String,
    pub process_families: Vec<String>,
    pub static_asset_dirs: Vec<String>,
    pub temp_prefixes: Vec<String>,
    pub mcp_schema_subdir: String,
    pub enabled: bool,
    pub parser: Option<crate::config::session_cfg::AgentParserSpec>,
    pub compression: Option<crate::config::session_cfg::AgentTierPolicySpec>,
    pub reclaim_rules: Vec<crate::config::session_cfg::SessionReclaimRuleSpec>,
}

/// Config-driven external diagnostic probe or user-authorized cleanup measure (`policy.custom_measures`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CustomCommandMeasureSpec {
    pub id: String,
    pub label: String,
    pub zone_id: String,
    pub phase: String,
    pub executable: String,
    pub args: Vec<String>,
    pub dry_run_args: Vec<String>,
    pub working_dir: String,
    pub timeout_sec: u64,
    pub requires_approve: bool,
    pub enabled: bool,
}

impl Default for CustomCommandMeasureSpec {
    fn default() -> Self {
        Self {
            id: String::new(),
            label: String::new(),
            zone_id: "caches_blindspot".to_owned(),
            phase: "probe".to_owned(),
            executable: String::new(),
            args: Vec::new(),
            dry_run_args: Vec::new(),
            working_dir: String::new(),
            timeout_sec: 15,
            requires_approve: true,
            enabled: false,
        }
    }
}

/// Additional project marker / artifact directory tuple for dormant dev project sweeps.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct CustomProjectMarkerSpec {
    pub marker_file: String,
    pub artifact_dir: String,
    pub kind: String,
    pub max_age_days: Option<f64>,
    pub safe_auto: bool,
    pub min_mb: Option<u64>,
    pub protect_if_present: Vec<String>,
}

/// Federated remote Maint peer MCP node descriptor (stored in local overlays, never hardcoded globally).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
pub struct PeerNodeSpec {
    pub id: String,
    pub endpoint_url: String,
    pub audience: String,
    pub bearer_env: String,
    pub timeout_ms: u64,
    pub enabled: bool,
    pub async_wake_enabled: bool,
}

impl Default for PeerNodeSpec {
    fn default() -> Self {
        Self {
            id: String::new(),
            endpoint_url: String::new(),
            audience: String::new(),
            bearer_env: String::new(),
            timeout_ms: 5_000,
            enabled: false,
            async_wake_enabled: false,
        }
    }
}

impl PeerNodeSpec {
    pub fn validate(&self) -> Result<()> {
        let id = self.id.trim();
        if id.is_empty()
            || id.len() > 64
            || id
                .chars()
                .any(|c| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
        {
            return Err(MaintError::InvalidConfig(format!(
                "mcp.peers[].id must be 1..=64 ASCII `[a-zA-Z0-9_-]` chars (got `{}`)",
                self.id
            )));
        }
        let url = self.endpoint_url.trim();
        let low = url.to_ascii_lowercase();
        let valid_scheme = low.starts_with("https://")
            || low.starts_with("http://127.0.0.1")
            || low.starts_with("http://localhost")
            || low.starts_with("http://[::1]");
        if self.enabled && !valid_scheme {
            return Err(MaintError::InvalidConfig(format!(
                "mcp.peers[`{id}`].endpointUrl must use `https://` or loopback `http://127.0.0.1|localhost|[::1]` (got `{url}`)"
            )));
        }
        if self.timeout_ms < 100 || self.timeout_ms > 30_000 {
            return Err(MaintError::InvalidConfig(format!(
                "mcp.peers[`{id}`].timeoutMs must be 100..=30000 (got {})",
                self.timeout_ms
            )));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct McpProfileCfg {
    pub profile: String,
    pub expose_mutation_tools: bool,
    pub default_dry_run: bool,
    pub summary_only_plans: bool,
    pub extensions_exposure: String,
    /// Optional workspace write-scope enforcement (`full`, `prod_src_only`, `tests_verify_only`).
    pub workspace_role: crate::platform_dto::WorkspaceRoleScope,
    /// Optional Zero-SSH peer Maint HTTP `/mcp` nodes configured in `policy.local.json`.
    pub peers: Vec<PeerNodeSpec>,
}

impl Default for McpProfileCfg {
    fn default() -> Self {
        Self {
            profile: "standard".to_owned(),
            expose_mutation_tools: true,
            default_dry_run: true,
            summary_only_plans: true,
            extensions_exposure: "auto".to_owned(),
            workspace_role: crate::platform_dto::WorkspaceRoleScope::Full,
            peers: Vec::new(),
        }
    }
}

impl McpProfileCfg {
    pub fn validate(&self) -> Result<()> {
        for peer in &self.peers {
            peer.validate()?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
pub struct WslCleanRuleSpec {
    pub id: String,
    /// Rule kind: `"keep_newest_dirs"` | `"delete_glob"` | `"sqlite_event_trim"`.
    pub kind: String,
    pub rel_path: String,
    pub keep_count: usize,
    pub max_age_days: u32,
    pub enabled: bool,
}

/// Customizable opt-in WSL safe-cleanup configuration (off by default to protect CON-WSL-01 sleep invariants).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct WslCleanCfg {
    #[serde(rename = "includeInClean")]
    pub include_in_clean: bool,
    #[serde(rename = "includeInAutogc")]
    pub include_in_autogc: bool,
    #[serde(rename = "cleanMergedWorktrees")]
    pub clean_merged_worktrees: bool,
    #[serde(rename = "keepVscVersions")]
    pub keep_vsc_versions: usize,
    #[serde(rename = "keepNvmVersions")]
    pub keep_nvm_versions: usize,
    #[serde(rename = "cleanOpencodeEvents")]
    pub clean_opencode_events: bool,
    #[serde(rename = "protectedPrefixes")]
    pub protected_prefixes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<WslCleanRuleSpec>,
}

impl Default for WslCleanCfg {
    fn default() -> Self {
        Self {
            include_in_clean: false,
            include_in_autogc: false,
            clean_merged_worktrees: false,
            keep_vsc_versions: 2,
            keep_nvm_versions: 2,
            clean_opencode_events: false,
            protected_prefixes: vec![".ssh".to_owned(), ".gnupg".to_owned()],
            rules: Vec::new(),
        }
    }
}

/// Systematic upgrade/deploy pipeline controls, shadow-worker isolation, and rollback settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DeployPipelineCfg {
    pub uac_timeout_sec: u32,
    pub use_shadow_uac_worker: bool,
    pub auto_rollback_on_verify_fail: bool,
    pub rollback_keep_generations: usize,
    pub skip_daemon_restart_on_config_only: bool,
    pub daemon_stop_wait_ms: u64,
    pub daemon_stop_poll_ms: u64,
    pub daemon_force_kill_after_ms: u64,
    pub daemon_start_retries: u32,
    pub daemon_start_probe_attempts: u32,
    pub daemon_start_probe_ms: u64,
    pub sandbox_verify_bench_iterations: usize,
    pub reconcile_tasks_on_binary_upgrade: bool,
    pub drain_bg_workers_on_deploy: bool,
    pub drain_wait_ms: u64,
    pub verify_runtime_daemon_version: bool,
    pub release_repo_url: String,
    pub elevated_temp_paths: Vec<String>,
    pub elevated_update_paths: Vec<String>,
    pub elevated_nvidia_paths: Vec<String>,
}

impl Default for DeployPipelineCfg {
    fn default() -> Self {
        Self {
            uac_timeout_sec: crate::config::catalog::DEFAULT_UAC_BATCH_TIMEOUT_SEC as u32,
            use_shadow_uac_worker: true,
            auto_rollback_on_verify_fail: true,
            rollback_keep_generations: 1,
            skip_daemon_restart_on_config_only: true,
            daemon_stop_wait_ms: 5000,
            daemon_stop_poll_ms: 150,
            daemon_force_kill_after_ms: 2500,
            daemon_start_retries: 3,
            daemon_start_probe_attempts: 8,
            daemon_start_probe_ms: 250,
            sandbox_verify_bench_iterations: 2,
            reconcile_tasks_on_binary_upgrade: true,
            drain_bg_workers_on_deploy: true,
            drain_wait_ms: 4000,
            verify_runtime_daemon_version: true,
            release_repo_url: String::new(),
            elevated_temp_paths: Vec::new(),
            elevated_update_paths: Vec::new(),
            elevated_nvidia_paths: Vec::new(),
        }
    }
}

impl DeployPipelineCfg {
    #[must_use]
    pub fn resolved_uac_timeout_sec(&self) -> u32 {
        or_pos_u32(
            self.uac_timeout_sec,
            crate::config::catalog::DEFAULT_UAC_BATCH_TIMEOUT_SEC as u32,
        )
    }

    #[must_use]
    pub fn resolved_rollback_keep_generations(&self) -> usize {
        self.rollback_keep_generations.max(1)
    }

    #[must_use]
    pub fn resolved_daemon_stop_poll_ms(&self) -> u64 {
        or_pos_u64(self.daemon_stop_poll_ms, 150)
    }

    #[must_use]
    pub fn resolved_daemon_stop_wait_ms(&self) -> u64 {
        or_pos_u64(self.daemon_stop_wait_ms, 5000)
    }

    #[must_use]
    pub fn resolved_daemon_force_kill_after_ms(&self) -> u64 {
        or_pos_u64(self.daemon_force_kill_after_ms, 2500)
    }

    #[must_use]
    pub fn resolved_drain_wait_ms(&self) -> u64 {
        or_pos_u64(self.drain_wait_ms, 4000)
    }

    #[must_use]
    pub fn resolved_release_repo_url(&self) -> &str {
        let trimmed = self.release_repo_url.trim();
        if trimmed.is_empty() {
            env!("CARGO_PKG_REPOSITORY")
        } else {
            trimmed
        }
    }

    #[must_use]
    pub fn resolved_daemon_start_retries(&self) -> u32 {
        or_pos_u32(self.daemon_start_retries, 3)
    }

    #[must_use]
    pub fn resolved_daemon_start_probe_attempts(&self) -> u32 {
        or_pos_u32(self.daemon_start_probe_attempts, 8)
    }

    #[must_use]
    pub fn resolved_daemon_start_probe_ms(&self) -> u64 {
        or_pos_u64(self.daemon_start_probe_ms, 250)
    }

    #[must_use]
    pub fn resolved_bench_iterations(&self) -> usize {
        or_pos_usize(self.sandbox_verify_bench_iterations, 2)
    }

    #[must_use]
    pub fn resolved_elevated_temp_paths(&self) -> Vec<String> {
        if self.elevated_temp_paths.is_empty() {
            crate::pal::platform_ports()
                .profile
                .elevated_temp_paths()
                .iter()
                .map(|s| (*s).to_owned())
                .collect()
        } else {
            self.elevated_temp_paths.clone()
        }
    }

    #[must_use]
    pub fn resolved_elevated_update_paths(&self) -> Vec<String> {
        if self.elevated_update_paths.is_empty() {
            crate::pal::platform_ports()
                .profile
                .elevated_update_paths()
                .iter()
                .map(|s| (*s).to_owned())
                .collect()
        } else {
            self.elevated_update_paths.clone()
        }
    }

    #[must_use]
    pub fn resolved_elevated_nvidia_paths(&self) -> Vec<String> {
        if self.elevated_nvidia_paths.is_empty() {
            crate::pal::platform_ports()
                .profile
                .elevated_gpu_cache_paths()
                .iter()
                .map(|s| (*s).to_owned())
                .collect()
        } else {
            self.elevated_nvidia_paths.clone()
        }
    }
}

/// Zero-downtime runtime configuration hot-reload settings for `maintd-user` and `maintd-sys`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct HotReloadCfg {
    pub enabled: bool,
    pub check_interval_sec: u64,
    pub user_reload_event: String,
    pub sys_reload_event: String,
    pub watch_ports_json: bool,
    pub rollback_to_lkg_on_invalid: bool,
}

impl Default for HotReloadCfg {
    fn default() -> Self {
        Self {
            enabled: true,
            check_interval_sec: 10,
            user_reload_event: crate::config::catalog::DEFAULT_USER_RELOAD_EVENT.to_owned(),
            sys_reload_event: crate::config::catalog::DEFAULT_SYS_RELOAD_EVENT.to_owned(),
            watch_ports_json: true,
            rollback_to_lkg_on_invalid: true,
        }
    }
}

impl HotReloadCfg {
    #[must_use]
    pub fn resolved_check_interval_sec(&self) -> u64 {
        or_pos_u64(self.check_interval_sec, 10)
    }

    #[must_use]
    pub fn resolved_user_reload_event(&self) -> &str {
        non_empty_trimmed(
            &self.user_reload_event,
            crate::config::catalog::DEFAULT_USER_RELOAD_EVENT,
        )
    }

    #[must_use]
    pub fn resolved_sys_reload_event(&self) -> &str {
        non_empty_trimmed(
            &self.sys_reload_event,
            crate::config::catalog::DEFAULT_SYS_RELOAD_EVENT,
        )
    }
}

/// Config-driven GC/Clean ledger title/path category mapping rule (`policy.custom_ledger_category_rules`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct LedgerCategoryRuleSpec {
    pub pattern: String,
    pub category: String,
    pub enabled: bool,
}

impl Default for LedgerCategoryRuleSpec {
    fn default() -> Self {
        Self {
            pattern: String::new(),
            category: String::new(),
            enabled: true,
        }
    }
}

/// Configurable bounds for shared regex, I/O buffer, HTTP session, and parallel hash verification pools.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RuntimePoolsCfg {
    pub regex_pool_max_entries: usize,
    pub io_buffer_size_bytes: usize,
    pub io_buffer_pool_max_slots: usize,
    pub http_session_pool_max_entries: usize,
    pub deploy_hash_threads: usize,
    pub companion_worker_pool_size: usize,
}

impl Default for RuntimePoolsCfg {
    fn default() -> Self {
        Self {
            regex_pool_max_entries: crate::config::catalog::DEFAULT_REGEX_POOL_MAX_ENTRIES,
            io_buffer_size_bytes: crate::config::catalog::DEFAULT_IO_BUF_BYTES,
            io_buffer_pool_max_slots: crate::config::catalog::DEFAULT_IO_BUF_POOL_SLOTS,
            http_session_pool_max_entries:
                crate::config::catalog::DEFAULT_HTTP_SESSION_POOL_MAX_ENTRIES,
            deploy_hash_threads: crate::config::catalog::DEFAULT_DEPLOY_HASH_THREADS,
            companion_worker_pool_size: crate::config::catalog::DEFAULT_COMPANION_WORKER_POOL_SIZE,
        }
    }
}

impl RuntimePoolsCfg {
    #[must_use]
    pub fn resolved_regex_pool_max_entries(&self) -> usize {
        if self.regex_pool_max_entries > 0 {
            self.regex_pool_max_entries.clamp(16, 4096)
        } else {
            crate::config::catalog::DEFAULT_REGEX_POOL_MAX_ENTRIES
        }
    }

    #[must_use]
    pub fn resolved_io_buffer_size_bytes(&self) -> usize {
        if self.io_buffer_size_bytes > 0 {
            self.io_buffer_size_bytes.clamp(4096, 1_048_576)
        } else {
            crate::config::catalog::DEFAULT_IO_BUF_BYTES
        }
    }

    #[must_use]
    pub fn resolved_deploy_hash_threads(&self) -> usize {
        if self.deploy_hash_threads > 0 {
            self.deploy_hash_threads.clamp(1, 16)
        } else {
            crate::config::catalog::DEFAULT_DEPLOY_HASH_THREADS
        }
    }
}

/// Hardware-safety guardrails controlling bounded scan concurrency, background I/O priority, NVMe thermals, and SIMD mode.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct HardwareGuardCfg {
    pub enabled: bool,
    pub max_scan_threads: usize,
    pub battery_scan_threads: usize,
    pub background_io_priority: bool,
    pub defer_autogc_on_battery: bool,
    pub defer_autogc_on_fullscreen: bool,
    pub defer_autogc_on_active_build: bool,
    pub active_input_throttle_sec: u64,
    pub active_build_scan_threads: usize,
    pub nvme_temp_throttle_c: i64,
    pub nvme_temp_defer_c: i64,
    pub nvme_temp_cache_ttl_sec: f64,
    pub simd_mode: String,
}

impl Default for HardwareGuardCfg {
    fn default() -> Self {
        Self {
            enabled: true,
            max_scan_threads: 4,
            battery_scan_threads: 2,
            background_io_priority: true,
            defer_autogc_on_battery: true,
            defer_autogc_on_fullscreen: true,
            defer_autogc_on_active_build: true,
            active_input_throttle_sec: 5,
            active_build_scan_threads: 1,
            nvme_temp_throttle_c: 65,
            nvme_temp_defer_c: 72,
            nvme_temp_cache_ttl_sec: 15.0,
            simd_mode: "auto".to_owned(),
        }
    }
}

impl HardwareGuardCfg {
    pub fn validate(&self) -> Result<()> {
        if self.max_scan_threads == 0
            || self.battery_scan_threads == 0
            || self.active_build_scan_threads == 0
        {
            return Err(MaintError::InvalidConfig(
                "hardware_guard.max_scan_threads, battery_scan_threads, and active_build_scan_threads must be >= 1"
                    .to_owned(),
            ));
        }
        if self.nvme_temp_throttle_c <= 0
            || self.nvme_temp_defer_c < self.nvme_temp_throttle_c
            || self.nvme_temp_defer_c > 120
        {
            return Err(MaintError::InvalidConfig(format!(
                "hardware_guard NVMe thermal thresholds invalid: throttle={}C defer={}C",
                self.nvme_temp_throttle_c, self.nvme_temp_defer_c
            )));
        }
        if !self.nvme_temp_cache_ttl_sec.is_finite() || self.nvme_temp_cache_ttl_sec < 0.0 {
            return Err(MaintError::InvalidConfig(format!(
                "hardware_guard.nvme_temp_cache_ttl_sec must be finite and >= 0 (got {})",
                self.nvme_temp_cache_ttl_sec
            )));
        }
        let m = self.simd_mode.trim();
        if !matches!(m, "auto" | "sse2" | "scalar") {
            return Err(MaintError::InvalidConfig(format!(
                "hardware_guard.simd_mode must be 'auto', 'sse2', or 'scalar' (got '{m}')"
            )));
        }
        Ok(())
    }
}
