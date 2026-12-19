use maint_core::UtcTimestamp;
use maint_core::config::{Policy, expand_env_vars};
use maint_core::logging::parse_utc_datetime as parse_utc_flex;
use maint_observe::json_extract::{
    InferenceProbeError, probe_inference_health, resolve_inference_base_url,
};
use maint_win32::filesystem_ntfs::filetime_to_datetime_utc;
use maint_win32::memory_pdh::{ProcessTableSoA, query_process_command_line};
use maint_win32::network_win::winhttp_request;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

pub struct GovernorOpts<'a> {
    pub main_dir: &'a Path,
    pub out_dir_override: Option<&'a Path>,
    pub reason: &'a str,
    pub dry_run: bool,
    pub force_memory_file_cache_report: bool,
    pub force_log_distill: bool,
    pub skip_wsl: bool,
    pub wsl_only: bool,
    pub inference_only: bool,
    pub immediate_if_idle: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct PidSamplePoint {
    pub ts: String,
    #[serde(rename = "priv")]
    pub priv_mb: f64,
    #[serde(rename = "ws")]
    pub ws_mb: f64,
    #[serde(rename = "peak")]
    pub peak_mb: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct GovernorState {
    pub schema: u32,
    #[serde(rename = "wslLastActiveUtc")]
    pub wsl_last_active_utc: Option<String>,
    #[serde(rename = "wslIdleStreak")]
    pub wsl_idle_streak: u32,
    #[serde(rename = "lastWslShutdownUtc")]
    pub last_wsl_shutdown_utc: Option<String>,
    #[serde(rename = "lastWslDropCachesUtc")]
    pub last_wsl_drop_caches_utc: Option<String>,
    #[serde(rename = "lastWslPrivSpikeUtc")]
    pub last_wsl_priv_spike_utc: Option<String>,
    #[serde(rename = "lastWslReason")]
    pub last_wsl_reason: Option<String>,
    #[serde(rename = "lastInfUnloadUtc")]
    pub last_inf_unload_utc: Option<String>,
    #[serde(rename = "lastTempHygieneUtc")]
    pub last_temp_hygiene_utc: Option<String>,
    #[serde(rename = "lastSpikeAlertUtc")]
    pub last_spike_alert_utc: Option<String>,
    #[serde(rename = "lastAutoGcUtc")]
    pub last_auto_gc_utc: Option<String>,
    #[serde(rename = "lastMemRescueSignalUtc")]
    pub last_mem_rescue_signal_utc: Option<String>,
    #[serde(rename = "wsTrimCooldowns")]
    pub ws_trim_cooldowns: BTreeMap<String, String>,
    #[serde(rename = "wsTrimIdleStreaks")]
    pub ws_trim_idle_streaks: BTreeMap<String, u32>,
    #[serde(rename = "lastDevFreeGb")]
    pub last_dev_free_gb: Option<f64>,
    #[serde(rename = "lastDevFreeTsUtc")]
    pub last_dev_free_ts_utc: Option<String>,
    #[serde(rename = "devBurnEmaGbDay")]
    pub dev_burn_ema_gb_day: Option<f64>,
    #[serde(rename = "volumeBurnEmas")]
    pub volume_burn_emas: BTreeMap<String, f64>,
    #[serde(rename = "lastVolumeFreeGb")]
    pub last_volume_free_gb: BTreeMap<String, (f64, String)>,
    #[serde(rename = "lastCheckedUtc")]
    pub last_checked_utc: Option<String>,
    #[serde(rename = "pidTrackers")]
    pub pid_trackers: BTreeMap<String, maint_core::BoundedRing<PidSamplePoint, 12>>,
    #[serde(rename = "ecoThrottledPids")]
    pub eco_throttled_pids: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GovernorTickReport {
    pub ts: String,
    #[serde(rename = "opId")]
    pub op_id: String,
    pub reason: String,
    #[serde(rename = "dryRun")]
    pub dry_run: bool,
    #[serde(rename = "commitPct")]
    pub commit_pct: f64,
    #[serde(rename = "usedGb")]
    pub used_gb: f64,
    #[serde(rename = "standbyGb")]
    pub standby_gb: f64,
    #[serde(rename = "copyHitDeltaPct")]
    pub copy_hit_delta_pct: Option<f64>,
    #[serde(rename = "softHitPct")]
    pub soft_hit_pct: Option<f64>,
    #[serde(rename = "cacheRegime")]
    pub cache_regime: String,
    #[serde(rename = "infAction")]
    pub inf_action: String,
    #[serde(rename = "wslAction")]
    pub wsl_action: String,
    #[serde(rename = "orphansPruned")]
    pub orphans_pruned: usize,
    #[serde(rename = "wsTrimmedCount")]
    pub ws_trimmed_count: usize,
    #[serde(rename = "wsTrimmedMb")]
    pub ws_trimmed_mb: f64,
    #[serde(rename = "ecoThrottledCount")]
    pub eco_throttled_count: usize,
    #[serde(rename = "ecoRestoredCount")]
    pub eco_restored_count: usize,
    #[serde(rename = "wslReclaimedMb")]
    pub wsl_reclaimed_mb: f64,
    #[serde(rename = "memRescueSignaled")]
    pub mem_rescue_signaled: bool,
    #[serde(rename = "tempHygieneMb")]
    pub temp_hygiene_mb: f64,
    #[serde(rename = "leakAlerts")]
    pub leak_alerts: Vec<String>,
    #[serde(rename = "spikeTriggers")]
    pub spike_triggers: Vec<String>,
    #[serde(rename = "trendRows")]
    pub trend_rows: usize,
    #[serde(rename = "memoryFileCacheRebuilt")]
    pub memory_file_cache_rebuilt: bool,
    #[serde(rename = "logDistillRan")]
    pub log_distill_ran: bool,
    #[serde(rename = "autoGcTriggered")]
    pub auto_gc_triggered: bool,
    #[serde(rename = "recommendedNextSec")]
    pub recommended_next_sec: u64,
    #[serde(rename = "onAcPower")]
    pub on_ac_power: bool,
    #[serde(rename = "userIdleSec")]
    pub user_idle_sec: Option<u64>,
    #[serde(rename = "cpuUtilPct")]
    pub cpu_util_pct: Option<f64>,
}

pub(super) fn load_state(path: &Path) -> GovernorState {
    if let Ok(st) = maint_core::sync::read_json_no_bom::<GovernorState>(path) {
        return st;
    }
    GovernorState {
        schema: 2,
        ..Default::default()
    }
}

pub(super) fn hours_since(iso: Option<&str>) -> Option<f64> {
    iso.and_then(parse_utc_flex)
        .map(|dt| (UtcTimestamp::now() - dt).num_seconds() as f64 / 3600.0)
}

pub(super) fn minutes_since(iso: Option<&str>) -> Option<f64> {
    iso.and_then(parse_utc_flex)
        .map(|dt| (UtcTimestamp::now() - dt).num_seconds() as f64 / 60.0)
}

pub(super) fn process_age_minutes(create_ft: u64) -> f64 {
    if create_ft == 0 {
        return 0.0;
    }
    let dt = filetime_to_datetime_utc(create_ft);
    ((UtcTimestamp::now() - dt).num_seconds().max(0) as f64) / 60.0
}

pub(super) fn govern_inference_daemon(
    policy: &Policy,
    commit_pct: f64,
    procs: &ProcessTableSoA,
    state: &mut GovernorState,
    dry_run: bool,
) -> (String, f64, f64) {
    let ig = &policy.inference_governance;
    let Some(endpoint) = resolve_inference_base_url(&ig.endpoint) else {
        return ("standby".to_owned(), 0.0, 0.0);
    };
    let pid_path = if !ig.pid_file.trim().is_empty() {
        Some(PathBuf::from(expand_env_vars(&ig.pid_file)))
    } else {
        None
    };

    let hv = match probe_inference_health(&endpoint, 1200) {
        Ok(v) => v,
        Err(InferenceProbeError::Unreachable) => {
            if let Some(ref pf) = pid_path
                && pf.is_file()
            {
                let alive_pid = fs::read_to_string(pf)
                    .ok()
                    .and_then(|s| s.trim().parse::<u32>().ok())
                    .is_some_and(|pid| procs.pids.contains(&pid));
                if !alive_pid && !dry_run {
                    let _ = fs::remove_file(pf);
                }
            }
            return ("standby".to_owned(), 0.0, 0.0);
        }
        Err(InferenceProbeError::HttpStatus(_)) => {
            return ("unhealthy_http".to_owned(), 0.0, 0.0);
        }
        Err(InferenceProbeError::InvalidJson) => {
            return ("invalid_health_json".to_owned(), 0.0, 0.0);
        }
    };

    let (active_req, loaded_cnt, idle_sec, vram_mb) =
        maint_observe::json_extract::parse_inference_health_metrics(&hv);

    if active_req > 0 {
        return ("active_busy".to_owned(), 0.0, vram_mb);
    }
    let unload_lim = if ig.auto_unload_on_idle_sec > 0.0 {
        ig.auto_unload_on_idle_sec
    } else {
        ig.resolved_max_idle_unload_sec()
    };
    if loaded_cnt > 0
        && (idle_sec >= unload_lim
            || (ig.governor_high_commit_pct > 0.0 && commit_pct >= ig.governor_high_commit_pct))
    {
        if dry_run {
            return ("would_unload".to_owned(), 0.0, vram_mb);
        }
        let u_url = format!("{endpoint}/unload");
        match winhttp_request(
            "POST",
            &u_url,
            None,
            None,
            maint_core::config::catalog::DEFAULT_HTTP_UNLOAD_TIMEOUT_MS,
        ) {
            Ok(resp) if (200..300).contains(&resp.status) => {
                state.last_inf_unload_utc = Some(maint_core::now_iso_utc());
                return ("unloaded".to_owned(), vram_mb, 0.0);
            }
            _ => return ("unload_failed".to_owned(), 0.0, vram_mb),
        }
    }

    if loaded_cnt == 0
        && ig.unloaded_bloat_exit_priv_mb > 0.0
        && ig.unloaded_bloat_min_idle_sec > 0.0
        && idle_sec >= ig.unloaded_bloat_min_idle_sec
    {
        let recorded_pid = pid_path
            .as_ref()
            .filter(|pf| pf.is_file())
            .and_then(|pf| fs::read_to_string(pf).ok())
            .and_then(|s| s.trim().parse::<u32>().ok());
        let proc_names_lower: Vec<String> = ig
            .process_names
            .iter()
            .map(|p| p.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        let mcp_tokens_lower: Vec<String> = ig
            .mcp_process_tokens
            .iter()
            .map(|t| t.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        let ep_port_pair = maint_win32::parse_loopback_http_port(&endpoint)
            .map(|p| (format!(":{p}"), p.to_string()));
        let srv_proc = (0..procs.len()).find(|&i| {
            let priv_mb = f64::from(procs.private_kb[i]) / 1024.0;
            if priv_mb < ig.unloaded_bloat_exit_priv_mb {
                return false;
            }
            let pid = procs.pids[i];
            if let Some(rpid) = recorded_pid {
                return pid == rpid;
            }
            let name_lower = procs.names_lower[i].as_str();
            let cfg_match = proc_names_lower
                .iter()
                .any(|pl| name_lower.contains(pl.as_str()));
            if cfg_match
                || name_lower.contains("llama")
                || name_lower.contains("embedding")
                || name_lower.contains("vllm")
                || name_lower.contains("ollama")
            {
                return true;
            }
            if name_lower == "python" || name_lower == "python.exe" {
                return query_process_command_line(pid).is_some_and(|cmd| {
                    let cl = cmd.to_ascii_lowercase();
                    cl.contains("inference")
                        || cl.contains("embedding")
                        || cl.contains("llama")
                        || cl.contains("uvicorn")
                        || mcp_tokens_lower.iter().any(|tl| cl.contains(tl.as_str()))
                        || ep_port_pair.as_ref().is_some_and(|(colon_p, plain_p)| {
                            cl.contains(colon_p.as_str()) || cl.contains(plain_p.as_str())
                        })
                });
            }
            false
        });
        if srv_proc.is_some() {
            if dry_run {
                return ("would_terminate_excess_memory".to_owned(), 0.0, vram_mb);
            }
            let e_url = format!("{endpoint}/exit");
            match winhttp_request(
                "POST",
                &e_url,
                None,
                None,
                maint_core::config::catalog::DEFAULT_HTTP_PROBE_TIMEOUT_MS,
            ) {
                Ok(resp) if (200..300).contains(&resp.status) => {
                    return ("terminated_excess_memory".to_owned(), 0.0, 0.0);
                }
                _ => return ("exit_failed".to_owned(), 0.0, vram_mb),
            }
        }
    }
    ("healthy_idle".to_owned(), 0.0, vram_mb)
}

#[doc(hidden)]
pub fn is_mcp_worker_python(pid: u32, extra_tokens: &[String]) -> bool {
    if extra_tokens.is_empty() {
        return false;
    }
    let Some(cmd) = query_process_command_line(pid) else {
        return false;
    };
    let cl = cmd.to_ascii_lowercase();
    extra_tokens.iter().any(|raw| {
        let t = raw.trim().to_ascii_lowercase();
        !t.is_empty() && cl.contains(&t)
    })
}

pub(super) struct ProtectedProcSet {
    stems: maint_core::FastHashSet<maint_core::CompactName>,
}

impl ProtectedProcSet {
    pub(super) fn new(policy: &Policy, main_dir: &Path) -> Self {
        let mut stems = maint_core::FastHashSet::default();
        for &p in maint_core::platform_ports()
            .profile
            .protected_process_stems()
        {
            Self::insert_raw(&mut stems, p);
        }
        let net_cfg = maint_core::global_config_plane_pool()
            .snapshot_for(main_dir)
            .map(|s| s.network)
            .unwrap_or_default();
        for p in policy
            .runtime_monitoring
            .ws_trim_protected_names
            .iter()
            .chain(net_cfg.profile.bridge_process_names.iter())
            .chain(net_cfg.profile.upstream_process_names.iter())
        {
            Self::insert_raw(&mut stems, p);
        }
        Self { stems }
    }

    fn insert_raw(stems: &mut maint_core::FastHashSet<maint_core::CompactName>, pat: &str) {
        let clean = pat.trim();
        if clean.is_empty() {
            return;
        }
        let low = clean.to_ascii_lowercase();
        let stem = low.trim_end_matches(".exe");
        if !stem.is_empty() {
            stems.insert(maint_core::CompactName::from_str_slice(stem));
        }
    }

    #[inline]
    pub(super) fn matches(&self, name_lower: &str) -> bool {
        let stem = name_lower.trim_end_matches(".exe");
        !stem.is_empty() && self.stems.contains(stem)
    }
}
