use maint_core::config::Policy;
use maint_core::math::round_n;
use maint_core::{TimeDelta, UtcTimestamp};
use maint_win32::filesystem_ntfs::{
    is_file_locked, list_top_level_entries_win32, remove_tree_safe,
};
use maint_win32::memory_pdh::{MemCacheDelta, OsMemoryQuick, ProcessTableSoA};
use serde::Serialize;
use serde_json::Value;
use std::fs;

use super::types::{GovernorState, PidSamplePoint};

pub(super) fn run_temp_micro_hygiene(
    policy: &Policy,
    procs: &ProcessTableSoA,
    state: &mut GovernorState,
    dry_run: bool,
) -> f64 {
    if !policy.runtime_monitoring.auto_prune_temp_hygiene {
        return 0.0;
    }
    let interval_h = if policy.runtime_monitoring.temp_hygiene_interval_hours > 0.0 {
        policy.runtime_monitoring.temp_hygiene_interval_hours
    } else {
        6.0
    };
    if super::types::hours_since(state.last_temp_hygiene_utc.as_deref())
        .is_some_and(|h| h < interval_h)
    {
        return 0.0;
    }
    let ra_busy = procs
        .names_lower
        .iter()
        .any(|n| n.as_str().contains("rust-analyzer"));
    let min_age_m = if policy.runtime_monitoring.proc_macro_temp_min_age_minutes > 0.0 {
        policy.runtime_monitoring.proc_macro_temp_min_age_minutes
    } else {
        120.0
    };
    let cut = UtcTimestamp::now() - TimeDelta::minutes(min_age_m as i64);
    let cut_ft = maint_core::unix_secs_to_filetime_100ns(cut.timestamp());
    let temp = std::env::temp_dir();
    let mut freed_bytes = 0u64;
    if !ra_busy {
        for ent in list_top_level_entries_win32(&temp) {
            if !maint_observe::json_extract::is_proc_macro_temp_dir(&ent.name, ent.is_dir)
                && !ent.name.starts_with("rust-analyzer")
            {
                continue;
            }
            if ent.write_ft >= cut_ft {
                continue;
            }
            let p = temp.join(&ent.name);
            if !ent.is_dir && !is_file_locked(&p) && policy.ensure_unprotected(&p).is_ok() {
                if !dry_run && fs::remove_file(&p).is_ok() {
                    freed_bytes = freed_bytes.saturating_add(ent.logical_bytes);
                }
            } else if ent.is_dir && policy.ensure_unprotected(&p).is_ok() && !dry_run {
                let _ = remove_tree_safe(policy, &p, false);
            }
        }
    }
    if !dry_run {
        state.last_temp_hygiene_utc = Some(maint_core::now_iso_utc());
    }
    round_n(freed_bytes as f64 / 1_048_576.0, 2)
}

#[doc(hidden)]
pub struct GovernorSpikeInput<'a> {
    pub now_iso: &'a str,
    pub triggers: &'a [String],
    pub os_mem: &'a OsMemoryQuick,
    pub delta: &'a MemCacheDelta,
    pub comp_mb: f64,
    pub pf_used_mb: u64,
    pub procs: &'a ProcessTableSoA,
    pub by_priv_desc_idx: &'a [usize],
    pub top_fam3: &'a [String],
    pub top_io3: &'a [String],
    pub spike_free_gb: f64,
}

#[derive(Serialize)]
struct GovernorSpikeRuntimeProc<'a> {
    family: &'a str,
    cnt: u32,
    pid: u32,
    #[serde(rename = "privMb")]
    priv_mb: f64,
    #[serde(rename = "wsMb")]
    ws_mb: f64,
}

#[derive(Serialize)]
struct GovernorSpikeMem<'a> {
    #[serde(rename = "usedGb")]
    used_gb: f64,
    #[serde(rename = "commitPct")]
    commit_pct: f64,
    #[serde(rename = "freeGb")]
    free_gb: f64,
    #[serde(rename = "standbyGb")]
    standby_gb: f64,
    #[serde(rename = "freeZeroGb")]
    free_zero_gb: f64,
    #[serde(rename = "compMb")]
    comp_mb: f64,
    #[serde(rename = "sysCacheMb")]
    sys_cache_mb: f64,
    #[serde(rename = "pfUsedMb")]
    pf_used_mb: u64,
    #[serde(rename = "pagesInSec")]
    pages_in_sec: f64,
    #[serde(rename = "repurposedSec")]
    repurposed_sec: f64,
    #[serde(rename = "copyActive")]
    copy_active: bool,
    #[serde(rename = "copyOpsSec")]
    copy_ops_sec: f64,
    #[serde(rename = "copyHitPct")]
    copy_hit_pct: Option<f64>,
    #[serde(rename = "copyHitDeltaPct")]
    copy_hit_delta_pct: Option<f64>,
    #[serde(rename = "softHitPct")]
    soft_hit_pct: Option<f64>,
    regime: &'a str,
    #[serde(rename = "rtOk")]
    rt_ok: bool,
    #[serde(rename = "topRuntime")]
    top_runtime: Vec<GovernorSpikeRuntimeProc<'a>>,
    #[serde(rename = "topFam3")]
    top_fam3: &'a [String],
    #[serde(rename = "topIo3")]
    top_io3: &'a [String],
}

#[derive(Serialize)]
struct GovernorSpikeRecord<'a> {
    ts: &'a str,
    source: &'static str,
    triggers: &'a [String],
    mem: GovernorSpikeMem<'a>,
    gpu: Option<()>,
}

#[doc(hidden)]
pub fn build_governor_spike_record(inp: &GovernorSpikeInput<'_>) -> Value {
    let top_runtime: Vec<GovernorSpikeRuntimeProc<'_>> = inp
        .by_priv_desc_idx
        .iter()
        .copied()
        .filter(|&i| {
            let pid = inp.procs.pids[i];
            let nl = inp.procs.names_lower[i].as_str();
            pid > 4 && !matches!(nl, "idle" | "system" | "registry")
        })
        .take(4)
        .map(|i| {
            let priv_mb = f64::from(inp.procs.private_kb[i]) / 1024.0;
            let ws_mb = f64::from(inp.procs.working_set_kb[i]) / 1024.0;
            GovernorSpikeRuntimeProc {
                family: inp.procs.names[i].as_str().trim_end_matches(".exe"),
                cnt: 1,
                pid: inp.procs.pids[i],
                priv_mb: round_n(priv_mb, 1),
                ws_mb: round_n(ws_mb, 1),
            }
        })
        .collect();
    let hard_fault_spike = matches!(
        inp.delta.cache_regime.as_str(),
        "HARD_FAULT_BURST" | "REPURPOSE_THRASH" | "STANDBY_SQUEEZE"
    );
    let rt_ok = !hard_fault_spike
        && inp.os_mem.available_gb >= maint_core::config::or_pos_f64(inp.spike_free_gb, 3.0)
        && inp.triggers.iter().all(|t| !t.starts_with("HIGH_COMMIT"));
    let rec = GovernorSpikeRecord {
        ts: inp.now_iso,
        source: "resource_guard",
        triggers: inp.triggers,
        mem: GovernorSpikeMem {
            used_gb: inp.os_mem.used_gb,
            commit_pct: inp.os_mem.commit_pct,
            free_gb: inp.os_mem.available_gb,
            standby_gb: inp.delta.standby_gb,
            free_zero_gb: inp.delta.free_zero_gb,
            comp_mb: inp.comp_mb,
            sys_cache_mb: inp.delta.sys_cache_mb,
            pf_used_mb: inp.pf_used_mb,
            pages_in_sec: inp.delta.pages_input_per_sec,
            repurposed_sec: inp.delta.repurposed_per_sec,
            copy_active: inp.delta.copy_read_active,
            copy_ops_sec: inp.delta.copy_read_ops_per_sec,
            copy_hit_pct: inp.delta.copy_read_hit_pct,
            copy_hit_delta_pct: inp.delta.copy_read_hit_delta_pct,
            soft_hit_pct: inp.delta.soft_fault_hit_pct,
            regime: &inp.delta.cache_regime,
            rt_ok,
            top_runtime,
            top_fam3: inp.top_fam3,
            top_io3: inp.top_io3,
        },
        gpu: None,
    };
    maint_core::to_json_value(rec).unwrap_or(Value::Null)
}

#[must_use]
pub fn evaluate_pid_leak_growth(
    samples: &maint_core::BoundedRing<PidSamplePoint, 12>,
    min_windows: usize,
    min_growth_mb: f64,
) -> Option<f64> {
    if samples.len() < min_windows.max(2) {
        return None;
    }
    let first = samples.front()?.priv_mb;
    let last = samples.back()?.priv_mb;
    let growth = round_n(last - first, 1);
    if growth >= min_growth_mb {
        Some(growth)
    } else {
        None
    }
}

pub(super) fn update_pid_trackers(
    policy: &Policy,
    procs: &ProcessTableSoA,
    state: &mut GovernorState,
    now_iso: &str,
) -> Vec<String> {
    let min_priv = if policy.runtime_monitoring.leak_track_min_priv_mb > 0.0 {
        policy.runtime_monitoring.leak_track_min_priv_mb
    } else {
        280.0
    };
    let min_wins = maint_core::config::or_pos_usize(policy.runtime_monitoring.leak_min_windows, 4);
    let min_grow = if policy.runtime_monitoring.leak_min_growth_mb > 0.0 {
        policy.runtime_monitoring.leak_min_growth_mb
    } else {
        250.0
    };
    let mut alive_keys: maint_core::FastHashSet<String> = maint_core::FastHashSet::default();
    let mut alerts = Vec::new();
    for i in 0..procs.len() {
        let private_mb = f64::from(procs.private_kb[i]) / 1024.0;
        if private_mb < min_priv {
            continue;
        }
        let ws_mb = f64::from(procs.working_set_kb[i]) / 1024.0;
        let peak_ws_mb = f64::from(procs.peak_ws_kb[i]) / 1024.0;
        let key = format!(
            "{}|{}|{}",
            procs.pids[i],
            procs.create_filetime_100ns[i],
            procs.names[i].as_str()
        );
        alive_keys.insert(key.clone());
        let ring = state.pid_trackers.entry(key.clone()).or_default();
        ring.push(PidSamplePoint {
            ts: now_iso.to_owned(),
            priv_mb: round_n(private_mb, 1),
            ws_mb: round_n(ws_mb, 1),
            peak_mb: round_n(peak_ws_mb, 1),
        });
        if let Some(grow) = evaluate_pid_leak_growth(ring, min_wins, min_grow) {
            alerts.push(format!("{key} +{grow}MB"));
        }
    }
    state.pid_trackers.retain(|k, _| alive_keys.contains(k));
    alerts
}
