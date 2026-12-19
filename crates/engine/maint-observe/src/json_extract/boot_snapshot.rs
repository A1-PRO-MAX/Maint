use super::runtime_probes::classify_process_family_with;
use maint_core::config::Policy;
use maint_core::math::round_n;
use maint_core::{FastHashMap, UtcTimestamp};
use maint_win32::filesystem_ntfs::filetime_to_datetime_utc;
use maint_win32::memory_pdh::{MemCacheDelta, OsMemoryQuick, ProcessTableSoA};
use serde_json::{Value, json};

pub struct BootSnapshotInput<'a> {
    pub policy: &'a Policy,
    pub procs: &'a ProcessTableSoA,
    pub os_mem: &'a OsMemoryQuick,
    pub mc_delta: &'a MemCacheDelta,
    pub boot_utc: UtcTimestamp,
    pub now_iso: &'a str,
    pub uptime_hours: f64,
    pub pagefile_used_mb: u64,
    pub pagefile_peak_mb: u64,
    pub hiberboot: u32,
    pub sysmain: &'a str,
    pub cpu_pct: Option<f64>,
    pub boot_win_max_min: f64,
}

fn summarize_phase_families(
    map: FastHashMap<String, (usize, f64, f64, f64, u32)>,
    phase: &str,
) -> Vec<Value> {
    let mut out: Vec<Value> = map
        .into_iter()
        .map(|(family, (cnt, priv_mb, ws_mb, max_off, handles))| {
            json!({
                "family": family,
                "phase": phase,
                "cnt": cnt,
                "privMb": round_n(priv_mb, 1),
                "wsMb": round_n(ws_mb, 1),
                "maxOffMin": round_n(max_off, 2),
                "handles": handles,
            })
        })
        .collect();
    maint_core::sort_by_f64_key(&mut out, true, |v| {
        v.get("privMb").and_then(Value::as_f64).unwrap_or(0.0)
    });
    out.truncate(5);
    out
}

/// Shared boot-window telemetry & startup-spike snapshot builder used by both `audit` and `governor`.
#[must_use]
pub fn build_boot_snapshot_payload(inp: &BootSnapshotInput<'_>) -> Value {
    let core_win = inp
        .policy
        .thresholds
        .resolved_memory_commit_window_minutes();
    let boot_win = inp.policy.thresholds.resolved_boot_window_minutes();
    let startup_win = inp.boot_win_max_min.max(boot_win);

    let mut comp_mb = 0.0_f64;
    let mut core_priv = 0.0_f64;
    let mut early_priv = 0.0_f64;
    let mut boot_ws = 0.0_f64;
    let mut boot_cnt = 0usize;
    let mut core_fams: FastHashMap<String, (usize, f64, f64, f64, u32)> = FastHashMap::default();
    let mut early_fams: FastHashMap<String, (usize, f64, f64, f64, u32)> = FastHashMap::default();
    let mut offenders: Vec<(f64, String)> = Vec::new();

    for i in 0..inp.procs.len() {
        let name = inp.procs.names[i].as_str();
        let name_lower = inp.procs.names_lower[i].as_str();
        let ws_mb = f64::from(inp.procs.working_set_kb[i]) / 1024.0;
        let priv_mb = f64::from(inp.procs.private_kb[i]) / 1024.0;
        let peak_ws_mb = f64::from(inp.procs.peak_ws_kb[i]) / 1024.0;
        let create_ft = inp.procs.create_filetime_100ns[i];
        let handles = inp.procs.handle_counts[i];
        let pid = inp.procs.pids[i];

        if name_lower.starts_with("memory compression") {
            comp_mb = round_n(ws_mb, 1);
        }
        if create_ft == 0 {
            continue;
        }
        let dt = filetime_to_datetime_utc(create_ft);
        let off_min = (dt - inp.boot_utc).num_seconds() as f64 / 60.0;
        if !(-1.0..=startup_win).contains(&off_min) {
            continue;
        }
        let fam = classify_process_family_with(name, &inp.policy.process_families).to_owned();
        if off_min <= boot_win {
            boot_cnt += 1;
            boot_ws += ws_mb;
            let target_map = if off_min <= core_win {
                core_priv += priv_mb;
                &mut core_fams
            } else {
                early_priv += priv_mb;
                &mut early_fams
            };
            let ent = target_map.entry(fam).or_insert((0, 0.0, 0.0, off_min, 0));
            ent.0 += 1;
            ent.1 += priv_mb;
            ent.2 += ws_mb;
            ent.3 = ent.3.max(off_min);
            ent.4 = ent.4.saturating_add(handles);
        }
        if pid > 4 && peak_ws_mb.max(priv_mb) >= 120.0 {
            let off_sec = (dt - inp.boot_utc).num_seconds().max(0);
            let peak_m = round_n(peak_ws_mb.max(priv_mb), 1);
            let label = format!(
                "{}#{}({}s):{}MiB",
                name.trim_end_matches(".exe"),
                pid,
                off_sec,
                peak_m.round() as u64
            );
            offenders.push((peak_m, label));
        }
    }

    maint_core::sort_by_f64_key(&mut offenders, true, |x| x.0);
    offenders.truncate(6);
    let startup_offenders: Vec<String> = offenders.into_iter().map(|(_, s)| s).collect();

    let core_boot_gb = round_n(core_priv / 1024.0, 2);
    let early_app_gb = round_n(early_priv / 1024.0, 2);
    let boot_win_priv_gb = round_n(core_boot_gb + early_app_gb, 2);

    json!({
        "bootTimeUtc": inp.boot_utc.to_iso_z(),
        "capturedAt": inp.now_iso,
        "uptimeHours": round_n(inp.uptime_hours, 2),
        "usedGb": inp.os_mem.used_gb,
        "availableGb": inp.os_mem.available_gb,
        "freeZeroGb": inp.mc_delta.free_zero_gb,
        "standbyGb": inp.mc_delta.standby_gb,
        "standbyCoreMb": inp.mc_delta.standby_core_mb,
        "modifiedMb": inp.mc_delta.modified_mb,
        "sysCacheMb": inp.mc_delta.sys_cache_mb,
        "compressedMb": comp_mb,
        "commitPct": inp.os_mem.commit_pct,
        "commitPeakGb": inp.os_mem.commit_peak_gb,
        "nonPagedGb": inp.os_mem.non_paged_gb,
        "pagedGb": inp.os_mem.paged_gb,
        "pagefileUsedMb": inp.pagefile_used_mb,
        "pagefilePeakMb": inp.pagefile_peak_mb,
        "hiberbootEnabled": inp.hiberboot,
        "sysMainState": inp.sysmain,
        "processCount": inp.os_mem.process_count,
        "handleCount": inp.os_mem.handle_count,
        "threadCount": inp.os_mem.thread_count,
        "bootWinProcs": boot_cnt,
        "bootWinWsGb": round_n(boot_ws / 1024.0, 2),
        "coreBootPrivGb": core_boot_gb,
        "earlyAppPrivGb": early_app_gb,
        "bootWinPrivGb": boot_win_priv_gb,
        "coreTopFamilies": summarize_phase_families(core_fams, "core"),
        "earlyTopFamilies": summarize_phase_families(early_fams, "early"),
        "peakUsedGb": inp.os_mem.used_gb,
        "peakCommitPct": inp.os_mem.commit_pct,
        "peakCompressedMb": comp_mb,
        "peakBootCpuPct": inp.cpu_pct,
        "peakHandleCount": inp.os_mem.handle_count,
        "startupOffenders": startup_offenders,
        "bootSamplesCount": 1u64,
    })
}
