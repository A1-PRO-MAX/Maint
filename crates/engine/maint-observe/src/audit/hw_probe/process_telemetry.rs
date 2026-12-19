use maint_core::config::Policy;
use maint_core::math::round_n;
use maint_core::{FastHashMap, FastHashSet, UtcTimestamp};
use maint_win32::filesystem_ntfs::filetime_to_datetime_utc;
use maint_win32::memory_pdh::ProcessTableSoA;
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub(in crate::audit) struct RuntimeFamilyRow {
    pub family: String,
    pub count: usize,
    #[serde(rename = "privMib")]
    pub priv_mb: f64,
    #[serde(rename = "wsMib")]
    pub ws_mb: f64,
    #[serde(rename = "peakSumMib")]
    pub peak_sum_mb: f64,
    pub handles: u32,
}

#[derive(Debug, Clone, Serialize)]
pub(in crate::audit) struct HeavyWorkerFamilyRow {
    pub family: String,
    pub count: usize,
    #[serde(rename = "privMib")]
    pub priv_mb: f64,
    #[serde(rename = "wsMib")]
    pub ws_mb: f64,
    #[serde(rename = "peakSumMib")]
    pub peak_sum_mb: f64,
    pub handles: u32,
    #[serde(rename = "overLimit")]
    pub over_limit: bool,
}

#[derive(Debug, Clone, Serialize)]
pub(in crate::audit) struct HeavyWorkerDetailRow {
    pub pid: u32,
    pub name: String,
    #[serde(rename = "privMib")]
    pub priv_mb: f64,
    #[serde(rename = "wsMib")]
    pub ws_mb: f64,
    pub ppid: u32,
    #[serde(rename = "parentName")]
    pub parent_name: Option<String>,
    #[serde(rename = "rootHost")]
    pub root_host: Option<String>,
    #[serde(rename = "cmdSummary")]
    pub cmd_summary: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GhostCommitRow {
    pub pid: u32,
    pub ppid: u32,
    pub parent_name: Option<String>,
    pub root_host: Option<String>,
    pub name: String,
    pub priv_mb: f64,
    pub ratio: f64,
    pub cmd_summary: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HandleLeakRow {
    pub pid: u32,
    pub name: String,
    pub handles: u32,
}

/// Boot-window attribution, memory anomalies, and process-family rollup across live processes.
pub(in crate::audit) struct ProcessTelemetrySummary {
    pub core_boot_gb: f64,
    pub early_app_gb: f64,
    pub boot_ws: f64,
    pub boot_cnt: usize,
    pub proc_priv_sum: f64,
    pub proc_ws_sum: f64,
    pub comp_mb: f64,
    pub ghost_commits: Vec<GhostCommitRow>,
    pub handle_leaks: Vec<HandleLeakRow>,
    pub rt_families: Vec<RuntimeFamilyRow>,
    pub heavy_worker_families: Vec<HeavyWorkerFamilyRow>,
    pub heavy_worker_details: Vec<HeavyWorkerDetailRow>,
    pub vmmem_priv_mb: f64,
    pub vmmem_running: bool,
    pub mcp_cnt: usize,
    pub llm_cnt: usize,
}

/// Attribute live processes to boot phases, ghost commits, handle leaks, and runtime families directly over SoA columns.
pub(in crate::audit) fn summarize_process_telemetry(
    soa: &ProcessTableSoA,
    boot_utc: UtcTimestamp,
    policy: &Policy,
) -> ProcessTelemetrySummary {
    let core_win = policy.thresholds.resolved_memory_commit_window_minutes();
    let boot_win = policy.thresholds.resolved_boot_window_minutes();
    let mut core_priv = 0.0_f64;
    let mut early_priv = 0.0_f64;
    let mut boot_ws = 0.0_f64;
    let mut boot_cnt = 0usize;
    let mut proc_priv_sum = 0.0_f64;
    let mut proc_ws_sum = 0.0_f64;
    let mut comp_mb = 0.0_f64;
    let mut ghost_commits: Vec<GhostCommitRow> = Vec::new();
    let mut handle_leaks: Vec<HandleLeakRow> = Vec::new();
    let mut fam_priv: FastHashMap<String, (usize, f64, f64, f64, u32)> = FastHashMap::default();
    let pid_index = soa.build_pid_index();
    let summarize_proc_attr = |idx: usize| -> (Option<String>, Option<String>, Option<String>) {
        let pid = soa.pids[idx];
        let ppid = soa.ppids[idx];
        let cur_stem = soa.names[idx].as_str().trim_end_matches(".exe");
        let parent_name = pid_index
            .get(&ppid)
            .map(|&pi| soa.names[pi].as_str().trim_end_matches(".exe").to_owned());
        let mut anc_pid = ppid;
        let mut root_host: Option<String> = None;
        for _ in 0..5 {
            let Some(&pi) = pid_index.get(&anc_pid) else {
                break;
            };
            let nm = soa.names[pi].as_str().trim_end_matches(".exe");
            if !nm.eq_ignore_ascii_case(cur_stem) {
                root_host = Some(format!("{nm}#{anc_pid}"));
                break;
            }
            let next_ppid = soa.ppids[pi];
            if next_ppid == 0 || next_ppid == anc_pid {
                break;
            }
            anc_pid = next_ppid;
        }
        let cmd_sum = maint_win32::memory_pdh::query_process_command_line(pid).map(|raw| {
            let red = maint_core::redaction::redact_text(&raw);
            if red.chars().count() > 220 {
                let mut s: String = red.chars().take(217).collect();
                s.push_str("...");
                s
            } else {
                red
            }
        });
        (parent_name, root_host, cmd_sum)
    };
    let mut heavy_worker_cands: Vec<(usize, f64)> = Vec::new();
    let mut vmmem_priv_mb = 0.0_f64;
    let mut vmmem_running = false;
    let mut mcp_cnt = 0usize;
    let mut llm_cnt = 0usize;

    let static_names: FastHashSet<String> = policy
        .runtime_monitoring
        .static_reserver_names
        .iter()
        .map(|s| {
            s.trim()
                .to_ascii_lowercase()
                .trim_end_matches(".exe")
                .to_owned()
        })
        .collect();

    for i in 0..soa.len() {
        let pid = soa.pids[i];
        let ppid = soa.ppids[i];
        let name = soa.names[i].as_str();
        let name_lower = soa.names_lower[i].as_str();
        let private_mb = f64::from(soa.private_kb[i]) / 1024.0;
        let working_set_mb = f64::from(soa.working_set_kb[i]) / 1024.0;
        let peak_ws_mb = f64::from(soa.peak_ws_kb[i]) / 1024.0;
        let handle_count = soa.handle_counts[i];
        let create_ft = soa.create_filetime_100ns[i];

        proc_priv_sum += private_mb;
        proc_ws_sum += working_set_mb;
        if name_lower.starts_with("memory compression") {
            comp_mb = round_n(working_set_mb, 1);
        }
        let f_name =
            crate::json_extract::classify_process_family_with(name, &policy.process_families)
                .to_owned();
        let ent = fam_priv.entry(f_name).or_insert((0, 0.0, 0.0, 0.0, 0));
        ent.0 += 1;
        ent.1 += private_mb;
        ent.2 += working_set_mb;
        ent.3 += peak_ws_mb;
        ent.4 = ent.4.saturating_add(handle_count);

        if create_ft > 0 {
            let dt = filetime_to_datetime_utc(create_ft);
            let off_min = (dt - boot_utc).num_seconds() as f64 / 60.0;
            if (-1.0..=boot_win).contains(&off_min) {
                boot_cnt += 1;
                boot_ws += working_set_mb;
                if off_min <= core_win {
                    core_priv += private_mb;
                } else {
                    early_priv += private_mb;
                }
            }
        }
        let ratio = if peak_ws_mb > 1.0 {
            private_mb / peak_ws_mb
        } else {
            1.0
        };
        let base_lower = name_lower.trim_end_matches(".exe");
        let is_static = static_names.contains(base_lower)
            || static_names.contains(name_lower)
            || base_lower.contains("dwm");
        if !is_static
            && private_mb >= policy.thresholds.resolved_ghost_commit_min_mib()
            && ratio >= policy.thresholds.resolved_ghost_commit_ratio()
        {
            let (parent_name, root_host, cmd_sum) = summarize_proc_attr(i);
            ghost_commits.push(GhostCommitRow {
                pid,
                ppid,
                parent_name,
                root_host,
                name: name.to_owned(),
                priv_mb: round_n(private_mb, 1),
                ratio: round_n(ratio, 2),
                cmd_summary: cmd_sum,
            });
        }
        if private_mb >= 200.0
            && (name_lower.contains("msedgewebview2")
                || name_lower.contains("webviewhost")
                || matches!(
                    base_lower,
                    "node" | "cargo" | "rustc" | "conhost" | "python"
                ))
        {
            heavy_worker_cands.push((i, private_mb));
        }
        let is_sys = name_lower == "system" || name_lower == "svchost" || name_lower == "explorer";
        let h_lim = if is_sys {
            policy.thresholds.resolved_handle_warn_sys()
        } else {
            policy.thresholds.resolved_handle_warn_user()
        };
        if handle_count >= h_lim {
            handle_leaks.push(HandleLeakRow {
                pid,
                name: name.to_owned(),
                handles: handle_count,
            });
        }
        if name_lower.contains("vmmem") {
            vmmem_running = true;
            vmmem_priv_mb += private_mb;
        }
        if name_lower == maint_core::strip_exe_suffix(maint_core::config::catalog::EXE_PYTHON)
            || name_lower == maint_core::config::catalog::EXE_PYTHON
        {
            mcp_cnt += 1;
        }
        if name_lower.contains("llama-server") {
            llm_cnt += 1;
        }
    }

    let mut rt_families: Vec<RuntimeFamilyRow> = fam_priv
        .into_iter()
        .map(|(f, (count, priv_m, ws_m, pk_m, h))| RuntimeFamilyRow {
            family: f,
            count,
            priv_mb: round_n(priv_m, 1),
            ws_mb: round_n(ws_m, 1),
            peak_sum_mb: round_n(pk_m, 1),
            handles: h,
        })
        .collect();
    maint_core::sort_by_f64_key(&mut rt_families, true, |v| v.priv_mb);
    let dup_min = policy.thresholds.resolved_dup_worker_min_mib();
    let dup_fail = policy.thresholds.resolved_dup_worker_fail_mib();
    let heavy_worker_families: Vec<HeavyWorkerFamilyRow> = rt_families
        .iter()
        .filter(|v| v.count >= 2 && v.priv_mb >= dup_min)
        .take(8)
        .map(|v| HeavyWorkerFamilyRow {
            family: v.family.clone(),
            count: v.count,
            priv_mb: v.priv_mb,
            ws_mb: v.ws_mb,
            peak_sum_mb: v.peak_sum_mb,
            handles: v.handles,
            over_limit: v.priv_mb >= dup_fail,
        })
        .collect();
    rt_families.truncate(8);
    let top_worker_cands =
        maint_core::select_top_k_unstable_by(heavy_worker_cands, 12, |a, b| b.1.total_cmp(&a.1));
    let heavy_worker_details: Vec<HeavyWorkerDetailRow> = top_worker_cands
        .into_iter()
        .map(|(idx, priv_mb)| {
            let (parent_name, root_host, cmd_sum) = summarize_proc_attr(idx);
            let ws_mb = f64::from(soa.working_set_kb[idx]) / 1024.0;
            HeavyWorkerDetailRow {
                pid: soa.pids[idx],
                name: soa.names[idx].as_str().to_owned(),
                priv_mb: round_n(priv_mb, 1),
                ws_mb: round_n(ws_mb, 1),
                ppid: soa.ppids[idx],
                parent_name,
                root_host,
                cmd_summary: cmd_sum,
            }
        })
        .collect();

    ProcessTelemetrySummary {
        core_boot_gb: round_n(core_priv / 1024.0, 2),
        early_app_gb: round_n(early_priv / 1024.0, 2),
        boot_ws,
        boot_cnt,
        proc_priv_sum,
        proc_ws_sum,
        comp_mb,
        ghost_commits,
        handle_leaks,
        rt_families,
        heavy_worker_families,
        heavy_worker_details,
        vmmem_priv_mb,
        vmmem_running,
        mcp_cnt,
        llm_cnt,
    }
}
