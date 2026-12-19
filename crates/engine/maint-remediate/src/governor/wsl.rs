use maint_core::config::{Policy, WslGovCfg};
use maint_core::math::round_n;
use maint_win32::memory_pdh::ProcessTableSoA;
use maint_win32::os_env::decode_win_cli_bytes;

use super::types::{GovernorState, minutes_since};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WslActivityKind {
    #[default]
    ActiveCompute,
    ActiveService,
    TrueIdle,
}

#[derive(Debug, Clone, Default)]
pub struct WslTelemetrySample {
    pub linux_reclaimable_cache_mb: f64,
    pub activity: WslActivityKind,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct WslHostContext {
    pub standby_pressured: bool,
    pub host_commit_pct: f64,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct WslTimingWindows {
    pub last_active_m: Option<f64>,
    pub last_spike_m: Option<f64>,
    pub drop_cooldown_m: Option<f64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WslActionDecision {
    ActiveCompute,
    GentleDropCaches { service_alive: bool },
    ActiveService,
    WarmingIdle { increment_streak: bool },
    ShutdownIdle,
}

const WSL_PROBE_CMD: &str = r#"printf 'LOAD:' && cat /proc/loadavg && printf 'MEM:' && awk '/^(Buffers|Cached|SReclaimable):/{gsub(/:/,"",$1);printf "%s=%s ",$1,$2} END{printf "\n"}' /proc/meminfo && printf 'DOCKER:' && (command -v docker >/dev/null 2>&1 && docker ps -q 2>/dev/null | wc -l || echo 0) && printf 'CONNS:' && (ss -Htan state established 2>/dev/null | awk '$4 !~ /^127\.0\.0\.1:/ && $4 !~ /^\[::1\]:/ && $5 !~ /^127\.0\.0\.1:/ && $5 !~ /^\[::1\]:/ {c++} END{print c+0}') && printf 'PROCS_BEGIN\n' && ps -eo pcpu=,args="#;
const WSL_DROP_CACHES_CMD: &str = r#"sync && echo 3 > /proc/sys/vm/drop_caches && awk '/^(Buffers|Cached|SReclaimable):/{s+=$2} END{printf "%.1f\n", s/1024}' /proc/meminfo"#;

fn is_wsl_compute_worker_comm(comm_lower: &str) -> bool {
    maint_core::config::catalog::DEFAULT_WSL_COMPUTE_WORKER_COMMS.contains(&comm_lower)
}

fn is_wsl_probe_or_kernel_noise(comm_lower: &str, args_lower: &str) -> bool {
    if args_lower.is_empty() || comm_lower.starts_with('[') {
        return true;
    }
    args_lower.contains("procs_begin")
        || args_lower.contains("/proc/loadavg")
        || args_lower.contains("ps -eo pcpu=")
        || (matches!(comm_lower, "docker" | "ss" | "awk" | "wc")
            && args_lower.contains("2>/dev/null"))
}

#[doc(hidden)]
pub fn parse_wsl_telemetry_output(raw: &str, cfg: &WslGovCfg) -> Option<WslTelemetrySample> {
    let mut load_1m: Option<f64> = None;
    let mut mem_kb = 0.0_f64;
    let mut docker_containers = 0u32;
    let mut active_ext_conns = 0u32;
    let mut in_procs = false;
    let mut compute_workers = 0u32;
    let busy_cpu = cfg.resolved_busy_proc_cpu_pct();
    let ignored_pats_low: Vec<String> = cfg
        .ignored_daemon_args_patterns
        .iter()
        .map(|pat| pat.trim().to_ascii_lowercase())
        .filter(|p| !p.is_empty())
        .collect();

    for line in raw.lines() {
        let tr = line.trim();
        if tr.is_empty() {
            continue;
        }
        if !in_procs {
            if let Some(rest) = tr.strip_prefix("LOAD:") {
                load_1m = rest
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<f64>().ok());
            } else if let Some(rest) = tr.strip_prefix("MEM:") {
                for tok in rest.split_whitespace() {
                    if let Some((_, val_s)) = tok.split_once('=')
                        && let Ok(kb) = val_s.parse::<f64>()
                    {
                        mem_kb += kb;
                    }
                }
            } else if let Some(rest) = tr.strip_prefix("DOCKER:") {
                docker_containers = rest.trim().parse::<u32>().unwrap_or(0);
            } else if let Some(rest) = tr.strip_prefix("CONNS:") {
                active_ext_conns = rest.trim().parse::<u32>().unwrap_or(0);
            } else if tr == "PROCS_BEGIN" {
                in_procs = true;
            }
            continue;
        }

        let mut it = tr.split_whitespace();
        let Some(cpu_tok) = it.next() else {
            continue;
        };
        let Some(cmd_tok) = it.next() else {
            continue;
        };
        let cpu_pct = cpu_tok.parse::<f64>().unwrap_or(0.0);
        let cmd_clean = cmd_tok.trim_start_matches('-').trim_end_matches(':');
        let comm_lower = cmd_clean
            .rsplit('/')
            .next()
            .unwrap_or(cmd_clean)
            .to_ascii_lowercase();
        let mut full_args = String::with_capacity(tr.len());
        full_args.push_str(cmd_tok);
        for tok in it {
            full_args.push(' ');
            full_args.push_str(tok);
        }
        let rest_args = full_args.to_ascii_lowercase();
        if is_wsl_probe_or_kernel_noise(&comm_lower, &rest_args) {
            continue;
        }
        let shim_ignored = ignored_pats_low
            .iter()
            .any(|p| rest_args.contains(p.as_str()));
        if shim_ignored && cpu_pct < busy_cpu {
            continue;
        }
        if cpu_pct >= busy_cpu || (!shim_ignored && is_wsl_compute_worker_comm(&comm_lower)) {
            compute_workers = compute_workers.saturating_add(1);
        }
    }

    let load_val = load_1m?;
    let activity = if load_val > cfg.resolved_busy_load_1m_threshold() || compute_workers > 0 {
        WslActivityKind::ActiveCompute
    } else if docker_containers > 0 || active_ext_conns > 0 {
        WslActivityKind::ActiveService
    } else {
        WslActivityKind::TrueIdle
    };
    Some(WslTelemetrySample {
        linux_reclaimable_cache_mb: round_n(mem_kb / 1024.0, 1),
        activity,
    })
}

#[doc(hidden)]
pub fn evaluate_wsl_action_plan(
    sample: Option<&WslTelemetrySample>,
    cfg: &WslGovCfg,
    vmmem_priv_mb: f64,
    host_ctx: WslHostContext,
    streak_before: u32,
    timing: WslTimingWindows,
) -> WslActionDecision {
    let Some(s) = sample else {
        return WslActionDecision::ActiveCompute;
    };
    if s.activity == WslActivityKind::ActiveCompute {
        return WslActionDecision::ActiveCompute;
    }

    let min_vmmem = cfg.resolved_drop_caches_min_vmmem_mb();
    let high_vmmem_or_spike = vmmem_priv_mb >= min_vmmem
        || (vmmem_priv_mb >= (min_vmmem * 0.5).max(1024.0)
            && timing.last_spike_m.is_some_and(|m| m <= 30.0));
    let can_drop_caches = cfg.enable_gentle_drop_caches
        && (host_ctx.standby_pressured || host_ctx.host_commit_pct >= 72.0 || high_vmmem_or_spike)
        && s.linux_reclaimable_cache_mb >= cfg.resolved_drop_caches_min_linux_cache_mb()
        && timing
            .drop_cooldown_m
            .is_none_or(|m| m >= cfg.resolved_drop_caches_cooldown_minutes());

    if s.activity == WslActivityKind::ActiveService {
        if can_drop_caches {
            return WslActionDecision::GentleDropCaches {
                service_alive: true,
            };
        }
        return WslActionDecision::ActiveService;
    }

    let min_probes = maint_core::config::or_pos_u32(cfg.min_consecutive_idle_probes, 3);
    let min_idle_m = if cfg.idle_shutdown_minutes > 0.0 {
        cfg.idle_shutdown_minutes
    } else {
        15.0
    };
    let next_streak = streak_before.saturating_add(1);
    let idle_m = timing.last_active_m.unwrap_or(min_idle_m);
    if next_streak >= min_probes && idle_m >= min_idle_m {
        return WslActionDecision::ShutdownIdle;
    }
    if can_drop_caches {
        return WslActionDecision::GentleDropCaches {
            service_alive: false,
        };
    }
    WslActionDecision::WarmingIdle {
        increment_streak: true,
    }
}

pub(super) fn govern_wsl_idle(
    policy: &Policy,
    procs: &ProcessTableSoA,
    host_ctx: WslHostContext,
    state: &mut GovernorState,
    now_iso: &str,
    dry_run: bool,
) -> (String, f64) {
    let vmmem_idx = procs
        .names_lower
        .iter()
        .position(|n| n.as_str().contains("vmmem"));
    let Some(v_idx) = vmmem_idx else {
        state.wsl_idle_streak = 0;
        return ("stopped".to_owned(), 0.0);
    };
    let vmmem_priv_mb = f64::from(procs.private_kb[v_idx]) / 1024.0;
    if vmmem_priv_mb >= policy.wsl_governor.resolved_drop_caches_min_vmmem_mb() {
        state.last_wsl_priv_spike_utc = Some(now_iso.to_owned());
    }
    let Some(distro) = maint_observe::discovery::resolve_wsl_distro(&policy.wsl_governor.distro)
    else {
        state.wsl_idle_streak = 0;
        return ("skipped".to_owned(), 0.0);
    };

    let sample = maint_win32::os_env::run_command_capture_bounded(
        maint_core::config::catalog::EXE_WSL,
        &["-d", &distro, "--", "sh", "-c", WSL_PROBE_CMD],
        None,
        std::time::Duration::from_secs(
            maint_core::config::catalog::DEFAULT_WSL_SUBPROCESS_TIMEOUT_SEC,
        ),
    )
    .filter(|(ok, _)| *ok)
    .and_then(|(_, stdout)| {
        parse_wsl_telemetry_output(&decode_win_cli_bytes(&stdout), &policy.wsl_governor)
    });

    let timing = WslTimingWindows {
        last_active_m: minutes_since(state.wsl_last_active_utc.as_deref()),
        last_spike_m: minutes_since(state.last_wsl_priv_spike_utc.as_deref()),
        drop_cooldown_m: minutes_since(state.last_wsl_drop_caches_utc.as_deref()),
    };
    let decision = evaluate_wsl_action_plan(
        sample.as_ref(),
        &policy.wsl_governor,
        vmmem_priv_mb,
        host_ctx,
        state.wsl_idle_streak,
        timing,
    );

    match decision {
        WslActionDecision::ActiveCompute => {
            state.wsl_idle_streak = 0;
            state.wsl_last_active_utc = Some(now_iso.to_owned());
            ("active".to_owned(), 0.0)
        }
        WslActionDecision::ActiveService => {
            state.wsl_idle_streak = 0;
            state.wsl_last_active_utc = Some(now_iso.to_owned());
            ("active_service".to_owned(), 0.0)
        }
        WslActionDecision::GentleDropCaches { service_alive } => {
            if service_alive {
                state.wsl_idle_streak = 0;
                state.wsl_last_active_utc = Some(now_iso.to_owned());
            } else {
                state.wsl_idle_streak = state.wsl_idle_streak.saturating_add(1);
            }
            let cache_before = sample
                .as_ref()
                .map_or(0.0, |s| s.linux_reclaimable_cache_mb);
            if dry_run {
                return (
                    format!("would_drop_caches(cache={}MB)", round_n(cache_before, 0)),
                    0.0,
                );
            }
            let drop_res = maint_win32::os_env::run_command_capture_bounded(
                maint_core::config::catalog::EXE_WSL,
                &[
                    "-d",
                    &distro,
                    "-u",
                    "root",
                    "--",
                    "sh",
                    "-c",
                    WSL_DROP_CACHES_CMD,
                ],
                None,
                std::time::Duration::from_secs(
                    maint_core::config::catalog::DEFAULT_WSL_SUBPROCESS_TIMEOUT_SEC,
                ),
            );
            let Some((true, stdout_bytes)) = drop_res else {
                return ("drop_caches_timeout_or_failed".to_owned(), 0.0);
            };
            let after_mb = decode_win_cli_bytes(&stdout_bytes)
                .trim()
                .parse::<f64>()
                .unwrap_or(cache_before);
            let reclaimed_mb = round_n((cache_before - after_mb).max(0.0), 1);
            state.last_wsl_drop_caches_utc = Some(now_iso.to_owned());
            (
                format!("drop_caches(reclaimed={}MB)", reclaimed_mb),
                reclaimed_mb,
            )
        }
        WslActionDecision::WarmingIdle { .. } => {
            state.wsl_idle_streak = state.wsl_idle_streak.saturating_add(1);
            (format!("idle_probe(streak={})", state.wsl_idle_streak), 0.0)
        }
        WslActionDecision::ShutdownIdle => {
            let running_cnt = maint_win32::os_env::run_command_capture_bounded(
                maint_core::config::catalog::EXE_WSL,
                &["-l", "-q", "--running"],
                None,
                std::time::Duration::from_secs(4),
            )
            .filter(|(ok, _)| *ok)
            .map(|(_, bytes)| {
                decode_win_cli_bytes(&bytes)
                    .lines()
                    .filter(|l| !l.trim().is_empty())
                    .count()
            })
            .unwrap_or(1);
            if running_cnt > 1 {
                state.wsl_idle_streak = 0;
                return ("active_other_distro_skip_shutdown".to_owned(), 0.0);
            }
            state.wsl_idle_streak = state.wsl_idle_streak.saturating_add(1);
            if dry_run {
                return (
                    format!("would_shutdown(streak={})", state.wsl_idle_streak),
                    0.0,
                );
            }
            let _ = maint_win32::os_env::run_command_bounded(
                maint_core::config::catalog::EXE_WSL,
                &["--shutdown"],
                std::time::Duration::from_secs(10),
            );
            state.last_wsl_shutdown_utc = Some(now_iso.to_owned());
            state.last_wsl_reason = Some("scheduled_idle".to_owned());
            state.wsl_idle_streak = 0;
            (
                format!("shutdown(vmmem={}MB)", round_n(vmmem_priv_mb, 0)),
                0.0,
            )
        }
    }
}
