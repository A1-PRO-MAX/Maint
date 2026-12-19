mod extensions;
mod network_probe;

#[cfg(feature = "full-scanners")]
use maint_core::capabilities::{
    CapabilityRegistry, DiscoveredAgentStore, DiscoveredVolume, GpuCapability, ProbeSnapshot,
    ProxyCapability, WindowsOptimizationCapability, build_capability_registry,
    parse_wslconfig_settings,
};
#[cfg(feature = "full-scanners")]
use maint_core::config::{Policy, default_agent_catalog_doc, expand_env_vars};
#[cfg(feature = "full-scanners")]
use maint_core::discovery::{resolve_maint_home, resolve_out_dir_from_home};
#[cfg(feature = "full-scanners")]
use maint_win32::dxgi_gpu::query_video_adapters_fast;
#[cfg(feature = "full-scanners")]
use maint_win32::filesystem_ntfs::query_fixed_volumes;
#[cfg(feature = "full-scanners")]
use maint_win32::memory_pdh::snapshot_processes_soa;
#[cfg(feature = "full-scanners")]
use maint_win32::network_win::query_tcp_table;
#[cfg(feature = "full-scanners")]
use maint_win32::nvml::query_nvidia_nvml;
#[cfg(feature = "full-scanners")]
use maint_win32::sys_info::{
    find_path_executables, query_active_power_scheme_name, query_defender_telemetry,
    query_os_readiness_telemetry,
};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub use crate::adapters::{
    expand_adapter_path, resolve_effective_adapters, resolve_effective_adapters_for_home,
};
pub use extensions::{ExtensionDiscoveryReport, discover_suggested_extensions};
pub use maint_win32::sys_info::{discover_wsl_distros, parse_wsl_distro_list, resolve_wsl_distro};
pub use network_probe::{
    build_live_normalized_port_map, build_live_normalized_port_map_with_overrides,
    collect_observed_listeners,
};
#[cfg(feature = "full-scanners")]
use network_probe::{build_network_disclosure, collect_observed_listeners_pairs};

/// Parse `go env -w` key-value lines into `go_cache` / `go_mod_cache` entries when missing from process env.
#[doc(hidden)]
pub fn parse_go_env_text(raw: &str, out: &mut BTreeMap<String, String>) {
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let body = trimmed.strip_prefix("set ").unwrap_or(trimmed).trim();
        let Some((k, v)) = body.split_once('=') else {
            continue;
        };
        let key = match k.trim() {
            "GOCACHE" => "go_cache",
            "GOMODCACHE" => "go_mod_cache",
            _ => continue,
        };
        let val = v.trim().trim_matches('"').trim_matches('\'').trim();
        if !val.is_empty() && !out.contains_key(key) {
            out.insert(key.to_owned(), val.to_owned());
        }
    }
}

/// Probe dynamic toolchain cache environment overrides without spawning subprocesses.
#[must_use]
pub fn probe_tool_cache_paths() -> BTreeMap<String, String> {
    let mut tool_cache_paths: BTreeMap<String, String> = BTreeMap::new();
    for spec in maint_core::config::catalog::TOOLCHAIN_CACHE_ENV_KEYS {
        if let Ok(val) = std::env::var(spec.env_var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                tool_cache_paths.insert(spec.cache_key.to_owned(), trimmed.to_owned());
            }
        }
    }
    let cfg_dir = maint_core::host_user_dirs().config_dir;
    if (!tool_cache_paths.contains_key("go_cache")
        || !tool_cache_paths.contains_key("go_mod_cache"))
        && !cfg_dir.as_os_str().is_empty()
    {
        let go_env = cfg_dir.join("go").join("env");
        if go_env.is_file()
            && let Ok(raw) = std::fs::read_to_string(&go_env)
        {
            parse_go_env_text(&raw, &mut tool_cache_paths);
        }
    }
    tool_cache_paths
}

#[cfg(feature = "full-scanners")]
#[derive(Clone)]
struct CachedStaticHwProbe {
    captured_at: std::time::Instant,
    wsl_distros: Vec<String>,
    gpu: GpuCapability,
    toolchains: Vec<String>,
    tool_cache_paths: BTreeMap<String, String>,
    defender: maint_win32::sys_info::DefenderTelemetry,
    os_ready: maint_win32::sys_info::OsReadinessTelemetry,
    active_power_scheme: Option<String>,
}

#[cfg(feature = "full-scanners")]
static STATIC_HW_PROBE_CACHE: std::sync::OnceLock<std::sync::Mutex<Option<CachedStaticHwProbe>>> =
    std::sync::OnceLock::new();

#[cfg(feature = "full-scanners")]
const STATIC_HW_PROBE_TTL_SECS: u64 = 60;

#[cfg(feature = "full-scanners")]
pub(crate) fn shrink_static_hw_probe_cache() -> usize {
    let Some(lock) = STATIC_HW_PROBE_CACHE.get() else {
        return 0;
    };
    let Ok(mut g) = lock.lock() else {
        return 0;
    };
    if g.as_ref()
        .is_some_and(|hit| hit.captured_at.elapsed().as_secs() >= STATIC_HW_PROBE_TTL_SECS)
    {
        *g = None;
        return 1;
    }
    0
}

#[cfg(feature = "full-scanners")]
fn probe_static_hw_cached() -> CachedStaticHwProbe {
    let lock = STATIC_HW_PROBE_CACHE.get_or_init(|| std::sync::Mutex::new(None));
    if let Ok(guard) = lock.lock()
        && let Some(ref hit) = *guard
        && hit.captured_at.elapsed().as_secs() < STATIC_HW_PROBE_TTL_SECS
    {
        return hit.clone();
    }
    let (
        (wsl_distros, gpu, toolchains, tool_cache_paths),
        (defender, os_ready, active_power_scheme),
    ) = std::thread::scope(|s| {
        let h_gpu = s.spawn(|| {
            let nv = query_nvidia_nvml();
            let adapters = query_video_adapters_fast();
            let gpu = GpuCapability {
                present: nv.is_some() || !adapters.is_empty(),
                adapter_names: adapters.into_iter().map(|a| a.name).collect(),
                nvml_available: nv.is_some(),
            };
            let found_bins = find_path_executables(maint_core::config::catalog::TOOLCHAIN_PROBES);
            let mut toolchains: Vec<String> = maint_core::config::catalog::TOOLCHAIN_PROBES
                .iter()
                .filter(|&&tool| found_bins.get(tool).is_some_and(|paths| !paths.is_empty()))
                .map(|&tool| tool.to_owned())
                .collect();
            toolchains.sort();
            (
                discover_wsl_distros(),
                gpu,
                toolchains,
                probe_tool_cache_paths(),
            )
        });
        let defender = query_defender_telemetry();
        let os_ready = query_os_readiness_telemetry();
        let power = query_active_power_scheme_name();
        let hw = h_gpu.join().unwrap_or_else(|_| {
            (
                Vec::new(),
                GpuCapability::default(),
                Vec::new(),
                BTreeMap::new(),
            )
        });
        (hw, (defender, os_ready, power))
    });
    let fresh = CachedStaticHwProbe {
        captured_at: std::time::Instant::now(),
        wsl_distros,
        gpu,
        toolchains,
        tool_cache_paths,
        defender,
        os_ready,
        active_power_scheme,
    };
    if let Ok(mut guard) = lock.lock() {
        *guard = Some(fresh.clone());
    }
    fresh
}

#[inline]
pub(super) fn expand_home_rel_probe(raw: &str, home: &Path) -> PathBuf {
    maint_core::expand_home_and_env(raw, home)
}

/// Probe host capabilities (volumes, GPU, WSL, proxy stack, agent stores, memory bridge) in pure read-only mode.
#[must_use]
#[cfg(feature = "full-scanners")]
pub fn probe_capabilities(
    explicit_home: Option<&Path>,
    explicit_out_dir: Option<&Path>,
) -> CapabilityRegistry {
    let exe_p = std::env::current_exe().ok();
    let res = resolve_maint_home(explicit_home, exe_p.as_deref());
    let policy = maint_core::pool::global_policy_pool()
        .snapshot_for(&res.main_dir)
        .ok()
        .map(|s| s.policy);
    let out_dir = resolve_out_dir_from_home(&res.main_dir, explicit_out_dir);
    let sys_drv = policy.as_deref().map_or_else(
        || Policy::default().resolved_system_drive(),
        Policy::resolved_system_drive,
    );

    let home_dir = maint_core::host_user_dirs().home;
    let cat_doc = maint_core::cached_agent_catalog(&res.main_dir)
        .map(|arc| (*arc).clone())
        .unwrap_or_else(|_| default_agent_catalog_doc().clone());

    let static_hw = probe_static_hw_cached();
    let (volumes, (procs_soa, tcp_rows), agent_stores) = std::thread::scope(|s| {
        let sys_drv_ref = sys_drv.as_str();
        let home_dir_ref = &home_dir;
        let cat_doc_ref = &cat_doc;
        let pol_ref = policy.as_deref();

        let h_vol = s.spawn(move || {
            query_fixed_volumes()
                .into_iter()
                .map(|v| {
                    let is_sys = v.drive.eq_ignore_ascii_case(sys_drv_ref);
                    let fs_low = v.fs.to_ascii_lowercase();
                    let root_p = PathBuf::from(format!("{}\\", v.drive));
                    let is_dev_drive = fs_low == "refs"
                        || maint_win32::wof::query_is_persistent_dev_volume(&root_p) == Some(true);
                    DiscoveredVolume {
                        is_dev_drive,
                        is_system: is_sys,
                        drive: v.drive,
                        filesystem: v.fs,
                        size_gb: v.size_gb,
                        free_gb: v.free_gb,
                    }
                })
                .collect::<Vec<_>>()
        });

        let h_proc = s.spawn(|| {
            let procs = snapshot_processes_soa();
            let (tcp_rows, _) = query_tcp_table();
            (procs, tcp_rows)
        });

        let mut stores: Vec<DiscoveredAgentStore> = cat_doc_ref
            .adapters
            .iter()
            .filter_map(|ad| {
                let first_raw = ad.store_paths.first()?;
                let expanded = expand_home_rel_probe(first_raw, home_dir_ref);
                let present = ad
                    .store_paths
                    .iter()
                    .any(|raw| expand_home_rel_probe(raw, home_dir_ref).is_dir());
                Some(DiscoveredAgentStore {
                    id: ad.id.clone(),
                    present,
                    path: expanded.display().to_string(),
                })
            })
            .collect();
        if let Some(pol) = pol_ref {
            for ad in &pol.agent_adapters {
                if !ad.enabled || ad.id.trim().is_empty() {
                    continue;
                }
                if stores
                    .iter()
                    .any(|s| s.id.eq_ignore_ascii_case(ad.id.trim()))
                {
                    continue;
                }
                if let Some(first_raw) = ad.store_paths.first() {
                    let expanded = PathBuf::from(expand_env_vars(first_raw));
                    let present = ad
                        .store_paths
                        .iter()
                        .any(|raw| PathBuf::from(expand_env_vars(raw)).is_dir());
                    stores.push(DiscoveredAgentStore {
                        id: ad.id.trim().to_owned(),
                        present,
                        path: expanded.display().to_string(),
                    });
                }
            }
        }

        let vols = h_vol.join().unwrap_or_default();
        let proc_res = h_proc.join().unwrap_or_default();
        (vols, proc_res, stores)
    });

    let net_cfg_opt = maint_core::global_config_plane_pool()
        .snapshot_for(&res.main_dir)
        .ok()
        .map(|s| s.network);
    let ports_present = net_cfg_opt
        .as_ref()
        .is_some_and(|nc| nc.is_ports_configured());
    let bridge_present = net_cfg_opt.as_ref().is_some_and(|nc| {
        let sdir = nc.resolved_proxy_setup_dir_in(&res.main_dir);
        let root_d = sdir.parent().unwrap_or(&sdir);
        nc.profile
            .supervisor_policy
            .bridge_exe_candidates
            .iter()
            .any(|raw| {
                let expanded = expand_env_vars(
                    &raw.replace("%PROXY_SETUP%", &sdir.display().to_string())
                        .replace("%PROXY_ROOT%", &root_d.display().to_string()),
                );
                !expanded.trim().is_empty() && Path::new(expanded.trim()).is_file()
            })
    });
    let proxy_detected = net_cfg_opt.as_ref().is_some_and(|nc| {
        !nc.profile.upstream_process_names.is_empty()
            && procs_soa.names_lower.iter().any(|n| {
                let nl = n.as_str();
                nc.profile
                    .upstream_process_names
                    .iter()
                    .any(|u| nl.contains(&u.trim().to_ascii_lowercase()))
            })
    });
    let proxy_enabled = net_cfg_opt.as_ref().is_some_and(|nc| nc.profile.enabled);
    let proxy_stack = ProxyCapability {
        configured: proxy_enabled && ports_present,
        ports_json_present: ports_present,
        bridge_exe_present: bridge_present,
        proxy_detected,
    };

    let discovered_listeners = collect_observed_listeners_pairs(
        procs_soa
            .pids
            .iter()
            .copied()
            .zip(procs_soa.names.iter().map(|n| n.as_str())),
        &tcp_rows,
    );
    let network_disclosure = build_network_disclosure(
        net_cfg_opt.as_deref(),
        ports_present,
        proxy_enabled,
        discovered_listeners,
    );

    let memory_bridge_available = policy
        .as_ref()
        .is_some_and(|p| p.resolved_memory_bridge_script(&res.main_dir).is_some());
    let mem_comp_running = procs_soa
        .names_lower
        .iter()
        .any(|n| n.as_str().starts_with("memory compression"));
    let wslconfig_path = home_dir.join(".wslconfig");
    let wsl_config_present = wslconfig_path.is_file();
    let (wsl_auto_memory_reclaim, wsl_sparse_vhd_configured) = if wsl_config_present {
        std::fs::read_to_string(&wslconfig_path)
            .map(|raw| parse_wslconfig_settings(&raw))
            .unwrap_or((None, None))
    } else {
        (None, None)
    };
    let windows_optimization = WindowsOptimizationCapability {
        defender_rtp_enabled: static_hw.defender.rtp_enabled,
        dev_drive_protection: static_hw.defender.dev_drive_protection,
        defender_exclusion_paths_count: static_hw.defender.exclusion_paths_count,
        memory_compression_running: mem_comp_running,
        wsl_config_present,
        wsl_auto_memory_reclaim,
        wsl_sparse_vhd_configured,
        long_paths_enabled: static_hw.os_ready.long_paths_enabled,
        developer_mode_enabled: static_hw.os_ready.developer_mode_enabled,
        pending_reboot: static_hw.os_ready.pending_reboot,
        active_power_scheme: static_hw.active_power_scheme,
    };

    build_capability_registry(ProbeSnapshot {
        maint_home: res.main_dir,
        home_source: res.source.to_owned(),
        out_dir,
        system_drive: sys_drv,
        volumes,
        wsl_distros: static_hw.wsl_distros,
        gpu: static_hw.gpu,
        proxy_stack,
        agent_stores,
        memory_bridge_available,
        toolchains: static_hw.toolchains,
        windows_optimization,
        tool_cache_paths: static_hw.tool_cache_paths,
        network_disclosure,
    })
}
