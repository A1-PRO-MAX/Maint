use super::expand_home_rel_probe;
use maint_core::config::{AgentAdapterSpec, MonitoredPluginSpec, default_agent_catalog_doc};
use maint_win32::memory_pdh::any_process_matches_ci;
use maint_win32::os_env::{decode_win_cli_bytes, run_hidden_capture};
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::Path;

/// Host discovery output for policy-configured agent adapters, context plugins, CLI filters, and memory bridges.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtensionDiscoveryReport {
    pub discovered_adapters: Vec<AgentAdapterSpec>,
    pub discovered_monitored_plugins: Vec<MonitoredPluginSpec>,
    pub context_config_dir: Option<String>,
    pub mcp_registry_dir: Option<String>,
    pub expected_mcp_servers: Vec<String>,
    pub cli_filter_detected: bool,
    pub cli_filter_config_dir: Option<String>,
    pub memory_bridge_script: Option<String>,
    pub memory_projects_dir: Option<String>,
    pub inference_cache_db: Option<String>,
    pub process_families: BTreeMap<String, String>,
    pub wsl_ignored_daemon_args: Vec<String>,
    pub notes: Vec<String>,
}

fn known_discoverable_adapters(main_dir: &Path) -> Vec<AgentAdapterSpec> {
    maint_core::cached_agent_catalog(main_dir)
        .map(|d| d.adapters.clone())
        .unwrap_or_else(|_| default_agent_catalog_doc().adapters.clone())
}

/// Probe locally installed policy-configured agent stores, context plugins, CLI filters, and memory bridges
/// in pure read-only mode (never mutates files on disk).
#[must_use]
pub fn discover_suggested_extensions(
    home: &Path,
    main_dir: &Path,
    dev_drive_root: Option<&Path>,
) -> ExtensionDiscoveryReport {
    let mut rep = ExtensionDiscoveryReport::default();
    let loaded_pol = maint_core::config::Policy::load_from_main_dir(main_dir).ok();
    let cfg_cg = loaded_pol.as_ref().map(|p| &p.context_governance);

    for ad in known_discoverable_adapters(main_dir) {
        let present = ad
            .store_paths
            .iter()
            .chain(ad.archive_dirs.iter())
            .any(|raw| expand_home_rel_probe(raw, home).exists());
        if present {
            for fam in &ad.process_families {
                let k = fam.trim().to_ascii_lowercase();
                if !k.is_empty() {
                    let v = if ad.label.trim().is_empty() {
                        ad.id.clone()
                    } else {
                        ad.label.clone()
                    };
                    rep.process_families.insert(k, v);
                }
            }
            rep.discovered_adapters.push(ad);
        }
    }

    if let Some(cg) = cfg_cg {
        let cfg_dir_raw = cg.config_dir.trim();
        if !cfg_dir_raw.is_empty() {
            let context_cfg = expand_home_rel_probe(cfg_dir_raw, home);
            if context_cfg.is_dir() {
                rep.context_config_dir = Some(cfg_dir_raw.to_owned());
                for probe in &cg.plugin_probes {
                    let rel = probe.rel_path.trim();
                    if rel.is_empty() {
                        continue;
                    }
                    if context_cfg.join(rel).is_dir() {
                        let rule_rel = probe
                            .rule_files
                            .first()
                            .map(|s| s.trim().to_owned())
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| r"rules\AGENTS.md".to_owned());
                        let dir_str = format!(r"{cfg_dir_raw}\{rel}");
                        rep.discovered_monitored_plugins.push(MonitoredPluginSpec {
                            id: probe.id.clone(),
                            kind: "mcp_plugin".to_owned(),
                            dir: dir_str,
                            mcp_config_rel: "mcp_config.json".to_owned(),
                            server_key: probe.id.clone(),
                            rules_rel: rule_rel,
                            max_rule_bytes: probe.max_bytes,
                            forbidden_eager_tools: Vec::new(),
                            enabled: true,
                        });
                        rep.expected_mcp_servers.push(probe.id.clone());
                    }
                }
            }
        }
        let reg_raw = cg.mcp_registry_dir.trim();
        if !reg_raw.is_empty() && expand_home_rel_probe(reg_raw, home).is_dir() {
            rep.mcp_registry_dir = Some(reg_raw.to_owned());
        }
        let flt_raw = cg.cli_filter_config_dir.trim();
        if !flt_raw.is_empty() {
            let flt_dir = expand_home_rel_probe(flt_raw, home);
            if flt_dir.join("config.toml").is_file() || flt_dir.join("history.db").is_file() {
                rep.cli_filter_detected = true;
                rep.cli_filter_config_dir = Some(flt_raw.to_owned());
            }
        }
    }
    rep.expected_mcp_servers.push("maint".to_owned());

    if let Some(bridge_script) = loaded_pol
        .as_ref()
        .and_then(|p| p.resolved_memory_bridge_script(main_dir))
    {
        rep.memory_bridge_script = Some(bridge_script.display().to_string());
    }
    if let Some(ref pol) = loaded_pol {
        let pdir_raw = pol.memory_bridge.projects_dir.trim();
        if !pdir_raw.is_empty() {
            let pdir = expand_home_rel_probe(pdir_raw, home);
            if pdir.is_dir() {
                rep.memory_projects_dir = Some(pdir.display().to_string());
            }
        }
        if let Some(drv) = dev_drive_root {
            for rel in &pol.inference_governance.cache_db_fallback_paths {
                let rel_tr = rel.trim();
                if rel_tr.is_empty() {
                    continue;
                }
                let dbp = drv.join(rel_tr);
                if dbp.is_file() {
                    rep.inference_cache_db = Some(dbp.display().to_string());
                    break;
                }
            }
        }
    }
    if any_process_matches_ci(&["vmmem*".to_owned()], &[])
        && let Some(distro) = maint_win32::sys_info::resolve_wsl_distro("auto")
        && let Ok(out) = run_hidden_capture(
            maint_core::config::catalog::EXE_WSL,
            &["-d", &distro, "--", "ps", "-eo", "args="],
            None,
        )
        && out.status.success()
    {
        let ps_txt = decode_win_cli_bytes(&out.stdout).to_ascii_lowercase();
        let mut markers: Vec<String> = vec!["unattended-upgrade-shutdown".to_owned()];
        if let Some(ref pol) = loaded_pol {
            for m in &pol.wsl_governor.custom_shim_markers {
                let ml = m.trim().to_ascii_lowercase();
                if !ml.is_empty() && !markers.contains(&ml) {
                    markers.push(ml);
                }
            }
        }
        for marker in markers {
            if ps_txt.contains(&marker) && !rep.wsl_ignored_daemon_args.iter().any(|x| x == &marker)
            {
                rep.wsl_ignored_daemon_args.push(marker);
            }
        }
    }
    rep.notes.push(format!(
        "discovered {} agent adapter(s), {} monitored plugin(s), cli_filter={}, memory_bridge={}, wsl_shims={}",
        rep.discovered_adapters.len(),
        rep.discovered_monitored_plugins.len(),
        rep.cli_filter_detected,
        rep.memory_bridge_script.is_some(),
        rep.wsl_ignored_daemon_args.len()
    ));
    rep
}
