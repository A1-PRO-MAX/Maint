use super::{CapabilityRegistry, NetworkInitMode};
use crate::config::{LoggingPolicy, NetworkProfileCfg, Policy, PortsConfig, ThresholdsCfg};
use crate::error::Result;
use crate::sync::write_atomic_utf8;
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize)]
pub struct InitReport {
    #[serde(rename = "maintHome")]
    pub maint_home: String,
    #[serde(rename = "writtenFiles")]
    pub written_files: Vec<String>,
    #[serde(rename = "skippedFiles")]
    pub skipped_files: Vec<String>,
    #[serde(
        rename = "networkGovernanceNotice",
        skip_serializing_if = "Option::is_none"
    )]
    pub network_governance_notice: Option<String>,
}

/// Generate a standalone baseline config layout under `<main_dir>\config\` with neutral defaults unless opted-in.
pub fn init_maint_home(
    main_dir: &Path,
    registry: &CapabilityRegistry,
    force: bool,
) -> Result<InitReport> {
    init_maint_home_with_network(main_dir, registry, force, NetworkInitMode::Ask)
}

/// Generate standalone baseline config layout and optionally configure normalized local network port/stack governance.
pub fn init_maint_home_with_network(
    main_dir: &Path,
    registry: &CapabilityRegistry,
    force: bool,
    net_mode: NetworkInitMode,
) -> Result<InitReport> {
    let cfg_dir = crate::HomePaths::new(main_dir).config_dir();
    fs::create_dir_all(&cfg_dir)?;
    let home_ref = if registry.maint_home.trim().is_empty() {
        main_dir
    } else {
        Path::new(&registry.maint_home)
    };

    let mut written = Vec::new();
    let mut skipped = Vec::new();

    // Keep core policy.json machine-agnostic; host-specific fields go into policy.local.json.
    let mut policy = Box::new(Policy {
        version: "5.0.0".to_owned(),
        output_dir: String::new(),
        system_drive: String::new(),
        dev_drive_root: String::new(),
        protected_prefixes: {
            let mut prefixes = vec![home_ref.display().to_string()];
            prefixes.extend(
                crate::pal::platform_ports()
                    .profile
                    .default_protected_user_prefixes()
                    .iter()
                    .map(|s| (*s).to_owned()),
            );
            prefixes
        },
        thresholds: ThresholdsCfg {
            system_volume_free_healthy_gib: crate::config::DEFAULT_SYSTEM_VOLUME_FREE_HEALTHY_GIB,
            system_volume_free_critical_gib: crate::config::DEFAULT_SYSTEM_VOLUME_FREE_CRITICAL_GIB,
            workspace_volume_free_healthy_gib:
                crate::config::DEFAULT_WORKSPACE_VOLUME_FREE_HEALTHY_GIB,
            wsl_vhdx_healthy_gib: crate::config::DEFAULT_WSL_VHDX_HEALTHY_GIB,
            wsl_guest_healthy_gib: crate::config::DEFAULT_WSL_GUEST_HEALTHY_GIB,
            wsl_dev_healthy_gib: crate::config::DEFAULT_WSL_DEV_HEALTHY_GIB,
            memory_commit_window_minutes: crate::config::DEFAULT_MEMORY_COMMIT_WINDOW_MINUTES,
            boot_window_minutes: crate::config::DEFAULT_BOOT_WINDOW_MINUTES,
            boot_core_priv_healthy_gib: crate::config::DEFAULT_BOOT_CORE_PRIV_HEALTHY_GIB,
            nonpaged_pool_warn_gib: crate::config::DEFAULT_NONPAGED_POOL_WARN_GIB,
            nonpaged_pool_high_gib: crate::config::DEFAULT_NONPAGED_POOL_HIGH_GIB,
            commit_warn_percent: crate::config::DEFAULT_COMMIT_WARN_PERCENT,
            cpu_warn_percent: crate::config::DEFAULT_CPU_WARN_PERCENT,
            cpu_queue_per_core_warn: crate::config::DEFAULT_CPU_QUEUE_PER_CORE_WARN,
            dpc_warn_percent: crate::config::DEFAULT_DPC_WARN_PERCENT,
            clock_throttle_ratio: crate::config::DEFAULT_CLOCK_THROTTLE_RATIO,
            gpu_temp_warn_celsius: crate::config::DEFAULT_GPU_TEMP_WARN_CELSIUS,
            gpu_temp_high_celsius: crate::config::DEFAULT_GPU_TEMP_HIGH_CELSIUS,
            vram_warn_percent: crate::config::DEFAULT_VRAM_WARN_PERCENT,
            disk_queue_warn: crate::config::DEFAULT_DISK_QUEUE_WARN,
            disk_latency_warn_ms: crate::config::DEFAULT_DISK_LATENCY_WARN_MS,
            temp_file_retention_days: crate::config::DEFAULT_TEMP_FILE_RETENTION_DAYS,
            ..Default::default()
        },
        ..Default::default()
    });
    policy.wsl_governor.distro = registry
        .wsl_distros
        .first()
        .cloned()
        .unwrap_or_else(|| "auto".to_owned());

    let mut net_cfg = crate::config::NetworkConfig::default();
    let mut notice: Option<String> = None;
    match &net_mode {
        NetworkInitMode::Managed => {
            net_cfg.profile = NetworkProfileCfg::preset_local_ports();
            net_cfg.ports = PortsConfig::build_neutral_managed_template(
                &registry.network_disclosure.discovered_listeners,
            );
        }
        NetworkInitMode::Preset(preset) => {
            let p_low = preset.trim().to_ascii_lowercase();
            if p_low == "relay_doh" {
                net_cfg.profile = NetworkProfileCfg::preset_relay_doh();
                net_cfg.ports = PortsConfig::preset_relay_doh();
            } else if p_low == "auto_proxy" || p_low == "auto" {
                net_cfg.profile = NetworkProfileCfg::preset_auto_proxy();
                net_cfg.ports = PortsConfig::build_neutral_managed_template(
                    &registry.network_disclosure.discovered_ports(),
                );
            } else if p_low == "local_ports" || p_low == "local" {
                net_cfg.profile = NetworkProfileCfg::preset_local_ports();
                net_cfg.ports = PortsConfig::build_neutral_managed_template(
                    &registry.network_disclosure.discovered_ports(),
                );
            } else {
                net_cfg.profile = NetworkProfileCfg::default();
                net_cfg.profile.managed_by_user = Some(false);
            }
        }
        NetworkInitMode::Skip => {
            net_cfg.profile = NetworkProfileCfg::default();
            net_cfg.profile.managed_by_user = Some(false);
        }
        NetworkInitMode::Ask => {
            net_cfg.profile = NetworkProfileCfg::default();
            if registry.network_disclosure.disclosure_needed {
                notice = Some(registry.network_disclosure.prompt_summary.clone());
            }
        }
    }
    policy.memory_bridge.enabled = Some(registry.memory_bridge_available);
    policy.autogc = crate::config::AutoGcCfg {
        auto_safe_tier1: false,
        watermark_yellow_gb: crate::config::DEFAULT_WATERMARK_YELLOW_GB,
        watermark_red_gb: crate::config::DEFAULT_WATERMARK_RED_GB,
        ..Default::default()
    };
    policy.validate()?;
    net_cfg.validate()?;

    let obs_cfg = LoggingPolicy::default();
    let files: Vec<(&str, String)> = vec![
        (
            crate::config::catalog::FILE_POLICY_JSON,
            format!("{}\n", crate::to_pretty_json(&policy)?),
        ),
        (
            crate::config::catalog::FILE_NETWORK_JSON,
            format!("{}\n", crate::to_pretty_json(&net_cfg)?),
        ),
        (
            crate::config::catalog::FILE_LOGGING_POLICY_JSON,
            format!("{}\n", crate::to_pretty_json(&obs_cfg)?),
        ),
    ];

    for (name, body) in files {
        let p = cfg_dir.join(name);
        if p.exists() && !force {
            skipped.push(p.display().to_string());
        } else {
            write_atomic_utf8(&p, &body)?;
            written.push(p.display().to_string());
        }
    }

    let mut local_overlay = serde_json::Map::new();
    let out_trimmed = registry.out_dir.trim();
    if !out_trimmed.is_empty() {
        local_overlay.insert("output_dir".to_owned(), serde_json::json!(out_trimmed));
    }
    let sys_trimmed = registry.system_drive.trim();
    if !sys_trimmed.is_empty() {
        local_overlay.insert("system_drive".to_owned(), serde_json::json!(sys_trimmed));
    }
    if let Some(ref dev_root) = registry.dev_drive_root {
        let trimmed = dev_root.trim();
        if !trimmed.is_empty() {
            local_overlay.insert("dev_drive_root".to_owned(), serde_json::json!(trimmed));
        }
    }
    if !local_overlay.is_empty() {
        let local_p = crate::HomePaths::new(main_dir).policy_local();
        if !local_p.exists() || force {
            let local_body = format!(
                "{}\n",
                crate::to_pretty_json(&serde_json::Value::Object(local_overlay))?
            );
            write_atomic_utf8(&local_p, &local_body)?;
            written.push(local_p.display().to_string());
        } else {
            skipped.push(local_p.display().to_string());
        }
    }

    Ok(InitReport {
        maint_home: main_dir.display().to_string(),
        written_files: written,
        skipped_files: skipped,
        network_governance_notice: notice,
    })
}

#[derive(Debug, Clone, Default)]
pub struct UpgradeSsotPlan {
    pub staged_files: Vec<(String, PathBuf)>,
    pub updated_keys: Vec<String>,
    pub warnings: Vec<String>,
}

/// Stage missing consolidated baseline manifests (`network.json`, `logging-policy.json`).
pub fn build_upgrade_ssot_files(
    stage_dir: &Path,
    target_home: &Path,
    _cap: &CapabilityRegistry,
) -> Result<UpgradeSsotPlan> {
    let target_hp = crate::HomePaths::new(target_home);
    let stage_hp = crate::HomePaths::new(stage_dir);
    let stage_cfg = stage_hp.config_dir();
    fs::create_dir_all(&stage_cfg)?;

    let mut plan = UpgradeSsotPlan::default();
    if !target_hp.network().is_file() {
        let out_p = stage_hp.network();
        let body = format!(
            "{}\n",
            crate::to_pretty_json(&crate::config::NetworkConfig::default())?
        );
        write_atomic_utf8(&out_p, &body)?;
        plan.staged_files
            .push((crate::config::catalog::REL_NETWORK_JSON.to_owned(), out_p));
        plan.updated_keys.push("network".to_owned());
    }

    if !target_hp.logging_policy().is_file() {
        let out_p = stage_hp.logging_policy();
        let body = format!("{}\n", crate::to_pretty_json(&LoggingPolicy::default())?);
        write_atomic_utf8(&out_p, &body)?;
        plan.staged_files.push((
            crate::config::catalog::REL_LOGGING_POLICY_JSON.to_owned(),
            out_p,
        ));
        plan.updated_keys.push("logging_policy".to_owned());
    }

    if let Ok(raw_pol) = crate::sync::read_json_no_bom::<serde_json::Value>(&target_hp.policy())
        && raw_pol
            .get("dev_drive_root")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|s| !s.trim().is_empty())
    {
        plan.warnings.push(
            "config\\policy.json still defines non-empty `dev_drive_root`; prefer moving host-specific overrides into config\\policy.local.json"
                .to_owned(),
        );
    }

    Ok(plan)
}
