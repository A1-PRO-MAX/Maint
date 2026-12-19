mod init;

pub use init::{
    InitReport, UpgradeSsotPlan, build_upgrade_ssot_files, init_maint_home,
    init_maint_home_with_network,
};

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredVolume {
    pub drive: String,
    pub filesystem: String,
    #[serde(rename = "isSystem")]
    pub is_system: bool,
    #[serde(rename = "isDevDrive")]
    pub is_dev_drive: bool,
    #[serde(rename = "sizeGb")]
    pub size_gb: f64,
    #[serde(rename = "freeGb")]
    pub free_gb: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GpuCapability {
    pub present: bool,
    pub adapter_names: Vec<String>,
    pub nvml_available: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProxyCapability {
    pub configured: bool,
    pub ports_json_present: bool,
    pub bridge_exe_present: bool,
    pub proxy_detected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NetworkManagementDisclosure {
    #[serde(rename = "disclosureNeeded", default)]
    pub disclosure_needed: bool,
    #[serde(rename = "currentlyManaged", default)]
    pub currently_managed: bool,
    #[serde(rename = "portsConfigPresent", default)]
    pub ports_config_present: bool,
    #[serde(rename = "activePreset", default)]
    pub active_preset: String,
    #[serde(rename = "detectedListenersCount", default)]
    pub detected_listeners_count: usize,
    #[serde(rename = "listeningPortsSample", default)]
    pub listening_ports_sample: Vec<String>,
    #[serde(rename = "availablePresets", default)]
    pub available_presets: Vec<String>,
    #[serde(rename = "detectedProxyApps", default)]
    pub detected_proxy_apps: Vec<String>,
    #[serde(rename = "normalizedCategories", default)]
    pub normalized_categories: BTreeMap<String, usize>,
    #[serde(rename = "recommendedProtocols", default)]
    pub recommended_protocols: Vec<String>,
    #[serde(rename = "promptSummary", default)]
    pub prompt_summary: String,
    #[serde(skip)]
    pub discovered_listeners: Vec<(u16, String, String)>,
}

impl NetworkManagementDisclosure {
    #[must_use]
    pub fn discovered_ports(&self) -> Vec<(u16, String, String)> {
        self.discovered_listeners.clone()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum NetworkInitMode {
    #[default]
    Ask,
    Managed,
    Skip,
    Preset(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WindowsOptimizationCapability {
    #[serde(rename = "defenderRtpEnabled", default)]
    pub defender_rtp_enabled: Option<bool>,
    #[serde(rename = "devDriveProtection", default)]
    pub dev_drive_protection: Option<bool>,
    #[serde(rename = "defenderExclusionPathsCount", default)]
    pub defender_exclusion_paths_count: Option<usize>,
    #[serde(rename = "memoryCompressionRunning", default)]
    pub memory_compression_running: bool,
    #[serde(rename = "wslConfigPresent", default)]
    pub wsl_config_present: bool,
    #[serde(rename = "wslAutoMemoryReclaim", default)]
    pub wsl_auto_memory_reclaim: Option<String>,
    #[serde(rename = "wslSparseVhdConfigured", default)]
    pub wsl_sparse_vhd_configured: Option<bool>,
    #[serde(rename = "longPathsEnabled", default)]
    pub long_paths_enabled: Option<bool>,
    #[serde(rename = "developerModeEnabled", default)]
    pub developer_mode_enabled: Option<bool>,
    #[serde(rename = "pendingReboot", default)]
    pub pending_reboot: bool,
    #[serde(rename = "activePowerScheme", default)]
    pub active_power_scheme: Option<String>,
}

/// Parse `.wslconfig` INI settings under the user home directory for generalized WSL2 memory/VHD telemetry.
#[must_use]
pub fn parse_wslconfig_settings(raw: &str) -> (Option<String>, Option<bool>) {
    let mut reclaim = None;
    let mut sparse = None;
    for line in raw.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if trimmed.is_empty() || trimmed.starts_with('[') || trimmed.starts_with(';') {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        match key.as_str() {
            "automemoryreclaim" if !val.is_empty() => {
                reclaim = Some(val.to_owned());
            }
            "sparsevhd" => {
                let low = val.to_ascii_lowercase();
                if matches!(low.as_str(), "true" | "1" | "yes") {
                    sparse = Some(true);
                } else if matches!(low.as_str(), "false" | "0" | "no") {
                    sparse = Some(false);
                }
            }
            _ => {}
        }
    }
    (reclaim, sparse)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredAgentStore {
    pub id: String,
    pub path: String,
    pub present: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkippedCapability {
    pub id: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityRegistry {
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    #[serde(rename = "maintHome")]
    pub maint_home: String,
    #[serde(rename = "homeSource")]
    pub home_source: String,
    #[serde(rename = "outDir")]
    pub out_dir: String,
    #[serde(rename = "systemDrive")]
    pub system_drive: String,
    #[serde(rename = "devDriveRoot")]
    pub dev_drive_root: Option<String>,
    pub volumes: Vec<DiscoveredVolume>,
    #[serde(rename = "wslDistros")]
    pub wsl_distros: Vec<String>,
    pub gpu: GpuCapability,
    #[serde(rename = "proxyStack")]
    pub proxy_stack: ProxyCapability,
    #[serde(rename = "agentStores")]
    pub agent_stores: Vec<DiscoveredAgentStore>,
    #[serde(rename = "memoryBridgeAvailable")]
    pub memory_bridge_available: bool,
    #[serde(default)]
    pub toolchains: Vec<String>,
    #[serde(rename = "windowsOptimization", default)]
    pub windows_optimization: WindowsOptimizationCapability,
    #[serde(rename = "toolCachePaths", default)]
    pub tool_cache_paths: BTreeMap<String, String>,
    #[serde(rename = "networkDisclosure", default)]
    pub network_disclosure: NetworkManagementDisclosure,
    #[serde(rename = "degradedOrSkipped")]
    pub degraded_or_skipped: Vec<SkippedCapability>,
}

/// Pure OS-agnostic input bundle fed by platform probes to build a `CapabilityRegistry`.
#[derive(Debug, Clone, Default)]
pub struct ProbeSnapshot {
    pub maint_home: PathBuf,
    pub home_source: String,
    pub out_dir: PathBuf,
    pub system_drive: String,
    pub volumes: Vec<DiscoveredVolume>,
    pub wsl_distros: Vec<String>,
    pub gpu: GpuCapability,
    pub proxy_stack: ProxyCapability,
    pub agent_stores: Vec<DiscoveredAgentStore>,
    pub memory_bridge_available: bool,
    pub toolchains: Vec<String>,
    pub windows_optimization: WindowsOptimizationCapability,
    pub tool_cache_paths: BTreeMap<String, String>,
    pub network_disclosure: NetworkManagementDisclosure,
}

/// Construct a deterministic `CapabilityRegistry` classifying optional subsystems gracefully.
#[must_use]
pub fn build_capability_registry(snap: ProbeSnapshot) -> CapabilityRegistry {
    let dev_drive = snap
        .volumes
        .iter()
        .find(|v| !v.is_system && v.is_dev_drive)
        .map(|v| {
            format!(
                "{}{}",
                v.drive.trim_end_matches(['\\', '/']),
                std::path::MAIN_SEPARATOR
            )
        });

    let mut skipped = Vec::new();
    if dev_drive.is_none() {
        skipped.push(SkippedCapability {
            id: "dev_drive".to_owned(),
            reason: "no secondary/ReFS Dev Drive detected; secondary-volume probes skipped"
                .to_owned(),
        });
    }
    if snap.wsl_distros.is_empty() {
        skipped.push(SkippedCapability {
            id: "wsl".to_owned(),
            reason: "no WSL distributions detected".to_owned(),
        });
    }
    if !snap.gpu.nvml_available {
        skipped.push(SkippedCapability {
            id: "nvml".to_owned(),
            reason: "nvml.dll telemetry unavailable; NVIDIA GPU probes degraded/skipped".to_owned(),
        });
    }
    if !snap.proxy_stack.configured {
        skipped.push(SkippedCapability {
            id: "network_stack".to_owned(),
            reason: "network_profile neutral/disabled by default; opt in via `maint init --network-mode managed|preset` or MCP `maint_control_plane(action='net.set_profile')`".to_owned(),
        });
    }
    if !snap.memory_bridge_available {
        skipped.push(SkippedCapability {
            id: "memory_bridge".to_owned(),
            reason: "no optional memory_bridge hook configured/present".to_owned(),
        });
    }

    CapabilityRegistry {
        schema_version: 1,
        maint_home: snap.maint_home.display().to_string(),
        home_source: snap.home_source,
        out_dir: snap.out_dir.display().to_string(),
        system_drive: snap.system_drive,
        dev_drive_root: dev_drive,
        volumes: snap.volumes,
        wsl_distros: snap.wsl_distros,
        gpu: snap.gpu,
        proxy_stack: snap.proxy_stack,
        agent_stores: snap.agent_stores,
        memory_bridge_available: snap.memory_bridge_available,
        toolchains: snap.toolchains,
        windows_optimization: snap.windows_optimization,
        tool_cache_paths: snap.tool_cache_paths,
        network_disclosure: snap.network_disclosure,
        degraded_or_skipped: skipped,
    }
}
