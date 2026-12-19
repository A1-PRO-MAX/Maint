//! Unified Config Plane (`ConfigPlanePool`, typed domain projections, and reader provenance registry).

pub mod contract;
pub mod pool;

pub use contract::{
    ConfigDiffEntry, ContractValidationReport, ContractViolation, check_pointer_contract,
    compute_json_patch_diff, validate_catalog_overrides_contract, validate_network_contract,
    validate_observability_contract, validate_policy_contract,
};
pub use pool::{
    ConfigDomainStatusRow, ConfigPlanePool, build_domain_inventory, global_config_plane_pool,
    inventory_rows,
};

use crate::config::catalog_overrides::CatalogOverridesDoc;
use crate::config::governance_cfg::{ElevationRegistry, GovernanceMatrix};
use crate::config::logging_cfg::LoggingPolicy;
use crate::config::network_cfg::NetworkConfig;
use crate::config::policy::{
    AgentAdapterSpec, AgentStorageGovCfg, AutoGcCfg, CleanBehaviorCfg, CompanionSupervisorSpec,
    ContextGovCfg, CustomCommandMeasureSpec, CustomProjectMarkerSpec, DaemonScheduleCfg,
    DeployPipelineCfg, HardwareGuardCfg, HotReloadCfg, InferenceGovCfg, LedgerCategoryRuleSpec,
    McpProfileCfg, MemoryBridgeCfg, Policy, RuntimeMonCfg, RuntimePoolsCfg, ScanZoneCfg,
    SystemTuningCfg, TasksCatalogCfg, ThresholdsCfg, WorkspaceAliasCfg, WslCleanCfg, WslGovCfg,
};
use crate::config::session_cfg::{AgentCatalogDoc, SessionGovernanceCfg};
use crate::error::{MaintError, Result};
use crate::rules::{AutoGcPathRuleSpec, RecognitionZoneSpec, RegisteredRuleSpec};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigDomainId {
    CoreHost,
    StorageGc,
    Network,
    ObservabilityLogs,
    DaemonRuntime,
    SessionsMemory,
    GovernanceSsot,
    UserExtensions,
}

impl ConfigDomainId {
    pub const ALL: [Self; 8] = [
        Self::CoreHost,
        Self::StorageGc,
        Self::Network,
        Self::ObservabilityLogs,
        Self::DaemonRuntime,
        Self::SessionsMemory,
        Self::GovernanceSsot,
        Self::UserExtensions,
    ];

    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::CoreHost => "core_host",
            Self::StorageGc => "storage_gc",
            Self::Network => "network",
            Self::ObservabilityLogs => "observability_logs",
            Self::DaemonRuntime => "daemon_runtime",
            Self::SessionsMemory => "sessions_memory",
            Self::GovernanceSsot => "governance_ssot",
            Self::UserExtensions => "user_extensions",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        let norm = raw.trim();
        for &domain in &Self::ALL {
            if norm == domain.id() {
                return Ok(domain);
            }
        }
        Err(MaintError::InvalidConfig(format!(
            "unknown config domain `{norm}` (expected core_host|storage_gc|network|observability_logs|daemon_runtime|sessions_memory|governance_ssot|user_extensions)"
        )))
    }
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigDomainSpec {
    pub id: &'static str,
    pub title: &'static str,
    pub physical_target: &'static str,
    pub base_file: &'static str,
    pub overlay_file: &'static str,
    pub default_pointer_prefix: &'static str,
    pub il_boundary: &'static str,
    pub sys_daemon_readable: bool,
    pub consumer_crates: &'static [&'static str],
    pub hot_reload_group: &'static str,
    pub key_sections: &'static [&'static str],
}

pub const CONFIG_DOMAIN_SPECS: &[ConfigDomainSpec] = &[
    ConfigDomainSpec {
        id: "core_host",
        title: "Core Host Paths, Safety Guards & Process Families",
        physical_target: "policy",
        base_file: crate::config::catalog::REL_POLICY_JSON,
        overlay_file: crate::config::catalog::REL_POLICY_LOCAL_JSON,
        default_pointer_prefix: "/",
        il_boundary: "AdminWrite / AllRead",
        sys_daemon_readable: true,
        consumer_crates: &[
            "maint-core",
            "maint-win32",
            "maint-observe",
            "maint-remediate",
            "maint-ops",
        ],
        hot_reload_group: "core",
        key_sections: &[
            "version",
            "system_drive",
            "dev_drive_root",
            "output_dir",
            "code_roots",
            "protected_prefixes",
            "workspace_aliases",
            "process_families",
        ],
    },
    ConfigDomainSpec {
        id: "storage_gc",
        title: "4-Zone Storage Thresholds, Storage Reclaim, Clean & WSL Clean",
        physical_target: "policy",
        base_file: crate::config::catalog::REL_POLICY_JSON,
        overlay_file: crate::config::catalog::REL_POLICY_LOCAL_JSON,
        default_pointer_prefix: "/",
        il_boundary: "AdminWrite / MediumRead",
        sys_daemon_readable: false,
        consumer_crates: &[
            "maint-observe",
            "maint-remediate",
            "maint-ops",
            "maintd-user",
        ],
        hot_reload_group: "core",
        key_sections: &[
            "thresholds",
            "autogc",
            "scan_zones",
            "clean_behavior",
            "wsl_clean",
            "registered_zones",
            "registered_rules",
            "registered_autogc_paths",
        ],
    },
    ConfigDomainSpec {
        id: "network",
        title: "Unified Network Control Plane (Profile, Ports, DoH, Admin Stacks)",
        physical_target: "network",
        base_file: crate::config::catalog::REL_NETWORK_JSON,
        overlay_file: crate::config::catalog::REL_NETWORK_LOCAL_JSON,
        default_pointer_prefix: "/",
        il_boundary: "AdminWrite / DualILRead (UserStacks isolated)",
        sys_daemon_readable: true,
        consumer_crates: &[
            "maint-core",
            "maint-win32",
            "maint-observe",
            "maint-ops",
            "maintd-user",
            "maintd-sys",
        ],
        hot_reload_group: "network",
        key_sections: &["profile", "ports", "doh", "stacks"],
    },
    ConfigDomainSpec {
        id: "observability_logs",
        title: "Unified Logging, Retention, Redaction, Distill & Open Telemetry Digest",
        physical_target: "logging_policy",
        base_file: crate::config::catalog::REL_LOGGING_POLICY_JSON,
        overlay_file: crate::config::catalog::REL_LOGGING_POLICY_LOCAL_JSON,
        default_pointer_prefix: "/",
        il_boundary: "AdminWrite / AllRead",
        sys_daemon_readable: true,
        consumer_crates: &[
            "maint-core::logging",
            "maint-observe::logs",
            "maint-observe::telemetry_digest",
            "maint-ops",
            "maintd-user",
            "maintd-sys",
        ],
        hot_reload_group: "observability",
        key_sections: &[
            "minLevel",
            "componentLevels",
            "stormDedupSecs",
            "redactUserPaths",
            "daemonLogRotateBytes",
            "appLogRetention",
            "telemetryDigest",
            "distill",
            "lifecycle",
        ],
    },
    ConfigDomainSpec {
        id: "daemon_runtime",
        title: "Standard/Elevated Daemon Scheduling, Hot Reload, Pools, Governor & Companions",
        physical_target: "policy",
        base_file: crate::config::catalog::REL_POLICY_JSON,
        overlay_file: crate::config::catalog::REL_POLICY_LOCAL_JSON,
        default_pointer_prefix: "/",
        il_boundary: "AdminWrite / DualILRead",
        sys_daemon_readable: true,
        consumer_crates: &[
            "maint-observe",
            "maint-remediate",
            "maint-ops",
            "maintd-user",
            "maintd-sys",
        ],
        hot_reload_group: "core",
        key_sections: &[
            "daemon_schedule",
            "hot_reload",
            "runtime_pools",
            "hardware_guard",
            "runtime_monitoring",
            "wsl_governor",
            "inference_governance",
            "tasks_catalog",
            "companion_supervisors",
            "mcp",
        ],
    },
    ConfigDomainSpec {
        id: "sessions_memory",
        title: "AI Session Governance, Context Telemetry & Memory Bridge",
        physical_target: "policy",
        base_file: crate::config::catalog::REL_POLICY_JSON,
        overlay_file: crate::config::catalog::REL_POLICY_LOCAL_JSON,
        default_pointer_prefix: "/",
        il_boundary: "AdminWrite / CLI-MCP-Only (No SQLite in Daemons)",
        sys_daemon_readable: false,
        consumer_crates: &[
            "maint-sessions",
            "maint-observe",
            "maint-remediate",
            "maint-ops",
        ],
        hot_reload_group: "core",
        key_sections: &[
            "agent_storage_governance",
            "session_governance",
            "context_governance",
            "memory_bridge",
            "agent_adapters",
            "custom_ledger_category_rules",
        ],
    },
    ConfigDomainSpec {
        id: "governance_ssot",
        title: "Compiled-in SSOT Catalogs (CON-* Matrix, Agents, Elevation) + Sparse Overrides",
        physical_target: "catalog_overrides",
        base_file: "",
        overlay_file: crate::config::catalog::REL_CATALOG_OVERRIDES_LOCAL_JSON,
        default_pointer_prefix: "/",
        il_boundary: "CompiledSSOT + AdminSparseOverride",
        sys_daemon_readable: false,
        consumer_crates: &["maint-observe::audit", "maint-sessions", "maint-ops"],
        hot_reload_group: "catalog_overrides",
        key_sections: &["agentCatalog", "governanceMatrix", "elevationRegistry"],
    },
    ConfigDomainSpec {
        id: "user_extensions",
        title: "Medium-IL User Extensions (User Tasks, Companions & User Network Stacks)",
        physical_target: "third_party_extensions",
        base_file: r"<out_dir>\config\third-party-extensions.json",
        overlay_file: "",
        default_pointer_prefix: "/",
        il_boundary: "MediumILUserWritable (FORBIDDEN in maintd-sys)",
        sys_daemon_readable: false,
        consumer_crates: &["maint-cli", "maintd-user"],
        hot_reload_group: "user_ext",
        key_sections: &[
            "third_party_tasks",
            "third_party_companions",
            "network_stacks",
        ],
    },
];

#[must_use]
pub fn domain_spec(id: ConfigDomainId) -> &'static ConfigDomainSpec {
    let key = id.id();
    for spec in CONFIG_DOMAIN_SPECS {
        if spec.id == key {
            return spec;
        }
    }
    &CONFIG_DOMAIN_SPECS[0]
}

#[derive(Debug, Clone, Copy)]
pub struct CoreHostView<'a> {
    pub version: &'a str,
    pub manual_path: &'a str,
    pub archive_path: &'a str,
    pub output_dir: &'a str,
    pub system_drive: &'a str,
    pub dev_drive_root: &'a str,
    pub code_roots: &'a [String],
    pub build_artifact_names: &'a [String],
    pub protected_prefixes: &'a [String],
    pub workspace_aliases: &'a [WorkspaceAliasCfg],
    pub extra_workspace_roots: &'a [String],
    pub process_families: &'a BTreeMap<String, String>,
}

#[derive(Debug, Clone, Copy)]
pub struct StorageGcView<'a> {
    pub thresholds: &'a ThresholdsCfg,
    pub autogc: &'a AutoGcCfg,
    pub scan_zones: &'a ScanZoneCfg,
    pub clean_behavior: &'a CleanBehaviorCfg,
    pub wsl_clean: &'a WslCleanCfg,
    pub temp_exclude_regex: &'a str,
    pub exclude_dir_regex: &'a str,
    pub custom_project_markers: &'a [CustomProjectMarkerSpec],
    pub blindspot_vendor_safelist_extra: &'a [String],
    pub dev_drive_skip_dirs_extra: &'a [String],
    pub registered_zones: &'a [RecognitionZoneSpec],
    pub registered_rules: &'a [RegisteredRuleSpec],
    pub registered_autogc_paths: &'a [AutoGcPathRuleSpec],
}

#[derive(Debug, Clone, Copy)]
pub struct DaemonRuntimeView<'a> {
    pub daemon_schedule: &'a DaemonScheduleCfg,
    pub hot_reload: &'a HotReloadCfg,
    pub runtime_pools: &'a RuntimePoolsCfg,
    pub hardware_guard: &'a HardwareGuardCfg,
    pub runtime_monitoring: &'a RuntimeMonCfg,
    pub system_tuning: &'a SystemTuningCfg,
    pub wsl_governor: &'a WslGovCfg,
    pub inference_governance: &'a InferenceGovCfg,
    pub deploy_pipeline: &'a DeployPipelineCfg,
    pub tasks_catalog: &'a TasksCatalogCfg,
    pub companion_supervisors: &'a [CompanionSupervisorSpec],
    pub custom_measures: &'a [CustomCommandMeasureSpec],
    pub mcp: &'a McpProfileCfg,
}

#[derive(Debug, Clone, Copy)]
pub struct SessionsMemoryView<'a> {
    pub agent_storage_governance: &'a AgentStorageGovCfg,
    pub session_governance: &'a SessionGovernanceCfg,
    pub context_governance: &'a ContextGovCfg,
    pub memory_bridge: &'a MemoryBridgeCfg,
    pub agent_adapters: &'a [AgentAdapterSpec],
    pub custom_ledger_category_rules: &'a [LedgerCategoryRuleSpec],
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DomainGenerationSet {
    pub core: u64,
    pub network: u64,
    pub observability: u64,
    pub catalog_overrides: u64,
}

fn ser_arc_str<S: serde::Serializer>(v: &Arc<str>, ser: S) -> std::result::Result<S::Ok, S::Error> {
    ser.serialize_str(v)
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigDomainFingerprints {
    #[serde(serialize_with = "ser_arc_str")]
    pub core: Arc<str>,
    #[serde(serialize_with = "ser_arc_str")]
    pub network: Arc<str>,
    #[serde(serialize_with = "ser_arc_str")]
    pub observability: Arc<str>,
    #[serde(serialize_with = "ser_arc_str")]
    pub catalog_overrides: Arc<str>,
}

#[derive(Debug, Clone)]
pub struct ConfigPlaneSnapshot {
    pub policy: Arc<Policy>,
    pub network: Arc<NetworkConfig>,
    pub observability: Arc<LoggingPolicy>,
    pub catalog_overrides: Arc<CatalogOverridesDoc>,
    pub generations: DomainGenerationSet,
    pub fingerprints: ConfigDomainFingerprints,
    pub loaded_from_lkg: bool,
    pub last_error: Option<String>,
}

impl ConfigPlaneSnapshot {
    #[must_use]
    pub fn core_host(&self) -> CoreHostView<'_> {
        let p = &self.policy;
        CoreHostView {
            version: &p.version,
            manual_path: &p.manual_path,
            archive_path: &p.archive_path,
            output_dir: &p.output_dir,
            system_drive: &p.system_drive,
            dev_drive_root: &p.dev_drive_root,
            code_roots: &p.code_roots,
            build_artifact_names: &p.build_artifact_names,
            protected_prefixes: &p.protected_prefixes,
            workspace_aliases: &p.workspace_aliases,
            extra_workspace_roots: &p.extra_workspace_roots,
            process_families: &p.process_families,
        }
    }

    #[must_use]
    pub fn storage_gc(&self) -> StorageGcView<'_> {
        let p = &self.policy;
        StorageGcView {
            thresholds: &p.thresholds,
            autogc: &p.autogc,
            scan_zones: &p.scan_zones,
            clean_behavior: &p.clean_behavior,
            wsl_clean: &p.wsl_clean,
            temp_exclude_regex: &p.temp_exclude_regex,
            exclude_dir_regex: &p.exclude_dir_regex,
            custom_project_markers: &p.custom_project_markers,
            blindspot_vendor_safelist_extra: &p.blindspot_vendor_safelist_extra,
            dev_drive_skip_dirs_extra: &p.dev_drive_skip_dirs_extra,
            registered_zones: &p.registered_zones,
            registered_rules: &p.registered_rules,
            registered_autogc_paths: &p.registered_autogc_paths,
        }
    }

    #[must_use]
    pub fn network(&self) -> &NetworkConfig {
        &self.network
    }

    #[must_use]
    pub fn observability(&self) -> &LoggingPolicy {
        &self.observability
    }

    #[must_use]
    pub fn daemon_runtime(&self) -> DaemonRuntimeView<'_> {
        let p = &self.policy;
        DaemonRuntimeView {
            daemon_schedule: &p.daemon_schedule,
            hot_reload: &p.hot_reload,
            runtime_pools: &p.runtime_pools,
            hardware_guard: &p.hardware_guard,
            runtime_monitoring: &p.runtime_monitoring,
            system_tuning: &p.system_tuning,
            wsl_governor: &p.wsl_governor,
            inference_governance: &p.inference_governance,
            deploy_pipeline: &p.deploy_pipeline,
            tasks_catalog: &p.tasks_catalog,
            companion_supervisors: &p.companion_supervisors,
            custom_measures: &p.custom_measures,
            mcp: &p.mcp,
        }
    }

    #[must_use]
    pub fn sessions_memory(&self) -> SessionsMemoryView<'_> {
        let p = &self.policy;
        SessionsMemoryView {
            agent_storage_governance: &p.agent_storage_governance,
            session_governance: &p.session_governance,
            context_governance: &p.context_governance,
            memory_bridge: &p.memory_bridge,
            agent_adapters: &p.agent_adapters,
            custom_ledger_category_rules: &p.custom_ledger_category_rules,
        }
    }

    #[must_use]
    pub fn effective_agent_catalog(&self) -> AgentCatalogDoc {
        self.catalog_overrides.apply_to_agent_catalog()
    }

    #[must_use]
    pub fn effective_governance_matrix(&self) -> GovernanceMatrix {
        self.catalog_overrides.apply_to_governance_matrix()
    }

    #[must_use]
    pub fn effective_elevation_registry(
        &self,
        proxy_configured: bool,
        main_dir: &Path,
    ) -> ElevationRegistry {
        self.catalog_overrides
            .apply_to_elevation_registry(proxy_configured, main_dir)
    }
}
