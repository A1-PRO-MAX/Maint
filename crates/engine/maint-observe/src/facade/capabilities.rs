use crate::adapters::resolve_effective_adapters_for_home;
#[cfg(all(windows, feature = "full-scanners"))]
use crate::clean_catalog::{effective_recognition_zones, effective_registered_rules_cow};
#[cfg(all(windows, feature = "full-scanners"))]
use crate::discovery::probe_capabilities;
use maint_core::sync::read_json_no_bom;
use maint_core::{HomePaths, OutPaths};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

static REMEDIATION_RULE_COUNTS: std::sync::OnceLock<(usize, usize)> = std::sync::OnceLock::new();

#[derive(PartialEq, Eq)]
struct CapabilitiesCacheKey {
    main_dir: PathBuf,
    out_dir: PathBuf,
    home_source: String,
    initialized: bool,
    include_open_bus: bool,
    include_mcp_snippet: bool,
    policy_fingerprint: String,
}

struct CachedCapabilitiesSnap {
    key: CapabilitiesCacheKey,
    built_at: Instant,
    payload: Value,
}

static CAPABILITIES_CACHE: Mutex<Option<CachedCapabilitiesSnap>> = Mutex::new(None);

/// Invalidate the short-lived host capabilities snapshot cache (e.g. after config mutations).
pub fn invalidate_capabilities_cache() {
    if let Ok(mut guard) = CAPABILITIES_CACHE.lock() {
        *guard = None;
    }
}

/// Register static `(autogc_rule_count, cleanup_rule_count)` from `maint-remediate` (idempotent).
pub fn register_remediation_rule_counts(autogc_count: usize, cleanup_count: usize) {
    let _ = REMEDIATION_RULE_COUNTS.set((autogc_count, cleanup_count));
}

/// Input descriptor for [`build_capabilities_payload`].
#[derive(Debug, Clone, Copy)]
pub struct CapabilitiesInput<'a> {
    pub main_dir: &'a Path,
    pub out_dir: &'a Path,
    pub home_source: &'a str,
    pub initialized: bool,
    pub include_open_bus: bool,
    pub include_mcp_snippet: bool,
}

/// Read live Open Bus `(telemetryPushEndpoint, telemetryPipeName)` from `daemon-user-state.json`.
#[must_use]
pub fn read_live_telemetry_binding(out_dir: &Path) -> (Option<String>, Option<String>) {
    let state_val: Option<Value> =
        read_json_no_bom(&OutPaths::new(out_dir).daemon_user_state()).ok();
    let live_ep = state_val
        .as_ref()
        .and_then(|v| v.get("telemetryPushEndpoint"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let live_pipe = state_val
        .as_ref()
        .and_then(|v| v.get("telemetryPipeName"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    (live_ep, live_pipe)
}

/// Build the single canonical `capabilities` JSON payload shared across CLI, Stdio MCP, Open Bus HTTP REST, and HTTP `/mcp`.
#[must_use]
pub fn build_capabilities_payload(input: &CapabilitiesInput<'_>) -> Value {
    let main_dir = input.main_dir;
    let out_dir = input.out_dir;
    let cfg_snap = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .ok();
    let policy_fp = cfg_snap.as_ref().map_or_else(String::new, |s| {
        format!(
            "{}:{}:{}:{}",
            s.fingerprints.core,
            s.fingerprints.network,
            s.fingerprints.observability,
            s.fingerprints.catalog_overrides
        )
    });
    let cache_key = CapabilitiesCacheKey {
        main_dir: main_dir.to_path_buf(),
        out_dir: out_dir.to_path_buf(),
        home_source: input.home_source.to_owned(),
        initialized: input.initialized,
        include_open_bus: input.include_open_bus,
        include_mcp_snippet: input.include_mcp_snippet,
        policy_fingerprint: policy_fp,
    };
    let ttl = Duration::from_secs(maint_core::limits::CAPABILITIES_CACHE_TTL_SECS);
    if let Ok(guard) = CAPABILITIES_CACHE.lock()
        && let Some(ref snap) = *guard
        && snap.key == cache_key
        && snap.built_at.elapsed() < ttl
    {
        return snap.payload.clone();
    }

    #[cfg(all(windows, feature = "full-scanners"))]
    let mut cap = probe_capabilities(Some(main_dir), Some(out_dir));
    #[cfg(not(all(windows, feature = "full-scanners")))]
    let mut cap = maint_core::capabilities::build_capability_registry(
        maint_core::capabilities::ProbeSnapshot {
            maint_home: main_dir.to_path_buf(),
            out_dir: out_dir.to_path_buf(),
            home_source: input.home_source.to_owned(),
            ..Default::default()
        },
    );
    cap.home_source = input.home_source.to_owned();
    let policy_opt = cfg_snap.as_ref().map(|s| std::sync::Arc::clone(&s.policy));
    #[cfg(feature = "telemetry-digest")]
    let obs_opt = cfg_snap
        .as_ref()
        .map(|s| std::sync::Arc::clone(&s.observability));
    let (home_dir, roam_dir) = crate::adapters::host_user_and_config_dirs();
    let adapter_count = resolve_effective_adapters_for_home(
        policy_opt.as_deref(),
        &home_dir,
        &roam_dir,
        Some(main_dir),
    )
    .len();
    #[cfg(all(windows, feature = "full-scanners"))]
    let (registered_autogc_cnt, registered_cleanup_cnt) =
        REMEDIATION_RULE_COUNTS.get().copied().unwrap_or((0, 0));
    #[cfg(all(windows, feature = "full-scanners"))]
    let (effective_zone_count, effective_rule_count, autogc_rule_count) = (
        policy_opt.as_deref().map_or_else(
            || maint_core::rules::builtin_recognition_zones(&Default::default()).len(),
            |p| effective_recognition_zones(p).len(),
        ),
        policy_opt.as_deref().map_or_else(
            || crate::clean_catalog::builtin_registered_rules_slice().len(),
            |p| effective_registered_rules_cow(p).len(),
        ),
        registered_autogc_cnt,
    );
    #[cfg(not(all(windows, feature = "full-scanners")))]
    let (effective_zone_count, effective_rule_count, autogc_rule_count) = (
        maint_core::rules::builtin_recognition_zones(&Default::default()).len(),
        0usize,
        0usize,
    );
    let exe_str = std::env::current_exe()
        .ok()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| HomePaths::new(main_dir).maint_exe().display().to_string());
    #[cfg(feature = "telemetry-digest")]
    let open_bus = if input.include_open_bus {
        let default_obs = maint_core::config::LoggingPolicy::default();
        let td_cfg = obs_opt
            .as_deref()
            .map_or(&default_obs.telemetry_digest, |o| &o.telemetry_digest);
        let (live_ep, live_pipe) = read_live_telemetry_binding(out_dir);
        crate::telemetry_digest::build_open_bus_discovery_payload(
            main_dir,
            out_dir,
            td_cfg,
            live_ep.as_deref(),
            live_pipe.as_deref(),
        )
    } else {
        Value::Null
    };
    #[cfg(not(feature = "telemetry-digest"))]
    let open_bus = Value::Null;

    let hp = HomePaths::new(main_dir);
    let op = OutPaths::new(out_dir);
    let disk_maint_exe = hp.maint_exe();
    let disk_pe_ver: Option<String> = if disk_maint_exe.is_file() {
        #[cfg(windows)]
        {
            maint_win32::read_pe_file_version(&disk_maint_exe)
        }
        #[cfg(not(windows))]
        {
            None
        }
    } else {
        None
    };
    let running_ver = env!("CARGO_PKG_VERSION");
    let running_drift = disk_pe_ver
        .as_deref()
        .filter(|dv| *dv != running_ver)
        .map(|dv| {
            json!({
                "runningVersion": running_ver,
                "diskPeVersion": dv,
                "restartRequired": true,
            })
        });

    #[cfg(all(windows, feature = "full-scanners"))]
    let (constraint_count, cleanup_rule_count) =
        (crate::audit::CONSTRAINT_SPECS.len(), registered_cleanup_cnt);
    #[cfg(not(all(windows, feature = "full-scanners")))]
    let (constraint_count, cleanup_rule_count) = (
        maint_core::config::governance_cfg::GovernanceMatrix::default_baseline()
            .constraints
            .len(),
        0usize,
    );

    let mut payload = json!({
        "ok": true,
        "version": running_ver,
        "runningBinaryDrift": running_drift,
        "admin": maint_core::privilege_port().is_elevated(),
        "maintHome": main_dir.display().to_string(),
        "outDir": out_dir.display().to_string(),
        "homeSource": input.home_source,
        "initialized": input.initialized,
        "platform": maint_core::platform_ports().capability_summary(),
        "capabilities": cap,
        "configsPresent": {
            "policy": hp.policy().is_file(),
            "policyLocal": hp.policy_local().is_file(),
            "network": hp.network().is_file(),
            "networkLocal": hp.network_local().is_file(),
            "loggingPolicy": hp.logging_policy().is_file(),
            "loggingPolicyLocal": hp.logging_policy_local().is_file(),
            "catalogOverridesLocal": hp.catalog_overrides_local().is_file(),
            "thirdPartyExtensions": op.third_party_extensions().is_file(),
        },
        "catalogs": {
            "constraintCount": constraint_count,
            "cleanupRuleCount": cleanup_rule_count,
            "autogcRuleCount": autogc_rule_count,
            "activeAgentAdapters": adapter_count,
            "recognitionZoneCount": effective_zone_count,
            "registeredRuleCount": effective_rule_count,
        },
        "protocol": {
            "formats": ["json", "jsonl", "md", "human"],
            "exitCodes": [0, 1, 10, 20, 30, 130],
            "mcpServeSupported": true,
            "mcpProfiles": ["core", "standard", "full"],
            "mcpResourcesSupported": true,
            "mcpPromptsSupported": true,
            "planRollbackSupported": true,
        },
        "openBus": open_bus,
    });
    if input.include_mcp_snippet
        && let Some(obj) = payload.as_object_mut()
    {
        obj.insert(
            "mcpSnippet".to_owned(),
            json!({
                "command": exe_str,
                "args": ["--home", main_dir.display().to_string(), "mcp-serve"]
            }),
        );
    }
    if let Ok(mut guard) = CAPABILITIES_CACHE.lock() {
        *guard = Some(CachedCapabilitiesSnap {
            key: cache_key,
            built_at: Instant::now(),
            payload: payload.clone(),
        });
    }
    payload
}
