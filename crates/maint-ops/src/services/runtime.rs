//! Host runtime bootstrap and platform/session orchestration services owned by `maint-ops`
//! so transport frontends (`maint-cli`) never import `maint-win32` or `maint-sessions` directly.

#[cfg(windows)]
use crate::agent_ops::resolve_setup_dir;
use maint_core::config::{NetworkConfig, Policy};
use maint_core::error::{MaintError, Result};
use maint_core::{ExecutionContext, ExposurePolicy, ExposureTier};
use maint_sessions::usage_ledger::{
    IngestStats, build_token_analytics, ingest_usage_csv_with_ctx, open_ledger,
    pull_usage_incremental_with_args, usage_ledger_db_path,
};
#[cfg(windows)]
use maint_win32::doh::{
    DohApplyOpts, DohPaths, DohRestoreOpts, apply_proxy_hardening_with,
    ensure_doh_tick_for_network, restore_dns_baseline_with, set_doh_resolver_with,
};
#[cfg(windows)]
use maint_win32::sync::{NamedEvent, NamedMutex};
#[cfg(windows)]
use maint_win32::sys_info::find_path_executables;
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};

#[cfg(not(windows))]
fn find_path_executables(candidates: &[&str]) -> std::collections::BTreeMap<String, Vec<String>> {
    let mut out = std::collections::BTreeMap::new();
    let Some(path_os) = std::env::var_os("PATH") else {
        return out;
    };
    let dirs: Vec<PathBuf> = std::env::split_paths(&path_os).collect();
    for &cand in candidates {
        let mut hits = Vec::new();
        for dir in &dirs {
            let p = dir.join(cand);
            if p.is_file() {
                hits.push(p.display().to_string());
            }
        }
        if !hits.is_empty() {
            out.insert(cand.to_owned(), hits);
        }
    }
    out
}

/// Zero-sized default host service runtime implementing [`super::ObserveService`],
/// [`super::RemediateService`], and [`super::ControlPlaneService`].
#[derive(Debug, Default, Clone, Copy)]
pub struct HostOpsRuntime;

impl HostOpsRuntime {
    /// Pure dependency-inversion composition root: bootstrap `maint-ops` with ANY caller-supplied
    /// [`maint_core::PlatformPorts`] (Windows, POSIX, or a brand-new custom Rust OS adapter)
    /// without coupling the caller to Win32 or POSIX internals.
    #[must_use]
    pub fn bootstrap_with_ports(ports: maint_core::PlatformPorts) -> Self {
        maint_core::register_platform_ports(ports);
        maint_remediate::init_remediate_hooks();
        Self
    }
}

/// Initialize process-wide host runtime adapters (native PAL, remediation hooks, console/signals).
pub fn init_host_runtime() {
    #[cfg(windows)]
    {
        maint_win32::init_win32_pal_ports();
        maint_remediate::init_remediate_hooks();
        maint_win32::os_env::enable_utf8_console();
        maint_win32::sys_info::enable_ctrl_c_handler();
    }
    #[cfg(all(unix, not(windows)))]
    {
        maint_posix::init_posix_pal_ports();
        maint_remediate::init_remediate_hooks();
    }
    #[cfg(not(any(windows, unix)))]
    {
        maint_remediate::init_remediate_hooks();
    }
}

/// True if cooperative process stop (Ctrl-C / console break) has been signaled.
#[must_use]
pub fn stop_requested() -> bool {
    #[cfg(windows)]
    {
        maint_win32::stop_requested()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// True if current process token holds elevated privileges (via [`maint_core::PrivilegePort`]).
#[must_use]
pub fn is_current_process_admin() -> bool {
    maint_core::privilege_port().is_elevated()
}

/// Signal resident Dual-IL daemons to reload updated configuration overlays.
pub fn signal_daemons_reload(pol: &Policy) {
    #[cfg(windows)]
    {
        let _ = maint_win32::daemon_rt::signal_daemons_reload(pol);
    }
    #[cfg(not(windows))]
    {
        let _ = pol;
    }
}

/// Execute `action` under a cross-process named lock via [`maint_core::LockPort`] with bounded timeout.
pub fn with_named_mutex<T, F>(name: &str, timeout_ms: u32, action: F) -> Result<T>
where
    F: FnOnce() -> Result<T>,
{
    maint_core::with_named_lock(name, timeout_ms, action)
}

/// Read the latest CloudEvents push stream sequence number when `telemetry-digest` is enabled.
#[must_use]
pub fn read_latest_push_seq(out_dir: &Path) -> u64 {
    #[cfg(feature = "telemetry-digest")]
    {
        maint_observe::telemetry_digest::read_latest_push_seq(out_dir)
    }
    #[cfg(not(feature = "telemetry-digest"))]
    {
        let _ = out_dir;
        0
    }
}

/// Parse user-provided volume scan backend flag into the OS-agnostic [`maint_core::VolumeScanBackend`].
#[must_use]
pub fn parse_volume_scan_backend(raw: &str) -> maint_core::VolumeScanBackend {
    match raw.trim().to_ascii_lowercase().as_str() {
        "mft" | "mft_usn_enum" => maint_core::VolumeScanBackend::MftUsnEnum,
        "worksteal" | "walk" => maint_core::VolumeScanBackend::WorkstealDirWalk,
        _ => maint_core::VolumeScanBackend::Auto,
    }
}

/// Lossless Windows CLI byte decoding helper exposed for transport contract tests.
#[must_use]
pub fn decode_win_cli_bytes_with_codepages(bytes: &[u8], oem_cp: u32, ansi_cp: u32) -> String {
    #[cfg(windows)]
    {
        maint_win32::os_env::decode_win_cli_bytes_with_codepages(bytes, oem_cp, ansi_cp)
    }
    #[cfg(not(windows))]
    {
        let _ = (oem_cp, ansi_cp);
        String::from_utf8_lossy(bytes).into_owned()
    }
}

/// True when `path` resides on a ReFS volume supporting block-clone deduplication.
#[must_use]
pub fn is_refs_volume_path(path: &Path) -> bool {
    #[cfg(windows)]
    {
        maint_win32::is_refs_volume_path(path)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        false
    }
}

/// Transport-neutral DoH service action request.
#[derive(Debug, Clone)]
pub enum DohServiceAction {
    Check {
        setup_dir: Option<PathBuf>,
    },
    Ensure {
        setup_dir: Option<PathBuf>,
        quiet: bool,
    },
    Apply {
        server: Option<String>,
        secondary: Option<String>,
        template: Option<String>,
        setup_dir: Option<PathBuf>,
    },
    Restore {
        full: bool,
        quiet: bool,
        setup_dir: Option<PathBuf>,
    },
    Nudge {
        quiet: bool,
        setup_dir: Option<PathBuf>,
    },
    Status {
        setup_dir: Option<PathBuf>,
    },
    Selftest,
}

/// Structured result returned by [`run_doh_service_action`].
#[derive(Debug, Clone)]
pub struct DohServiceResult {
    pub exit_code: i32,
    pub payload: Option<Value>,
    pub compact_default: bool,
}

/// Execute DoH check/ensure/apply/restore/nudge/status operations cleanly inside `maint-ops`.
#[cfg(windows)]
pub fn run_doh_service_action(
    action: DohServiceAction,
    main_dir: &Path,
    out_dir: &Path,
    net_opt: Option<&NetworkConfig>,
) -> Result<DohServiceResult> {
    match action {
        DohServiceAction::Check { setup_dir } => {
            let sdir = resolve_setup_dir(setup_dir, net_opt, main_dir);
            let arch = maint_core::config::catalog::ProxySetupPaths::new(&sdir).archive_dir();
            let net_cfg = net_opt.cloned().unwrap_or_default();
            let net_p = maint_core::HomePaths::new(main_dir).network();
            let paths = DohPaths::with_files(&sdir, &arch, &net_p, &net_p);
            let r = ensure_doh_tick_for_network(&paths, &net_cfg, true, false)?;
            Ok(DohServiceResult {
                exit_code: 0,
                payload: Some(maint_core::to_json_value(r)?),
                compact_default: false,
            })
        }
        DohServiceAction::Ensure { setup_dir, quiet } => {
            let _receipt = crate::governance_gate::authorize_ops_mutation(
                None,
                main_dir,
                Some(out_dir),
                "doh.ensure",
                ExposureTier::T2Elevated,
                true,
                &[],
                false,
            )?;
            let sdir = resolve_setup_dir(setup_dir, net_opt, main_dir);
            let arch = maint_core::config::catalog::ProxySetupPaths::new(&sdir).archive_dir();
            let net_cfg = net_opt.cloned().unwrap_or_default();
            let net_p = maint_core::HomePaths::new(main_dir).network();
            let paths = DohPaths::with_files(&sdir, &arch, &net_p, &net_p);
            let r = ensure_doh_tick_for_network(&paths, &net_cfg, quiet, true)?;
            Ok(DohServiceResult {
                exit_code: 0,
                payload: (!quiet).then(|| maint_core::to_json_value(r)).transpose()?,
                compact_default: false,
            })
        }
        DohServiceAction::Apply {
            server,
            secondary,
            template,
            setup_dir,
        } => {
            let _receipt = crate::governance_gate::authorize_ops_mutation(
                None,
                main_dir,
                Some(out_dir),
                "doh.apply",
                ExposureTier::T2Elevated,
                true,
                &[],
                false,
            )?;
            let sdir = resolve_setup_dir(setup_dir, net_opt, main_dir);
            let arch = maint_core::config::catalog::ProxySetupPaths::new(&sdir).archive_dir();
            let net_cfg = net_opt.cloned().unwrap_or_default();
            let net_p = maint_core::HomePaths::new(main_dir).network();
            let dd = net_cfg.profile.doh_defaults.clone();
            let cfg_srv = net_cfg.doh.server.trim().to_owned();
            let cfg_sec = net_cfg.doh.secondary.trim().to_owned();
            let cfg_tpl = net_cfg.doh.template.trim().to_owned();
            let resolved_srv = server
                .or_else(|| (!cfg_srv.is_empty()).then_some(cfg_srv))
                .unwrap_or(dd.server);
            let resolved_sec = secondary
                .or_else(|| (!cfg_sec.is_empty()).then_some(cfg_sec))
                .unwrap_or(dd.secondary);
            let resolved_tpl = template
                .or_else(|| (!cfg_tpl.is_empty()).then_some(cfg_tpl))
                .unwrap_or(dd.template);
            let paths = DohPaths::with_files(&sdir, &arch, &net_p, &net_p);
            let rc = set_doh_resolver_with(
                &paths,
                DohApplyOpts {
                    server: resolved_srv,
                    secondary: resolved_sec,
                    template: resolved_tpl,
                    probe_timeout_sec: net_cfg.profile.doh_policy.resolved_probe_timeout_sec(),
                    ..Default::default()
                },
                &net_cfg.profile,
            )?;
            Ok(DohServiceResult {
                exit_code: if rc == 0 { 0 } else { 1 },
                payload: None,
                compact_default: false,
            })
        }
        DohServiceAction::Restore {
            full,
            quiet,
            setup_dir,
        } => {
            let _receipt = crate::governance_gate::authorize_ops_mutation(
                None,
                main_dir,
                Some(out_dir),
                "doh.restore",
                ExposureTier::T2Elevated,
                true,
                &[],
                false,
            )?;
            let sdir = resolve_setup_dir(setup_dir, net_opt, main_dir);
            let arch = maint_core::config::catalog::ProxySetupPaths::new(&sdir).archive_dir();
            let net_cfg = net_opt.cloned().unwrap_or_default();
            let net_p = maint_core::HomePaths::new(main_dir).network();
            let paths = DohPaths::with_files(&sdir, &arch, &net_p, &net_p);
            let rc = restore_dns_baseline_with(
                &paths,
                DohRestoreOpts {
                    quiet,
                    full,
                    fallback_iana_tz: net_cfg.profile.fallback_iana_tz.clone(),
                },
                &net_cfg.profile,
            )?;
            if full && rc != 2 {
                let _ = maint_win32::write_cascade_proxy_state(
                    &out_dir.join(maint_core::config::catalog::REL_CASCADE_PROXY_STATE),
                    &maint_win32::CascadeProxyState {
                        schema: 1,
                        cascade_owned: false,
                        upstream_port: 0,
                        wsl_proxy_script: net_cfg.profile.resolved_wsl_proxy_script().to_owned(),
                        updated_utc: maint_core::now_iso_utc(),
                    },
                );
                let _ = maint_win32::restore_env_tz_from_baseline(
                    &out_dir.join(maint_core::config::catalog::REL_ENV_TZ_BASELINE),
                    Some(&out_dir.join(maint_core::config::catalog::REL_TZ_SYNC_REQUEST)),
                    Some(net_cfg.profile.resolved_sys_tz_sync_event()),
                );
            }
            Ok(DohServiceResult {
                exit_code: if rc == 0 { 0 } else { 1 },
                payload: None,
                compact_default: false,
            })
        }
        DohServiceAction::Nudge { quiet, setup_dir } => {
            let _receipt = crate::governance_gate::authorize_ops_mutation(
                None,
                main_dir,
                Some(out_dir),
                "doh.nudge",
                ExposureTier::T1Reversible,
                true,
                &[],
                false,
            )?;
            let admin = is_current_process_admin();
            let net_cfg = net_opt.cloned().unwrap_or_default();
            let signaled = NamedEvent::signal_existing(net_cfg.profile.resolved_sys_wake_event());
            let mut fallback_ran = false;
            if !signaled && admin {
                let sdir = resolve_setup_dir(setup_dir, net_opt, main_dir);
                let arch = maint_core::config::catalog::ProxySetupPaths::new(&sdir).archive_dir();
                let net_p = maint_core::HomePaths::new(main_dir).network();
                let paths = DohPaths::with_files(&sdir, &arch, &net_p, &net_p);
                fallback_ran = ensure_doh_tick_for_network(&paths, &net_cfg, quiet, false).is_ok();
            }
            Ok(DohServiceResult {
                exit_code: 0,
                payload: (!quiet).then(
                    || json!({"nudged": signaled, "admin": admin, "fallbackApplied": fallback_ran}),
                ),
                compact_default: true,
            })
        }
        DohServiceAction::Status { setup_dir } => {
            let sdir = resolve_setup_dir(setup_dir, net_opt, main_dir);
            let health_p = sdir.join(maint_core::config::catalog::REL_ARCHIVE_DNS_HEALTH);
            let st: Value = fs::read_to_string(&health_p)
                .ok()
                .and_then(|s| serde_json::from_str(maint_core::strip_utf8_bom(&s)).ok())
                .unwrap_or_else(|| json!({}));
            let sup_mutex = net_opt
                .map_or(maint_core::config::catalog::DEFAULT_SUPERVISOR_MUTEX, |n| {
                    n.profile.resolved_supervisor_mutex()
                });
            Ok(DohServiceResult {
                exit_code: 0,
                payload: Some(json!({
                    "supervisorAlive": NamedMutex::is_existing(sup_mutex),
                    "dnsHealth": st,
                })),
                compact_default: false,
            })
        }
        DohServiceAction::Selftest => {
            let ok = maint_win32::doh::doh_guard_decision(false, true, true) == "cooldown"
                && maint_win32::doh::doh_guard_decision(true, false, false) == "failopen"
                && maint_win32::doh::doh_guard_decision(false, false, false) == "skip"
                && maint_win32::doh::doh_guard_decision(true, true, false) == "continue";
            if !ok {
                return Err(MaintError::InvalidConfig(
                    "doh guard decision table check failed".to_owned(),
                ));
            }
            Ok(DohServiceResult {
                exit_code: 0,
                payload: Some(json!({"selftest": "ok"})),
                compact_default: true,
            })
        }
    }
}

/// Execute DoH check/ensure/apply/restore/nudge/status operations cleanly inside `maint-ops`.
#[cfg(not(windows))]
pub fn run_doh_service_action(
    action: DohServiceAction,
    main_dir: &Path,
    out_dir: &Path,
    net_opt: Option<&NetworkConfig>,
) -> Result<DohServiceResult> {
    let _ = (action, main_dir, out_dir, net_opt);
    Ok(DohServiceResult {
        exit_code: 0,
        payload: Some(json!({
            "ok": true,
            "supported": false,
            "platform": maint_core::platform_ports().identity.id,
            "reason": "OS DoH guard requires native Windows network adapter",
        })),
        compact_default: false,
    })
}

/// Apply proxy hardening baseline for the configured network profile.
pub fn run_harden_service(net_opt: Option<&NetworkConfig>) -> Result<Vec<String>> {
    #[cfg(windows)]
    {
        let profile = net_opt.map(|n| n.profile.clone()).unwrap_or_default();
        apply_proxy_hardening_with(&profile)
    }
    #[cfg(not(windows))]
    {
        let _ = net_opt;
        Err(MaintError::InvalidConfig(format!(
            "proxy hardening requires native Windows adapter (active platform: `{}`)",
            maint_core::platform_ports().identity.id
        )))
    }
}

/// Ingest gateway CSV into usage-ledger SQLite and build token analytics report.
pub fn run_token_ledger_sync(
    csv: Option<PathBuf>,
    full_sync: bool,
    main_dir: &Path,
    out_dir: &Path,
    dry_run: bool,
    approve: bool,
) -> Result<Value> {
    let ledger_p = usage_ledger_db_path(out_dir);
    let con = open_ledger(&ledger_p)?;
    let mut ingest_st = IngestStats {
        total_csv_rows: 0,
        inserted_rows: 0,
        window: None,
    };
    let csv_str = if let Some(p) = csv {
        fs::read_to_string(p).unwrap_or_default()
    } else {
        let policy = maint_core::config_plane::global_config_plane_pool()
            .snapshot_for(main_dir)?
            .policy;
        let Some(gw) = policy.session_governance.active_gateway() else {
            return Err(MaintError::InvalidConfig(
                "no enabled gateway profile configured for token-ledger CLI pull; pass `--csv <path>` or configure `session_governance.gateway_interop`"
                    .to_owned(),
            ));
        };
        let mut candidates: Vec<&str> = Vec::new();
        if !gw.executable.trim().is_empty() {
            candidates.push(gw.executable.trim());
        }
        for fb in &gw.fallback_executables {
            if !fb.trim().is_empty() {
                candidates.push(fb.trim());
            }
        }
        let bins = find_path_executables(&candidates);
        let gw_bin = candidates
            .iter()
            .find_map(|c| bins.get(*c).and_then(|v| v.first()).map(String::as_str))
            .or_else(|| candidates.first().copied())
            .ok_or_else(|| {
                MaintError::InvalidConfig(format!(
                    "gateway `{}` has no `executable` configured; pass `--csv <path>`",
                    gw.id
                ))
            })?;
        let (c, _) = pull_usage_incremental_with_args(&con, gw_bin, &gw.usage_csv_args, full_sync);
        c
    };
    if !csv_str.is_empty() {
        if !dry_run && approve {
            let _receipt = crate::governance_gate::authorize_ops_mutation(
                None,
                main_dir,
                Some(out_dir),
                "token_ledger.sync",
                ExposureTier::T1Reversible,
                true,
                std::slice::from_ref(&ledger_p),
                false,
            )?;
        }
        let mut exec_ctx = ExecutionContext::enter(
            None,
            None,
            None,
            ExposurePolicy {
                tier: ExposureTier::T1Reversible,
                dry_run,
                approve,
                ..Default::default()
            },
            None,
        );
        ingest_st = ingest_usage_csv_with_ctx(&con, &csv_str, &mut exec_ctx)?;
    }
    let built = build_token_analytics(&con, out_dir, ingest_st, None)?;
    Ok(maint_core::to_json_value(built.report)?)
}

/// Service-layer facade for PATH executable shadow / collision inspection.
#[cfg(windows)]
#[must_use]
pub fn scan_path_executable_collisions(max_groups: usize) -> maint_win32::PathShadowAudit {
    maint_win32::sys_info::scan_path_executable_collisions(max_groups)
}

#[cfg(not(windows))]
#[must_use]
pub fn scan_path_executable_collisions(max_groups: usize) -> Value {
    let _ = max_groups;
    json!({
        "ok": true,
        "supported": false,
        "platform": maint_core::platform_ports().identity.id,
        "collisions": [],
    })
}

/// Service-layer facade for recent OS system event log sampling.
#[cfg(windows)]
#[must_use]
pub fn query_recent_system_events(
    lookback_hours: u32,
    max_samples: usize,
) -> maint_win32::sys_info::ReliabilityEventSummary {
    maint_win32::sys_info::query_recent_system_events(lookback_hours, max_samples)
}

#[cfg(not(windows))]
#[must_use]
pub fn query_recent_system_events(lookback_hours: u32, max_samples: usize) -> Value {
    let _ = (lookback_hours, max_samples);
    json!({
        "ok": true,
        "supported": false,
        "platform": maint_core::platform_ports().identity.id,
        "events": [],
    })
}

/// Service-layer facade for resident daemon reload signaling & verification.
pub fn trigger_daemon_reload_and_verify(main_dir: &Path, out_dir: &Path) -> Result<Value> {
    let _receipt = crate::governance_gate::authorize_ops_mutation(
        None,
        main_dir,
        Some(out_dir),
        "daemon.reload",
        ExposureTier::T1Reversible,
        true,
        &[],
        false,
    )?;
    #[cfg(windows)]
    {
        maint_win32::trigger_daemon_reload_and_verify(main_dir, out_dir)
    }
    #[cfg(not(windows))]
    {
        let _ = (main_dir, out_dir);
        Ok(json!({
            "ok": true,
            "supported": false,
            "platform": maint_core::platform_ports().identity.id,
        }))
    }
}

/// Service-layer facade for cleaning up disabled network cascade/port-proxy artifacts.
#[cfg(windows)]
#[must_use]
pub fn cleanup_disabled_network_artifacts(
    simulated: &maint_core::config::NetworkConfig,
    out_dir: &Path,
) -> (Value, Value, bool) {
    let mut proxy_cleanup_val = Value::Null;
    let mut port_proxy_cleanup_val = Value::Null;
    let tz_baseline_restored = maint_win32::restore_env_tz_from_baseline(
        &out_dir.join(maint_core::config::catalog::REL_ENV_TZ_BASELINE),
        Some(&out_dir.join(maint_core::config::catalog::REL_TZ_SYNC_REQUEST)),
        Some(simulated.profile.resolved_sys_tz_sync_event()),
    )
    .unwrap_or(false);
    let cascade_state_p = out_dir.join(maint_core::config::catalog::REL_CASCADE_PROXY_STATE);
    let marker_active =
        maint_win32::read_cascade_proxy_state(&cascade_state_p).is_some_and(|st| st.cascade_owned);
    let wsl_script = simulated.profile.resolved_wsl_proxy_script();
    let hygiene = maint_win32::probe_proxy_hygiene(false, wsl_script, marker_active, None);
    if marker_active || hygiene.orphan_cascade_detected {
        let cleaned = maint_win32::cleanup_cascade_proxy_artifacts(
            None,
            wsl_script,
            simulated.profile.http_client.resolved_no_proxy(),
            true,
            false,
        );
        let _ = maint_win32::write_cascade_proxy_state(
            &cascade_state_p,
            &maint_win32::CascadeProxyState {
                schema: 1,
                cascade_owned: false,
                upstream_port: 0,
                wsl_proxy_script: wsl_script.to_owned(),
                updated_utc: maint_core::now_iso_utc(),
            },
        );
        if let Ok(v) = maint_core::to_json_value(cleaned) {
            proxy_cleanup_val = v;
        }
    }
    if let Some(wsl_port) = simulated
        .ports
        .bridges
        .wsl_port_proxy
        .as_ref()
        .map(|w| w.port)
        .filter(|&p| p > 0)
    {
        let admin = maint_win32::os_env::is_current_process_admin();
        if admin {
            let (ok, changed) = maint_win32::remove_wsl_portproxy_with(
                wsl_port,
                &simulated.profile.supervisor_policy,
            );
            port_proxy_cleanup_val = serde_json::json!({
                "port": wsl_port,
                "elevated": true,
                "cleanOrRemoved": ok,
                "changed": changed,
            });
        } else {
            port_proxy_cleanup_val = serde_json::json!({
                "port": wsl_port,
                "elevated": false,
                "delegatedToSysHotReload": true,
                "manualFallback": "maint doh restore --full (Admin)",
            });
        }
    }
    (
        proxy_cleanup_val,
        port_proxy_cleanup_val,
        tz_baseline_restored,
    )
}

#[cfg(not(windows))]
#[must_use]
pub fn cleanup_disabled_network_artifacts(
    _simulated: &maint_core::config::NetworkConfig,
    _out_dir: &Path,
) -> (Value, Value, bool) {
    (Value::Null, Value::Null, false)
}
