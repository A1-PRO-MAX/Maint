//! Explicit host persistence for pure read-only DTOs produced by `maint-observe`.
//!
//! Keeps `maint-observe` 100% pure (zero disk writes/deletes) by centralizing artifact
//! writing (`audit-latest.json`, `history-metrics.jsonl`, `boot-snapshots.jsonl`,
//! `scan-zones-cache.json`, `context-audit-latest.json`, `telemetry-digest-latest.json`,
//! `telemetry.prom`, `otlp-metrics-latest.json`, and discovered extension local overlays)
//! inside `maint-ops`.

#[cfg(windows)]
use maint_core::HomePaths;
#[cfg(windows)]
use maint_core::config::catalog::FILE_AUDIT_LATEST_JSON;
use maint_core::config::catalog::FILE_CONTEXT_AUDIT_LATEST_JSON;
#[cfg(windows)]
use maint_core::config::{ContextGovCfg, InferenceGovCfg, MemoryBridgeCfg, WslGovCfg};
#[cfg(windows)]
use maint_core::json_val::from_json_value;
#[cfg(windows)]
use maint_core::logging::{LogLevel, MaintEvent};
use maint_core::store::append_raw_line_capped_inner;
#[cfg(windows)]
use maint_core::sync::read_json_no_bom;
use maint_core::sync::write_atomic_utf8;
use maint_core::{OutPaths, Result};
#[cfg(windows)]
use maint_observe::audit::AuditRunResult;
use maint_observe::context_telemetry::BuiltContextAudit;
#[cfg(windows)]
use maint_observe::discovery::ExtensionDiscoveryReport;
#[cfg(windows)]
use maint_observe::scan_zones::ScanZoneCacheStore;
use serde_json::Value;
#[cfg(windows)]
use serde_json::json;
#[cfg(windows)]
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

/// Persist `AuditRunResult` JSON report, rolling history/boot snapshots, zone cache, and `audit_done` event.
#[cfg(windows)]
pub fn persist_audit_run_result(
    main_dir: &Path,
    out_dir: &Path,
    res: &AuditRunResult,
    no_write: bool,
) -> Result<()> {
    if no_write {
        return Ok(());
    }
    let outp = OutPaths::new(out_dir);
    let rep_dir = outp.reports_dir();
    fs::create_dir_all(&rep_dir)?;
    let _ = fs::create_dir_all(outp.state_dir());

    if let Some(ref zone_store) = res.updated_zone_store {
        persist_scan_zone_cache_atomic(out_dir, zone_store)?;
    }

    let lp = maint_core::cached_logging_policy(main_dir);
    if let Ok(line) = serde_json::to_string(&res.history_row) {
        let _ = append_raw_line_capped_inner(
            &outp.history_metrics(),
            lp.history_metrics_max_rows.max(1),
            0,
            &line,
        );
    }

    if let Some(ref boot_payload) = res.boot_snapshot_payload
        && let Ok(line) = serde_json::to_string(boot_payload)
    {
        let _ = append_raw_line_capped_inner(
            &outp.boot_snapshots(),
            lp.boot_snapshots_max_rows.max(1),
            0,
            &line,
        );
    }

    let rep_path = rep_dir.join(FILE_AUDIT_LATEST_JSON);
    let rep_text = maint_core::to_pretty_json(&res.report)?;
    write_atomic_utf8(&rep_path, &format!("{rep_text}\n"))?;

    let ev_data = json!({
        "verdict": res.verdict,
        "exitCode": res.exit_code,
        "opId": res.op_id,
    });
    maint_core::logging::write_maint_event_with(
        MaintEvent {
            out_dir: Some(out_dir),
            main_dir,
            component: "maint-audit",
            event: "audit_done",
            message: &format!(
                "audit finished verdict={} exit={} opId={}",
                res.verdict, res.exit_code, res.op_id
            ),
            level: if matches!(
                res.log_level,
                LogLevel::Warn | LogLevel::Error | LogLevel::Fatal
            ) {
                res.log_level
            } else {
                LogLevel::Info
            },
            op_id: &res.op_id,
            data: Some(&ev_data),
        },
        maint_core::platform_ports().lock,
        maint_core::platform_ports().privilege.is_elevated(),
    )?;
    Ok(())
}

/// Atomically persist [`ScanZoneCacheStore`] to `<out_dir>/state/scan-zones-cache.json`.
#[cfg(windows)]
pub fn persist_scan_zone_cache_atomic(out_dir: &Path, store: &ScanZoneCacheStore) -> Result<()> {
    let p = ScanZoneCacheStore::cache_path(out_dir);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent)?;
    }
    let raw = format!("{}\n", maint_core::to_pretty_json(store)?);
    write_atomic_utf8(&p, &raw)
}

/// Persist [`BuiltContextAudit`] JSON artifacts under `<out_dir>/context/` and `<out_dir>/reports/`.
pub fn persist_context_audit(out_dir: &Path, built: &BuiltContextAudit) -> Result<()> {
    let outp = OutPaths::new(out_dir);
    fs::create_dir_all(outp.reports_dir())?;
    fs::create_dir_all(outp.analytics_context_dir())?;
    let rep_json = maint_core::to_pretty_json(&built.report)?;
    write_atomic_utf8(&outp.context_analytics_latest(), &format!("{rep_json}\n"))?;
    let compact_path = outp.reports_dir().join(FILE_CONTEXT_AUDIT_LATEST_JSON);
    write_atomic_utf8(&compact_path, &format!("{}\n", built.compact_json))?;
    Ok(())
}

/// Persist [`maint_observe::telemetry_digest::BuiltTelemetryDigest`] JSON, OpenMetrics, OTLP JSON, and digest history.
#[cfg(feature = "telemetry-digest")]
pub fn persist_telemetry_digest(
    main_dir: &Path,
    out_dir: &Path,
    built: &maint_observe::telemetry_digest::BuiltTelemetryDigest,
) -> Result<()> {
    #[derive(serde::Serialize)]
    #[serde(rename_all = "camelCase")]
    struct DigestHistoryRow<'a> {
        generated_at_utc: &'a str,
        window_kind: &'a str,
        window_label: &'a str,
        kpis: &'a maint_observe::telemetry_digest::DigestKpis,
    }

    let outp = OutPaths::new(out_dir);
    let _ = fs::create_dir_all(outp.analytics_dir());
    let _ = fs::create_dir_all(outp.telemetry_dir());
    let d = &built.digest;
    let json_text = maint_core::to_pretty_json(d)?;
    write_atomic_utf8(
        &outp.telemetry_digest_latest_json(),
        &format!("{json_text}\n"),
    )?;
    let prom_text = maint_observe::telemetry_digest::render_openmetrics_1_0(d);
    write_atomic_utf8(&outp.telemetry_openmetrics_prom(), &prom_text)?;
    let otlp_val = maint_observe::telemetry_digest::build_otlp_metrics_json(d);
    let otlp_text = maint_core::to_pretty_json(&otlp_val)?;
    write_atomic_utf8(
        &outp.telemetry_otlp_latest_json(),
        &format!("{otlp_text}\n"),
    )?;

    let lp = maint_core::cached_logging_policy(main_dir);
    let hist_row = DigestHistoryRow {
        generated_at_utc: &d.generated_at_utc,
        window_kind: &d.window.kind,
        window_label: &d.window.label,
        kpis: &d.kpis,
    };
    if let Ok(line) = serde_json::to_string(&hist_row) {
        let _ = append_raw_line_capped_inner(
            &outp.telemetry_digest_history_jsonl(),
            lp.trend_max_rows.max(60),
            0,
            &line,
        );
    }
    Ok(())
}

/// Append a CloudEvents v1.0.2 lifecycle event and dispatch configured webhook/OTLP sinks via `maint-bus`.
#[cfg(feature = "telemetry-digest")]
pub fn append_lifecycle_push_event(
    out_dir: &Path,
    main_dir: &Path,
    event_type: &str,
    subject: &str,
    highlights: Vec<String>,
    cfg: &maint_core::config::TelemetryDigestCfg,
) -> Result<(u64, String)> {
    let out = maint_bus::outbound_push::emit_lifecycle_cloud_event(
        out_dir, main_dir, event_type, subject, highlights, cfg,
    )?;
    Ok((out.seq, out.stream_path))
}

/// Append a CloudEvents v1.0.2 telemetry digest event and dispatch configured webhook/OTLP sinks via `maint-bus`.
#[cfg(feature = "telemetry-digest")]
pub fn append_digest_push_event(
    out_dir: &Path,
    main_dir: &Path,
    event_type: &str,
    digest: &maint_observe::telemetry_digest::MaintTelemetryDigestV1,
    cfg: &maint_core::config::TelemetryDigestCfg,
) -> Result<Value> {
    let out = maint_bus::outbound_push::emit_telemetry_push_event(
        out_dir, main_dir, event_type, digest, cfg,
    )?;
    Ok(maint_core::to_json_value(out)?)
}

/// Merge newly discovered extensions into `config\policy.local.json` cleanly (idempotent unless `force=true`).
#[cfg(windows)]
pub fn apply_discovered_extensions_to_local_overlay(
    main_dir: &Path,
    rep: &ExtensionDiscoveryReport,
    force: bool,
) -> Result<bool> {
    let local_p = HomePaths::new(main_dir).policy_local();
    let current_pol = maint_core::pool::global_policy_pool()
        .force_reload(main_dir)
        .map(|s| s.policy)
        .unwrap_or_default();
    let mut overlay: Value = if local_p.is_file() {
        read_json_no_bom(&local_p).unwrap_or_else(|_| json!({}))
    } else {
        json!({})
    };
    let Some(root_obj) = overlay.as_object_mut() else {
        return Ok(false);
    };
    let mut changed = false;

    if !rep.discovered_adapters.is_empty() && (force || current_pol.agent_adapters.is_empty()) {
        let mut merged = if force {
            Vec::new()
        } else {
            current_pol.agent_adapters.clone()
        };
        let mut seen: BTreeSet<String> = merged.iter().map(|a| a.id.to_ascii_lowercase()).collect();
        for cand in &rep.discovered_adapters {
            if seen.insert(cand.id.to_ascii_lowercase()) {
                merged.push(cand.clone());
            }
        }
        root_obj.insert(
            "agent_adapters".to_owned(),
            maint_core::to_json_value(merged)?,
        );
        changed = true;
    }

    if !rep.process_families.is_empty() {
        let mut fams = current_pol.process_families.clone();
        let before = fams.len();
        for (k, v) in &rep.process_families {
            fams.entry(k.clone()).or_insert_with(|| v.clone());
        }
        if force || fams.len() > before {
            root_obj.insert(
                "process_families".to_owned(),
                maint_core::to_json_value(fams)?,
            );
            changed = true;
        }
    }

    if rep.context_config_dir.is_some()
        || rep.mcp_registry_dir.is_some()
        || !rep.discovered_monitored_plugins.is_empty()
        || rep.cli_filter_detected
    {
        let mut cg: ContextGovCfg = root_obj
            .get("context_governance")
            .and_then(|v| from_json_value(v.clone()).ok())
            .unwrap_or_else(|| current_pol.context_governance.clone());
        let mut cg_changed = false;
        if cg.enabled.is_none() {
            cg.enabled = Some(true);
            cg_changed = true;
        }
        if cg.config_dir.trim().is_empty()
            && let Some(ref d) = rep.context_config_dir
        {
            cg.config_dir = d.clone();
            cg_changed = true;
        }
        if cg.mcp_registry_dir.trim().is_empty()
            && let Some(ref d) = rep.mcp_registry_dir
        {
            cg.mcp_registry_dir = d.clone();
            cg_changed = true;
        }
        if cg.expected_mcp_servers.is_empty() && !rep.expected_mcp_servers.is_empty() {
            cg.expected_mcp_servers = rep.expected_mcp_servers.clone();
            cg_changed = true;
        }
        if (force || cg.monitored_plugins.is_empty())
            && !rep.discovered_monitored_plugins.is_empty()
        {
            cg.monitored_plugins = rep.discovered_monitored_plugins.clone();
            cg_changed = true;
        }
        if rep.cli_filter_detected && !cg.cli_filter_audit_enabled {
            cg.cli_filter_audit_enabled = true;
            if cg.cli_filter_config_dir.trim().is_empty()
                && let Some(ref d) = rep.cli_filter_config_dir
            {
                cg.cli_filter_config_dir = d.clone();
            }
            cg_changed = true;
        }
        if cg_changed {
            root_obj.insert(
                "context_governance".to_owned(),
                maint_core::to_json_value(cg)?,
            );
            changed = true;
        }
    }

    if rep.memory_bridge_script.is_some() || rep.memory_projects_dir.is_some() {
        let mut mb: MemoryBridgeCfg = root_obj
            .get("memory_bridge")
            .and_then(|v| from_json_value(v.clone()).ok())
            .unwrap_or_else(|| current_pol.memory_bridge.clone());
        let mut mb_changed = false;
        if let Some(ref script) = rep.memory_bridge_script
            && (force || mb.script_path.trim().is_empty() || mb.enabled.is_none())
        {
            mb.enabled = Some(true);
            mb.script_path = script.clone();
            mb_changed = true;
        }
        if let Some(ref pdir) = rep.memory_projects_dir
            && (force || mb.projects_dir.trim().is_empty())
        {
            mb.projects_dir = pdir.clone();
            mb_changed = true;
        }
        if mb_changed {
            if mb.kind.trim().is_empty() {
                mb.kind = "generic".to_owned();
            }
            root_obj.insert("memory_bridge".to_owned(), maint_core::to_json_value(mb)?);
            changed = true;
        }
    }

    if let Some(ref cdb) = rep.inference_cache_db {
        let mut ig: InferenceGovCfg = root_obj
            .get("inference_governance")
            .and_then(|v| from_json_value(v.clone()).ok())
            .unwrap_or_else(|| current_pol.inference_governance.clone());
        if force || ig.cache_db_path.trim().is_empty() {
            ig.cache_db_path = cdb.clone();
            root_obj.insert(
                "inference_governance".to_owned(),
                maint_core::to_json_value(ig)?,
            );
            changed = true;
        }
    }

    if !rep.wsl_ignored_daemon_args.is_empty() {
        let mut wg: WslGovCfg = root_obj
            .get("wsl_governor")
            .and_then(|v| from_json_value(v.clone()).ok())
            .unwrap_or_else(|| current_pol.wsl_governor.clone());
        let before_len = wg.ignored_daemon_args_patterns.len();
        let mut seen: BTreeSet<String> = wg
            .ignored_daemon_args_patterns
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .collect();
        for pat in &rep.wsl_ignored_daemon_args {
            if seen.insert(pat.to_ascii_lowercase()) {
                wg.ignored_daemon_args_patterns.push(pat.clone());
            }
        }
        if force || wg.ignored_daemon_args_patterns.len() > before_len {
            root_obj.insert("wsl_governor".to_owned(), maint_core::to_json_value(wg)?);
            changed = true;
        }
    }

    if changed {
        write_atomic_utf8(
            &local_p,
            &format!("{}\n", maint_core::to_pretty_json(&overlay)?),
        )?;
    }
    Ok(changed)
}
