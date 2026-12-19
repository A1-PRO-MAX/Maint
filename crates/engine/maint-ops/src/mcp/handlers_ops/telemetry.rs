use super::super::*;
use super::sessions_provider::SqlSessionLedgerProvider;
use crate::mcp::parse_typed_args;
use serde_json::{Value, json};
use std::path::Path;

#[cfg(feature = "telemetry-digest")]
use crate::governance_gate::{OpsMutationGateReq, authorize_ops_mutation_req};
#[cfg(feature = "telemetry-digest")]
use crate::mcp::serialize_tool_result;
#[cfg(feature = "telemetry-digest")]
use maint_core::AccessTier;
#[cfg(feature = "telemetry-digest")]
use maint_core::config::OutPaths;
#[cfg(feature = "telemetry-digest")]
use maint_observe::telemetry_digest::{
    DigestWindowQuery, build_otlp_metrics_json, build_telemetry_digest_report,
    render_openmetrics_1_0,
};

#[derive(Default)]
struct ReportsArgs {
    kind: Option<String>,
    section: Option<String>,
    limit: Option<u64>,
    hours: Option<i64>,
    compact: Option<bool>,
    domain: Option<String>,
    level: Option<String>,
    component: Option<String>,
    op_id: Option<String>,
    trace_id: Option<String>,
    scope: Option<String>,
    include_external: Option<bool>,
    include_live: Option<bool>,
    sync_history: Option<bool>,
    query: Option<String>,
    agent: Option<String>,
    window: Option<String>,
    days: Option<f64>,
    from_utc: Option<String>,
    to_utc: Option<String>,
    bucket: Option<String>,
    tz_offset_minutes: Option<i64>,
    refresh: Option<bool>,
    push: Option<bool>,
}

impl FromJsonArgs for ReportsArgs {
    fn from_json_args(a: &JsonArgs<'_>) -> std::result::Result<Self, DispatchErr> {
        Ok(Self {
            kind: a.opt_str("kind")?,
            section: a.opt_str("section")?,
            limit: a.opt_u64("limit")?,
            hours: a.opt_i64("hours")?,
            compact: a.opt_bool("compact")?,
            domain: a.opt_str("domain")?,
            level: a.opt_str("level")?,
            component: a.opt_str("component")?,
            op_id: a.opt_str("opId")?,
            trace_id: a.opt_str("traceId")?,
            scope: a.opt_str("scope")?,
            include_external: a.opt_bool("includeExternal")?,
            include_live: a.opt_bool("includeLive")?,
            sync_history: a.opt_bool("syncHistory")?,
            query: a.opt_str("query")?,
            agent: a.opt_str("agent")?,
            window: a.opt_str("window")?,
            days: a.opt_f64("days")?,
            from_utc: a.opt_str("fromUtc")?,
            to_utc: a.opt_str("toUtc")?,
            bucket: a.opt_str("bucket")?,
            tz_offset_minutes: a.opt_i64("tzOffsetMinutes")?,
            refresh: a.opt_bool("refresh")?,
            push: a.opt_bool("push")?,
        })
    }
}

pub(in crate::mcp) fn handle_maint_reports(
    args: &Value,
    main_dir: &Path,
    out_dir: &Path,
    ctx: &McpExposureContext,
) -> std::result::Result<Value, DispatchErr> {
    let parsed: ReportsArgs = parse_typed_args(args)?;
    let kind = parsed
        .kind
        .as_deref()
        .ok_or_else(|| DispatchErr::Protocol(-32602, "missing kind".to_owned()))?;
    let section = parsed.section.as_deref().unwrap_or("summary");
    if let Err(msg) = maint_protocol::validate_reports_kind_section(kind, section) {
        return Err(DispatchErr::Protocol(-32602, msg));
    }
    let limit = parsed.limit.unwrap_or(20) as usize;
    let hours = parsed.hours.unwrap_or(24);
    let compact = parsed.compact.unwrap_or(true);
    if matches!(
        kind,
        "logs" | "memory_file_cache" | "storage_reclaim" | "sessions"
    ) {
        let req = maint_observe::facade::TelemetryQueryReq {
            kind,
            section,
            domain: parsed.domain.as_deref(),
            level: parsed.level.as_deref(),
            component: parsed.component.as_deref(),
            op_id: parsed.op_id.as_deref(),
            trace_id: parsed.trace_id.as_deref(),
            scope: parsed.scope.as_deref(),
            query: parsed.query.as_deref(),
            agent: parsed.agent.as_deref(),
            hours,
            limit,
            compact,
            include_external: parsed.include_external.unwrap_or(false),
            include_live: parsed.include_live.unwrap_or(false),
            sync_history: parsed.sync_history.unwrap_or(false),
            ..Default::default()
        };
        let (val, _) = maint_observe::facade::query_telemetry_report(
            main_dir,
            out_dir,
            &req,
            None,
            &SqlSessionLedgerProvider,
        )?;
        return Ok(val);
    }
    match kind {
        "digest" => handle_digest_report(&parsed, section, main_dir, out_dir, ctx),
        _ => Err(DispatchErr::Protocol(
            -32602,
            format!("unknown report kind `{kind}`"),
        )),
    }
}

fn handle_digest_report(
    parsed: &ReportsArgs,
    section: &str,
    main_dir: &Path,
    out_dir: &Path,
    ctx: &McpExposureContext,
) -> std::result::Result<Value, DispatchErr> {
    #[cfg(feature = "telemetry-digest")]
    {
        let obs = maint_core::config_plane::global_config_plane_pool()
            .snapshot_for(main_dir)
            .map(|s| (*s.observability).clone())
            .unwrap_or_default();
        if !obs.telemetry_digest.enabled {
            return Ok(json!({
                "ok": true,
                "enabled": false,
                "skipped": true,
                "reason": "telemetry_digest_disabled",
            }));
        }
        if section == "schema" && !obs.telemetry_digest.schema_discovery_enabled {
            return Err(DispatchErr::Protocol(
                -32601,
                "telemetry schema discovery is disabled in logging-policy".to_owned(),
            ));
        }
        let window = parsed
            .window
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let from_utc = parsed
            .from_utc
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let to_utc = parsed
            .to_utc
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let bucket = parsed
            .bucket
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let tz_offset_minutes = parsed.tz_offset_minutes.and_then(|v| i32::try_from(v).ok());
        let refresh = parsed.refresh.unwrap_or(false);
        let push_requested = parsed.push.unwrap_or(false);
        if (push_requested || refresh) && !ctx.expose_mutations {
            return Err(DispatchErr::Protocol(
                -32601,
                "maint_telemetry(digest, refresh/push=true) is disabled when expose_mutation_tools=false"
                    .to_owned(),
            ));
        }
        if push_requested || refresh {
            let digest_out = OutPaths::new(out_dir).telemetry_digest_latest_json();
            let _receipt = authorize_ops_mutation_req(
                main_dir,
                Some(out_dir),
                OpsMutationGateReq {
                    ctx: None,
                    action_name: if push_requested {
                        "telemetry.digest_push"
                    } else {
                        "telemetry.digest_refresh"
                    },
                    required_tier: AccessTier::ReversibleLocal,
                    approve: true,
                    target_paths: std::slice::from_ref(&digest_out),
                    requires_safelist: false,
                },
            )?;
        }
        let explicit_hours = parsed.hours;
        let is_default_window = window.is_none()
            && parsed.days.is_none()
            && from_utc.is_none()
            && to_utc.is_none()
            && explicit_hours.is_none();
        let write_artifacts = refresh
            || (is_default_window
                && !OutPaths::new(out_dir)
                    .telemetry_digest_latest_json()
                    .is_file());
        let query = DigestWindowQuery {
            preset: window,
            days: parsed.days,
            hours: explicit_hours,
            from_utc,
            to_utc,
            bucket,
            tz_offset_minutes,
            week_start_day: None,
        };
        let built =
            build_telemetry_digest_report(out_dir, main_dir, &query, None, write_artifacts)?;
        if write_artifacts {
            let _ = crate::persist::persist_telemetry_digest(main_dir, out_dir, &built);
        }
        let push_outcome = if push_requested {
            Some(crate::persist::append_digest_push_event(
                out_dir,
                main_dir,
                "dev.maint.telemetry.digest.ready.v1",
                &built.digest,
                &obs.telemetry_digest,
            )?)
        } else {
            None
        };
        let d = built.digest;
        let mut res = match section {
            "kpis" => json!({
                "ok": true,
                "schemaVersion": d.schema_version,
                "generatedAtUtc": d.generated_at_utc,
                "window": d.window,
                "kpis": d.kpis,
            }),
            "curves" => json!({
                "ok": true,
                "generatedAtUtc": d.generated_at_utc,
                "window": d.window,
                "curves": d.curves,
            }),
            "domains" => json!({
                "ok": true,
                "generatedAtUtc": d.generated_at_utc,
                "window": d.window,
                "domains": d.domains,
            }),
            "insights" => json!({
                "ok": true,
                "generatedAtUtc": d.generated_at_utc,
                "window": d.window,
                "insights": d.insights,
            }),
            "openmetrics" => json!({
                "ok": true,
                "contentType": "application/openmetrics-text; version=1.0.0; charset=utf-8",
                "generatedAtUtc": d.generated_at_utc,
                "window": d.window,
                "openmetrics": render_openmetrics_1_0(&d),
            }),
            "otlp" => json!({
                "ok": true,
                "contentType": "application/json",
                "generatedAtUtc": d.generated_at_utc,
                "window": d.window,
                "otlp": build_otlp_metrics_json(&d),
            }),
            "schema" => json!({
                "ok": true,
                "schema": maint_observe::telemetry_digest::telemetry_json_schema_2020_12_raw(),
            }),
            "all" => {
                let mut v = serialize_tool_result(d)?;
                if let Some(obj) = v.as_object_mut() {
                    obj.entry("ok".to_owned()).or_insert_with(|| json!(true));
                }
                v
            }
            _ => json!({
                "ok": true,
                "schemaVersion": d.schema_version,
                "generatedAtUtc": d.generated_at_utc,
                "window": d.window,
                "kpis": d.kpis,
                "curves": d.curves,
                "insights": d.insights,
                "artifacts": {
                    "jsonPath": d.artifacts.json,
                    "openmetricsPath": d.artifacts.openmetrics,
                    "otlpJsonPath": d.artifacts.otlp_json,
                    "historyJsonl": d.artifacts.history_jsonl,
                    "pushStreamPath": OutPaths::new(out_dir).telemetry_push_stream_jsonl().display().to_string(),
                }
            }),
        };
        if let (Some(po), Some(obj)) = (push_outcome, res.as_object_mut()) {
            obj.insert("pushOutcome".to_owned(), po);
        }
        Ok(res)
    }
    #[cfg(not(feature = "telemetry-digest"))]
    {
        let _ = (
            parsed.window.as_ref(),
            parsed.days,
            parsed.from_utc.as_ref(),
            parsed.to_utc.as_ref(),
            parsed.bucket.as_ref(),
            parsed.tz_offset_minutes,
            parsed.refresh,
            parsed.push,
            section,
            main_dir,
            out_dir,
            ctx,
        );
        Err(DispatchErr::Protocol(
            -32601,
            "telemetry-digest feature is not compiled into this binary".to_owned(),
        ))
    }
}
