use super::telemetry_query::TelemetryQueryReq;
use maint_core::error::Result;
use maint_core::truncate_chars_ellipsis;
use serde_json::{Value, json};
use std::path::Path;

pub(super) fn query_logs_section(
    main_dir: &Path,
    out_dir: &Path,
    req: &TelemetryQueryReq<'_>,
) -> Result<(Value, &'static str)> {
    if req.section == "health" {
        let health = crate::logs::build_log_health_snapshot(Some(out_dir), main_dir);
        return Ok((
            json!({ "ok": true, "logHealth": health }),
            "maint://logs/health",
        ));
    }
    let hours = req.hours.clamp(1, 24 * 30);
    let limit = req.limit.clamp(1, 500);
    let op_id = req.op_id.map(str::trim).unwrap_or("");
    let trace_id = req.trace_id.map(str::trim).unwrap_or("");
    let opts = crate::logs::LogFilterOpts {
        hours,
        levels: req
            .level
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .into_iter()
            .collect(),
        components: req
            .component
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .into_iter()
            .collect(),
        domains: req
            .domain
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .into_iter()
            .collect(),
        op_id: op_id.to_owned(),
        trace_id: trace_id.to_owned(),
        include_external: req.include_external,
        source_scope: req
            .scope
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned),
    };
    let an = crate::logs::get_maint_log_analytics(Some(out_dir), main_dir, &opts)?;
    let cfg_gens = maint_core::global_config_plane_pool()
        .snapshot_for(main_dir)
        .ok()
        .map(|s| s.generations);
    let payload = match req.section {
        "agent" => {
            let mut obj = crate::logs::format_logs_agent_summary_value(&an, op_id);
            if let Some(m) = obj.as_object_mut() {
                m.insert("ok".to_owned(), json!(true));
                m.insert("configGenerations".to_owned(), json!(cfg_gens));
            }
            obj
        }
        "trace" => {
            let tr: Vec<String> = an
                .op_trace
                .iter()
                .take(limit)
                .map(|t| {
                    let hms = t.ts.get(11..19).unwrap_or(&t.ts);
                    format!(
                        "{hms} [{}|{}|{}] {}",
                        t.level,
                        t.component,
                        t.event,
                        truncate_chars_ellipsis(&t.message, 160)
                    )
                })
                .collect();
            json!({
                "ok": true,
                "opId": op_id,
                "traceId": trace_id,
                "count": tr.len(),
                "trace": tr,
            })
        }
        "recent" => {
            if req.compact {
                let rec: Vec<Value> = an
                    .recent_warn_errors
                    .iter()
                    .take(limit)
                    .map(|r| {
                        let hms = r.ts.get(11..19).unwrap_or(&r.ts);
                        json!({
                            "timestamp": hms,
                            "level": r.level,
                            "domain": r.domain,
                            "event": r.event,
                            "opId": r.op_id,
                            "message": truncate_chars_ellipsis(&r.message, 160),
                        })
                    })
                    .collect();
                json!({
                    "ok": true,
                    "triageVerdict": an.triage_verdict,
                    "windowHours": an.window_hours,
                    "recentWarnErrors": rec,
                })
            } else {
                json!({
                    "ok": true,
                    "triageVerdict": an.triage_verdict,
                    "windowHours": an.window_hours,
                    "recentWarnErrors": an.recent_warn_errors.into_iter().take(limit).collect::<Vec<_>>(),
                })
            }
        }
        "categories" | "insights" => json!({
            "ok": true,
            "triageVerdict": an.triage_verdict,
            "warnErrorClusters": an.warn_error_clusters.into_iter().take(limit).collect::<Vec<_>>(),
            "externalAnomalies": an.external_anomalies.into_iter().take(limit).collect::<Vec<_>>(),
        }),
        "all" => {
            let mut val = maint_core::to_json_value(an)?;
            if let Some(m) = val.as_object_mut() {
                m.insert("ok".to_owned(), json!(true));
                m.insert("configGenerations".to_owned(), json!(cfg_gens));
            }
            val
        }
        _ if req.compact => {
            let mut obj = crate::logs::format_logs_agent_summary_value(&an, op_id);
            if let Some(m) = obj.as_object_mut() {
                m.insert("ok".to_owned(), json!(true));
                m.insert("configGenerations".to_owned(), json!(cfg_gens));
            }
            obj
        }
        _ => json!({
            "ok": true,
            "triageVerdict": an.triage_verdict,
            "windowHours": an.window_hours,
            "totalMatchedEvents": an.total_matched_events,
            "warnErrorCount": an.warn_error_count,
            "byLevel": an.by_level,
            "byDomain": an.by_domain,
            "configGenerations": cfg_gens,
            "warnErrorClusters": an.warn_error_clusters.into_iter().take(limit).collect::<Vec<_>>(),
            "recentIncidents": an.recent_incidents.into_iter().take(limit).collect::<Vec<_>>(),
        }),
    };
    Ok((payload, "maint://reports/logs"))
}
