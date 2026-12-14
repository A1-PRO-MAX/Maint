use super::types::{
    DigestKpis, MaintTelemetryDigestV1, TelemetryCloudEventDataV1, TelemetryCloudEventV1,
};
use super::wire_standards::build_otlp_metrics_json;
use maint_core::config::TelemetryDigestCfg;
use maint_core::discovery::resolve_out_dir_from_home;
use maint_core::error::Result;
use maint_core::store::RollingStore;
use maint_core::{FastHashMap, OutPaths, now_iso_utc};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

static PUSH_DELIVERED_TOTAL: AtomicU64 = AtomicU64::new(0);
static PUSH_DROPPED_TOTAL: AtomicU64 = AtomicU64::new(0);
static PUSH_DLQ_WRITTEN_TOTAL: AtomicU64 = AtomicU64::new(0);
static PUSH_LAST_LATENCY_US: AtomicU64 = AtomicU64::new(0);

/// Process-local self-telemetry snapshot for webhook/OTLP delivery health.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct PushTelemetryStats {
    pub delivered_total: u64,
    pub dropped_total: u64,
    pub dlq_written_total: u64,
    pub last_latency_us: u64,
}

#[must_use]
pub fn push_telemetry_snapshot() -> PushTelemetryStats {
    PushTelemetryStats {
        delivered_total: PUSH_DELIVERED_TOTAL.load(Ordering::Relaxed),
        dropped_total: PUSH_DROPPED_TOTAL.load(Ordering::Relaxed),
        dlq_written_total: PUSH_DLQ_WRITTEN_TOTAL.load(Ordering::Relaxed),
        last_latency_us: PUSH_LAST_LATENCY_US.load(Ordering::Relaxed),
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PushDlqRecord {
    ts: String,
    sink: String,
    endpoint: String,
    event_type: String,
    seq: u64,
    reason: String,
}

fn append_push_dlq(
    out_dir: &Path,
    sink: &str,
    endpoint: &str,
    event_type: &str,
    seq: u64,
    reason: &str,
) {
    let dlq_path = OutPaths::new(out_dir)
        .analytics_dir()
        .join("push-dlq.jsonl");
    let store = RollingStore::<PushDlqRecord>::new(&dlq_path, 500);
    let rec = PushDlqRecord {
        ts: now_iso_utc(),
        sink: sink.to_owned(),
        endpoint: maint_core::redaction::redact_text_cow(endpoint).into_owned(),
        event_type: event_type.to_owned(),
        seq,
        reason: reason.to_owned(),
    };
    if store.append_serialized_capped(&rec).is_ok() {
        PUSH_DLQ_WRITTEN_TOTAL.fetch_add(1, Ordering::Relaxed);
    }
}

fn post_with_bounded_retry(
    url: &str,
    body: &str,
    headers: Option<&str>,
    timeout_ms: i32,
    http_pol: &maint_core::config::HttpClientPolicyCfg,
) -> std::result::Result<u32, String> {
    let mut last_err = String::new();
    for attempt in 0..2u8 {
        let t0 = Instant::now();
        match maint_core::http_client_port()
            .post_json(url, None, body, headers, timeout_ms, http_pol)
        {
            Ok(resp) => {
                PUSH_LAST_LATENCY_US.store(t0.elapsed().as_micros() as u64, Ordering::Relaxed);
                if (200..300).contains(&resp.status) {
                    return Ok(resp.status);
                }
                last_err = format!("http_{}", resp.status);
                if resp.status < 500 && resp.status != 429 {
                    break;
                }
            }
            Err(e) => {
                PUSH_LAST_LATENCY_US.store(t0.elapsed().as_micros() as u64, Ordering::Relaxed);
                last_err = format!("transport_err:{e}");
            }
        }
        if attempt == 0 {
            std::thread::sleep(Duration::from_millis(150));
        }
    }
    Err(last_err)
}

static PROCESS_PUSH_SEQS: OnceLock<Mutex<FastHashMap<String, u64>>> = OnceLock::new();

#[derive(Debug, Clone, Serialize)]
pub struct PushDispatchOutcome {
    pub emitted: bool,
    pub seq: u64,
    #[serde(rename = "streamPath")]
    pub stream_path: String,
    #[serde(rename = "webhooksAttempted")]
    pub webhooks_attempted: usize,
    #[serde(rename = "webhooksSucceeded")]
    pub webhooks_succeeded: usize,
    #[serde(rename = "otlpAttempted")]
    pub otlp_attempted: usize,
    #[serde(rename = "otlpSucceeded")]
    pub otlp_succeeded: usize,
}

fn next_push_seq(out_dir: &Path) -> u64 {
    let disk_seq = read_latest_push_seq(out_dir);
    let key = maint_core::config::normalize_win_path(out_dir).to_ascii_lowercase();
    let map = PROCESS_PUSH_SEQS.get_or_init(|| Mutex::new(FastHashMap::default()));
    if let Ok(mut guard) = map.lock() {
        let entry = guard.entry(key).or_insert(disk_seq);
        *entry = (*entry).max(disk_seq).saturating_add(1);
        return *entry;
    }
    disk_seq.saturating_add(1)
}

/// Read the latest monotonic sequence number recorded in `push-stream.jsonl`.
#[must_use]
pub fn read_latest_push_seq(out_dir: &Path) -> u64 {
    #[derive(serde::Deserialize, serde::Serialize)]
    struct PushSeqRow {
        #[serde(default)]
        maintseq: u64,
    }
    let stream_p = OutPaths::new(out_dir).telemetry_push_stream_jsonl();
    RollingStore::<PushSeqRow>::new(&stream_p, 1)
        .read_tail(1)
        .first()
        .map_or(0, |r| r.maintseq)
}

/// Read CloudEvents v1.0 frames with `maintseq > after_seq` (capped at `limit`) for SSE `Last-Event-ID` or tailing consumers.
#[must_use]
pub fn read_push_stream_since(
    out_dir: &Path,
    after_seq: u64,
    limit: usize,
) -> Vec<TelemetryCloudEventV1> {
    let max_items = limit.clamp(1, 500);
    let stream_p = OutPaths::new(out_dir).telemetry_push_stream_jsonl();
    let mut events = RollingStore::<TelemetryCloudEventV1>::new(&stream_p, 1)
        .read_tail_until(usize::MAX, |ev| ev.maintseq <= after_seq);
    events.truncate(max_items);
    events
}

fn normalize_ce_type(raw: &str) -> String {
    let t = raw.trim();
    if t.starts_with("dev.maint.") {
        t.to_owned()
    } else if t.is_empty() {
        "dev.maint.telemetry.digest.ready.v1".to_owned()
    } else {
        format!("dev.maint.{t}")
    }
}

fn webhook_event_matches(configured: &str, raw_event: &str, ce_type: &str) -> bool {
    let c = configured.trim();
    c == "*" || c.eq_ignore_ascii_case(raw_event) || c.eq_ignore_ascii_case(ce_type)
}

fn build_cloud_event_env(
    seq: u64,
    ce_type: String,
    subject: &str,
    data: TelemetryCloudEventDataV1,
) -> TelemetryCloudEventV1 {
    TelemetryCloudEventV1 {
        specversion: "1.0".to_owned(),
        id: maint_core::new_op_id("ce"),
        source: "urn:maint:host-kernel".to_owned(),
        event_type: ce_type,
        subject: subject.to_owned(),
        time: now_iso_utc(),
        datacontenttype: "application/json".to_owned(),
        dataschema: "/v1/telemetry/schema#/$defs/TelemetryCloudEventDataV1".to_owned(),
        maintseq: seq,
        data,
    }
}

fn dispatch_cloud_event_and_sinks(
    out_dir: &Path,
    main_dir: &Path,
    event_type: &str,
    subject: &str,
    data: TelemetryCloudEventDataV1,
    otlp_digest: Option<&MaintTelemetryDigestV1>,
    cfg: &TelemetryDigestCfg,
) -> Result<PushDispatchOutcome> {
    let paths = OutPaths::new(out_dir);
    let stream_p = paths.telemetry_push_stream_jsonl();
    if !cfg.enabled || !cfg.push.enabled {
        return Ok(PushDispatchOutcome {
            emitted: false,
            seq: read_latest_push_seq(out_dir),
            stream_path: stream_p.display().to_string(),
            webhooks_attempted: 0,
            webhooks_succeeded: 0,
            otlp_attempted: 0,
            otlp_succeeded: 0,
        });
    }

    let ce_type = normalize_ce_type(event_type);
    let (seq, env) = if cfg.push.jsonl_stream_enabled {
        let max_entries = cfg.push.jsonl_max_entries.max(16);
        let slack = (max_entries / 8).clamp(8, 128);
        let store: RollingStore<TelemetryCloudEventV1> =
            RollingStore::new(&stream_p, max_entries).with_compaction_slack(slack);
        let mtx =
            maint_core::sync::named_mutex_key(maint_core::config::catalog::IPC_MUTEX_PUSH_STREAM);
        let mut locked_env = None;
        match maint_win32::sync::with_named_mutex(&mtx, 1500, || -> Result<()> {
            let s = next_push_seq(out_dir);
            let env = build_cloud_event_env(s, ce_type.clone(), subject, data.clone());
            store.append_serialized_capped(&env)?;
            locked_env = Some((s, env));
            Ok(())
        }) {
            Ok(()) => match locked_env {
                Some(pair) => pair,
                None => {
                    let s = next_push_seq(out_dir);
                    let env = build_cloud_event_env(s, ce_type.clone(), subject, data);
                    (s, env)
                }
            },
            Err(maint_core::error::MaintError::LockTimeout { .. }) => {
                // Best-effort fallback only if mutex timed out; preserve monotonicity against disk seq.
                let s = next_push_seq(out_dir);
                let env = build_cloud_event_env(s, ce_type.clone(), subject, data);
                store.append_serialized_capped(&env)?;
                (s, env)
            }
            Err(e) => return Err(e),
        }
    } else {
        let s = next_push_seq(out_dir);
        let env = build_cloud_event_env(s, ce_type.clone(), subject, data);
        (s, env)
    };

    let mut wh_att = 0usize;
    let mut wh_ok = 0usize;
    let mut otlp_att = 0usize;
    let mut otlp_ok = 0usize;
    let has_wh = cfg.push.webhooks.iter().any(|w| w.enabled);
    let has_otlp =
        otlp_digest.is_some() && cfg.push.otlp_export_endpoints.iter().any(|e| e.enabled);
    if has_wh || has_otlp {
        let net_opt = maint_core::global_config_plane_pool()
            .snapshot_for(main_dir)
            .ok()
            .map(|s| s.network);
        let http_pol = net_opt
            .as_deref()
            .map(|n| &n.profile.http_client)
            .cloned()
            .unwrap_or_default();
        if has_wh {
            let body = serde_json::to_string(&env).unwrap_or_default();
            for wh in &cfg.push.webhooks {
                if !wh.enabled {
                    continue;
                }
                let event_matched = wh.events.is_empty()
                    || wh
                        .events
                        .iter()
                        .any(|e| webhook_event_matches(e, event_type, &ce_type));
                if !event_matched {
                    continue;
                }
                wh_att += 1;
                match post_with_bounded_retry(
                    wh.url.trim(),
                    &body,
                    Some("Content-Type: application/cloudevents+json; charset=utf-8\r\n"),
                    wh.timeout_ms.clamp(1, 30_000) as i32,
                    &http_pol,
                ) {
                    Ok(_) => {
                        wh_ok += 1;
                        PUSH_DELIVERED_TOTAL.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(reason) => {
                        PUSH_DROPPED_TOTAL.fetch_add(1, Ordering::Relaxed);
                        append_push_dlq(out_dir, "webhook", wh.url.trim(), &ce_type, seq, &reason);
                    }
                }
            }
        }
        if let Some(digest) = otlp_digest.filter(|_| has_otlp) {
            let otlp_body =
                serde_json::to_string(&build_otlp_metrics_json(digest)).unwrap_or_default();
            for ep in &cfg.push.otlp_export_endpoints {
                if !ep.enabled {
                    continue;
                }
                otlp_att += 1;
                let bearer_hdr = (!ep.bearer_env.trim().is_empty())
                    .then(|| std::env::var(ep.bearer_env.trim()).ok())
                    .flatten()
                    .filter(|s| !s.trim().is_empty())
                    .map(|tok| {
                        format!(
                            "Content-Type: application/json\r\nAuthorization: Bearer {}\r\n",
                            tok.trim()
                        )
                    });
                match post_with_bounded_retry(
                    ep.url.trim(),
                    &otlp_body,
                    bearer_hdr.as_deref(),
                    ep.timeout_ms.clamp(1, 30_000) as i32,
                    &http_pol,
                ) {
                    Ok(_) => {
                        otlp_ok += 1;
                        PUSH_DELIVERED_TOTAL.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(reason) => {
                        PUSH_DROPPED_TOTAL.fetch_add(1, Ordering::Relaxed);
                        append_push_dlq(out_dir, "otlp", ep.url.trim(), &ce_type, seq, &reason);
                    }
                }
            }
        }
    }

    let _ = resolve_out_dir_from_home;
    Ok(PushDispatchOutcome {
        emitted: true,
        seq,
        stream_path: stream_p.display().to_string(),
        webhooks_attempted: wh_att,
        webhooks_succeeded: wh_ok,
        otlp_attempted: otlp_att,
        otlp_succeeded: otlp_ok,
    })
}

/// Build a standardized CNCF CloudEvents v1.0 [`TelemetryCloudEventV1`] and dispatch configured sinks (NDJSON, Webhooks, OTLP/HTTP JSON).
pub fn emit_telemetry_push_event(
    out_dir: &Path,
    main_dir: &Path,
    event_type: &str,
    digest: &MaintTelemetryDigestV1,
    cfg: &TelemetryDigestCfg,
) -> Result<PushDispatchOutcome> {
    let mut delta_highlights = Vec::new();
    if let Some(d) = digest.kpis.disk_delta_pct {
        delta_highlights.push(format!(
            "DiskGC {:.2}GB ({d:+.1}%)",
            digest.kpis.disk_reclaimed_gb
        ));
    } else {
        delta_highlights.push(format!("DiskGC {:.2}GB", digest.kpis.disk_reclaimed_gb));
    }
    if let Some(c_hit) = digest.kpis.avg_copy_hit_pct {
        delta_highlights.push(format!("CopyHit {c_hit:.1}%"));
    }
    if digest.kpis.ai_requests > 0 {
        delta_highlights.push(format!(
            "AI Hit {:.1}% (${:.2})",
            digest.kpis.ai_cache_hit_pct, digest.kpis.ai_cost_usd
        ));
    }
    dispatch_cloud_event_and_sinks(
        out_dir,
        main_dir,
        event_type,
        &digest.window.kind,
        TelemetryCloudEventDataV1 {
            window_kind: digest.window.kind.clone(),
            window_label: digest.window.label.clone(),
            kpis: digest.kpis.clone(),
            series_ids: digest.curves.iter().map(|c| c.id.clone()).collect(),
            delta_highlights,
        },
        Some(digest),
        cfg,
    )
}

/// Emit a lightweight CloudEvents v1.0 lifecycle frame (e.g. audit, GC, config hot-reload) using latest cached digest KPIs without expensive SQLite recomputation.
pub fn emit_lifecycle_cloud_event(
    out_dir: &Path,
    main_dir: &Path,
    event_type: &str,
    subject: &str,
    highlights: Vec<String>,
    cfg: &TelemetryDigestCfg,
) -> Result<PushDispatchOutcome> {
    let cached_digest = maint_core::sync::read_json_no_bom::<MaintTelemetryDigestV1>(
        &OutPaths::new(out_dir).telemetry_digest_latest_json(),
    )
    .ok();
    let (window_kind, window_label, kpis, series_ids) = match cached_digest {
        Some(d) => (
            d.window.kind,
            d.window.label,
            d.kpis,
            d.curves.into_iter().map(|c| c.id).collect(),
        ),
        None => {
            let w = cfg.default_window.trim();
            (
                if w.is_empty() {
                    "rolling_7d".to_owned()
                } else {
                    w.to_ascii_lowercase()
                },
                "lifecycle".to_owned(),
                DigestKpis::default(),
                Vec::new(),
            )
        }
    };
    dispatch_cloud_event_and_sinks(
        out_dir,
        main_dir,
        event_type,
        subject,
        TelemetryCloudEventDataV1 {
            window_kind,
            window_label,
            kpis,
            series_ids,
            delta_highlights: highlights,
        },
        None,
        cfg,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_push_stream_since_tail_scan_respects_after_seq_and_limit() {
        let Ok(td) = tempfile::tempdir() else { return };
        let stream_p = OutPaths::new(td.path()).telemetry_push_stream_jsonl();
        if let Some(par) = stream_p.parent() {
            let _ = std::fs::create_dir_all(par);
        }
        let mut lines = String::with_capacity(64 * 1024);
        for seq in 1..=350u64 {
            let ev = TelemetryCloudEventV1 {
                specversion: "1.0".to_owned(),
                id: format!("ce-{seq:04}"),
                source: "urn:maint:host-kernel".to_owned(),
                event_type: "dev.maint.telemetry.digest.ready.v1".to_owned(),
                subject: format!("subject-padding-{}", "x".repeat(160)),
                time: "2026-12-06T00:00:00Z".to_owned(),
                datacontenttype: "application/json".to_owned(),
                dataschema: "maint://telemetry/schema".to_owned(),
                maintseq: seq,
                data: TelemetryCloudEventDataV1 {
                    window_kind: "1h".to_owned(),
                    window_label: "last 1h".to_owned(),
                    kpis: Default::default(),
                    series_ids: vec!["cpu".to_owned()],
                    delta_highlights: vec!["ok".to_owned()],
                },
            };
            if let Ok(js) = serde_json::to_string(&ev) {
                lines.push_str(&js);
                lines.push('\n');
            }
        }
        assert!(std::fs::write(&stream_p, lines).is_ok());

        let got_tail = read_push_stream_since(td.path(), 346, 50);
        assert_eq!(
            got_tail.iter().map(|e| e.maintseq).collect::<Vec<_>>(),
            vec![347, 348, 349, 350]
        );
        assert!(read_push_stream_since(td.path(), 350, 50).is_empty());

        let got_limited = read_push_stream_since(td.path(), 10, 5);
        assert_eq!(
            got_limited.iter().map(|e| e.maintseq).collect::<Vec<_>>(),
            vec![11, 12, 13, 14, 15]
        );
    }
}
