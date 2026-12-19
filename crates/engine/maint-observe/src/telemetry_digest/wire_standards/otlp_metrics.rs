use super::super::types::{MaintTelemetryDigestV1, QuantitativeCurve};
use maint_core::logging::parse_utc_datetime;
use serde_json::{Value, json};

const GIB_TO_BYTES: f64 = 1_073_741_824.0;
const MIB_TO_BYTES: f64 = 1_048_576.0;
const KIB_TO_BYTES: f64 = 1_024.0;
const GB_TO_BYTES: f64 = 1_000_000_000.0;
const MB_TO_BYTES: f64 = 1_000_000.0;
const KB_TO_BYTES: f64 = 1_000.0;

pub(super) fn otlp_attr(key: &str, val: &str) -> Value {
    json!({
        "key": key,
        "value": { "stringValue": val }
    })
}

fn otlp_os_type() -> &'static str {
    let id = maint_core::platform_ports().identity;
    match id.family {
        "windows" => "windows",
        "darwin" | "macos" => "darwin",
        "unix" | "linux" => match id.id {
            "darwin" | "macos" => "darwin",
            "freebsd" => "freebsd",
            "openbsd" => "openbsd",
            "netbsd" => "netbsd",
            _ => "linux",
        },
        _ => id.id,
    }
}

pub(super) fn otlp_resource_attributes() -> Value {
    json!([
        otlp_attr("service.name", "maint"),
        otlp_attr("service.version", env!("CARGO_PKG_VERSION")),
        otlp_attr("os.type", otlp_os_type()),
        otlp_attr("telemetry.sdk.language", "rust"),
    ])
}

/// Convert display unit into strict UCUM base units (`By`, `s`, `1`) plus multiplier.
fn otlp_ucum_unit_scale(unit: &str) -> (&'static str, f64) {
    match unit.trim() {
        "GiB" => ("By", GIB_TO_BYTES),
        "GB" => ("By", GB_TO_BYTES),
        "MiB" => ("By", MIB_TO_BYTES),
        "MB" => ("By", MB_TO_BYTES),
        "KiB" => ("By", KIB_TO_BYTES),
        "KB" => ("By", KB_TO_BYTES),
        "By" | "bytes" => ("By", 1.0),
        "%" | "pct" => ("1", 0.01),
        "s" | "sec" | "seconds" => ("s", 1.0),
        "ms" => ("s", 1e-3),
        "us" | "µs" => ("s", 1e-6),
        _ => ("1", 1.0),
    }
}

fn curve_to_otlp_metric(
    s: &QuantitativeCurve,
    start_time_nano: &str,
    time_nano: &str,
    wk: &str,
) -> Value {
    let latest_raw = s.stats.latest.or(s.stats.mean).unwrap_or(0.0);
    let (ucum_unit, scale) = otlp_ucum_unit_scale(&s.unit);
    let latest_val = latest_raw * scale;
    let mut attrs = vec![
        otlp_attr("maint.window.kind", wk),
        otlp_attr("maint.domain", &s.domain),
        otlp_attr("maint.aggregation", &s.aggregation),
    ];
    if s.unit.eq_ignore_ascii_case("USD") {
        attrs.push(otlp_attr("maint.currency", "USD"));
    }
    if s.metric_kind == "cumulative" {
        let dp = json!({
            "attributes": attrs,
            "startTimeUnixNano": start_time_nano,
            "timeUnixNano": time_nano,
            "asDouble": latest_val,
        });
        json!({
            "name": format!("maint.{}", s.id),
            "description": s.title,
            "unit": ucum_unit,
            "sum": {
                "dataPoints": [dp],
                "aggregationTemporality": 2,
                "isMonotonic": true,
            }
        })
    } else {
        let dp = json!({
            "attributes": attrs,
            "timeUnixNano": time_nano,
            "asDouble": latest_val,
        });
        json!({
            "name": format!("maint.{}", s.id),
            "description": s.title,
            "unit": ucum_unit,
            "gauge": {
                "dataPoints": [dp],
            }
        })
    }
}

/// Build an OpenTelemetry OTLP/HTTP JSON (`v1` `ExportMetricsServiceRequest`) payload.
#[must_use]
pub fn build_otlp_metrics_json(d: &MaintTelemetryDigestV1) -> Value {
    let start_time_nano = parse_utc_datetime(&d.window.from_utc)
        .map_or(0i128, |dt| dt.to_unix_nanos())
        .to_string();
    let time_nano = parse_utc_datetime(&d.generated_at_utc)
        .map_or(0i128, |dt| dt.to_unix_nanos())
        .to_string();
    let wk = &d.window.kind;
    let mut metrics: Vec<Value> = vec![
        json!({
            "name": "maint.storage.reclaim.reclaimed",
            "description": "Total reclaimed storage space in window",
            "unit": "By",
            "sum": {
                "dataPoints": [{
                    "attributes": [otlp_attr("maint.window.kind", wk)],
                    "startTimeUnixNano": &start_time_nano,
                    "timeUnixNano": &time_nano,
                    "asDouble": d.kpis.storage_reclaimed_gib * GIB_TO_BYTES,
                }],
                "aggregationTemporality": 1,
                "isMonotonic": true,
            }
        }),
        json!({
            "name": "maint.storage.reclaim.lzx_saved",
            "description": "Net space saved by transparent LZX compression",
            "unit": "By",
            "sum": {
                "dataPoints": [{
                    "attributes": [otlp_attr("maint.window.kind", wk)],
                    "startTimeUnixNano": &start_time_nano,
                    "timeUnixNano": &time_nano,
                    "asDouble": d.kpis.lzx_saved_gib * GIB_TO_BYTES,
                }],
                "aggregationTemporality": 1,
                "isMonotonic": true,
            }
        }),
        json!({
            "name": "maint.memory_vram.reclaimed",
            "description": "RAM/VRAM reclaimed in window",
            "unit": "By",
            "sum": {
                "dataPoints": [{
                    "attributes": [otlp_attr("maint.window.kind", wk)],
                    "startTimeUnixNano": &start_time_nano,
                    "timeUnixNano": &time_nano,
                    "asDouble": d.kpis.mem_vram_reclaimed_gib * GIB_TO_BYTES,
                }],
                "aggregationTemporality": 1,
                "isMonotonic": true,
            }
        }),
        json!({
            "name": "maint.ai.requests",
            "description": "Tracked AI assistant API requests in window",
            "unit": "1",
            "sum": {
                "dataPoints": [{
                    "attributes": [otlp_attr("maint.window.kind", wk)],
                    "startTimeUnixNano": &start_time_nano,
                    "timeUnixNano": &time_nano,
                    "asInt": d.kpis.ai_requests.to_string(),
                }],
                "aggregationTemporality": 1,
                "isMonotonic": true,
            }
        }),
        json!({
            "name": "maint.ai.cost",
            "description": "Aggregated AI API token cost in window (USD)",
            "unit": "1",
            "gauge": {
                "dataPoints": [{
                    "attributes": [
                        otlp_attr("maint.window.kind", wk),
                        otlp_attr("maint.currency", "USD"),
                    ],
                    "timeUnixNano": &time_nano,
                    "asDouble": d.kpis.ai_cost_usd,
                }]
            }
        }),
    ];

    let vol_points: Vec<Value> = d
        .domains
        .storage_reclaim
        .volume_forecasts
        .iter()
        .map(|vf| {
            json!({
                "attributes": [
                    otlp_attr("maint.window.kind", wk),
                    otlp_attr("system.filesystem.mountpoint", &vf.volume_id),
                    otlp_attr("maint.volume.role", &vf.role),
                    otlp_attr("maint.volume.watermark", &vf.watermark),
                ],
                "timeUnixNano": &time_nano,
                "asDouble": vf.free_gib * GIB_TO_BYTES,
            })
        })
        .collect();
    if !vol_points.is_empty() {
        metrics.push(json!({
            "name": "maint.volume.free_space",
            "description": "Current free space across monitored fixed volumes",
            "unit": "By",
            "gauge": { "dataPoints": vol_points }
        }));
    }

    for c in &d.curves {
        metrics.push(curve_to_otlp_metric(c, &start_time_nano, &time_nano, wk));
    }

    json!({
        "resourceMetrics": [{
            "resource": {
                "attributes": otlp_resource_attributes(),
            },
            "scopeMetrics": [{
                "scope": {
                    "name": "maint_observe::telemetry_digest",
                    "version": d.schema_version,
                },
                "metrics": metrics,
            }]
        }]
    })
}

/// Build a standard OTLP/HTTP JSON `histogram` metric in UCUM base unit seconds (`s`) with optional causal exemplars.
#[must_use]
pub fn build_otlp_latency_histogram(
    name: &str,
    description: &str,
    samples_ms: &[(f64, Option<&str>, Option<&str>)],
    start_time_nano: &str,
    time_nano: &str,
) -> Value {
    const BOUNDS_SECS: [f64; 8] = [0.005, 0.02, 0.05, 0.1, 0.25, 0.5, 1.0, 5.0];
    let mut bucket_counts = [0u64; 9];
    let mut sum = 0.0f64;
    let mut min_v = f64::INFINITY;
    let mut max_v = f64::NEG_INFINITY;
    let mut exemplars: Vec<Value> = Vec::new();

    for &(ms, trace_id, span_id) in samples_ms {
        if !ms.is_finite() || ms < 0.0 {
            continue;
        }
        let secs = ms / 1000.0;
        sum += secs;
        if secs < min_v {
            min_v = secs;
        }
        if secs > max_v {
            max_v = secs;
        }
        let idx = BOUNDS_SECS
            .iter()
            .position(|&b| secs <= b)
            .unwrap_or(BOUNDS_SECS.len());
        bucket_counts[idx] = bucket_counts[idx].saturating_add(1);
        if exemplars.len() < 8
            && let Some(tid) = trace_id.filter(|s| !s.trim().is_empty())
        {
            let mut ex = json!({
                "timeUnixNano": time_nano,
                "asDouble": secs,
                "traceId": tid,
            });
            if let Some(sid) = span_id.filter(|s| !s.trim().is_empty())
                && let Some(obj) = ex.as_object_mut()
            {
                obj.insert("spanId".to_owned(), Value::String(sid.to_owned()));
            }
            exemplars.push(ex);
        }
    }
    let count: u64 = bucket_counts.iter().sum();
    let mut dp = json!({
        "startTimeUnixNano": start_time_nano,
        "timeUnixNano": time_nano,
        "count": count.to_string(),
        "sum": sum,
        "explicitBounds": BOUNDS_SECS,
        "bucketCounts": bucket_counts.iter().map(ToString::to_string).collect::<Vec<_>>(),
    });
    if count > 0
        && let Some(obj) = dp.as_object_mut()
    {
        obj.insert("min".to_owned(), json!(min_v));
        obj.insert("max".to_owned(), json!(max_v));
        if !exemplars.is_empty() {
            obj.insert("exemplars".to_owned(), Value::Array(exemplars));
        }
    }
    json!({
        "name": name,
        "description": description,
        "unit": "s",
        "histogram": {
            "dataPoints": [dp],
            "aggregationTemporality": 1
        }
    })
}
