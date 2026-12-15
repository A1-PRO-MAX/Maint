pub mod aggregator;
pub mod discovery;
pub mod push;
pub mod report;
pub mod types;
pub mod window;
pub mod wire_standards;

pub use aggregator::compute_telemetry_digest;
pub use discovery::{
    build_open_bus_discovery_json, build_open_bus_discovery_payload, filter_curves_by_domain,
};
pub use push::{
    PushDispatchOutcome, PushTelemetryStats, emit_lifecycle_cloud_event, emit_telemetry_push_event,
    push_telemetry_snapshot, read_latest_push_seq, read_push_stream_since,
};
pub use report::{
    build_telemetry_digest_report, build_telemetry_digest_report_arc, format_digest_agent_summary,
    render_digest_markdown,
};
pub use types::{
    BuiltTelemetryDigest, CurvePoint, CurveSummaryStats, CurveThreshold, DigestAiAgentSlice,
    DigestAiDomain, DigestArtifactRefs, DigestAuditDomain, DigestCategorySummary, DigestDiskDomain,
    DigestDomains, DigestInsightItem, DigestKpis, DigestMemCacheDomain, DigestVolumeForecast,
    DigestWindowQuery, MaintTelemetryDigestV1, QuantitativeCurve, ResolvedDigestWindow,
    TelemetryCloudEventDataV1, TelemetryCloudEventV1,
};
pub use window::{ComputedWindowBounds, bucket_key_for_dt, resolve_digest_window};
pub use wire_standards::{
    TELEMETRY_JSON_SCHEMA_2020_12_STR, build_otlp_latency_histogram, build_otlp_logs_json,
    build_otlp_metrics_json, build_otlp_traces_json, build_telemetry_asyncapi_3_0,
    build_telemetry_asyncapi_3_0_with, build_telemetry_json_schema_2020_12, render_openmetrics_1_0,
    telemetry_json_schema_2020_12_raw,
};
