//! Single Source of Truth (SSOT) for Open Telemetry Bus HTTP routes, protocols, and CloudEvent types
//! (re-exported from `maint_core::open_bus` with the MCP push-stream URI registered at protocol layer).

pub use maint_core::open_bus::{
    CLOUD_EVENT_AUDIT_COMPLETED, CLOUD_EVENT_CONFIG_RELOADED, CLOUD_EVENT_CONNECTED,
    CLOUD_EVENT_DIGEST_READY, CLOUD_EVENT_GC_COMPLETED, CLOUD_EVENT_LOG_ALERT, CLOUD_EVENT_OVERRUN,
    CLOUD_EVENT_TYPES, OPEN_BUS_CLOUD_EVENT_TYPES, OPEN_BUS_DISCOVERY_SCHEMA_VERSION,
    OPEN_BUS_PROTOCOLS, OPEN_BUS_ROUTES, OpenBusRouteSpec, WELL_KNOWN_AGENT_CARD_PATH,
    WELL_KNOWN_MCP_PATH,
};

/// Canonical list of all 16 Open Bus read-only MCP resource URIs (15 core + `maint://telemetry/push-stream`).
#[must_use]
pub const fn canonical_open_bus_resource_uris() -> [&'static str; 16] {
    [
        "maint://protocol/catalog",
        "maint://runtime/daemons",
        "maint://config/capabilities",
        "maint://config/domains",
        "maint://logs/health",
        "maint://reports/audit-latest",
        "maint://telemetry/discovery",
        "maint://telemetry/endpoints",
        "maint://telemetry/snapshot",
        "maint://telemetry/series",
        "maint://telemetry/openmetrics",
        "maint://telemetry/otlp-metrics",
        "maint://telemetry/otlp-logs",
        "maint://telemetry/push-stream",
        "maint://telemetry/schema",
        "maint://telemetry/asyncapi",
    ]
}

/// Canonical MCP resource URIs advertised in Open Telemetry Bus discovery manifests.
pub const OPEN_BUS_DISCOVERY_MCP_RESOURCES: [&str; 16] = canonical_open_bus_resource_uris();
