//! Single Source of Truth (SSOT) for Open Telemetry Bus HTTP routes, protocols, and CloudEvent types
//! (re-exported from `maint_core::open_bus` so `maint-observe` stays decoupled from `maint-protocol`).

pub use maint_core::open_bus::{
    CLOUD_EVENT_AUDIT_COMPLETED, CLOUD_EVENT_CONFIG_RELOADED, CLOUD_EVENT_CONNECTED,
    CLOUD_EVENT_DIGEST_READY, CLOUD_EVENT_GC_COMPLETED, CLOUD_EVENT_LOG_ALERT, CLOUD_EVENT_OVERRUN,
    CLOUD_EVENT_TYPES, OPEN_BUS_CLOUD_EVENT_TYPES, OPEN_BUS_DISCOVERY_MCP_RESOURCES,
    OPEN_BUS_DISCOVERY_SCHEMA_VERSION, OPEN_BUS_PROTOCOLS, OPEN_BUS_ROUTES, OpenBusRouteSpec,
    WELL_KNOWN_AGENT_CARD_PATH, WELL_KNOWN_MCP_PATH,
};
