use super::JSON_SCHEMA_DRAFT_2020_12;
use serde_json::{Value, json};

/// Draft 2020-12 JSON Schema for `network(.local).json` (`maint_core::config::NetworkConfig`).
#[must_use]
pub fn network_json_schema() -> Value {
    json!({
        "$schema": JSON_SCHEMA_DRAFT_2020_12,
        "title": "MaintNetworkConfig",
        "description": "Consolidated network profile, port ownership map, DNS-over-HTTPS policy, and managed network stacks.",
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "schema": { "type": "integer", "minimum": 1, "description": "Network config schema version" },
            "updated": { "type": "string", "description": "Last modification date or UTC timestamp" },
            "profile": {
                "type": "object",
                "additionalProperties": true,
                "description": "Proxy cascade, timezone probe, and DoH runtime toggles",
                "properties": {
                    "enabled": { "type": "boolean", "description": "Enable active network governance supervision" },
                    "preset": { "type": "string", "enum": ["neutral", "auto_proxy", "local_ports", "relay_doh"], "description": "Active network posture preset" },
                    "auto_detect_proxy": { "type": "boolean", "description": "Probe loopback proxy listener availability" },
                    "proxy_env_cascade": { "type": "boolean", "description": "Synchronize proxy settings across user toolchains" },
                    "timezone_cascade": { "type": "boolean", "description": "Align host timezone with confirmed egress locale" },
                    "tz_switch_stabilize_sec": { "type": "integer", "minimum": 1, "maximum": 300, "description": "Delay before stabilizing timezone switch" },
                    "tz_switch_min_confirm_hits": { "type": "integer", "minimum": 1, "maximum": 10, "description": "Consecutive probes required before timezone change" },
                    "tz_confirm_interval_sec": { "type": "integer", "minimum": 1, "maximum": 120, "description": "Seconds between timezone confirmation probes" },
                    "tz_flap_max_switches": { "type": "integer", "minimum": 1, "maximum": 20, "description": "Maximum switches allowed inside flap window" },
                    "tz_flap_window_sec": { "type": "integer", "minimum": 15, "maximum": 3600, "description": "Timezone flap detection sliding window seconds" },
                    "tz_flap_cooldown_sec": { "type": "integer", "minimum": 15, "maximum": 3600, "description": "Cooldown seconds after timezone flap lock" },
                    "geoip_timeout_ms": { "type": "integer", "minimum": 500, "maximum": 30000, "description": "Egress lookup HTTP timeout milliseconds" },
                    "probe_timeout_ms": { "type": "integer", "minimum": 100, "maximum": 15000, "description": "Local TCP probe timeout milliseconds" }
                }
            },
            "ports": {
                "type": "object",
                "additionalProperties": true,
                "description": "Normalized local port band plan and role registry",
                "properties": {
                    "schema": { "type": "integer", "minimum": 1, "description": "Port map schema version" },
                    "block": { "type": "string", "description": "Port allocation template identifier" },
                    "updated": { "type": "string", "description": "Last modification date" },
                    "roles": {
                        "type": "object",
                        "description": "Named local port role definitions",
                        "additionalProperties": {
                            "type": "object",
                            "additionalProperties": false,
                            "properties": {
                                "port": { "type": "integer", "minimum": 1, "maximum": 65535, "description": "Primary TCP port number" },
                                "udpPort": { "type": "integer", "minimum": 1, "maximum": 65535, "description": "Optional companion UDP port" },
                                "band": { "type": "string", "description": "Logical port band identifier" },
                                "protocol": { "type": "string", "description": "Transport protocol name" },
                                "exposurePolicy": { "type": "string", "description": "Binding exposure policy label" },
                                "owner": { "type": "string", "description": "Owning service or component identifier" },
                                "configurable": { "type": "boolean", "description": "Allow port reassignment" },
                                "where": { "type": "string", "description": "Configuration location note" },
                                "note": { "type": "string", "description": "Role description note" }
                            }
                        }
                    }
                }
            },
            "doh": {
                "type": "object",
                "additionalProperties": true,
                "description": "DNS-over-HTTPS provider and fail-open settings",
                "properties": {
                    "enabled": { "type": "boolean", "description": "Enable DNS-over-HTTPS supervision" },
                    "provider_name": { "type": "string", "description": "Primary DoH resolver display name" },
                    "ipv4_servers": { "type": "array", "items": { "type": "string" }, "description": "Configured IPv4 resolver endpoints" },
                    "ipv6_servers": { "type": "array", "items": { "type": "string" }, "description": "Configured IPv6 resolver endpoints" }
                }
            },
            "stacks": {
                "type": "object",
                "additionalProperties": false,
                "description": "Declarative managed network proxy stacks",
                "properties": {
                    "schema": { "type": "integer", "minimum": 1, "description": "Network stacks schema version" },
                    "updated": { "type": "string", "description": "Last modification timestamp" },
                    "stacks": { "type": "array", "items": { "type": "object", "additionalProperties": true }, "description": "Registered network stack specifications" }
                }
            }
        }
    })
}

fn telemetry_digest_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": true,
        "description": "Open Bus HTTP/SSE telemetry digest and push settings",
        "properties": {
            "enabled": { "type": "boolean", "description": "Enable telemetry digest aggregation" },
            "push": {
                "type": "object",
                "additionalProperties": true,
                "description": "Open Bus HTTP/SSE endpoint and rate limits",
                "properties": {
                    "enabled": { "type": "boolean", "description": "Enable Open Bus push delivery" },
                    "sse_enabled": { "type": "boolean", "description": "Expose HTTP SSE and /mcp endpoints" },
                    "sse_bind_addr": { "type": "string", "description": "Bind IP address for Open Bus listener" },
                    "sse_port": { "type": "integer", "minimum": 1, "maximum": 65535, "description": "TCP port for Open Bus listener" },
                    "sse_require_bearer": { "type": "boolean", "description": "Require bearer token authentication on HTTP ingress" },
                    "max_concurrent_mcp_requests": { "type": "integer", "minimum": 1, "maximum": 64, "description": "Maximum concurrent HTTP /mcp slots" },
                    "rate_limit_rps": { "type": "integer", "minimum": 1, "description": "Requests per second token bucket limit" }
                }
            }
        }
    })
}

/// Draft 2020-12 JSON Schema for `logging-policy(.local).json` (`maint_core::config::LoggingPolicy`).
#[must_use]
pub fn logging_policy_json_schema() -> Value {
    let mut props = serde_json::Map::new();
    let base = json!({
        "schema": { "type": "integer", "minimum": 1, "description": "Logging policy schema version" },
        "updated": { "type": "string", "description": "Last modification date" },
        "centralJsonl": { "type": "string", "description": "Primary structured JSONL event filename" },
        "centralText": { "type": "string", "description": "Primary human-readable diagnostic log filename" },
        "maxFileBytes": { "type": "integer", "minimum": 4096, "description": "Maximum single log file size before rotation" },
        "keepArchives": { "type": "integer", "minimum": 1, "maximum": 128, "description": "Retained rotated log archive count" },
        "minLevel": { "type": "string", "enum": ["TRACE", "DEBUG", "INFO", "WARN", "ERROR", "FATAL"], "description": "Minimum log severity level recorded" },
        "componentLevels": { "type": "object", "additionalProperties": { "type": "string", "enum": ["TRACE", "DEBUG", "INFO", "WARN", "ERROR", "FATAL"] }, "description": "Per-component minimum log severity overrides" },
        "stormDedupSecs": { "type": "integer", "minimum": 0, "description": "Deduplication suppression window for repeated messages" },
        "stormBurstCacheSize": { "type": "integer", "minimum": 1, "description": "Maximum tracked signatures in storm dedup cache" },
        "redactUserPaths": { "type": "boolean", "description": "Scrub user home directory names from logs" },
        "componentRotation": { "type": "object", "additionalProperties": true, "description": "Per-component log file rotation limits" },
        "thirdParty": { "type": "object", "additionalProperties": true, "description": "Third-party companion log capture limits" },
        "winEventLog": {
            "type": "object",
            "additionalProperties": false,
            "description": "Optional OS system event log mirroring",
            "properties": {
                "enabled": { "type": "boolean", "description": "Mirror critical entries to OS event log" },
                "sourceName": { "type": "string", "description": "Event source registration name" },
                "minLevel": { "type": "string", "enum": ["WARN", "ERROR", "FATAL"], "description": "Minimum level forwarded to OS event log" }
            }
        }
    });
    if let Value::Object(m) = base {
        props.extend(m);
    }
    let extra = json!({
        "historyMetricsMaxRows": { "type": "integer", "minimum": 1, "description": "Maximum retained audit metric history rows" },
        "bootSnapshotsMaxRows": { "type": "integer", "minimum": 1, "description": "Maximum retained startup memory snapshot rows" },
        "resourceSpikesMaxRows": { "type": "integer", "minimum": 1, "description": "Maximum retained process spike telemetry rows" },
        "gcLedgerMaxRows": { "type": "integer", "minimum": 1, "description": "Maximum retained storage reclaim ledger rows" },
        "bootSnapshotKeepDays": { "type": "integer", "minimum": 1, "description": "Startup snapshot retention age in days" },
        "rollbackBackupKeepDays": { "type": "integer", "minimum": 1, "description": "Config backup snapshot retention age in days" },
        "daemonLogRotateBytes": { "type": "integer", "minimum": 4096, "description": "Daemon text log rotation threshold bytes" },
        "daemonLogKeepFiles": { "type": "integer", "minimum": 1, "description": "Retained rotated daemon log file count" },
        "asyncRingCapacity": { "type": "integer", "minimum": 16, "description": "Asynchronous log sink ring buffer capacity" },
        "asyncBatchLimit": { "type": "integer", "minimum": 1, "description": "Maximum entries flushed per async sink batch" },
        "asyncLingerMs": { "type": "integer", "minimum": 1, "description": "Maximum async batch linger milliseconds" },
        "lockWaitMs": { "type": "integer", "minimum": 1, "description": "Maximum file lock wait milliseconds" },
        "domainClassifierOverrides": { "type": "array", "items": { "type": "object", "additionalProperties": true }, "description": "Custom log domain classifier match rules" },
        "customSecretPrefixes": { "type": "array", "items": { "type": "string" }, "description": "Additional secret token prefixes redacted on write" },
        "trendMaxRows": { "type": "integer", "minimum": 1, "description": "Maximum telemetry trend series rows retained" },
        "trendMinIntervalSec": { "type": "number", "minimum": 1, "description": "Minimum seconds between trend samples" },
        "appLogRetention": { "type": "object", "additionalProperties": true, "description": "Application log archival and deletion policy" },
        "distill": { "type": "object", "additionalProperties": true, "description": "Diagnostic bundle anomaly distillation settings" },
        "lifecycle": { "type": "object", "additionalProperties": true, "description": "Log file compression and pruning age rules" }
    });
    if let Value::Object(m) = extra {
        props.extend(m);
    }
    props.insert("telemetryDigest".to_owned(), telemetry_digest_schema());
    json!({
        "$schema": JSON_SCHEMA_DRAFT_2020_12,
        "title": "MaintLoggingPolicyConfig",
        "description": "Structured logging, log retention, redaction, distillation, and Open Bus telemetry configuration.",
        "type": "object",
        "additionalProperties": false,
        "properties": Value::Object(props)
    })
}

/// Draft 2020-12 JSON Schema for neutral external `integrations(.local).json`.
#[must_use]
pub fn integrations_json_schema() -> Value {
    json!({
        "$schema": JSON_SCHEMA_DRAFT_2020_12,
        "title": "MaintIntegrationsConfig",
        "description": "Neutral external telemetry exporters, webhooks, MCP peer servers, and read-only source integrations.",
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "schema": { "type": "integer", "const": 1, "description": "Integrations schema version" },
            "updated": { "type": "string", "description": "Last modification timestamp" },
            "webhooks": {
                "type": "array",
                "description": "Outbound CloudEvents webhook subscribers",
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["id", "url"],
                    "properties": {
                        "id": { "type": "string", "minLength": 1, "description": "Unique webhook identifier" },
                        "url": { "type": "string", "minLength": 1, "description": "HTTPS webhook delivery URL" },
                        "enabled": { "type": "boolean", "description": "Enable delivery to this webhook" },
                        "events": { "type": "array", "items": { "type": "string" }, "description": "Subscribed CloudEvents v1.0 type names" },
                        "timeoutMs": { "type": "integer", "minimum": 100, "maximum": 60000, "description": "HTTP delivery timeout in milliseconds" }
                    }
                }
            },
            "otlpEndpoints": {
                "type": "array",
                "description": "OpenTelemetry OTLP/HTTP export endpoints",
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["id", "url"],
                    "properties": {
                        "id": { "type": "string", "minLength": 1, "description": "Unique OTLP exporter identifier" },
                        "url": { "type": "string", "minLength": 1, "description": "Target OTLP/HTTP JSON endpoint URL" },
                        "enabled": { "type": "boolean", "description": "Enable OTLP push export" },
                        "bearerEnv": { "type": "string", "description": "Environment variable holding bearer token" },
                        "timeoutMs": { "type": "integer", "minimum": 100, "maximum": 60000, "description": "Export HTTP timeout in milliseconds" }
                    }
                }
            },
            "mcpServers": {
                "type": "array",
                "description": "Registered federated MCP peer servers",
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["id", "endpoint"],
                    "properties": {
                        "id": { "type": "string", "minLength": 1, "description": "Unique peer server identifier" },
                        "endpoint": { "type": "string", "minLength": 1, "description": "Streamable HTTP or IPC endpoint URI" },
                        "transport": { "type": "string", "enum": ["http", "stdio", "ipc"], "description": "MCP transport mechanism" },
                        "enabled": { "type": "boolean", "description": "Enable federation with this MCP peer" },
                        "audience": { "type": "string", "description": "Expected RFC 8707 audience identifier" }
                    }
                }
            },
            "memoryBridge": {
                "type": "object",
                "additionalProperties": false,
                "description": "External context synchronization targets",
                "properties": {
                    "enabled": { "type": "boolean", "description": "Enable memory bridge synchronization" },
                    "targetPaths": { "type": "array", "items": { "type": "string" }, "description": "Output file paths receiving distilled summaries" }
                }
            },
            "externalSources": {
                "type": "array",
                "description": "External read-only diagnostic log sources",
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["id", "path"],
                    "properties": {
                        "id": { "type": "string", "minLength": 1, "description": "Source identifier" },
                        "path": { "type": "string", "minLength": 1, "description": "Read-only file or glob path" },
                        "origin": { "type": "string", "description": "Domain classification label" }
                    }
                }
            }
        }
    })
}
