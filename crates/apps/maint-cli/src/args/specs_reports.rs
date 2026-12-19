use crate::parser::{ArgSpec, CmdSpec};

pub(super) const CMD_DISTILL: CmdSpec = CmdSpec {
    name: "distill",
    about: "Run AI assistant session distillation, FTS5 search/seal/restore/IR export, and cleanup pipeline",
    args: &[
        ArgSpec::enum_val(
            "mode",
            &["audit", "distill", "clean", "export-ir", "seal", "restore"],
            "Session pipeline execution mode",
        ),
        ArgSpec::flag(
            "lifecycle-auto",
            "Evaluate and run automatic session lifecycle policy",
        ),
        ArgSpec::flag(
            "force-interval",
            "Bypass configured minimum interval cooldown",
        ),
        ArgSpec::csv(
            "reclaim-categories",
            "RECLAIM_CATEGORIES",
            "Session artifact reclaim categories to apply",
        ),
        ArgSpec::enum_val(
            "include-l1-compact",
            &["true", "false"],
            "Enable or disable hot-tier transcript compaction",
        ),
        ArgSpec::enum_val(
            "include-l4-seal",
            &["true", "false"],
            "Enable or disable cold archive vault sealing",
        ),
        ArgSpec::enum_val(
            "sync-memory-bridge",
            &["true", "false"],
            "Enable or disable external memory bridge sync",
        ),
        ArgSpec::enum_val(
            "subagent-gc-mode",
            &[
                "off",
                "trim_artifacts",
                "quarantine_after_distill",
                "seal_cold_vault",
            ],
            "Subagent workspace garbage collection strategy",
        ),
        ArgSpec::val(
            "subagent-min-age-days",
            "SUBAGENT_MIN_AGE_DAYS",
            "Minimum age in days before subagent cleanup",
        ),
        ArgSpec::val(
            "backfill-fts-limit",
            "BACKFILL_FTS_LIMIT",
            "Maximum session count to backfill into FTS5 index",
        ),
        ArgSpec::flag("skip-gateway", "Skip gateway archive compaction step"),
        ArgSpec::flag("full-ledger-sync", "Perform full token usage ledger resync"),
        ArgSpec::val("agent", "AGENT", "Restrict pipeline to a single agent ID"),
        ArgSpec::val(
            "search",
            "SEARCH",
            "Full-text search query over session catalog",
        ),
        ArgSpec::flag("export-ir", "Export normalized session IR JSONL"),
        ArgSpec::val(
            "seal-session",
            "SEAL_SESSION",
            "Session ID to seal to vault",
        ),
        ArgSpec::val(
            "restore-archive",
            "RESTORE_ARCHIVE",
            "Archive ID to restore from vault",
        ),
        ArgSpec::csv(
            "sources",
            "SOURCES",
            "Explicit session source paths to ingest",
        ),
    ],
    subcommands: &[],
};

pub(super) const CMD_CONTEXT: CmdSpec = CmdSpec {
    name: "context",
    about: "Collect multi-assistant context telemetry and summarize workspace rules health",
    args: &[ArgSpec::flag(
        "force-refresh",
        "Bypass cache TTL and recompute context telemetry",
    )],
    subcommands: &[],
};

pub(super) const CMD_SYNC_MEMORY_BRIDGE: CmdSpec = CmdSpec {
    name: "sync-memory-bridge",
    about: "Synchronize session highlights with external memory bridge",
    args: &[
        ArgSpec::flag("apply", "Persist memory bridge updates to target store"),
        ArgSpec::flag("all-repos", "Process all configured workspace repositories"),
        ArgSpec::flag("wake-gpu", "Allow GPU worker wakeup during embedding sync"),
        ArgSpec::val(
            "max-insert",
            "MAX_INSERT",
            "Maximum number of new entries to insert per run",
        ),
    ],
    subcommands: &[],
};

pub(super) const CMD_REPORT: CmdSpec = CmdSpec {
    name: "report",
    about: "Generate or inspect structured maintenance reports (memory-file-cache, storage-reclaim, logs, digest)",
    args: &[],
    subcommands: &[
        CmdSpec {
            name: "memory-file-cache",
            about: "Memory and file-cache diagnostic telemetry report",
            args: &[
                ArgSpec::val("hours", "HOURS", "Trailing lookback window in hours"),
                ArgSpec::flag("include-live", "Include live OS standby cache delta sample"),
            ],
            subcommands: &[],
        },
        CmdSpec {
            name: "storage-reclaim",
            about: "Storage reclaim and disk cleanup history report",
            args: &[ArgSpec::flag(
                "sync-history",
                "Backfill missing history events before summarizing",
            )],
            subcommands: &[],
        },
        CmdSpec {
            name: "logs",
            about: "Structured maintenance log analytics report",
            args: &[
                ArgSpec::val("hours", "HOURS", "Trailing lookback window in hours"),
                ArgSpec::csv("level", "LEVEL", "Filter log entries by severity level"),
                ArgSpec::csv(
                    "component",
                    "COMPONENT",
                    "Filter log entries by component name",
                ),
                ArgSpec::csv("domain", "DOMAIN", "Filter log entries by logical domain"),
                ArgSpec::val("op-id", "OP_ID", "Filter log entries by operation ID"),
                ArgSpec::val("trace-id", "TRACE_ID", "Filter log entries by trace ID"),
                ArgSpec::enum_val(
                    "scope",
                    &["all", "core", "third_party"],
                    "Filter log entries by component origin scope",
                ),
                ArgSpec::flag(
                    "include-external",
                    "Include external third-party log anomalies",
                ),
            ],
            subcommands: &[],
        },
        #[cfg(feature = "telemetry-digest")]
        CmdSpec {
            name: "digest",
            about: "Cross-domain headless telemetry digest report",
            args: &[
                ArgSpec::enum_val(
                    "window",
                    &["24h", "7d", "14d", "30d", "calendar_week", "custom"],
                    "Named aggregation time window preset",
                ),
                ArgSpec::val("days", "DAYS", "Custom lookback duration in days"),
                ArgSpec::val("hours", "HOURS", "Custom lookback duration in hours"),
                ArgSpec::val("from", "FROM", "Custom window start timestamp (RFC 3339)"),
                ArgSpec::val("to", "TO", "Custom window end timestamp (RFC 3339)"),
                ArgSpec::enum_val(
                    "bucket",
                    &["auto", "hour", "day"],
                    "Time-series bucket granularity",
                ),
                ArgSpec::enum_val(
                    "export-spec",
                    &["json", "openmetrics", "otlp"],
                    "Select digest export wire format",
                ),
            ],
            subcommands: &[],
        },
    ],
};
