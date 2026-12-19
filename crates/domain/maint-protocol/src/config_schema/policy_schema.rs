use super::JSON_SCHEMA_DRAFT_2020_12;
use serde_json::{Map, Value, json};

fn extend_map(dst: &mut Map<String, Value>, src: Value) {
    if let Value::Object(m) = src {
        dst.extend(m);
    }
}

fn thresholds_def() -> Value {
    let mut props = Map::new();
    extend_map(
        &mut props,
        json!({
            "system_volume_free_healthy_gib": { "type": "number", "minimum": 0, "description": "Healthy free GiB on system volume" },
            "system_volume_free_critical_gib": { "type": "number", "minimum": 0, "description": "Critical free GiB on system volume" },
            "workspace_volume_free_healthy_gib": { "type": "number", "minimum": 0, "description": "Healthy free GiB on workspace volume" },
            "wsl_vhdx_healthy_gib": { "type": "number", "minimum": 0, "description": "Healthy virtual disk size ceiling in GiB" },
            "wsl_guest_healthy_gib": { "type": "number", "minimum": 0, "description": "Healthy guest filesystem footprint in GiB" },
            "wsl_dev_healthy_gib": { "type": "number", "minimum": 0, "description": "Healthy guest build cache limit in GiB" },
            "memory_standby_healthy_gib": { "type": "number", "minimum": 0, "description": "Healthy file cache standby ceiling in GiB" },
            "memory_commit_window_minutes": { "type": "number", "minimum": 0, "description": "Memory commit averaging window in minutes" },
            "boot_window_minutes": { "type": "number", "minimum": 0, "description": "Post-boot stabilization window in minutes" },
            "boot_core_priv_healthy_gib": { "type": "number", "minimum": 0, "description": "Healthy core process private bytes in GiB" },
            "boot_priv_healthy_gib": { "type": "number", "minimum": 0, "description": "Healthy aggregate private bytes in GiB" },
            "nonpaged_pool_warn_gib": { "type": "number", "minimum": 0, "description": "Kernel nonpaged pool warning threshold in GiB" },
            "nonpaged_pool_high_gib": { "type": "number", "minimum": 0, "description": "Kernel nonpaged pool critical threshold in GiB" },
            "commit_warn_percent": { "type": "number", "minimum": 1, "maximum": 100, "description": "System commit charge warning percentage" },
            "memory_spike_record_gib": { "type": "number", "minimum": 0, "description": "Process memory delta spike threshold in GiB" },
            "ghost_commit_min_mib": { "type": "number", "minimum": 0, "description": "Minimum hidden commit alert in MiB" },
            "ghost_commit_ratio": { "type": "number", "minimum": 1, "description": "Commit-to-working-set anomaly ratio" },
            "dup_worker_min_mib": { "type": "number", "minimum": 0, "description": "Duplicate worker process warning MiB" },
            "dup_worker_fail_mib": { "type": "number", "minimum": 0, "description": "Duplicate worker process failure MiB" },
            "handle_warn_user": { "type": "integer", "minimum": 1, "description": "User-session process handle warning count" }
        }),
    );
    extend_map(
        &mut props,
        json!({
            "handle_warn_sys": { "type": "integer", "minimum": 1, "description": "System-wide open handle warning count" },
            "cpu_warn_percent": { "type": "number", "minimum": 1, "maximum": 100, "description": "Sustained CPU utilization warning percentage" },
            "cpu_queue_per_core_warn": { "type": "number", "minimum": 0, "description": "Runnable thread queue depth per logical core" },
            "dpc_warn_percent": { "type": "number", "minimum": 0, "maximum": 100, "description": "Interrupt and DPC time warning percentage" },
            "hot_proc_percent": { "type": "number", "minimum": 1, "maximum": 100, "description": "Single-process CPU saturation warning percentage" },
            "clock_throttle_ratio": { "type": "number", "minimum": 0, "maximum": 1, "description": "CPU clock ratio indicating thermal throttling" },
            "gpu_temp_warn_celsius": { "type": "number", "minimum": 0, "maximum": 130, "description": "GPU temperature warning threshold in Celsius" },
            "gpu_temp_high_celsius": { "type": "number", "minimum": 0, "maximum": 130, "description": "GPU critical temperature threshold in Celsius" },
            "vram_warn_percent": { "type": "number", "minimum": 1, "maximum": 100, "description": "GPU VRAM usage warning percentage" },
            "shared_proc_vram_warn_mib": { "type": "number", "minimum": 0, "description": "Per-process shared VRAM warning MiB" },
            "volume_free_warn_percent": { "type": "number", "minimum": 0, "maximum": 100, "description": "Fixed volume low-space warning percentage" },
            "volume_free_min_gib": { "type": "number", "minimum": 0, "description": "Fixed volume minimum free GiB ceiling" },
            "disk_busy_warn_percent": { "type": "number", "minimum": 0, "maximum": 100, "description": "Disk active time warning percentage" },
            "disk_queue_warn": { "type": "integer", "minimum": 1, "description": "Disk I/O queue length warning threshold" },
            "disk_latency_warn_ms": { "type": "number", "minimum": 0, "description": "Disk transfer latency warning milliseconds" },
            "elevated_approval_threshold_gib": { "type": "number", "minimum": 0, "description": "Cleanup size requiring explicit confirmation in GiB" },
            "temp_file_retention_days": { "type": "integer", "minimum": 1, "description": "Minimum age days before pruning temp files" },
            "crash_dump_min_report_mib": { "type": "integer", "minimum": 0, "description": "Minimum crash dump MiB included in audit" },
            "triage_cleanable_trigger_mib": { "type": "integer", "minimum": 0, "description": "Cleanable artifact MiB triggering triage highlight" },
            "rule_default_min_mib": { "type": "integer", "minimum": 0, "description": "Default minimum size trigger MiB for cleanup rules" },
            "rule_triggers_gib": { "type": "object", "additionalProperties": { "type": "number", "minimum": 0 }, "description": "Per-rule GiB trigger overrides keyed by rule id" }
        }),
    );
    json!({
        "type": "object",
        "additionalProperties": false,
        "description": "Neutral SI/IEC health audit threshold configuration.",
        "properties": Value::Object(props)
    })
}

fn agent_storage_def() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "description": "Agent workspace storage retention and compression limits.",
        "properties": {
            "hot_window_days": { "type": "integer", "minimum": 1, "description": "Active hot retention window in days" },
            "transcript_full_prune_days": { "type": "integer", "minimum": 1, "description": "Full transcript pruning age in days" },
            "logs_chunks_prune_days": { "type": "integer", "minimum": 1, "description": "Transcript log chunk pruning age in days" },
            "brain_media_prune_days": { "type": "integer", "minimum": 1, "description": "Session media artifact pruning age in days" },
            "sysgen_shard_prune_days": { "type": "integer", "minimum": 1, "description": "Generated shard pruning age in days" },
            "subagent_archived_days": { "type": "integer", "minimum": 1, "description": "Archived subagent artifact retention days" },
            "ntfs_compress_after_days": { "type": "integer", "minimum": 1, "description": "Age days before NTFS compacting cold folders" },
            "gateway_request_archive_compact_days": { "type": "integer", "minimum": 1, "description": "Gateway archive compression age days" },
            "gateway_request_archive_prune_days": { "type": "integer", "minimum": 1, "description": "Gateway archive deletion age days" },
            "active_session_env_vars": { "type": "array", "items": { "type": "string" }, "description": "Environment variables identifying live sessions" },
            "ntfs_algorithm": { "type": "string", "enum": ["lzx", "xpress4k", "xpress8k", "xpress16k"], "description": "Transparent filesystem compression algorithm" },
            "healthy_total_disk_gb": { "type": "number", "minimum": 0, "description": "Healthy total agent storage budget GB" },
            "healthy_all_agents_disk_gb": { "type": "number", "minimum": 0, "description": "Healthy aggregate agent storage budget GB" },
            "healthy_reclaimable_safe_mb": { "type": "number", "minimum": 0, "description": "Healthy reclaimable headroom threshold MB" },
            "healthy_uncompressed_cold_mb": { "type": "number", "minimum": 0, "description": "Healthy uncompressed cold archive threshold MB" }
        }
    })
}

fn governance_runtime_def() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "description": "Capability governance runtime limits and ledger flushing policy.",
        "properties": {
            "default_preset": { "type": "string", "enum": ["strict_noninteractive", "agent_sandbox", "headless_server", "microkernel_minimal"], "description": "Default built-in security governance preset" },
            "permit_ttl_sec": { "type": "integer", "minimum": 1, "maximum": 3600, "description": "Default execution permit TTL in seconds" },
            "ledger_max_rows": { "type": "integer", "minimum": 64, "maximum": 65536, "description": "Maximum decision ledger rows before rotation" },
            "ledger_lock_timeout_ms": { "type": "integer", "minimum": 100, "maximum": 30000, "description": "Decision ledger lock acquisition timeout ms" },
            "profile_lkg_generations": { "type": "integer", "minimum": 2, "maximum": 32, "description": "Retained last-known-good profile generations" },
            "idempotency_max_entries": { "type": "integer", "minimum": 16, "maximum": 4096, "description": "Idempotency ledger maximum entries" },
            "idempotency_max_per_session": { "type": "integer", "minimum": 1, "maximum": 1024, "description": "Maximum idempotency keys tracked per principal" },
            "ledger_flush_mode": { "type": "string", "enum": ["sync_strict", "hybrid_tiered"], "description": "Audit ledger durability and flush policy" },
            "ledger_max_buffered_receipts": { "type": "integer", "minimum": 1, "maximum": 256, "description": "Maximum buffered low-risk receipts before flush" },
            "ledger_flush_interval_ms": { "type": "integer", "minimum": 10, "maximum": 10000, "description": "Maximum delay before flushing buffered receipts ms" }
        }
    })
}

/// Draft 2020-12 JSON Schema for `policy(.local).json` (`maint_core::config::Policy`).
#[must_use]
pub fn policy_json_schema() -> Value {
    let mut props = Map::new();
    extend_map(
        &mut props,
        json!({
            "version": { "type": "string", "description": "Policy manifest semantic version" },
            "manual_path": { "type": "string", "description": "Maintenance runbook file path" },
            "archive_path": { "type": "string", "description": "Cold archive vault root path" },
            "output_dir": { "type": "string", "description": "Telemetry and artifact output root directory" },
            "system_drive": { "type": "string", "description": "Primary operating system volume identifier" },
            "dev_drive_root": { "type": "string", "description": "Primary developer workspace volume root" },
            "temp_exclude_regex": { "type": "string", "description": "Regex excluding temporary paths from cleanup" },
            "exclude_dir_regex": { "type": "string", "description": "Regex excluding directories from filesystem scans" },
            "code_roots": { "type": "array", "items": { "type": "string" }, "description": "Workspace roots scanned for repositories and artifacts" },
            "build_artifact_names": { "type": "array", "items": { "type": "string" }, "description": "Directory names classified as rebuildable build artifacts" },
            "protected_prefixes": { "type": "array", "items": { "type": "string" }, "description": "Path prefixes blocked from destructive cleanup" },
            "extra_workspace_roots": { "type": "array", "items": { "type": "string" }, "description": "Additional workspace discovery root paths" },
            "blindspot_vendor_safelist_extra": { "type": "array", "items": { "type": "string" }, "description": "Additional vendor cache allowlist path patterns" },
            "dev_drive_skip_dirs_extra": { "type": "array", "items": { "type": "string" }, "description": "Directory names skipped on developer volumes" },
            "release_leak_substrings": { "type": "array", "items": { "type": "string" }, "description": "Forbidden local path substrings checked during release audit" },
            "process_families": { "type": "object", "additionalProperties": { "type": "string" }, "description": "Map of executable names to process family labels" },
            "workspace_aliases": {
                "type": "array",
                "description": "Path prefix rewrite pairs for canonical reporting",
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["from", "to"],
                    "properties": {
                        "from": { "type": "string", "minLength": 1, "description": "Source path prefix" },
                        "to": { "type": "string", "minLength": 1, "description": "Normalized target path prefix" }
                    }
                }
            }
        }),
    );
    extend_map(
        &mut props,
        json!({
            "thresholds": { "$ref": "#/$defs/ThresholdsCfg" },
            "agent_storage_governance": { "$ref": "#/$defs/AgentStorageGovCfg" },
            "session_governance": { "type": "object", "additionalProperties": true, "description": "Session transcript lifecycle and retention rules" },
            "context_governance": { "type": "object", "additionalProperties": true, "description": "Instruction and context budget thresholds" },
            "inference_governance": { "type": "object", "additionalProperties": true, "description": "Local inference worker idle and memory limits" },
            "wsl_governor": { "type": "object", "additionalProperties": true, "description": "Linux guest idle and cache management thresholds" },
            "runtime_monitoring": { "type": "object", "additionalProperties": true, "description": "Runtime telemetry ring, sample, and trend retention settings" },
            "autogc": { "$ref": "#/$defs/StorageReclaimCfg" },
            "scan_zones": { "type": "object", "additionalProperties": true, "description": "Storage scan zone paths and worker concurrency limits" },
            "system_tuning": {
                "type": "object",
                "additionalProperties": false,
                "description": "Optional OS memory and security scan exclusions",
                "properties": {
                    "enable_memory_compression": { "type": "boolean", "description": "Enable OS memory page compression" },
                    "disable_paging_executive": { "type": "boolean", "description": "Keep kernel drivers resident in RAM" },
                    "pagefile_initial_mb": { "type": "integer", "minimum": 0, "description": "Minimum pagefile size in MiB" },
                    "pagefile_max_mb": { "type": "integer", "minimum": 0, "description": "Maximum pagefile size in MiB" },
                    "defender_scan_cpu_factor": { "type": "integer", "minimum": 10, "maximum": 50, "description": "Antivirus scan CPU cap percentage" },
                    "defender_dev_exclusions": { "type": "array", "items": { "type": "string" }, "description": "Developer paths excluded from realtime scans" }
                }
            }
        }),
    );
    extend_map(
        &mut props,
        json!({
            "daemon_schedule": { "type": "object", "additionalProperties": true, "description": "Background user and system daemon intervals" },
            "deploy_pipeline": { "type": "object", "additionalProperties": true, "description": "Binary deployment staging and verification options" },
            "hot_reload": { "type": "object", "additionalProperties": true, "description": "Configuration hot-reload watch and debounce settings" },
            "tasks_catalog": { "type": "object", "additionalProperties": true, "description": "Built-in and optional scheduled task definitions" },
            "companion_supervisors": { "type": "array", "items": { "type": "object", "additionalProperties": true }, "description": "Managed background companion process specifications" },
            "runtime_pools": { "type": "object", "additionalProperties": true, "description": "Worker pool concurrency and buffer sizing" },
            "hardware_guard": { "type": "object", "additionalProperties": true, "description": "Thermal, battery, and busy load pause thresholds" },
            "memory_bridge": { "type": "object", "additionalProperties": true, "description": "Cross-agent distilled context synchronization paths" },
            "agent_adapters": { "type": "array", "items": { "type": "object", "additionalProperties": true }, "description": "Registered AI agent workspace adapter rules" },
            "custom_measures": { "type": "array", "items": { "type": "object", "additionalProperties": true }, "description": "Allowlisted read-only health check commands" },
            "custom_project_markers": { "type": "array", "items": { "type": "object", "additionalProperties": true }, "description": "Custom project marker discovery patterns" },
            "custom_ledger_category_rules": { "type": "array", "items": { "type": "object", "additionalProperties": true }, "description": "Usage ledger category classification rules" },
            "registered_zones": { "type": "array", "items": { "type": "object", "additionalProperties": true }, "description": "User-registered filesystem recognition zones" },
            "registered_rules": { "type": "array", "items": { "type": "object", "additionalProperties": true }, "description": "User-registered artifact cleanup rules" },
            "registered_autogc_paths": { "type": "array", "items": { "type": "object", "additionalProperties": true }, "description": "User-registered storage reclaim rules" },
            "mcp": { "$ref": "#/$defs/McpProfileCfg" },
            "wsl_clean": { "type": "object", "additionalProperties": true, "description": "Linux guest artifact cleanup policy" },
            "clean_behavior": { "type": "object", "additionalProperties": true, "description": "Quarantine TTL and cleanup safety mode settings" },
            "governance_runtime": { "$ref": "#/$defs/GovernanceRuntimeCfg" }
        }),
    );

    let mut defs = Map::new();
    defs.insert("ThresholdsCfg".to_owned(), thresholds_def());
    defs.insert("AgentStorageGovCfg".to_owned(), agent_storage_def());
    defs.insert("GovernanceRuntimeCfg".to_owned(), governance_runtime_def());
    defs.insert(
        "StorageReclaimCfg".to_owned(),
        json!({
            "type": "object",
            "additionalProperties": true,
            "description": "Automated storage reclaim watermark and pruner bounds.",
            "properties": {
                "watermark_mode": { "type": "string", "enum": ["gb", "pct"], "description": "Volume pressure evaluation mode" },
                "wof_algorithm": { "type": "string", "enum": ["lzx", "xpress4k", "xpress8k", "xpress16k"], "description": "Cold file compression algorithm" },
                "cargo_pruner_mode": { "type": "string", "enum": ["sweep", "target_cap", "off"], "description": "Cargo artifact pruning strategy" }
            }
        }),
    );
    defs.insert(
        "McpProfileCfg".to_owned(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "description": "MCP server tool exposure and default dry-run safety profile.",
            "properties": {
                "exposure_profile": { "type": "string", "enum": ["core", "standard", "full"], "description": "Tool surface visibility profile" },
                "expose_mutations": { "type": "boolean", "description": "Expose mutating remediation and policy actions" },
                "expose_extensions": { "type": "boolean", "description": "Expose extension and companion supervision tool" },
                "default_dry_run": { "type": "boolean", "description": "Default dryRun parameter for mutating operations" },
                "summary_only_plans": { "type": "boolean", "description": "Return compact summaries for remediation plans" }
            }
        }),
    );

    json!({
        "$schema": JSON_SCHEMA_DRAFT_2020_12,
        "title": "MaintPolicyConfig",
        "description": "Host maintenance, threshold, storage reclaim, runtime, and safety policy.",
        "type": "object",
        "additionalProperties": false,
        "properties": Value::Object(props),
        "$defs": Value::Object(defs)
    })
}
