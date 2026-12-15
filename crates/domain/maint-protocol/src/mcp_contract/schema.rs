use serde_json::{Value, json};

/// Canonical SSOT validation for `maint_telemetry(kind, section)` across stdio MCP and Open Bus HTTP.
pub fn validate_reports_kind_section(kind: &str, section: &str) -> std::result::Result<(), String> {
    let valid: &[&str] = match kind {
        "logs" => &[
            "summary",
            "agent",
            "trace",
            "categories",
            "recent",
            "insights",
            "health",
            "all",
        ],
        "memcache" => &["summary", "kpis", "curves", "recent", "insights", "all"],
        "gc" => &[
            "summary",
            "categories",
            "daily",
            "recent",
            "insights",
            "all",
        ],
        "sessions" => &[
            "summary",
            "agent",
            "tiers",
            "reclaim",
            "subagents",
            "search",
            "archives",
            "gateway",
            "all",
        ],
        "digest" => &[
            "summary",
            "kpis",
            "curves",
            "domains",
            "insights",
            "openmetrics",
            "otlp",
            "schema",
            "all",
        ],
        other => {
            return Err(format!(
                "unknown report kind `{other}`; expected one of: logs, memcache, gc, sessions, digest"
            ));
        }
    };
    if valid.contains(&section) {
        Ok(())
    } else {
        Err(format!(
            "section `{section}` is invalid for kind `{kind}`; valid sections: {}",
            valid.join(", ")
        ))
    }
}

fn has_non_empty_str(args: &Value, key: &str) -> bool {
    args.get(key)
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty())
}

fn has_object(args: &Value, key: &str) -> bool {
    args.get(key).is_some_and(Value::is_object)
}

#[derive(Clone, Copy)]
struct ActionReqRule {
    tool: &'static str,
    actions: &'static [&'static str],
    req_strs: &'static [&'static str],
    req_objs: &'static [&'static str],
    req_value: bool,
}

const ACTION_REQ_RULES: &[ActionReqRule] = &[
    ActionReqRule {
        tool: "maint_observe",
        actions: &["inspect"],
        req_strs: &["target"],
        req_objs: &[],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_remediate",
        actions: &["apply_plan", "rollback_plan"],
        req_strs: &["planPath"],
        req_objs: &[],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_storage_policy",
        actions: &["register_zone"],
        req_strs: &[],
        req_objs: &["zone"],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_storage_policy",
        actions: &[
            "unregister_zone",
            "unregister_rule",
            "unregister_autogc_path",
        ],
        req_strs: &["id"],
        req_objs: &[],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_storage_policy",
        actions: &["register_rule"],
        req_strs: &[],
        req_objs: &["rule"],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_storage_policy",
        actions: &["register_autogc_path"],
        req_strs: &[],
        req_objs: &["autogcRule"],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_storage_policy",
        actions: &["set_wsl_policy"],
        req_strs: &[],
        req_objs: &["wslPolicy"],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_storage_policy",
        actions: &["set_autogc_policy"],
        req_strs: &[],
        req_objs: &["autogcPolicy"],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_storage_policy",
        actions: &["apply_disk_preset"],
        req_strs: &["preset"],
        req_objs: &[],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_storage_policy",
        actions: &["set_governance_policy"],
        req_strs: &[],
        req_objs: &["governancePolicy"],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_control_plane",
        actions: &["config.set"],
        req_strs: &["pointer"],
        req_objs: &[],
        req_value: true,
    },
    ActionReqRule {
        tool: "maint_control_plane",
        actions: &["config.patch"],
        req_strs: &[],
        req_objs: &[],
        req_value: true,
    },
    ActionReqRule {
        tool: "maint_control_plane",
        actions: &["config.reset_overlay"],
        req_strs: &[],
        req_objs: &[],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_control_plane",
        actions: &["net.apply_preset"],
        req_strs: &["preset"],
        req_objs: &[],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_control_plane",
        actions: &["net.register_stack"],
        req_strs: &[],
        req_objs: &["networkStack"],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_control_plane",
        actions: &["net.remove_stack"],
        req_strs: &["stackId"],
        req_objs: &[],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_control_plane",
        actions: &["tasks.register"],
        req_strs: &[],
        req_objs: &["task"],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_control_plane",
        actions: &[
            "tasks.unregister",
            "tasks.run",
            "tasks.stop",
            "tasks.enable",
            "tasks.disable",
        ],
        req_strs: &["target"],
        req_objs: &[],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_extensions",
        actions: &[
            "show",
            "toggle_adapter",
            "remove_adapter",
            "toggle_custom_measure",
            "remove_custom_measure",
            "remove_custom_marker",
            "remove_companion",
            "pause_companion",
            "resume_companion",
            "circuit_reset",
            "sync_companion",
            "stop_companion",
        ],
        req_strs: &["id"],
        req_objs: &[],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_extensions",
        actions: &["set_component_policy"],
        req_strs: &["component"],
        req_objs: &["config"],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_extensions",
        actions: &["set_session_lifecycle"],
        req_strs: &[],
        req_objs: &["sessionPolicy"],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_extensions",
        actions: &["apply_session_preset"],
        req_strs: &["preset"],
        req_objs: &[],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_extensions",
        actions: &["set_subagent_gc"],
        req_strs: &[],
        req_objs: &["subagentGcPolicy"],
        req_value: false,
    },
];

/// Action-scoped required-field pre-validation for all 6 orthogonal cluster tools before handler dispatch.
pub fn validate_clustered_action_args(
    tool_name: &str,
    action: &str,
    args: &Value,
) -> std::result::Result<(), String> {
    if tool_name == "maint_control_plane"
        && matches!(
            action,
            "config.set" | "config.patch" | "config.reset_overlay"
        )
        && !has_non_empty_str(args, "target")
        && !has_non_empty_str(args, "domain")
    {
        return Err(format!(
            "maint_control_plane action `{action}` requires non-empty `target` or `domain`"
        ));
    }
    if tool_name == "maint_observe"
        && action == "inspect"
        && args.get("target").and_then(Value::as_str) == Some("probe_candidate")
        && !has_non_empty_str(args, "path")
        && !has_object(args, "autogcRule")
        && !has_object(args, "rule")
    {
        return Err(
            "maint_observe(inspect, target=probe_candidate) requires one of: path, autogcRule, rule"
                .to_owned(),
        );
    }
    for rule in ACTION_REQ_RULES {
        if rule.tool == tool_name && rule.actions.contains(&action) {
            for &key in rule.req_strs {
                if !has_non_empty_str(args, key) {
                    return Err(format!(
                        "{tool_name} action `{action}` requires non-empty `{key}`"
                    ));
                }
            }
            for &key in rule.req_objs {
                if !has_object(args, key) {
                    return Err(format!(
                        "{tool_name} action `{action}` requires `{key}` object"
                    ));
                }
            }
            if rule.req_value && args.get("value").is_none() {
                return Err(format!("{tool_name} action `{action}` requires `value`"));
            }
        }
    }
    Ok(())
}

/// Build a canonical Draft 2020-12 `outputSchema` object from typed property tuples.
#[must_use]
pub fn build_output_schema(fields: &[(&str, &str)], required: &[&str]) -> Value {
    let mut props = serde_json::Map::with_capacity(fields.len() + 2);
    props.insert("ok".to_owned(), json!({ "type": "boolean" }));
    props.insert("truncated".to_owned(), json!({ "type": "boolean" }));
    for &(name, ty) in fields {
        let mut entry = serde_json::Map::with_capacity(1);
        entry.insert("type".to_owned(), Value::String(ty.to_owned()));
        props.insert(name.to_owned(), Value::Object(entry));
    }
    let req: Vec<Value> = if required.is_empty() {
        vec![Value::String("ok".to_owned())]
    } else {
        required
            .iter()
            .map(|r| Value::String((*r).to_owned()))
            .collect()
    };
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "required": req,
        "additionalProperties": true,
        "properties": Value::Object(props)
    })
}

pub(super) fn canonical_tool_output_schema_ref(name: &str) -> Option<&'static Value> {
    use std::sync::OnceLock;
    static OBS: OnceLock<Value> = OnceLock::new();
    static TEL: OnceLock<Value> = OnceLock::new();
    static REM: OnceLock<Value> = OnceLock::new();
    static STO: OnceLock<Value> = OnceLock::new();
    static CP: OnceLock<Value> = OnceLock::new();
    static EXT: OnceLock<Value> = OnceLock::new();
    match name {
        "maint_observe" => Some(OBS.get_or_init(|| canonical_tool_output_schema_uncached(name))),
        "maint_telemetry" => Some(TEL.get_or_init(|| canonical_tool_output_schema_uncached(name))),
        "maint_remediate" => Some(REM.get_or_init(|| canonical_tool_output_schema_uncached(name))),
        "maint_storage_policy" => {
            Some(STO.get_or_init(|| canonical_tool_output_schema_uncached(name)))
        }
        "maint_control_plane" => {
            Some(CP.get_or_init(|| canonical_tool_output_schema_uncached(name)))
        }
        "maint_extensions" => Some(EXT.get_or_init(|| canonical_tool_output_schema_uncached(name))),
        _ => None,
    }
}

/// Canonical shared `outputSchema` for any of the 6 physical cluster `maint_*` tools (used by both stdio & HTTP `/mcp`).
#[must_use]
pub fn canonical_tool_output_schema(name: &str) -> Value {
    match canonical_tool_output_schema_ref(name) {
        Some(v) => v.clone(),
        None => canonical_tool_output_schema_uncached(name),
    }
}

fn canonical_tool_output_schema_uncached(name: &str) -> Value {
    match name {
        "maint_observe" => build_output_schema(
            &[
                ("verdict", "string"),
                ("scope", "string"),
                ("constraints", "object"),
                ("triage", "object"),
                ("summary", "object"),
                ("target", "string"),
                ("version", "string"),
                ("binaryStale", "boolean"),
                ("exists", "boolean"),
                ("collisionCount", "integer"),
                ("report", "object"),
            ],
            &["ok"],
        ),
        "maint_telemetry" => build_output_schema(
            &[
                ("enabled", "boolean"),
                ("skipped", "boolean"),
                ("schemaVersion", "string"),
                ("generatedAtUtc", "string"),
                ("window", "object"),
                ("kpis", "object"),
                ("curves", "array"),
                ("domains", "object"),
                ("summary", "object"),
                ("insights", "array"),
                ("openmetrics", "string"),
                ("otlp", "object"),
                ("schema", "object"),
                ("artifacts", "object"),
                ("pushOutcome", "object"),
                ("nextCursor", "string"),
            ],
            &["ok"],
        ),
        "maint_remediate" => build_output_schema(
            &[
                ("action", "string"),
                ("dryRun", "boolean"),
                ("planPath", "string"),
                ("planId", "string"),
                ("stepCount", "integer"),
                ("estimatedMb", "number"),
                ("plan", "object"),
                ("appliedCount", "integer"),
                ("skippedCount", "integer"),
                ("restoredCount", "integer"),
                ("failedCount", "integer"),
                ("rollbackManifestPath", "string"),
                ("reclaimableGb", "number"),
                ("reclaimedMb", "number"),
                ("watermark", "string"),
                ("verdict", "string"),
            ],
            &["ok"],
        ),
        "maint_storage_policy" => build_output_schema(
            &[
                ("action", "string"),
                ("dryRun", "boolean"),
                ("persisted", "boolean"),
                ("zones", "array"),
                ("rules", "array"),
                ("candidates", "array"),
            ],
            &["ok"],
        ),
        "maint_control_plane" => build_output_schema(
            &[
                ("action", "string"),
                ("target", "string"),
                ("domain", "string"),
                ("targets", "array"),
                ("domains", "array"),
                ("dryRun", "boolean"),
                ("persisted", "boolean"),
                ("diffs", "array"),
                ("preset", "string"),
                ("hotReloadSignaled", "object"),
                ("signaled", "object"),
                ("tasks", "array"),
                ("healthyCount", "integer"),
            ],
            &["ok"],
        ),
        "maint_extensions" => build_output_schema(
            &[
                ("action", "string"),
                ("dryRun", "boolean"),
                ("persisted", "boolean"),
                ("adapters", "array"),
                ("companions", "array"),
            ],
            &["ok"],
        ),
        _ => build_output_schema(&[], &["ok"]),
    }
}
