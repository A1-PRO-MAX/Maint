use serde_json::{Value, json};

pub(in crate::mcp) fn get_mcp_prompt(
    name: &str,
    args: &Value,
    expose_mutations: bool,
) -> std::result::Result<Value, (i64, String)> {
    if !args.is_null() && !args.is_object() {
        return Err((-32602, "prompt `arguments` must be an object".to_owned()));
    }
    match name {
        "maint_routine_checkup" => {
            let scope = match args.get("scope") {
                None | Some(Value::Null) => "Quick",
                Some(Value::String(s))
                    if matches!(
                        s.as_str(),
                        "Quick" | "Full" | "Security" | "Network" | "Context"
                    ) =>
                {
                    s.as_str()
                }
                Some(_) => {
                    return Err((
                        -32602,
                        "prompt argument `scope` must be one of Quick|Full|Security|Network|Context"
                            .to_owned(),
                    ));
                }
            };
            let step3 = if expose_mutations {
                "3. Review findings and build a plan via `maint_remediate(action='plan', target='all', summaryOnly=true)` before asking user approval for `maint_remediate(action='apply_plan')`."
            } else {
                "3. Review findings and generate a dry-run plan via `maint_remediate(action='plan', target='all', summaryOnly=true)` (read-only mode active; mutations are disabled)."
            };
            Ok(json!({
                "description": "Safe host checkup workflow",
                "messages": [{
                    "role": "user",
                    "content": {
                        "type": "text",
                        "text": format!("1. Call `maint_observe(action='audit', scope='{scope}')`.\n2. Read `maint://analytics/sessions` or call `maint_telemetry(kind='sessions')` if AI session stores need inspection.\n{step3}")
                    }
                }]
            }))
        }
        "maint_disk_triage" => {
            let body = if expose_mutations {
                "1. Call `maint_telemetry(kind='storage_reclaim', section='insights')` and inspect `maint://reports/autogc-latest`.\n2. Preview recoverable items safely with `maint_remediate(action='storage_reclaim', dryRun=true)`.\n3. Register missing custom project/cache dirs with `maint_storage_policy` (`dryRun=true` preview first) or generate a fingerprinted plan with `maint_remediate(action='plan')`."
            } else {
                "1. Call `maint_telemetry(kind='storage_reclaim', section='insights')` and inspect `maint://reports/autogc-latest`.\n2. Inspect host capabilities and generate a dry-run remediation plan with `maint_remediate(action='plan', target='storage_reclaim', summaryOnly=true)` (read-only mode active; mutations are disabled)."
            };
            Ok(json!({
                "description": "Dev Drive & System Drive disk triage workflow",
                "messages": [{
                    "role": "user",
                    "content": {
                        "type": "text",
                        "text": body
                    }
                }]
            }))
        }
        _ => Err((-32602, format!("unknown prompt `{name}`"))),
    }
}
