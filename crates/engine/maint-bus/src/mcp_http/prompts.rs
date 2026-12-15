//! Static T0 read-only MCP prompt catalog for Open Telemetry Bus Streamable HTTP `/mcp`.

use serde_json::{Value, json};

pub(super) fn open_bus_prompts_list() -> Value {
    json!([
        {
            "name": "telemetry_health_brief",
            "description": "Read-only T0 telemetry digest and log health assessment over Open Bus.",
            "arguments": [
                { "name": "window", "description": "Window preset (rolling_24h, rolling_7d)", "required": false }
            ]
        },
        {
            "name": "audit_triage_readonly",
            "description": "Inspect latest cached audit verdict, runtime daemons, and warning clusters.",
            "arguments": []
        }
    ])
}

pub(super) fn open_bus_get_prompt(name: &str, args: &Value) -> Result<Value, (i64, String)> {
    match name {
        "telemetry_health_brief" => {
            let win = args
                .get("window")
                .and_then(Value::as_str)
                .unwrap_or("rolling_7d");
            Ok(json!({
                "description": "T0 telemetry brief prompt over Open Bus HTTP MCP",
                "messages": [{
                    "role": "user",
                    "content": {
                        "type": "text",
                        "text": format!("Query maint_telemetry(kind='digest', section='summary', window='{win}') and maint_observe(action='inspect', target='logs_health'), then summarize anomalies without proposing unapproved mutations.")
                    }
                }]
            }))
        }
        "audit_triage_readonly" => Ok(json!({
            "description": "T0 cached audit triage prompt over Open Bus HTTP MCP",
            "messages": [{
                "role": "user",
                "content": {
                    "type": "text",
                    "text": "Call maint_observe(action='audit', cachedOnly=true), maint_observe(action='inspect', target='daemons'), and maint_telemetry(kind='logs', section='summary'), then report concrete constraint status and log clusters."
                }
            }]
        })),
        other => Err((-32602, format!("unknown prompt `{other}`"))),
    }
}
