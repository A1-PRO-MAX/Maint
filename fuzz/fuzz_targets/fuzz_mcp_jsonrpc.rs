#![no_main]

use libfuzzer_sys::fuzz_target;
use maint_protocol::mcp_contract::{
    negotiate_mcp_protocol_version, paginate_mcp_array, parse_maint_resource_uri,
    validate_clustered_action_args,
};

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = parse_maint_resource_uri(s);
        let _ = negotiate_mcp_protocol_version(s);
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(s) {
            let act = val
                .get("action")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let _ = validate_clustered_action_args("maint_observe", act, &val);
            let _ = validate_clustered_action_args("maint_remediate", act, &val);
            let _ = paginate_mcp_array(val, Some(s), 16);
        }
    }
});
