//! `kern.ns` reserved domain adapter (namespace stat/lookup/rfork forwarded to kernel bus).

use os_abi::Ring0ClientPort;
use os_abi::constants::{RING0_DOMAIN_NS, RING0_OP_NS_RFORK, RING0_OP_NS_STAT};
use os_wire_proto::{JsonValue, ProtoError};

use super::{KernelToolCallCtx, invoke_kernel_tool_outcome};
use crate::provider::{ToolCallOutcome, ToolSpec};

pub const TOOLS: [&str; 3] = ["kern.ns.stat", "kern.ns.lookup", "kern.ns.rfork"];

#[must_use]
pub fn tool_specs() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            name: "kern.ns.stat".into(),
            description: "Redacted namespace statistics (T0)".into(),
            input_schema: JsonValue::object(vec![("type", JsonValue::string("object"))]),
        },
        ToolSpec {
            name: "kern.ns.lookup".into(),
            description: "Resolve a canonical URI to provider domain (T0)".into(),
            input_schema: JsonValue::object(vec![("type", JsonValue::string("object"))]),
        },
        ToolSpec {
            name: "kern.ns.rfork".into(),
            description: "Create a child namespace via monotonic rfork intersection".into(),
            input_schema: JsonValue::object(vec![("type", JsonValue::string("object"))]),
        },
    ]
}

pub fn call<P: Ring0ClientPort>(
    port: &mut P,
    session_badge: u64,
    request_id: u64,
    full_tool_name: &str,
    args: &JsonValue,
) -> Result<ToolCallOutcome, ProtoError> {
    let Some(short) = full_tool_name.strip_prefix("kern.ns.") else {
        return Err(ProtoError::InvalidParams("not a kern.ns tool"));
    };
    let tool_id = match short {
        "stat" | "lookup" => RING0_OP_NS_STAT,
        "rfork" => RING0_OP_NS_RFORK,
        _ => {
            return Err(ProtoError::Kernel(
                os_abi::error::KernelErrorCode::UnknownOpcode,
            ));
        }
    };
    invoke_kernel_tool_outcome(
        port,
        &KernelToolCallCtx {
            session_badge,
            request_id,
            domain_id: RING0_DOMAIN_NS,
            tool_id,
            tool_name: short,
            allow_preview: short == "rfork",
        },
        args,
    )
}
