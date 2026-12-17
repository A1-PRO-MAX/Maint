//! `kern.plumber` reserved domain adapter (route dispatch / stats via kernel bus).

use os_abi::Ring0ClientPort;
use os_abi::constants::{
    RING0_DOMAIN_PLUMBER, RING0_OP_PLUMBER_PUBLISH, RING0_OP_PLUMBER_SUBSCRIBE,
};
use os_wire_proto::{JsonValue, ProtoError};

use super::{KernelToolCallCtx, invoke_kernel_tool_outcome};
use crate::provider::{ToolCallOutcome, ToolSpec};

pub const TOOLS: [&str; 2] = ["kern.plumber.route", "kern.plumber.stats"];

#[must_use]
pub fn tool_specs() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            name: "kern.plumber.route".into(),
            description: "Dispatch an authenticated plumber event (never auto-approved)".into(),
            input_schema: JsonValue::object(vec![("type", JsonValue::string("object"))]),
        },
        ToolSpec {
            name: "kern.plumber.stats".into(),
            description: "Query plumber queue statistics (T0)".into(),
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
    let Some(short) = full_tool_name.strip_prefix("kern.plumber.") else {
        return Err(ProtoError::InvalidParams("not a kern.plumber tool"));
    };
    let tool_id = match short {
        "route" => RING0_OP_PLUMBER_PUBLISH,
        "stats" => RING0_OP_PLUMBER_SUBSCRIBE,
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
            domain_id: RING0_DOMAIN_PLUMBER,
            tool_id,
            tool_name: short,
            allow_preview: short == "route",
        },
        args,
    )
}
