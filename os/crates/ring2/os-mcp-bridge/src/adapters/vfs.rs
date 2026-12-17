//! `kern.vfs` reserved domain adapter (stat/list/read/clean forwarded to kernel bus).

use os_abi::Ring0ClientPort;
use os_abi::constants::{
    RING0_DOMAIN_VFS, RING0_OP_VFS_DELETE, RING0_OP_VFS_READ, RING0_OP_VFS_STAT,
};
use os_wire_proto::{JsonValue, ProtoError};

use super::{KernelToolCallCtx, invoke_kernel_tool_outcome};
use crate::provider::{ToolCallOutcome, ToolSpec};

pub const TOOLS: [&str; 4] = [
    "kern.vfs.stat",
    "kern.vfs.list",
    "kern.vfs.read",
    "kern.vfs.clean",
];

#[must_use]
pub fn tool_specs() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            name: "kern.vfs.stat".into(),
            description: "Stat a canonical VFS URI (T0 read-only)".into(),
            input_schema: JsonValue::object(vec![
                ("type", JsonValue::string("object")),
                ("required", JsonValue::Array(vec![JsonValue::string("uri")])),
            ]),
        },
        ToolSpec {
            name: "kern.vfs.list".into(),
            description: "List a canonical VFS directory URI (T0 read-only)".into(),
            input_schema: JsonValue::object(vec![("type", JsonValue::string("object"))]),
        },
        ToolSpec {
            name: "kern.vfs.read".into(),
            description: "Read a canonical VFS URI (T0 read-only)".into(),
            input_schema: JsonValue::object(vec![("type", JsonValue::string("object"))]),
        },
        ToolSpec {
            name: "kern.vfs.clean".into(),
            description: "Request reversible clean of a workspace URI (T1, kernel-gated)".into(),
            input_schema: JsonValue::object(vec![("type", JsonValue::string("object"))]),
        },
    ]
}

/// Forward a `kern.vfs.*` tool invocation to the kernel port (authoritative W^X/policy check).
pub fn call<P: Ring0ClientPort>(
    port: &mut P,
    session_badge: u64,
    request_id: u64,
    full_tool_name: &str,
    args: &JsonValue,
) -> Result<ToolCallOutcome, ProtoError> {
    let Some(short) = full_tool_name.strip_prefix("kern.vfs.") else {
        return Err(ProtoError::InvalidParams("not a kern.vfs tool"));
    };
    let tool_id = match short {
        "stat" => RING0_OP_VFS_STAT,
        "list" | "read" => RING0_OP_VFS_READ,
        "clean" => RING0_OP_VFS_DELETE,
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
            domain_id: RING0_DOMAIN_VFS,
            tool_id,
            tool_name: short,
            allow_preview: short == "clean",
        },
        args,
    )
}
