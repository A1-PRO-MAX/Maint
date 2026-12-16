//! `kern.gov` reserved domain adapter (policy inspect/apply, approval status; bridge holds
//! no authoritative policy state — `policy.apply` forwards validated tighten-only JSON).

use maint_ring0_abi::constants::{RING0_DOMAIN_GOV, RING0_OP_GOV_APPLY, RING0_OP_GOV_INSPECT};
use maint_ring0_abi::port::Ring0ClientPort;
use maint_ring0_wire_proto::{
    JsonValue, ProtoError, encode_tlv_items, hex_encode, parse_json_strict,
    static_policy_from_json, to_json_string_strict,
};

use super::invoke_kernel_tool_outcome;
use crate::provider::{ToolCallOutcome, ToolSpec};

pub const TOOLS: [&str; 3] = [
    "kern.gov.policy_inspect",
    "kern.gov.policy_apply",
    "kern.gov.approval_status",
];

#[must_use]
pub fn tool_specs() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            name: "kern.gov.policy_inspect".into(),
            description: "Inspect active Ring0 policy (T0)".into(),
            input_schema: JsonValue::object(vec![("type", JsonValue::string("object"))]),
        },
        ToolSpec {
            name: "kern.gov.policy_apply".into(),
            description: "Submit a tighten-only policy for kernel anti-downgrade enforcement"
                .into(),
            input_schema: JsonValue::object(vec![
                ("type", JsonValue::string("object")),
                (
                    "required",
                    JsonValue::Array(vec![JsonValue::string("policyJson")]),
                ),
            ]),
        },
        ToolSpec {
            name: "kern.gov.approval_status".into(),
            description: "Query pending approval status (T0)".into(),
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
    let Some(short) = full_tool_name.strip_prefix("kern.gov.") else {
        return Err(ProtoError::InvalidParams("not a kern.gov tool"));
    };
    let tool_id = match short {
        "policy_inspect" | "approval_status" => RING0_OP_GOV_INSPECT,
        "policy_apply" => RING0_OP_GOV_APPLY,
        _ => {
            return Err(ProtoError::Kernel(
                maint_ring0_abi::error::KernelErrorCode::UnknownOpcode,
            ));
        }
    };
    if short == "policy_apply" {
        // Strict local schema validation only; authority stays in Ring0.
        args.reject_unknown_keys(&["uri", "policyJson"])?;
        let policy_text = args
            .get("policyJson")
            .and_then(JsonValue::as_str)
            .ok_or(ProtoError::JsonMissingField("policyJson"))?;
        let policy_value = parse_json_strict(policy_text)?;
        let desc = static_policy_from_json(&policy_value)?;
        let canonical =
            to_json_string_strict(&maint_ring0_wire_proto::static_policy_to_json(&desc)?)?;
        let tlv = encode_tlv_items(&[
            (1u16, b"policy_apply".as_slice()),
            (2u16, canonical.as_bytes()),
        ])?;
        let forwarded = JsonValue::object(vec![
            ("uri", JsonValue::string("kern.gov://policy/ctl")),
            ("preEtagHash", JsonValue::u64(0)),
            ("idempotencyKey", JsonValue::u64(0)),
            ("argsTlvHex", JsonValue::string(hex_encode(&tlv))),
        ]);
        return invoke_kernel_tool_outcome(
            port,
            session_badge,
            request_id,
            RING0_DOMAIN_GOV,
            tool_id,
            "policy_apply",
            &forwarded,
            true,
        );
    }
    invoke_kernel_tool_outcome(
        port,
        session_badge,
        request_id,
        RING0_DOMAIN_GOV,
        tool_id,
        short,
        args,
        false,
    )
}
