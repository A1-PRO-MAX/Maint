//! Tool-call routing: kernel reserved-domain adapters vs provider registry (no local
//! capability/policy authority; Ring0 validates every bus request).

use maint_ring0_abi::port::Ring0ClientPort;
use maint_ring0_wire_proto::{JsonValue, ProtoError};

use crate::adapters;
use crate::provider::{ProviderRegistry, ToolCallOutcome};

/// Route a full `domain.tool` call: reserved `kern.*` domains go to kernel-port adapters,
/// all other domains go to the provider registry with reserved-hijack rejection.
pub fn route_tool_call<P: Ring0ClientPort>(
    registry: &mut ProviderRegistry,
    port: &mut P,
    session_badge: u64,
    request_id: u64,
    full_name: &str,
    arguments: &JsonValue,
) -> Result<ToolCallOutcome, ProtoError> {
    if full_name.starts_with("kern.vfs.") {
        return adapters::vfs::call(port, session_badge, request_id, full_name, arguments);
    }
    if full_name.starts_with("kern.ns.") {
        return adapters::kern_ns::call(port, session_badge, request_id, full_name, arguments);
    }
    if full_name.starts_with("kern.gov.") {
        return adapters::gov_domain::call(port, session_badge, request_id, full_name, arguments);
    }
    if full_name.starts_with("kern.plumber.") {
        return adapters::plumber::call(port, session_badge, request_id, full_name, arguments);
    }
    if full_name.starts_with("kern.") {
        return Err(ProtoError::Kernel(
            maint_ring0_abi::error::KernelErrorCode::UnknownOpcode,
        ));
    }
    registry.route_tool(full_name, arguments)
}

/// All reserved kernel adapter tools with canonical full names.
#[must_use]
pub fn reserved_tools() -> Vec<(String, crate::provider::ToolSpec)> {
    let mut out = Vec::new();
    for spec in adapters::vfs::tool_specs() {
        out.push((spec.name.clone(), spec));
    }
    for spec in adapters::kern_ns::tool_specs() {
        out.push((spec.name.clone(), spec));
    }
    for spec in adapters::gov_domain::tool_specs() {
        out.push((spec.name.clone(), spec));
    }
    for spec in adapters::plumber::tool_specs() {
        out.push((spec.name.clone(), spec));
    }
    out
}

/// Resource read routing: reserved `kern.*` resources are forwarded to the kernel bus,
/// ordinary resources go to the provider registry.
pub fn route_resource_read<P: Ring0ClientPort>(
    registry: &mut ProviderRegistry,
    port: &mut P,
    session_badge: u64,
    request_id: u64,
    uri: &str,
) -> Result<JsonValue, ProtoError> {
    if uri.starts_with("kern.") {
        let args = JsonValue::object(vec![("uri", JsonValue::string(uri))]);
        let outcome = match uri.split("://").nth(1).unwrap_or("") {
            s if s.starts_with("vfs") => {
                adapters::vfs::call(port, session_badge, request_id, "kern.vfs.read", &args)?
            }
            s if s.starts_with("ns") => {
                adapters::kern_ns::call(port, session_badge, request_id, "kern.ns.lookup", &args)?
            }
            s if s.starts_with("gov") => adapters::gov_domain::call(
                port,
                session_badge,
                request_id,
                "kern.gov.policy_inspect",
                &args,
            )?,
            s if s.starts_with("plumber") => adapters::plumber::call(
                port,
                session_badge,
                request_id,
                "kern.plumber.stats",
                &args,
            )?,
            _ => {
                return Err(ProtoError::Kernel(
                    maint_ring0_abi::error::KernelErrorCode::UnknownOpcode,
                ));
            }
        };
        return Ok(JsonValue::object(vec![
            ("uri", JsonValue::string(uri)),
            ("mimeType", JsonValue::string("application/json")),
            ("content", JsonValue::Array(outcome.content)),
        ]));
    }
    registry.route_resource_read(uri)
}
