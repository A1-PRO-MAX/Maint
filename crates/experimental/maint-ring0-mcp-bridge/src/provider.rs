//! Domain provider registry: conflict rejection, reserved-domain hijack protection.

use std::collections::BTreeMap;

use maint_ring0_wire_proto::{JsonValue, ProtoError};

/// Reserved kernel domain names that untrusted providers may never register.
pub const RESERVED_DOMAINS: [&str; 5] = ["kern", "kern.gov", "kern.ns", "kern.vfs", "kern.plumber"];

/// One tool exposed by a domain provider.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolSpec {
    pub name: String,
    pub description: String,
    pub input_schema: JsonValue,
}

/// Tool invocation outcome translated into MCP `CallToolResult` content.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolCallOutcome {
    pub content: Vec<JsonValue>,
    pub is_error: bool,
}

impl ToolCallOutcome {
    #[must_use]
    pub fn text(text: impl Into<String>) -> Self {
        Self {
            content: vec![JsonValue::object(vec![
                ("type", JsonValue::string("text")),
                ("text", JsonValue::string(text)),
            ])],
            is_error: false,
        }
    }
}

/// Domain provider contract implemented by adapters / plugins.
pub trait DomainProvider: Send {
    fn domain_name(&self) -> &str;
    fn is_reserved(&self) -> bool {
        false
    }
    fn list_tools(&self) -> Vec<ToolSpec>;
    fn call_tool(
        &mut self,
        name: &str,
        arguments: &JsonValue,
    ) -> Result<ToolCallOutcome, ProtoError>;
    fn list_resources(&self) -> Vec<(String, String)> {
        Vec::new()
    }
    fn read_resource(&mut self, _uri: &str) -> Result<JsonValue, ProtoError> {
        Err(ProtoError::InvalidParams("resource not found"))
    }
}

/// Deterministic provider registry (no duplicate domains, reserved protection).
#[derive(Default)]
pub struct ProviderRegistry {
    providers: BTreeMap<String, Box<dyn DomainProvider>>,
}

impl ProviderRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register an ordinary provider: duplicate domain or reserved-domain claim fails closed.
    pub fn register(&mut self, provider: Box<dyn DomainProvider>) -> Result<(), ProtoError> {
        let domain = provider.domain_name();
        if domain.is_empty() || domain.len() > 64 || RESERVED_DOMAINS.contains(&domain) {
            return Err(ProtoError::InvalidParams(
                "reserved or invalid provider domain",
            ));
        }
        if provider.is_reserved() {
            return Err(ProtoError::InvalidParams(
                "reserved provider requires trusted path",
            ));
        }
        if self.providers.contains_key(domain) {
            return Err(ProtoError::InvalidParams("duplicate provider domain"));
        }
        self.providers.insert(domain.to_owned(), provider);
        Ok(())
    }

    /// Register a kernel-trusted adapter provider for a reserved domain (dedup enforced).
    pub fn register_trusted(
        &mut self,
        provider: Box<dyn DomainProvider>,
    ) -> Result<(), ProtoError> {
        let domain = provider.domain_name();
        if domain.is_empty() || domain.len() > 64 {
            return Err(ProtoError::InvalidParams("invalid provider domain"));
        }
        if !provider.is_reserved() && !RESERVED_DOMAINS.contains(&domain) {
            return Err(ProtoError::InvalidParams(
                "trusted registration must be kernel domain",
            ));
        }
        if self.providers.contains_key(domain) {
            return Err(ProtoError::InvalidParams("duplicate provider domain"));
        }
        self.providers.insert(domain.to_owned(), provider);
        Ok(())
    }

    #[must_use]
    pub fn contains(&self, domain: &str) -> bool {
        self.providers.contains_key(domain)
    }

    #[must_use]
    pub fn domains(&self) -> Vec<&str> {
        self.providers.keys().map(String::as_str).collect()
    }

    /// Enumerate all tools with canonical `domain.tool` names.
    #[must_use]
    pub fn list_tools_all(&self) -> Vec<(String, ToolSpec)> {
        let mut out = Vec::new();
        for (domain, provider) in &self.providers {
            for tool in provider.list_tools() {
                let full = format!("{domain}.{}", tool.name);
                out.push((full, tool));
            }
        }
        out
    }

    /// Route `domain.tool` to the registered provider (missing domain -> `UnknownOpcode`).
    pub fn route_tool(
        &mut self,
        full_name: &str,
        arguments: &JsonValue,
    ) -> Result<ToolCallOutcome, ProtoError> {
        let (domain, tool) = split_tool_name(full_name)
            .ok_or(ProtoError::InvalidParams("tool name must be domain.tool"))?;
        if RESERVED_DOMAINS.contains(&domain) {
            return Err(ProtoError::InvalidParams(
                "reserved domain routed via kernel path",
            ));
        }
        let Some(provider) = self.providers.get_mut(domain) else {
            return Err(ProtoError::Kernel(
                maint_ring0_abi::error::KernelErrorCode::UnknownOpcode,
            ));
        };
        provider.call_tool(tool, arguments)
    }

    /// Route a resource read to the provider owning the leading domain label.
    pub fn route_resource_read(&mut self, uri: &str) -> Result<JsonValue, ProtoError> {
        let scheme_host = uri
            .split("://")
            .nth(1)
            .unwrap_or(uri)
            .split('/')
            .next()
            .unwrap_or("");
        let domain = scheme_host.split('.').next().unwrap_or(scheme_host);
        let Some(provider) = self.providers.get_mut(domain) else {
            return Err(ProtoError::InvalidParams("unknown resource domain"));
        };
        provider.read_resource(uri)
    }
}

/// Split canonical `domain.tool` names (first `.` separator only).
pub fn split_tool_name(full_name: &str) -> Option<(&str, &str)> {
    let (domain, tool) = full_name.split_once('.')?;
    if domain.is_empty() || tool.is_empty() || domain.len() > 64 || tool.len() > 128 {
        return None;
    }
    Some((domain, tool))
}
