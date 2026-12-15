//! MCP metadata, capability negotiation, and Plan 9 resource discovery/read/subscription handlers.

use alloc::borrow::ToOwned;
use alloc::format;
use alloc::vec::Vec;
use serde_json::{Value, json};

use super::{DispatchEnv, KernelMcpRouter};
use crate::frame::{
    KernelWireError, KernelWireFrame, MCP_PROTOCOL_VERSIONS, ResourcePayload,
    negotiate_protocol_version,
};
use crate::namespace::{MountFlags, NamespaceMountTable, canonicalize_kernel_uri};

impl KernelMcpRouter {
    pub(super) fn dispatch_request(
        &mut self,
        req_id: &str,
        method: &str,
        params: &Value,
        env: &mut DispatchEnv<'_>,
    ) -> Result<Vec<KernelWireFrame>, KernelWireError> {
        match method {
            "initialize" => {
                let req_ver = params.get("protocolVersion").and_then(Value::as_str);
                let negotiated = negotiate_protocol_version(req_ver);
                env.session.protocol_version = negotiated.to_owned();
                if let Some(caps) = params.get("capabilities") {
                    env.session.supports_elicitation = caps.get("elicitation").is_some();
                    env.session.supports_tasks = caps.get("tasks").is_some();
                }
                Ok(alloc::vec![KernelWireFrame::Response {
                    id: req_id.to_owned(),
                    result: Some(json!({
                        "protocolVersion": negotiated,
                        "supportedProtocolVersions": MCP_PROTOCOL_VERSIONS,
                        "serverInfo": {
                            "name": self.server_name,
                            "version": self.server_version,
                        },
                        "capabilities": {
                            "tools": { "listChanged": true },
                            "resources": { "subscribe": true, "listChanged": true },
                            "logging": {},
                            "kernelZeroPty": true,
                            "globalUniformAddressing": true,
                            "plan9Namespace": true,
                            "syntheticCtl": true,
                            "capabilityHandles": env.session.supports_cap_handles,
                        },
                        "domains": self.registered_domains(),
                    })),
                    error: None,
                }])
            }
            "ping" => Ok(alloc::vec![KernelWireFrame::Response {
                id: req_id.to_owned(),
                result: Some(json!({})),
                error: None,
            }]),
            "logging/setLevel" => {
                let lvl = params
                    .get("level")
                    .and_then(Value::as_str)
                    .unwrap_or("info");
                env.session.log_level_rank = match lvl {
                    "debug" => 0,
                    "warning" => 2,
                    "error" => 3,
                    _ => 1,
                };
                Ok(alloc::vec![KernelWireFrame::Response {
                    id: req_id.to_owned(),
                    result: Some(json!({ "ok": true, "level": lvl })),
                    error: None,
                }])
            }
            "tools/list" => {
                let tools: Vec<Value> = self
                    .tool_index
                    .values()
                    .filter(|rt| {
                        env.session
                            .namespace
                            .allows_domain(&rt.spec.domain, MountFlags::EXEC_TOOL)
                    })
                    .map(|rt| {
                        json!({
                            "name": rt.spec.name,
                            "title": rt.spec.title,
                            "description": rt.spec.description,
                            "domain": rt.spec.domain,
                            "tier": rt.spec.required_tier.as_str(),
                            "destructive": rt.spec.destructive,
                            "requiresElicitation": rt.spec.requires_elicitation,
                            "inputSchema": rt.spec.input_schema,
                            "outputSchema": rt.spec.output_schema,
                        })
                    })
                    .collect();
                Ok(alloc::vec![KernelWireFrame::Response {
                    id: req_id.to_owned(),
                    result: Some(json!({ "tools": tools })),
                    error: None,
                }])
            }
            "resources/list" => {
                let mut resources = Vec::new();
                for p in &self.providers {
                    if !env
                        .session
                        .namespace
                        .allows_domain(p.domain_id(), MountFlags::READ)
                    {
                        continue;
                    }
                    for r in p.list_resources() {
                        resources.push(json!({
                            "uri": r.uri,
                            "name": r.name,
                            "description": r.description,
                            "mimeType": r.mime_type,
                        }));
                    }
                }
                Ok(alloc::vec![KernelWireFrame::Response {
                    id: req_id.to_owned(),
                    result: Some(json!({ "resources": resources })),
                    error: None,
                }])
            }
            "resources/subscribe" => {
                let uri = params
                    .get("uri")
                    .and_then(Value::as_str)
                    .ok_or_else(|| KernelWireError::InvalidParams("missing `uri`".to_owned()))?;
                let canon = canonicalize_kernel_uri(uri)
                    .map_err(|e| KernelWireError::NamespaceDenied(format!("{e}")))?;
                env.session
                    .namespace
                    .resolve(&canon, MountFlags::EVENT_WATCH)
                    .map_err(|e| KernelWireError::NamespaceDenied(format!("{e}")))?;
                if !env.session.subscribe_uri(canon.clone()) {
                    return Err(KernelWireError::BackpressureFull {
                        capacity: crate::frame::MAX_SUBSCRIBED_URIS,
                    });
                }
                Ok(alloc::vec![KernelWireFrame::Response {
                    id: req_id.to_owned(),
                    result: Some(json!({ "subscribed": true, "uri": canon })),
                    error: None,
                }])
            }
            "resources/unsubscribe" => {
                let uri = params
                    .get("uri")
                    .and_then(Value::as_str)
                    .ok_or_else(|| KernelWireError::InvalidParams("missing `uri`".to_owned()))?;
                let removed = env.session.subscribed_uris.remove(uri);
                Ok(alloc::vec![KernelWireFrame::Response {
                    id: req_id.to_owned(),
                    result: Some(json!({ "unsubscribed": removed, "uri": uri })),
                    error: None,
                }])
            }
            "resources/write_ctl" => self.dispatch_write_ctl(req_id, params, env),
            "resources/read" => self.dispatch_read_resource(req_id, params, env),
            "tools/call" => self.dispatch_tool_call(req_id, params, env),
            other => Err(KernelWireError::MethodNotFound(other.to_owned())),
        }
    }

    fn dispatch_read_resource(
        &self,
        req_id: &str,
        params: &Value,
        env: &DispatchEnv<'_>,
    ) -> Result<Vec<KernelWireFrame>, KernelWireError> {
        let uri = params
            .get("uri")
            .and_then(Value::as_str)
            .ok_or_else(|| KernelWireError::InvalidParams("missing `uri`".to_owned()))?;
        let canon = canonicalize_kernel_uri(uri)
            .map_err(|e| KernelWireError::NamespaceDenied(format!("{e}")))?;
        let mounted = env
            .session
            .namespace
            .resolve(&canon, MountFlags::READ)
            .map_err(|e| KernelWireError::NamespaceDenied(format!("{e}")))?
            .cloned();
        let effective_uri = mounted.as_ref().map_or_else(
            || canon.clone(),
            |b| NamespaceMountTable::rewrite_uri_for_binding(&canon, b),
        );
        let provider_idx = if let Some(ref b) = mounted {
            self.providers
                .iter()
                .position(|p| p.domain_id() == b.provider_domain)
        } else {
            self.resource_index
                .get(&effective_uri)
                .or_else(|| self.resource_index.get(&canon))
                .or_else(|| self.resource_index.get(uri))
                .copied()
                .or_else(|| {
                    self.providers.iter().position(|p| {
                        p.list_resources().iter().any(|r| {
                            let base = r.uri.trim_end_matches('*');
                            effective_uri.starts_with(base)
                                || canon.starts_with(base)
                                || uri.starts_with(base)
                        })
                    })
                })
        }
        .ok_or_else(|| KernelWireError::ResourceNotFound(uri.to_owned()))?;
        let payload = self.providers[provider_idx].read_resource(&effective_uri, env.session)?;
        let mut frames = Vec::new();
        let content_json = match payload {
            ResourcePayload::Text(text) => json!({ "uri": uri, "text": text }),
            ResourcePayload::Blob(bytes) => {
                json!({ "uri": uri, "blobLen": bytes.len(), "bytes": bytes })
            }
            ResourcePayload::CapHandle(handle) => {
                let domain = self.providers[provider_idx].domain_id().to_owned();
                frames.push(KernelWireFrame::CapabilityTransfer {
                    handle: handle.clone(),
                    owner_domain: domain,
                });
                json!({ "uri": uri, "capHandle": handle })
            }
        };
        frames.push(KernelWireFrame::Response {
            id: req_id.to_owned(),
            result: Some(json!({ "contents": [content_json] })),
            error: None,
        });
        Ok(frames)
    }
}
