//! Pluggable [`McpDomainProvider`] registry & [`KernelMcpRouter`] with mandatory
//! linear [`KernelPermit`] OCap pre-dispatch middleware and Server-Initiated `elicitation/create`.

use alloc::borrow::ToOwned;
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use maint_governance_core::{
    ApprovalFlags, ExposureTier, GovernanceLedgerPort, IdempotencyLedger, IdempotencyLookup,
    KernelGovernancePdp, KernelPermit, KernelPolicyPort, KernelRequest, MonotonicClockPort,
    OcapRequestMeta, canonical_args_sha256,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::frame::{
    CapHandle, ElicitationDecision, JsonRpcError, KernelWireError, KernelWireFrame,
    MCP_PROTOCOL_VERSIONS, ResourcePayload, SessionCapabilities, negotiate_protocol_version,
};
use crate::transport::KernelMcpTransport;

/// Declarative tool descriptor exported by any pluggable [`McpDomainProvider`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpToolSpec {
    pub name: String,
    pub domain: String,
    pub title: String,
    pub description: String,
    pub required_tier: ExposureTier,
    pub destructive: bool,
    pub requires_elicitation: bool,
    pub input_schema: Value,
    pub output_schema: Value,
}

/// Declarative resource descriptor exported by any pluggable [`McpDomainProvider`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpResourceSpec {
    pub uri: String,
    pub name: String,
    pub description: String,
    pub mime_type: String,
}

/// Structured tool invocation output returned by a [`McpDomainProvider`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpDomainToolOutput {
    pub structured: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cap_handle: Option<CapHandle>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_uri: Option<String>,
}

/// Open domain provider trait: any OS subsystem (`kern.proc`, `kern.mem`, `kern.vfs`, `kern.cap`,
/// `maint.observe`, etc.) implements this trait to mount onto [`KernelMcpRouter`].
pub trait McpDomainProvider {
    fn domain_id(&self) -> &str;
    fn list_tools(&self) -> Vec<McpToolSpec>;
    fn list_resources(&self) -> Vec<McpResourceSpec>;

    /// Execute a tool. For `required_tier >= T1`, [`KernelMcpRouter`] ALWAYS mints and passes
    /// `Some(KernelPermit)`; the provider MUST consume the linear permit before mutating state.
    fn call_tool(
        &mut self,
        tool_name: &str,
        args: &Value,
        session: &SessionCapabilities,
        permit: Option<KernelPermit>,
    ) -> Result<McpDomainToolOutput, KernelWireError>;

    fn read_resource(
        &self,
        uri: &str,
        session: &SessionCapabilities,
    ) -> Result<ResourcePayload, KernelWireError>;
}

struct DispatchEnv<'a> {
    session: &'a mut SessionCapabilities,
    policy: &'a dyn KernelPolicyPort,
    ledger: &'a dyn GovernanceLedgerPort,
    clock: &'a dyn MonotonicClockPort,
}

struct RegisteredTool {
    provider_idx: usize,
    spec: McpToolSpec,
}

/// Strict Zero-PTY Global-MCP router with mandatory OCap [`KernelGovernancePdp`] pre-dispatch
/// middleware, per-session capabilities, idempotency deduplication, and `elicitation/create`.
pub struct KernelMcpRouter {
    server_name: String,
    server_version: String,
    providers: Vec<Box<dyn McpDomainProvider>>,
    tool_index: BTreeMap<String, RegisteredTool>,
    resource_index: BTreeMap<String, usize>,
    idempotency: IdempotencyLedger,
    decision_seq: u64,
}

impl KernelMcpRouter {
    #[must_use]
    pub fn new(server_name: &str, server_version: &str) -> Self {
        Self {
            server_name: server_name.to_owned(),
            server_version: server_version.to_owned(),
            providers: Vec::new(),
            tool_index: BTreeMap::new(),
            resource_index: BTreeMap::new(),
            idempotency: IdempotencyLedger::default(),
            decision_seq: 0,
        }
    }

    /// Mount a pluggable [`McpDomainProvider`] onto this router, indexing all its tools & resources.
    pub fn register_provider(&mut self, provider: Box<dyn McpDomainProvider>) {
        let idx = self.providers.len();
        for tool in provider.list_tools() {
            self.tool_index.insert(
                tool.name.clone(),
                RegisteredTool {
                    provider_idx: idx,
                    spec: tool,
                },
            );
        }
        for res in provider.list_resources() {
            self.resource_index.insert(res.uri, idx);
        }
        self.providers.push(provider);
    }

    #[must_use]
    pub fn registered_domains(&self) -> Vec<&str> {
        self.providers.iter().map(|p| p.domain_id()).collect()
    }

    #[must_use]
    pub fn list_all_tools(&self) -> Vec<&McpToolSpec> {
        self.tool_index.values().map(|rt| &rt.spec).collect()
    }

    /// Pump one inbound frame from `transport` and emit response/elicitation/capability frames.
    pub fn poll_once(
        &mut self,
        transport: &mut dyn KernelMcpTransport,
        session: &mut SessionCapabilities,
        policy: &dyn KernelPolicyPort,
        ledger: &dyn GovernanceLedgerPort,
        clock: &dyn MonotonicClockPort,
    ) -> Result<bool, KernelWireError> {
        let Some(frame) = transport.try_recv_frame() else {
            return Ok(false);
        };
        let out_frames = self.handle_frame(frame, session, policy, ledger, clock);
        for f in out_frames {
            transport.send_frame(f)?;
        }
        Ok(true)
    }

    /// Process a single [`KernelWireFrame`] deterministically, returning zero or more outbound frames.
    pub fn handle_frame(
        &mut self,
        frame: KernelWireFrame,
        session: &mut SessionCapabilities,
        policy: &dyn KernelPolicyPort,
        ledger: &dyn GovernanceLedgerPort,
        clock: &dyn MonotonicClockPort,
    ) -> Vec<KernelWireFrame> {
        match frame {
            KernelWireFrame::Notification { method, params } => {
                if method == "notifications/cancelled"
                    && let Some(req_id) = params.get("requestId").and_then(Value::as_str)
                {
                    session.cancel_request(req_id);
                }
                Vec::new()
            }
            KernelWireFrame::ElicitationResponse { id, decision, .. } => {
                if decision == ElicitationDecision::Accept {
                    session.approve_elicitation(&id);
                }
                Vec::new()
            }
            KernelWireFrame::Request { id, method, params } => {
                if session.is_cancelled(&id) {
                    return alloc::vec![KernelWireFrame::Response {
                        id,
                        result: None,
                        error: Some(JsonRpcError {
                            code: -32800,
                            message: "request cancelled prior to dispatch".to_owned(),
                            data: None,
                        }),
                    }];
                }
                let mut env = DispatchEnv {
                    session,
                    policy,
                    ledger,
                    clock,
                };
                match self.dispatch_request(&id, &method, &params, &mut env) {
                    Ok(mut frames) => {
                        if frames.is_empty() {
                            frames.push(KernelWireFrame::Response {
                                id,
                                result: Some(json!({ "ok": true })),
                                error: None,
                            });
                        }
                        frames
                    }
                    Err(KernelWireError::ElicitationRequired {
                        elicitation_id,
                        action,
                    }) => alloc::vec![
                        KernelWireFrame::ElicitationRequest {
                            id: elicitation_id.clone(),
                            action: action.clone(),
                            message: format!(
                                "Kernel governance requires explicit approval for `{action}`"
                            ),
                            requested_schema: json!({
                                "type": "object",
                                "properties": { "confirm": { "type": "boolean" } },
                                "required": ["confirm"]
                            }),
                            timeout_ms: 30_000,
                        },
                        KernelWireFrame::Response {
                            id,
                            result: None,
                            error: Some(JsonRpcError {
                                code: -32003,
                                message: format!(
                                    "elicitation `{elicitation_id}` pending for `{action}`"
                                ),
                                data: Some(json!({
                                    "elicitationId": elicitation_id,
                                    "action": action,
                                })),
                            }),
                        },
                    ],
                    Err(err) => alloc::vec![KernelWireFrame::Response {
                        id,
                        result: None,
                        error: Some(JsonRpcError {
                            code: err.jsonrpc_code(),
                            message: format!("{err}"),
                            data: None,
                        }),
                    }],
                }
            }
            KernelWireFrame::Response { .. }
            | KernelWireFrame::ElicitationRequest { .. }
            | KernelWireFrame::CapabilityTransfer { .. } => Vec::new(),
        }
    }

    fn dispatch_request(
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
                            "resources": { "subscribe": false, "listChanged": true },
                            "logging": {},
                            "kernelZeroPty": true,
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
            "resources/read" => {
                let uri = params
                    .get("uri")
                    .and_then(Value::as_str)
                    .ok_or_else(|| KernelWireError::InvalidParams("missing `uri`".to_owned()))?;
                let provider_idx = self
                    .resource_index
                    .get(uri)
                    .copied()
                    .or_else(|| {
                        // Prefix-match fallback for dynamic kernel resource URIs (`kern://vfs/...`)
                        self.providers.iter().position(|p| {
                            p.list_resources().iter().any(|r| {
                                let base = r.uri.trim_end_matches('*');
                                uri.starts_with(base)
                            })
                        })
                    })
                    .ok_or_else(|| KernelWireError::ResourceNotFound(uri.to_owned()))?;
                let payload = self.providers[provider_idx].read_resource(uri, env.session)?;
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
            "tools/call" => self.dispatch_tool_call(req_id, params, env),
            other => Err(KernelWireError::MethodNotFound(other.to_owned())),
        }
    }

    fn dispatch_tool_call(
        &mut self,
        req_id: &str,
        params: &Value,
        env: &DispatchEnv<'_>,
    ) -> Result<Vec<KernelWireFrame>, KernelWireError> {
        let session = &*env.session;
        let policy = env.policy;
        let ledger = env.ledger;
        let clock = env.clock;
        let tool_name = params
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| KernelWireError::InvalidParams("missing tool `name`".to_owned()))?;
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));

        let (provider_idx, spec) = self
            .tool_index
            .get(tool_name)
            .map(|rt| (rt.provider_idx, rt.spec.clone()))
            .ok_or_else(|| KernelWireError::ToolNotFound(tool_name.to_owned()))?;

        let canonical_args = serde_json::to_string(&args).unwrap_or_else(|_| "{}".to_owned());
        let args_sha = canonical_args_sha256(tool_name, &canonical_args);

        let idem_key = args
            .get("idempotencyKey")
            .and_then(Value::as_str)
            .map(str::to_owned);
        if let Some(ref ik) = idem_key {
            match self.idempotency.lookup(ik, &args_sha) {
                IdempotencyLookup::Fresh => {}
                IdempotencyLookup::Replay(receipt) => {
                    return Ok(alloc::vec![KernelWireFrame::Response {
                        id: req_id.to_owned(),
                        result: Some(json!({
                            "idempotentReplay": true,
                            "receipt": receipt,
                        })),
                        error: None,
                    }]);
                }
                IdempotencyLookup::Conflict {
                    key,
                    prior_args_sha256,
                } => {
                    return Err(KernelWireError::IdempotencyConflict(format!(
                        "idempotency key `{key}` already used with args hash `{prior_args_sha256}`"
                    )));
                }
            }
        }

        // Extract optional target URI list from arguments (`targetUri` or `targetUris`).
        let mut target_uris: Vec<String> = Vec::new();
        if let Some(u) = args.get("targetUri").and_then(Value::as_str) {
            target_uris.push(u.to_owned());
        }
        if let Some(arr) = args.get("targetUris").and_then(Value::as_array) {
            for v in arr {
                if let Some(u) = v.as_str() {
                    target_uris.push(u.to_owned());
                }
            }
        }

        let permit_opt = if spec.required_tier != ExposureTier::T0ReadOnly {
            let dry_run = args
                .get("dryRun")
                .and_then(Value::as_bool)
                .unwrap_or(session.default_dry_run);
            let approve = args
                .get("approve")
                .and_then(Value::as_bool)
                .unwrap_or(false);

            // Server-Initiated Elicitation gate for high-risk tools before PDP permit minting.
            if spec.requires_elicitation && !dry_run && approve && session.supports_elicitation {
                let elic_id = args
                    .get("elicitationId")
                    .and_then(Value::as_str)
                    .map_or_else(|| format!("elic-{tool_name}-{req_id}"), str::to_owned);
                if !session.is_elicitation_approved(&elic_id) {
                    return Err(KernelWireError::ElicitationRequired {
                        elicitation_id: elic_id,
                        action: tool_name.to_owned(),
                    });
                }
            }

            self.decision_seq = self.decision_seq.saturating_add(1);
            let decision_id = format!("kgov-{:06}", self.decision_seq);
            let pre_etag = args.get("preconditionEtag").and_then(Value::as_str);
            let act_etag = args.get("actualEtag").and_then(Value::as_str);
            let est_bytes = args
                .get("estimatedBytes")
                .and_then(Value::as_u64)
                .unwrap_or(0);

            let gov_req = KernelRequest {
                decision_id: &decision_id,
                op_id: req_id,
                trace_id: &session.session_id,
                action_name: tool_name,
                required_tier: spec.required_tier,
                session_max_tier: session.max_tier,
                req_flags: ApprovalFlags { dry_run, approve },
                session_flags: ApprovalFlags {
                    dry_run: false,
                    approve: session.session_approved,
                },
                target_uris: &target_uris,
                destructive: spec.destructive,
                requires_safelist: true,
            };
            let meta = OcapRequestMeta {
                principal: session.principal.clone(),
                budget: session.active_budget,
                args_sha256: Some(&args_sha),
                precondition_etag: pre_etag,
                actual_etag: act_etag,
                estimated_bytes: est_bytes,
                permit_ttl_secs: None,
            };
            let permit = KernelGovernancePdp::authorize(policy, ledger, clock, &gov_req, &meta)
                .map_err(|e| KernelWireError::GovernanceDenied(format!("{e}")))?;
            Some(permit)
        } else {
            None
        };

        let permit_decision_id = permit_opt.as_ref().map(|p| p.decision_id().to_owned());
        let output =
            self.providers[provider_idx].call_tool(tool_name, &args, session, permit_opt)?;

        if let (Some(ik), Some(did)) = (idem_key, permit_decision_id) {
            self.idempotency.record(
                ik,
                args_sha,
                maint_governance_core::KernelConsumedReceipt {
                    decision_id: did,
                    op_id: req_id.to_owned(),
                    action_name: tool_name.to_owned(),
                    principal_id: session.principal.principal_id.clone(),
                    consumed_epoch_secs: clock.now_epoch_secs(),
                },
            );
        }

        let mut frames = Vec::new();
        if let Some(ref handle) = output.cap_handle {
            frames.push(KernelWireFrame::CapabilityTransfer {
                handle: handle.clone(),
                owner_domain: spec.domain,
            });
        }
        frames.push(KernelWireFrame::Response {
            id: req_id.to_owned(),
            result: Some(json!({
                "structuredContent": output.structured,
                "capHandle": output.cap_handle,
                "resourceUri": output.resource_uri,
            })),
            error: None,
        });
        Ok(frames)
    }
}
