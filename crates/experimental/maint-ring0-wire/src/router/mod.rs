//! Pluggable [`McpDomainProvider`] registry & [`KernelMcpRouter`] with mandatory
//! linear [`KernelPermit`] OCap pre-dispatch middleware, Plan 9 synthetic `/ctl`, and elicitation.

mod ctl_9p;
mod dispatch_meta;
mod kern_ns;
mod tool_call;

use alloc::borrow::ToOwned;
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use maint_governance_core::{
    ExposureTier, GovernanceLedgerPort, IdempotencyLedger, KernelPermit, KernelPolicyPort,
    MonotonicClockPort,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::cap_table::CapTable;
use crate::elicitation::NonPreemptiveElicitationQueue;
use crate::frame::{
    CapHandle, JsonRpcError, KernelWireError, KernelWireFrame, ResourcePayload, SessionCapabilities,
};
use crate::transport::KernelMcpTransport;

use self::tool_call::{encode_hex_bytes, parse_hex_16, parse_hex_32};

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

/// Open domain provider trait: any OS subsystem implements this trait to mount onto [`KernelMcpRouter`].
pub trait McpDomainProvider {
    fn domain_id(&self) -> &str;
    fn list_tools(&self) -> Vec<McpToolSpec>;
    fn list_resources(&self) -> Vec<McpResourceSpec>;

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

    fn write_ctl(
        &mut self,
        uri: &str,
        _payload: &Value,
        _session: &SessionCapabilities,
        _permit: KernelPermit,
    ) -> Result<McpDomainToolOutput, KernelWireError> {
        Err(KernelWireError::ResourceNotFound(uri.to_owned()))
    }
}

pub(super) struct DispatchEnv<'a> {
    pub(super) session: &'a mut SessionCapabilities,
    pub(super) policy: &'a dyn KernelPolicyPort,
    pub(super) ledger: &'a dyn GovernanceLedgerPort,
    pub(super) clock: &'a dyn MonotonicClockPort,
}

pub(super) struct RegisteredTool {
    pub(super) provider_idx: usize,
    pub(super) spec: McpToolSpec,
}

/// Strict Zero-PTY Global-MCP router with mandatory OCap PDP pre-dispatch middleware,
/// per-session capabilities, seL4 CDT [`CapTable`], idempotency, and elicitation queue.
pub struct KernelMcpRouter {
    pub(super) server_name: String,
    pub(super) server_version: String,
    pub(super) providers: Vec<Box<dyn McpDomainProvider>>,
    pub(super) tool_index: BTreeMap<String, RegisteredTool>,
    pub(super) resource_index: BTreeMap<String, usize>,
    pub(super) idempotency: IdempotencyLedger,
    pub(super) elicitation_queue: NonPreemptiveElicitationQueue,
    pub(super) cap_table: CapTable,
    pub(super) decision_seq: u64,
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
            elicitation_queue: NonPreemptiveElicitationQueue::default(),
            cap_table: CapTable::default(),
            decision_seq: 0,
        }
    }

    #[must_use]
    pub fn cap_table(&self) -> &CapTable {
        &self.cap_table
    }

    pub fn cap_table_mut(&mut self) -> &mut CapTable {
        &mut self.cap_table
    }

    #[must_use]
    pub fn elicitation_queue(&self) -> &NonPreemptiveElicitationQueue {
        &self.elicitation_queue
    }

    pub fn elicitation_queue_mut(&mut self) -> &mut NonPreemptiveElicitationQueue {
        &mut self.elicitation_queue
    }

    #[must_use]
    pub fn emit_resource_updated(
        &self,
        session: &SessionCapabilities,
        uri: &str,
        revision: u64,
    ) -> Option<KernelWireFrame> {
        if session.subscribed_uris.contains(uri) {
            Some(KernelWireFrame::Notification {
                method: "notifications/resources/updated".to_owned(),
                params: json!({ "uri": uri, "revision": revision }),
            })
        } else {
            None
        }
    }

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
            KernelWireFrame::ElicitationResponse {
                id,
                decision,
                content,
            } => {
                let now_u64 = u64::try_from(clock.now_epoch_secs()).unwrap_or(0);
                let args_sha = content
                    .as_ref()
                    .and_then(|v| v.get("argsSha256"))
                    .and_then(Value::as_str)
                    .and_then(parse_hex_32)
                    .unwrap_or([0u8; 32]);
                let nonce = content
                    .as_ref()
                    .and_then(|v| v.get("confirmNonce"))
                    .and_then(Value::as_str)
                    .and_then(parse_hex_16)
                    .unwrap_or([0u8; 16]);
                let _ = self
                    .elicitation_queue
                    .respond(&id, decision, args_sha, nonce, now_u64);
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
                    }) => {
                        let (args_sha_hex, nonce_hex) = self
                            .elicitation_queue
                            .get(&elicitation_id)
                            .map(|p| {
                                (
                                    encode_hex_bytes(&p.args_sha256),
                                    encode_hex_bytes(&p.confirm_nonce),
                                )
                            })
                            .unwrap_or_default();
                        alloc::vec![
                            KernelWireFrame::ElicitationRequest {
                                id: elicitation_id.clone(),
                                action: action.clone(),
                                message: format!(
                                    "Kernel governance requires explicit approval for `{action}`"
                                ),
                                requested_schema: json!({
                                    "type": "object",
                                    "properties": {
                                        "confirm": { "type": "boolean" },
                                        "argsSha256": { "const": args_sha_hex },
                                        "confirmNonce": { "const": nonce_hex }
                                    },
                                    "required": ["confirm", "argsSha256", "confirmNonce"]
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
                                        "argsSha256": args_sha_hex,
                                        "confirmNonce": nonce_hex,
                                    })),
                                }),
                            },
                        ]
                    }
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
}
