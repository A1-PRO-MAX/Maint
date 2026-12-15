//! Transport-agnostic framed message channel contract for MCP 2.0 & AI Agent Bus endpoints.
//!
//! Decouples the JSON-RPC / MCP protocol engine from Stdio, TCP/HTTP, Named Pipe, Unix Socket,
//! or future custom Rust-OS capability IPC / shared-memory ring-buffer channels.

use crate::mcp_contract::{McpBackendEngine, dispatch_mcp_jsonrpc_with_ctx};
use maint_core::error::MaintError;
use maint_core::exec_ctx::{ExecutionContext, ExposurePolicy};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::borrow::Cow;
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// Self-describing transport capability metadata advertised by any channel binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransportDescriptor {
    /// Open URI scheme identifying the transport medium (e.g. `"stdio"`, `"http"`, `"pipe"`, `"unix"`, `"chan"`, `"ring"`).
    pub scheme: Cow<'static, str>,
    /// True when the transport can push unsolicited server-to-client notifications.
    pub supports_server_push: bool,
    /// True when frames carry monotonic sequence IDs supporting resumable replay.
    pub supports_resumable_seq: bool,
    /// Maximum single-frame payload ceiling in bytes.
    pub max_frame_bytes: usize,
}

/// Transport-neutral JSON-RPC / notification envelope moving over [`AgentMessageChannel`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentWireFrame {
    pub payload: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<String>,
}

impl AgentWireFrame {
    #[must_use]
    pub fn json_rpc(payload: Value) -> Self {
        Self {
            payload,
            seq: None,
            session_id: None,
            protocol_version: None,
        }
    }
}

/// Pluggable transport abstraction for AI Agent protocol sessions.
///
/// Any host OS (Windows, POSIX, or a brand-new custom Rust OS with capability IPC / ring buffers)
/// can drive the full MCP 2.0 + Governance + Telemetry stack by implementing this 3-method trait.
pub trait AgentMessageChannel: Send {
    /// Receive the next inbound frame; returns `Ok(None)` cleanly on graceful EOF / close.
    fn recv_frame(&mut self) -> Result<Option<AgentWireFrame>, MaintError>;
    /// Transmit an outbound response or server notification frame.
    fn send_frame(&mut self, frame: &AgentWireFrame) -> Result<(), MaintError>;
    /// Describe the transport capabilities without assuming any OS socket/pipe/stdio primitive.
    fn transport_meta(&self) -> TransportDescriptor;
}

/// Pure in-memory [`AgentMessageChannel`] (zero OS, zero socket, zero stdio) for deterministic
/// tests, embedded agents, and custom Rust-OS bring-up verification.
#[derive(Debug, Clone)]
pub struct MemoryAgentChannel {
    descriptor: TransportDescriptor,
    inbound: VecDeque<AgentWireFrame>,
    outbound: Vec<AgentWireFrame>,
    next_seq: u64,
}

impl MemoryAgentChannel {
    #[must_use]
    pub fn new(scheme: impl Into<Cow<'static, str>>, inbound: Vec<Value>) -> Self {
        Self {
            descriptor: TransportDescriptor {
                scheme: scheme.into(),
                supports_server_push: true,
                supports_resumable_seq: true,
                max_frame_bytes: crate::MAX_MCP_STDIO_LINE_BYTES,
            },
            inbound: inbound.into_iter().map(AgentWireFrame::json_rpc).collect(),
            outbound: Vec::new(),
            next_seq: 1,
        }
    }

    #[must_use]
    pub fn outbound_frames(&self) -> &[AgentWireFrame] {
        &self.outbound
    }

    #[must_use]
    pub fn into_outbound_payloads(self) -> Vec<Value> {
        self.outbound.into_iter().map(|f| f.payload).collect()
    }
}

impl AgentMessageChannel for MemoryAgentChannel {
    fn recv_frame(&mut self) -> Result<Option<AgentWireFrame>, MaintError> {
        Ok(self.inbound.pop_front())
    }

    fn send_frame(&mut self, frame: &AgentWireFrame) -> Result<(), MaintError> {
        let mut stamped = frame.clone();
        if stamped.seq.is_none() {
            stamped.seq = Some(self.next_seq);
            self.next_seq = self.next_seq.saturating_add(1);
        }
        self.outbound.push(stamped);
        Ok(())
    }

    fn transport_meta(&self) -> TransportDescriptor {
        self.descriptor.clone()
    }
}

/// Drive a synchronous MCP 2.0 session over any [`AgentMessageChannel`] implementation.
pub fn serve_channel_sync(
    channel: &mut dyn AgentMessageChannel,
    backend: &mut dyn McpBackendEngine,
    stop: &Arc<AtomicBool>,
) -> Result<usize, MaintError> {
    let mut processed = 0usize;
    while !stop.load(Ordering::Relaxed) {
        let Some(inbound) = channel.recv_frame()? else {
            break;
        };
        let ts = maint_core::now_iso_utc();
        let op_id = maint_core::new_op_id("mcp_chan");
        let mut ctx = ExecutionContext::enter(
            None,
            Some(&op_id),
            Some(Arc::clone(stop)),
            ExposurePolicy::default(),
            None,
        );
        if let Some(resp) = dispatch_mcp_jsonrpc_with_ctx(&inbound.payload, backend, &mut ctx, &ts)
        {
            let mut out = AgentWireFrame::json_rpc(resp);
            out.session_id = inbound.session_id;
            out.protocol_version = inbound.protocol_version;
            channel.send_frame(&out)?;
        }
        processed = processed.saturating_add(1);
    }
    Ok(processed)
}
