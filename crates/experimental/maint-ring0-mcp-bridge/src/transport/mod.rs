//! Host agent transport abstraction and in-memory transport pair for deterministic tests.

use std::collections::VecDeque;

use maint_ring0_abi::port::Ring0ClientPort;
use maint_ring0_wire_proto::ApprovalTransport;

use crate::router::KernelMcpBridge;

/// Agent-facing text frame transport (separate from the approval channel by construction).
pub trait AgentTransport {
    fn send_text(&mut self, text: &str) -> Result<(), String>;
    fn recv_text(&mut self) -> Result<Option<String>, String>;
}

/// In-memory FIFO agent transport used by bridge tests and local harnesses.
#[derive(Debug, Default)]
pub struct InMemoryAgentTransport {
    inbox: VecDeque<String>,
    outbox: VecDeque<String>,
}

impl InMemoryAgentTransport {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push_inbound(&mut self, text: impl Into<String>) {
        self.inbox.push_back(text.into());
    }

    pub fn drain_outbound(&mut self) -> Vec<String> {
        self.outbox.drain(..).collect()
    }
}

impl AgentTransport for InMemoryAgentTransport {
    fn send_text(&mut self, text: &str) -> Result<(), String> {
        self.outbox.push_back(text.to_owned());
        Ok(())
    }

    fn recv_text(&mut self) -> Result<Option<String>, String> {
        Ok(self.inbox.pop_front())
    }
}

/// Pump one inbound agent text frame through the bridge and forward the response.
pub fn pump_once<P: Ring0ClientPort, A: ApprovalTransport, T: AgentTransport>(
    bridge: &mut KernelMcpBridge<P, A>,
    transport: &mut T,
) -> Result<bool, String> {
    let Some(request_text) = transport.recv_text()? else {
        return Ok(false);
    };
    if let Some(response_text) = bridge.handle_text(&request_text) {
        transport.send_text(&response_text)?;
    }
    Ok(true)
}
