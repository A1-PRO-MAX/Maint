//! Host agent transport abstraction for deterministic request/response pumping.

use os_abi::Ring0ClientPort;
use os_wire_proto::ApprovalTransport;

use crate::router::KernelMcpBridge;

/// Agent-facing text frame transport (separate from the approval channel by construction).
pub trait AgentTransport {
    fn send_text(&mut self, text: &str) -> Result<(), String>;
    fn recv_text(&mut self) -> Result<Option<String>, String>;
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
