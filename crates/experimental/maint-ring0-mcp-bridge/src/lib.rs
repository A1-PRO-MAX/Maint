//! `maint-ring0-mcp-bridge`: hosted Ring1 MCP bridge with zero authoritative policy/capability
//! state, strict session/negotiation, isolated approval channel, and kernel-port adapters.

#![forbid(unsafe_code)]
#![doc(hidden)]

pub mod adapters;
pub mod approval;
pub mod provider;
pub mod router;
pub mod session;
pub mod supervisor_channel;
pub mod transport;

pub use approval::{ApprovalTemplate, KernelApprovalSink, PortApprovalSink, forward_one_approval};
pub use provider::{
    DomainProvider, ProviderRegistry, RESERVED_DOMAINS, ToolCallOutcome, ToolSpec, split_tool_name,
};
pub use router::KernelMcpBridge;
pub use session::{BRIDGE_VERSION, McpSession, SessionState};
pub use supervisor_channel::{HostSupervisorChannel, InMemoryApprovalChannel};
pub use transport::{AgentTransport, InMemoryAgentTransport, pump_once};
