//! Bare-metal `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` Global-MCP OS Kernel Wire & Router.
//!
//! Provides a strict Zero-PTY, capability-governed MCP 2026-07-28 / 2025-11-25 control plane
//! designed for future native Rust OS kernels where every OS subsystem registers as a typed
//! [`McpDomainProvider`] behind [`KernelMcpRouter`]'s mandatory linear [`maint_governance_core::KernelPermit`] middleware.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod frame;
pub mod router;
pub mod transport;

pub use frame::{
    CAP_RIGHT_ALL, CAP_RIGHT_MAP, CAP_RIGHT_READ, CAP_RIGHT_TRANSFER, CAP_RIGHT_WRITE, CapHandle,
    ElicitationDecision, JsonRpcError, KernelWireError, KernelWireFrame, MCP_PROTOCOL_VERSIONS,
    ResourcePayload, SessionCapabilities, negotiate_protocol_version,
};
pub use router::{
    KernelMcpRouter, McpDomainProvider, McpDomainToolOutput, McpResourceSpec, McpToolSpec,
};
pub use transport::{KernelMcpTransport, RingBufferKernelTransport};
