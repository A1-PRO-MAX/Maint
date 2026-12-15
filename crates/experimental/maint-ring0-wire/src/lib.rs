//! Bare-metal `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` Global-MCP OS Kernel Wire & Router.
//!
//! Provides a strict Zero-PTY, capability-governed MCP 2026-07-28 / 2025-11-25 control plane
//! designed for future native Rust OS kernels where every OS subsystem registers as a typed
//! [`McpDomainProvider`] behind [`KernelMcpRouter`]'s mandatory linear [`maint_governance_core::KernelPermit`] middleware.

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

extern crate alloc;

pub mod cap_table;
pub mod elicitation;
pub mod frame;
pub mod namespace;
pub mod plumber;
pub mod router;
pub mod shm_ring;
pub mod transport;
pub mod typed_dispatch;

pub use cap_table::{CapSlotEntry, CapTable, CapTableError, DEFAULT_CAP_TABLE_CAPACITY};
pub use elicitation::{
    DEFAULT_MAX_PENDING_ELICITATIONS, ElicitationQueueError, ElicitationState,
    NonPreemptiveElicitationQueue, PendingElicitation,
};
pub use frame::{
    CAP_RIGHT_ALL, CAP_RIGHT_MAP, CAP_RIGHT_READ, CAP_RIGHT_TRANSFER, CAP_RIGHT_WRITE, CapHandle,
    ElicitationDecision, JsonRpcError, KernelWireError, KernelWireFrame, MAX_CANCELLED_REQUEST_IDS,
    MAX_SUBSCRIBED_URIS, MCP_PROTOCOL_VERSIONS, ResourcePayload, SessionCapabilities,
    negotiate_protocol_version,
};
pub use namespace::{
    ForkNamespaceMode, MAX_NAMESPACE_MOUNTS, MountBinding, MountFlags, MountOrder, NamespaceError,
    NamespaceMountTable, canonicalize_kernel_uri,
};
pub use plumber::{
    MAX_PLUMB_HOPS, MAX_PLUMB_RULES, McpPlumberRouter, PlumbDelivery, PlumbError, PlumbMessage,
    PlumbRule,
};
pub use router::{
    KernelMcpRouter, McpDomainProvider, McpDomainToolOutput, McpResourceSpec, McpToolSpec,
};
pub use shm_ring::{ByteSliceShmRing, ShmRingError};
pub use transport::{KernelMcpTransport, RingBufferKernelTransport};
pub use typed_dispatch::{GovernanceControlDomainProvider, Ring0GovernanceGate};
