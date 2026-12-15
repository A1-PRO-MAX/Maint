//! Full-duplex `#![no_std]` + `alloc` kernel MCP wire frames, zero-copy [`CapHandle`]
//! capability descriptors, and scoped [`SessionCapabilities`].

use crate::namespace::NamespaceMountTable;
use alloc::borrow::ToOwned;
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use maint_governance_core::{BlastRadiusBudget, ExposureTier, PrincipalContext};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Supported MCP protocol versions ordered newest-first.
pub const MCP_PROTOCOL_VERSIONS: [&str; 3] = ["2026-07-28", "2025-11-25", "2025-06-18"];

/// Negotiate the highest mutually supported MCP protocol version (defaults to latest when unknown).
#[must_use]
pub fn negotiate_protocol_version(requested: Option<&str>) -> &'static str {
    if let Some(req) = requested {
        for &supported in &MCP_PROTOCOL_VERSIONS {
            if supported == req {
                return supported;
            }
        }
    }
    MCP_PROTOCOL_VERSIONS[0]
}

/// Capability handle rights bitmask constants (`CapHandle::rights`).
pub const CAP_RIGHT_READ: u32 = 1 << 0;
pub const CAP_RIGHT_WRITE: u32 = 1 << 1;
pub const CAP_RIGHT_MAP: u32 = 1 << 2;
pub const CAP_RIGHT_TRANSFER: u32 = 1 << 3;
pub const CAP_RIGHT_ALL: u32 =
    CAP_RIGHT_READ | CAP_RIGHT_WRITE | CAP_RIGHT_MAP | CAP_RIGHT_TRANSFER;

/// Zero-copy kernel shared-memory / page-handle capability descriptor exchanged over MCP wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CapHandle {
    pub id: u64,
    pub generation: u32,
    pub rights: u32,
    pub len: u64,
    pub mime_type: String,
}

impl CapHandle {
    #[must_use]
    pub fn new(id: u64, generation: u32, rights: u32, len: u64, mime_type: &str) -> Self {
        Self {
            id,
            generation,
            rights: rights & CAP_RIGHT_ALL,
            len,
            mime_type: mime_type.to_owned(),
        }
    }

    #[inline]
    #[must_use]
    pub const fn has_rights(&self, required: u32) -> bool {
        (self.rights & required) == required
    }

    /// Monotonically attenuate capability handle rights (`new_rights = self.rights & keep_mask`).
    /// Never grants any right bit absent from `self.rights`.
    #[must_use]
    pub fn attenuate_rights(&self, keep_mask: u32) -> Self {
        Self {
            id: self.id,
            generation: self.generation,
            rights: self.rights & keep_mask & CAP_RIGHT_ALL,
            len: self.len,
            mime_type: self.mime_type.clone(),
        }
    }
}

/// Binary-safe resource payload supporting UTF-8 text, raw byte buffers, or zero-copy [`CapHandle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "camelCase")]
pub enum ResourcePayload {
    Text(String),
    Blob(Vec<u8>),
    CapHandle(CapHandle),
}

/// User/supervisor response to a Server-Initiated MCP `elicitation/create` prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ElicitationDecision {
    Accept,
    Decline,
    Cancel,
}

/// Standard JSON-RPC 2.0 error object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

/// Full-duplex kernel MCP wire frame supporting requests, responses, protocol notifications,
/// Server-Initiated `elicitation/create`, and zero-copy [`CapHandle`] transfers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "frameKind", rename_all = "camelCase")]
pub enum KernelWireFrame {
    Request {
        id: String,
        method: String,
        #[serde(default)]
        params: Value,
    },
    Response {
        id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        result: Option<Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<JsonRpcError>,
    },
    Notification {
        method: String,
        #[serde(default)]
        params: Value,
    },
    ElicitationRequest {
        id: String,
        action: String,
        message: String,
        requested_schema: Value,
        timeout_ms: u32,
    },
    ElicitationResponse {
        id: String,
        decision: ElicitationDecision,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        content: Option<Value>,
    },
    CapabilityTransfer {
        handle: CapHandle,
        owner_domain: String,
    },
}

/// Bounded maximum subscriptions per session preventing Ring 0/1 memory exhaustion.
pub const MAX_SUBSCRIBED_URIS: usize = 128;
/// Bounded maximum tracked cancelled request IDs per session preventing DoS.
pub const MAX_CANCELLED_REQUEST_IDS: usize = 256;

/// Scoped per-session capabilities replacing process-global statics for multi-tenant/kernel isolation.
#[derive(Debug, Clone)]
pub struct SessionCapabilities {
    pub session_id: String,
    pub protocol_version: String,
    pub principal: PrincipalContext,
    pub max_tier: ExposureTier,
    pub default_dry_run: bool,
    pub session_approved: bool,
    pub log_level_rank: u8,
    pub supports_elicitation: bool,
    pub supports_tasks: bool,
    pub supports_cap_handles: bool,
    pub enforce_zero_pty: bool,
    pub active_budget: BlastRadiusBudget,
    pub namespace: NamespaceMountTable,
    pub subscribed_uris: BTreeSet<String>,
    pub cancelled_request_ids: BTreeSet<String>,
    pub approved_elicitations: BTreeSet<String>,
}

impl Default for SessionCapabilities {
    /// Fail-closed least-privilege default: `T0ReadOnly`, `session_approved = false`,
    /// `enforce_zero_pty = true`, and empty restricted Plan 9 namespace (zero ambient authority).
    fn default() -> Self {
        Self {
            session_id: "kern-sess-0".to_owned(),
            protocol_version: MCP_PROTOCOL_VERSIONS[0].to_owned(),
            principal: PrincipalContext::default(),
            max_tier: ExposureTier::T0ReadOnly,
            default_dry_run: true,
            session_approved: false,
            log_level_rank: 1,
            supports_elicitation: true,
            supports_tasks: true,
            supports_cap_handles: true,
            enforce_zero_pty: true,
            active_budget: BlastRadiusBudget::zero_pty_bounded(32, 32 * 1024 * 1024, 16),
            namespace: NamespaceMountTable::new_restricted(),
            subscribed_uris: BTreeSet::new(),
            cancelled_request_ids: BTreeSet::new(),
            approved_elicitations: BTreeSet::new(),
        }
    }
}

impl SessionCapabilities {
    /// Explicit bootstrap profile for single-tenant trusted kernel bring-up & tests.
    #[must_use]
    pub fn privileged_bootstrap(session_id: &str) -> Self {
        Self {
            session_id: session_id.to_owned(),
            max_tier: ExposureTier::T2Elevated,
            session_approved: true,
            active_budget: BlastRadiusBudget::zero_pty_bounded(64, 64 * 1024 * 1024, 64),
            namespace: NamespaceMountTable::unrestricted_default(),
            ..Self::default()
        }
    }

    pub fn cancel_request(&mut self, request_id: &str) {
        if self.cancelled_request_ids.len() >= MAX_CANCELLED_REQUEST_IDS
            && !self.cancelled_request_ids.contains(request_id)
            && let Some(oldest) = self.cancelled_request_ids.iter().next().cloned()
        {
            self.cancelled_request_ids.remove(&oldest);
        }
        self.cancelled_request_ids.insert(request_id.to_owned());
    }

    #[must_use]
    pub fn is_cancelled(&self, request_id: &str) -> bool {
        self.cancelled_request_ids.contains(request_id)
    }

    pub fn subscribe_uri(&mut self, uri: String) -> bool {
        if self.subscribed_uris.contains(&uri) {
            return true;
        }
        if self.subscribed_uris.len() >= MAX_SUBSCRIBED_URIS {
            return false;
        }
        self.subscribed_uris.insert(uri);
        true
    }

    pub fn approve_elicitation(&mut self, elicitation_id: &str) {
        if self.approved_elicitations.len() >= MAX_CANCELLED_REQUEST_IDS
            && let Some(oldest) = self.approved_elicitations.iter().next().cloned()
        {
            self.approved_elicitations.remove(&oldest);
        }
        self.approved_elicitations.insert(elicitation_id.to_owned());
    }

    #[must_use]
    pub fn is_elicitation_approved(&self, elicitation_id: &str) -> bool {
        self.approved_elicitations.contains(elicitation_id)
    }
}

/// Typed wire & router error returned by `maint-ring0-wire`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelWireError {
    BackpressureFull {
        capacity: usize,
    },
    MethodNotFound(String),
    ToolNotFound(String),
    ResourceNotFound(String),
    InvalidParams(String),
    Cancelled(String),
    ElicitationRequired {
        elicitation_id: String,
        action: String,
    },
    GovernanceDenied(String),
    NamespaceDenied(String),
    IdempotencyConflict(String),
    ProviderFailed(String),
}

impl KernelWireError {
    #[must_use]
    pub const fn jsonrpc_code(&self) -> i32 {
        match self {
            Self::MethodNotFound(_) | Self::ToolNotFound(_) | Self::ResourceNotFound(_) => -32601,
            Self::InvalidParams(_) => -32602,
            Self::BackpressureFull { .. } => -32000,
            Self::Cancelled(_) => -32800,
            Self::ElicitationRequired { .. } => -32003,
            Self::GovernanceDenied(_) | Self::NamespaceDenied(_) | Self::IdempotencyConflict(_) => {
                -32001
            }
            Self::ProviderFailed(_) => -32603,
        }
    }
}

impl fmt::Display for KernelWireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BackpressureFull { capacity } => {
                write!(f, "kernel MCP transport backpressure full (cap={capacity})")
            }
            Self::MethodNotFound(m) => write!(f, "method not found: `{m}`"),
            Self::ToolNotFound(t) => write!(f, "tool not found: `{t}`"),
            Self::ResourceNotFound(u) => write!(f, "resource not found: `{u}`"),
            Self::InvalidParams(msg)
            | Self::Cancelled(msg)
            | Self::GovernanceDenied(msg)
            | Self::NamespaceDenied(msg)
            | Self::IdempotencyConflict(msg)
            | Self::ProviderFailed(msg) => f.write_str(msg),
            Self::ElicitationRequired {
                elicitation_id,
                action,
            } => write!(
                f,
                "interactive elicitation `{elicitation_id}` required before `{action}`"
            ),
        }
    }
}
