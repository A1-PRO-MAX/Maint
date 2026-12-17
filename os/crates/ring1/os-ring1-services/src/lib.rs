//! Protocol-independent Ring 1 native service framework, Ring 2 typed command console,
//! acyclic typed operation graphs, and native object storage (`#![no_std]`, zero alloc,
//! `#![forbid(unsafe_code)]`, zero dependency on MCP or JSON-RPC).

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

pub mod services;
pub mod ui;

pub use services::{
    audit_seal, catalog, catalog_types, graph, plumber, storage_contract, storage_pool,
    storage_recovery, storage_types, storage_views,
};
pub use ui::{approval_proxy, console, console_history, user_iface};

/// Ring 1 native services ABI marker.
pub const RING1_SERVICES_VERSION: u16 = os_abi::RING0_ABI_VERSION;
