//! Protocol-independent Ring 1 native service framework, Ring 2 typed command console,
//! acyclic typed operation graphs, and native object storage (`#![no_std]`, zero alloc,
//! `#![forbid(unsafe_code)]`, zero dependency on MCP or JSON-RPC).

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

pub mod approval_proxy;
pub mod catalog;
pub mod console;
pub mod graph;
pub mod storage_contract;
pub mod storage_pool;
pub mod storage_recovery;
pub mod storage_types;
pub mod storage_views;
pub mod user_iface;

/// Ring 1 native services ABI marker.
pub const RING1_SERVICES_VERSION: u16 = maint_ring0_abi::RING0_ABI_VERSION;
