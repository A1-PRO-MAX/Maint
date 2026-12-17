//! `os-svc-bus`: bare-metal `#![no_std]`, `#![forbid(unsafe_code)]`, zero-allocation Ring 1
//! service catalog, plumber router, and acyclic typed operation graph.

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

pub mod catalog;
pub mod catalog_types;
pub mod graph;
pub mod plumber;
pub mod supervisor;

pub use supervisor::{MAX_CONSECUTIVE_CRASHES, ServiceSupervisor, SupervisedService};

/// Ring 1 service bus ABI version marker.
pub const RING1_BUS_VERSION: u16 = os_abi::RING0_ABI_VERSION;
