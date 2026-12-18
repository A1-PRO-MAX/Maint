//! `os-svc-bus`: bare-metal `#![no_std]`, `#![forbid(unsafe_code)]`, zero-allocation Ring 1
//! service catalog, plumber router, and acyclic typed operation graph.

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

pub mod builtin_contracts;
mod builtin_lookup;
pub mod catalog;
pub mod catalog_types;
pub mod graph;
pub mod idl_registry;
mod pipe_ops;
pub mod plumber;
pub mod query_dispatch;
pub mod supervisor;
pub mod typed_pipeline;

pub use builtin_contracts::{
    BUILTIN_CONTRACTS_HOT, BUILTIN_IDL_COUNT, BuiltinContractHot, build_builtin_idl_contract_at,
    lookup_builtin_hot, lookup_builtin_param, write_builtin_idl_contracts,
};
pub use idl_registry::IdlSchemaRegistry;
pub use query_dispatch::{SystemLiveSnapshot, SystemQueryDispatcher};
pub use supervisor::{MAX_CONSECUTIVE_CRASHES, ServiceSupervisor, SupervisedService};
pub use typed_pipeline::{PipeStageSpec, Plan9TypedPipeline};

/// Ring 1 service bus ABI version marker.
pub const RING1_BUS_VERSION: u16 = os_abi::RING0_ABI_VERSION;
