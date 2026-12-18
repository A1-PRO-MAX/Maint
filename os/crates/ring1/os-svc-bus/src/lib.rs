//! `os-svc-bus`: bare-metal `#![no_std]`, `#![forbid(unsafe_code)]`, zero-allocation Ring 1
//! service catalog, plumber router, and acyclic typed operation graph.

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

pub mod builtin_contracts;
mod builtin_lookup;
pub mod catalog;
pub mod catalog_types;
pub mod contract_sidecar;
pub mod dep_graph;
pub mod graph;
pub mod idl_registry;
mod pipe_ops;
pub mod plumber;
pub mod query_dispatch;
pub mod receipt_ledger;
pub mod stream_producer;
pub mod typed_pipeline;

pub use builtin_contracts::{
    BUILTIN_CONTRACTS_HOT, BUILTIN_IDL_COUNT, BuiltinContractHot, build_builtin_idl_contract_at,
    lookup_builtin_hot, lookup_builtin_param, write_builtin_idl_contracts,
};
pub use contract_sidecar::{
    ContractSidecarRecord, ContractSidecarTable, PresentationMeta, SemanticDepProfile,
    project_registry_to_view,
};
pub use dep_graph::{
    DepBlocker, DepEdge, DepNode, DependencyGraph, DependencyResolutionReport,
    build_workspace_activate_graph,
};
pub use idl_registry::IdlSchemaRegistry;
pub use query_dispatch::{SystemLiveSnapshot, SystemQueryDispatcher};
pub use receipt_ledger::{
    ExecutionReceipt, IdempotencyScopeKey, LedgerRegisterOutcome, OperationReceiptLedger,
};
pub use stream_producer::{OutputStreamRing, StreamChunkSlot, StreamEmitSpec};
pub use typed_pipeline::{PipeStageSpec, Plan9TypedPipeline};

/// Ring 1 service bus ABI version marker.
pub const RING1_BUS_VERSION: u16 = os_abi::ABI_VERSION;
