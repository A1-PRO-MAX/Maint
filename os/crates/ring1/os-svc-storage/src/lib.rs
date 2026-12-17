//! `os-svc-storage`: Phase 3 CPL3 Ring 1 Supervisor, IOMMU driver domains, and crash-durable
//! S0/G2/B3 object storage engine (`#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, arch-neutral).
//!
//! Whitelisted Ring 1 consumer of read-only `maint-data-core` (`ObjectMetaV1` / `ReplicaTier`).

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

extern crate alloc;

pub mod driver_domain;
pub mod storage_contract;
pub mod storage_engine;
pub mod storage_pool;
pub mod storage_recovery;
pub mod storage_types;
pub mod storage_views;
pub mod supervisor;

pub use driver_domain::{DriverBlockIoReq, DriverDomainKind, IsolatedDriverDomain};
pub use storage_engine::{
    GcReclaimReport, OutboxEntry, OutboxState, PutObjectReq, S0SuperblockV2, StorageEngine,
    StoragePurposeCap, StoragePurposeKind,
};
pub use supervisor::{ServiceLifecycleState, ServiceRecord, SupervisorTable};
