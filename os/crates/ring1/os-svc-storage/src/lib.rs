//! `os-svc-storage`: CPL3 Ring 1 pure logical 6-layer object storage pool and crash-durable
//! S0/G2/B3 object storage engine (`#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, arch-neutral).
//!
//! Whitelisted Ring 1 consumer of read-only `maint-data-core` (`ObjectMetaV1` / `ReplicaTier`).
//! Hardware block drivers live strictly in isolated `crates/drivers/os-drv-block`.

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

extern crate alloc;

pub mod query_service;
pub mod storage_contract;
pub mod storage_engine;
pub mod storage_pool;
pub mod storage_recovery;
pub mod storage_types;
pub mod storage_views;

pub use query_service::{DiskStorageQueryService, StorageGrowthAttributionEntry};
pub use storage_engine::{
    GcReclaimReport, ObjectPurposeClass, ObjectWriteCap, OutboxEntry, OutboxState, PutObjectReq,
    S0SuperblockV2, StorageEngine,
};
