//! OS-agnostic Data Domain for Maint (Layer 1A).
//!
//! Owns the canonical [`DATASET_CATALOG`] registry for all persisted host datasets,
//! typed atomic/ring stores, boot snapshot deduplication, and pure read-only retention planning.
//! Zero OS-specific FFI dependencies — verified natively on Linux CI, Miri, and Kani.

#![forbid(unsafe_code)]

pub mod atomic_json;
pub mod boot_snapshots;
pub mod catalog;
#[cfg(any(test, feature = "testing"))]
pub mod dst;
pub mod lkg_ring;
pub mod retention_plan;

pub use atomic_json::AtomicJsonStore;
pub use boot_snapshots::{BootSnapshotSaveResult, save_boot_snapshot_entry};
pub use catalog::{
    DATASET_CATALOG, DatasetBudgetAuditRow, DatasetContract, DatasetFormat, audit_dataset_budgets,
    datasets_for_layer, find_dataset,
};
pub use lkg_ring::LkgRingStore;
pub use maint_core::store::{
    AuditHistoryRecord, RollingStore, read_tail_lines, write_capped_lines,
};
pub use retention_plan::{
    RetentionAction, RetentionActionKind, RetentionPlan, plan_stale_dataset_cleanup,
};
