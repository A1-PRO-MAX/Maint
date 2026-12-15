//! OS-agnostic Data Domain for Maint (Layer 1A).
//!
//! Owns the canonical [`DATASET_CATALOG`] registry for all persisted host datasets,
//! typed atomic/ring stores, boot snapshot deduplication, and pure read-only retention planning.
//! Zero OS-specific FFI dependencies — verified natively on Linux CI, Miri, and Kani.

#![forbid(unsafe_code)]

pub mod atomic_json;
pub mod boot_snapshots;
pub mod catalog;
pub mod framing;
pub mod fs_port;
pub mod lkg_ring;
pub mod retention_plan;
pub mod upcast;

pub use atomic_json::AtomicJsonStore;
pub use boot_snapshots::{BootSnapshotSaveResult, save_boot_snapshot_entry};
pub use catalog::{
    DATASET_CATALOG, DatasetBudgetAuditRow, DatasetContract, DatasetFormat, DatasetRootScope,
    audit_dataset_budgets, audit_dataset_budgets_full, audit_dataset_budgets_with,
    datasets_for_layer, find_dataset,
};
pub use framing::{
    DecodedFrame, FRAME_HEADER_LEN, FRAME_MAGIC_V1, FRAME_TRAILER_LEN, FrameStopReason,
    FramedRecoveryResult, MAX_FRAMED_RECORD_BYTES, crc32c, crc32c_update,
    decode_framed_records_recovering, encode_framed_record, encode_framed_record_raw,
    encode_framed_record_with_flags,
};
pub use fs_port::{DataFsPort, StdDataFs};
pub use lkg_ring::LkgRingStore;
pub use maint_core::store::{
    AuditHistoryRecord, RollingStore, compact_tail_slice, read_tail_lines, write_capped_lines,
};
pub use maint_data_core::{
    DataCoreError, ObjectMetaV1, ObjectMutability, ReplicaTier, ZnsPlacementHint,
};
pub use retention_plan::{
    QUARANTINE_ROLLBACK_PROTECT_SECS, RetentionAction, RetentionActionKind, RetentionPlan,
    plan_quarantine_fifo_eviction, plan_stale_dataset_cleanup,
};
pub use upcast::{
    FnUpcaster, MAX_UPCAST_HOPS, SchemaUpcaster, UpcastOutcome, UpcasterChain, VersionedEnvelope,
};
