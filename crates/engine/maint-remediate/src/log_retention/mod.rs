//! Mutating log distillation & retention execution layer owned by `maint-remediate`.
//!
//! Pure read-only log analytics remain in `maint-observe::logs`; boot snapshot storage
//! and stale-dataset retention planning live in OS-agnostic `maint-data`.

pub mod distill;
pub mod retention;

pub use distill::invoke_maint_log_distill;
pub use maint_data::{BootSnapshotSaveResult, save_boot_snapshot_entry};
pub use retention::invoke_maint_log_retention;
