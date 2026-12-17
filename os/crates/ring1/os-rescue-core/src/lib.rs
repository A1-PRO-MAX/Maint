//! `os-rescue-core`: Phase 4 strictly architecture-neutral offline rescue session engine,
//! immutable multi-version package transaction store, and L0 model-free 72h disk-growth attribution
//! (`#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero PTY/ANSI/Shell).

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

extern crate alloc;

pub mod auth;
pub mod dispatcher;
pub mod pkg_txn;

pub use auth::{MAX_AUTH_FAILURES, OfflineRescueAuth, compute_challenge_response};
pub use dispatcher::{RescueBackendPort, RescueHealthSummary, RescueSession};
pub use pkg_txn::{
    DiskGrowthAttributionLedger, GrowthSample, ImmutablePkgStore, PkgInstallSpec,
    PkgUninstallReport,
};
