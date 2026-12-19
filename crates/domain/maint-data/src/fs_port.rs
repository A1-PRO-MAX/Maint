//! OS-agnostic persistence port (`DataFsPort`) decoupling `maint-data` stores from real OS filesystems.
//!
//! Production callers use [`StdDataFs`] (backed by `maint_core::sync::write_atomic_bytes` with `sync_data`),
//! while Deterministic Simulation Tests (DST) inject `FaultInjectFs` (behind `testing` feature) directly.

use maint_core::error::{MaintError, Result};
use std::path::Path;

/// Minimal crash-safe filesystem port consumed by `AtomicJsonStore`, `SnapshotRingStore`, and DST harnesses.
pub trait DataFsPort: Send + Sync {
    /// Read the complete contents of `path`.
    fn read_bytes(&self, path: &Path) -> Result<Vec<u8>>;

    /// Atomically stage, sync, and replace `path` with `data` so readers never observe a torn prefix.
    fn write_atomic_bytes(&self, path: &Path, data: &[u8]) -> Result<()>;

    /// Return `true` if `path` currently exists as a regular file.
    fn exists(&self, path: &Path) -> bool;

    /// Best-effort removal of `path` (missing files succeed cleanly).
    fn remove_file(&self, path: &Path) -> Result<()>;
}

/// Default production [`DataFsPort`] delegating to `std::fs` + `maint_core::sync::write_atomic_bytes`.
#[derive(Debug, Default, Clone, Copy)]
pub struct StdDataFs;

impl DataFsPort for StdDataFs {
    fn read_bytes(&self, path: &Path) -> Result<Vec<u8>> {
        std::fs::read(path).map_err(|source| MaintError::IoPath {
            path: path.to_path_buf(),
            source,
        })
    }

    fn write_atomic_bytes(&self, path: &Path, data: &[u8]) -> Result<()> {
        maint_core::sync::write_atomic_bytes(path, data)
    }

    fn exists(&self, path: &Path) -> bool {
        path.is_file()
    }

    fn remove_file(&self, path: &Path) -> Result<()> {
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(source) => Err(MaintError::IoPath {
                path: path.to_path_buf(),
                source,
            }),
        }
    }
}
