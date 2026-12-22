//! Single-instance guard backed by a standard-library advisory file lock.

use super::settings::desk_data_dir;
use std::fmt;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};

/// Lock file used to keep one Maint Desk instance per user data directory.
pub const SINGLE_INSTANCE_LOCK_FILE: &str = "maint-desk.lock";

/// Failure to acquire the single-instance lock.
#[derive(Debug)]
pub enum SingleInstanceError {
    AlreadyRunning,
    Io(std::io::Error),
}

impl fmt::Display for SingleInstanceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyRunning => write!(formatter, "Maint Desk is already running"),
            Self::Io(error) => write!(formatter, "single-instance lock failed: {error}"),
        }
    }
}

impl std::error::Error for SingleInstanceError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::AlreadyRunning => None,
            Self::Io(error) => Some(error),
        }
    }
}

/// Held for the lifetime of the UI; dropping the file handle releases the OS lock.
#[derive(Debug)]
pub struct SingleInstanceGuard {
    _file: File,
}

impl SingleInstanceGuard {
    /// Acquire the exclusive advisory lock at an explicit path.
    ///
    /// # Errors
    ///
    /// Returns [`SingleInstanceError::AlreadyRunning`] when another live instance holds the lock,
    /// or [`SingleInstanceError::Io`] when the lock file cannot be opened or locked.
    pub fn acquire(path: &Path) -> Result<Self, SingleInstanceError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(SingleInstanceError::Io)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(path)
            .map_err(SingleInstanceError::Io)?;
        match file.try_lock() {
            Ok(()) => Ok(Self { _file: file }),
            Err(TryLockError::WouldBlock) => Err(SingleInstanceError::AlreadyRunning),
            Err(TryLockError::Error(error)) => Err(SingleInstanceError::Io(error)),
        }
    }

    /// Acquire the lock in the default MaintDesk data directory.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::acquire`].
    pub fn acquire_default() -> Result<Self, SingleInstanceError> {
        Self::acquire(&default_single_instance_lock_path())
    }
}

/// Default location of the Maint Desk single-instance lock file.
#[must_use]
pub fn default_single_instance_lock_path() -> PathBuf {
    desk_data_dir().join(SINGLE_INSTANCE_LOCK_FILE)
}
