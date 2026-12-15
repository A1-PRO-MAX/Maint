//! Centralized zero-overhead RAII guards for all Win32 kernel handles.
//!
//! Enforces deterministic handle release across early returns and error paths. All raw
//! `CloseHandle` / `FindClose` / `FindCloseChangeNotification` / `PdhCloseQuery` /
//! `CloseServiceHandle` calls inside `maint-win32` are consolidated into this module.

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{FindClose, FindCloseChangeNotification};
use windows_sys::Win32::System::Performance::{PDH_HQUERY, PdhCloseQuery};
use windows_sys::Win32::System::Services::{CloseServiceHandle, SC_HANDLE};

/// Owned Win32 `HANDLE` RAII guard calling `CloseHandle` when non-null and not `INVALID_HANDLE_VALUE`.
#[derive(Debug)]
pub struct OwnedWinHandle(pub(crate) HANDLE);

// SAFETY: Win32 kernel object handles (`HANDLE`) are process-global opaque indices safe to move across threads.
unsafe impl Send for OwnedWinHandle {}
// SAFETY: Shared read-only inspection of the raw handle value is thread-safe; close occurs once on Drop.
unsafe impl Sync for OwnedWinHandle {}

impl OwnedWinHandle {
    #[inline]
    #[must_use]
    pub fn from_raw(raw: HANDLE) -> Option<Self> {
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            None
        } else {
            Some(Self(raw))
        }
    }

    #[inline]
    #[must_use]
    pub const fn as_raw(&self) -> HANDLE {
        self.0
    }

    #[inline]
    #[must_use]
    pub fn into_raw(mut self) -> HANDLE {
        let h = self.0;
        self.0 = std::ptr::null_mut();
        h
    }
}

impl Drop for OwnedWinHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: owns a valid Win32 kernel handle.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// Owned `FindFirstFile*` search handle RAII guard calling `FindClose` on drop.
#[derive(Debug)]
pub struct OwnedFindHandle(pub(crate) HANDLE);

impl OwnedFindHandle {
    #[inline]
    #[must_use]
    pub fn from_raw(raw: HANDLE) -> Option<Self> {
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            None
        } else {
            Some(Self(raw))
        }
    }

    #[inline]
    #[must_use]
    pub const fn as_raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedFindHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: owns a valid `FindFirstFile*` search handle.
            unsafe {
                let _ = FindClose(self.0);
            }
        }
    }
}

/// Owned `FindFirstChangeNotificationW` handle RAII guard calling `FindCloseChangeNotification` on drop.
#[derive(Debug)]
pub struct OwnedFindChangeHandle(pub(crate) HANDLE);

// SAFETY: Change notification handles are process-global waitable kernel objects safe to move across threads.
unsafe impl Send for OwnedFindChangeHandle {}

impl OwnedFindChangeHandle {
    #[inline]
    #[must_use]
    pub fn from_raw(raw: HANDLE) -> Option<Self> {
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            None
        } else {
            Some(Self(raw))
        }
    }

    #[inline]
    #[must_use]
    pub const fn as_raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedFindChangeHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: owns a valid directory change notification handle.
            unsafe {
                let _ = FindCloseChangeNotification(self.0);
            }
        }
    }
}

/// Owned Service Control Manager (`SC_HANDLE`) RAII guard calling `CloseServiceHandle` on drop.
#[derive(Debug)]
pub struct OwnedScHandle(pub(crate) SC_HANDLE);

impl OwnedScHandle {
    #[inline]
    #[must_use]
    pub fn from_raw(raw: SC_HANDLE) -> Option<Self> {
        if raw.is_null() { None } else { Some(Self(raw)) }
    }

    #[inline]
    #[must_use]
    pub const fn as_raw(&self) -> SC_HANDLE {
        self.0
    }
}

impl Drop for OwnedScHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: owns a valid Service Control Manager or service handle.
            unsafe {
                let _ = CloseServiceHandle(self.0);
            }
        }
    }
}

/// Owned PDH query handle RAII guard calling `PdhCloseQuery` on drop.
#[derive(Debug)]
pub struct OwnedPdhQuery(pub(crate) PDH_HQUERY);

// SAFETY: PDH query handles are process-global opaque handles closed once on Drop.
unsafe impl Send for OwnedPdhQuery {}

impl OwnedPdhQuery {
    #[inline]
    #[must_use]
    pub fn from_raw(raw: PDH_HQUERY) -> Option<Self> {
        if raw.is_null() { None } else { Some(Self(raw)) }
    }

    #[inline]
    #[must_use]
    pub const fn as_raw(&self) -> PDH_HQUERY {
        self.0
    }
}

impl Drop for OwnedPdhQuery {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: owns a valid PDH query handle opened via `PdhOpenQueryW`.
            unsafe {
                let _ = PdhCloseQuery(self.0);
            }
        }
    }
}

/// Explicit RAII close helpers centralizing raw Win32 handle cleanup in this module.
#[inline]
pub(crate) fn close_raw_handle(raw: HANDLE) {
    drop(OwnedWinHandle(raw));
}

#[inline]
pub(crate) fn close_find_handle(raw: HANDLE) {
    drop(OwnedFindHandle(raw));
}

#[inline]
pub(crate) fn close_find_change_handle(raw: HANDLE) {
    drop(OwnedFindChangeHandle(raw));
}

#[inline]
pub(crate) fn close_pdh_query(raw: PDH_HQUERY) {
    drop(OwnedPdhQuery(raw));
}
