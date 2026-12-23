//! Safe window chrome helpers for desktop hosts.

use windows::Win32::Foundation::HWND;
use windows::Win32::Graphics::Dwm::{
    DWM_WINDOW_CORNER_PREFERENCE, DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_DONOTROUND, DWMWCP_ROUND,
    DwmSetWindowAttribute,
};

/// Apply the Windows 11 DWM corner preference to a top-level window handle.
///
/// `hwnd_raw` must be a live top-level HWND (for example the value returned by
/// Iced's `window::raw_id`). Returns false when DWM rejects the preference
/// (older Windows versions may not support rounded corners).
#[must_use]
pub fn set_window_rounded_corners(hwnd_raw: isize, rounded: bool) -> bool {
    let hwnd = HWND(hwnd_raw as *mut core::ffi::c_void);
    let preference: DWM_WINDOW_CORNER_PREFERENCE = if rounded {
        DWMWCP_ROUND
    } else {
        DWMWCP_DONOTROUND
    };
    // SAFETY: the caller supplies a live HWND owned by Iced; the value points
    // to a stack-allocated DWM enum with the matching byte length.
    unsafe {
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            std::ptr::addr_of!(preference).cast(),
            std::mem::size_of::<DWM_WINDOW_CORNER_PREFERENCE>() as u32,
        )
        .is_ok()
    }
}
