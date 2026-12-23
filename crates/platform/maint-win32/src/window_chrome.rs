//! Safe window chrome helpers for desktop hosts.

use windows::Win32::Foundation::{HWND, RECT};
use windows::Win32::Graphics::Dwm::{
    DWM_WINDOW_CORNER_PREFERENCE, DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_DONOTROUND,
    DwmSetWindowAttribute,
};
use windows::Win32::Graphics::Gdi::{CreateRoundRectRgn, DeleteObject, HGDIOBJ, SetWindowRgn};
use windows::Win32::UI::HiDpi::GetDpiForWindow;
use windows::Win32::UI::WindowsAndMessaging::GetWindowRect;

/// Logical outer radius for the windowed window region. The title-bar close
/// button uses a 10 px radius with 10 px top/right insets, so an outer radius of
/// 20 px (40 px diameter) makes the two arcs concentric at every DPI.
pub const WINDOW_CORNER_RADIUS_LOGICAL: i32 = 20;

/// Apply circular windowed corners via a rounded window region, or clear the
/// region when maximized.
///
/// `hwnd_raw` must be a live top-level HWND (for example the value returned by
/// Iced's `window::raw_id`).
#[must_use]
pub fn set_window_rounded_corners(hwnd_raw: isize, rounded: bool) -> bool {
    let hwnd = HWND(hwnd_raw as *mut core::ffi::c_void);
    let preference: DWM_WINDOW_CORNER_PREFERENCE = DWMWCP_DONOTROUND;
    // SAFETY: the caller supplies a live HWND owned by Iced; the value points
    // to a stack-allocated DWM enum with the matching byte length. DWM's
    // smaller radius is disabled because the region below provides the larger
    // circular corner radius requested by the desktop shell.
    let dwm_ok = unsafe {
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            std::ptr::addr_of!(preference).cast(),
            std::mem::size_of::<DWM_WINDOW_CORNER_PREFERENCE>() as u32,
        )
        .is_ok()
    };
    if !rounded {
        // SAFETY: live HWND; null region removes any previous window region.
        return unsafe { SetWindowRgn(hwnd, None, true) != 0 } && dwm_ok;
    }
    let mut rect = RECT::default();
    // SAFETY: live HWND and valid writable RECT.
    if unsafe { GetWindowRect(hwnd, &mut rect) }.is_err() {
        return false;
    }
    let width = (rect.right - rect.left).max(1);
    let height = (rect.bottom - rect.top).max(1);
    // SAFETY: live HWND; GetDpiForWindow returns 0 only for an invalid/legacy
    // window, in which case 96 DPI is the safe fallback.
    let dpi = unsafe { GetDpiForWindow(hwnd) };
    let dpi = if dpi == 0 { 96 } else { dpi };
    let radius =
        ((i64::from(WINDOW_CORNER_RADIUS_LOGICAL) * i64::from(dpi) + 48) / 96).max(2) as i32;
    let diameter = radius.saturating_mul(2);
    // SAFETY: create an owned GDI region; ownership transfers to the window
    // when SetWindowRgn succeeds, otherwise DeleteObject releases it.
    unsafe {
        let region = CreateRoundRectRgn(0, 0, width + 1, height + 1, diameter, diameter);
        if region.0.is_null() {
            return false;
        }
        let applied = SetWindowRgn(hwnd, Some(region), true) != 0;
        if !applied {
            let _ = DeleteObject(HGDIOBJ(region.0));
        }
        applied && dwm_ok
    }
}
