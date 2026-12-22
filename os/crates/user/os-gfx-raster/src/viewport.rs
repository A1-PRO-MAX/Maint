//! Viewport horizontal centering and docked status-bar row pixel layout helpers
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).

use os_abi::constants::{
    UI_GLYPH_HEIGHT_PX, UI_GLYPH_WIDTH_PX, UI_STATUS_BAR_HEIGHT_PX, UI_STATUS_BAR_TEXT_OFF_Y,
};

/// Symmetrical horizontal text-grid padding inside a framebuffer of width `fb_width`.
#[inline(always)]
#[must_use]
pub const fn viewport_pad_x(fb_width: u16, visible_cols: usize, fallback_pad_x: u16) -> usize {
    let text_w = visible_cols.saturating_mul(UI_GLYPH_WIDTH_PX as usize);
    let fb_w = fb_width as usize;
    if text_w < fb_w {
        (fb_w - text_w) / 2
    } else {
        fallback_pad_x as usize
    }
}

/// Canonical `(y0, y1, text_y0)` pixel bounds for `vis_row`, anchoring the status bar seamlessly
/// to the framebuffer bottom (`fb_height - UI_STATUS_BAR_HEIGHT_PX .. fb_height`, 0 px dead gap).
#[inline(always)]
#[must_use]
pub const fn viewport_row_y_bounds(
    vis_row: usize,
    visible_rows: usize,
    has_status_bar: bool,
    pad_y: u16,
    fb_height: u16,
) -> (u16, u16, u16) {
    if has_status_bar && vis_row + 1 == visible_rows && fb_height >= UI_STATUS_BAR_HEIGHT_PX {
        let y0 = fb_height - UI_STATUS_BAR_HEIGHT_PX;
        return (y0, fb_height, y0 + UI_STATUS_BAR_TEXT_OFF_Y);
    }
    let max_y = if has_status_bar && fb_height >= UI_STATUS_BAR_HEIGHT_PX {
        fb_height - UI_STATUS_BAR_HEIGHT_PX
    } else {
        fb_height
    };
    let raw_y0 = pad_y.saturating_add((vis_row as u16).saturating_mul(UI_GLYPH_HEIGHT_PX));
    let y0 = if raw_y0 > max_y { max_y } else { raw_y0 };
    let y1 = y0.saturating_add(UI_GLYPH_HEIGHT_PX);
    (y0, if y1 > max_y { max_y } else { y1 }, y0)
}
