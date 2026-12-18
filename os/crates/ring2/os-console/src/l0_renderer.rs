//! Pure Ring 2 Layer 0 client cell-grid rasterizer (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
//!
//! Strictly restricted to [`ClientPaletteV2`] (`0..=20`) resolved through
//! [`ClientColorResolver::resolve_pair`] — NEVER references [`os_abi::TrustedPaletteV2`],
//! Layer 2 approval overlays, or Ring 1 `os-svc-compositor`.

use os_abi::color_abi::{ClientColorResolver, PAL_BG, PAL_CURSOR, PAL_FG};
use os_abi::constants::{UI_GLYPH_HEIGHT_PX, UI_GLYPH_WIDTH_PX};
use os_abi::display_abi::{DirtyRectV2, RasterGridParams};
use os_abi::display_geom::encode_pixel_v2;
use os_abi::glyph_font::glyph_8x16;

/// Coalesce dirty row rectangles into a bounded set of frame blits (merges adjacent full-width rows).
pub fn coalesce_dirty_rects(src: &[DirtyRectV2], out: &mut [DirtyRectV2]) -> usize {
    let mut w = 0usize;
    for &r in src {
        if r.is_empty() {
            continue;
        }
        if w > 0 {
            let prev = &mut out[w - 1];
            if prev.x == r.x && prev.width == r.width && prev.y.saturating_add(prev.height) == r.y {
                prev.height = prev.height.saturating_add(r.height);
                continue;
            }
        }
        if w < out.len() {
            out[w] = r;
            w += 1;
        }
    }
    w
}

/// Incremental Layer 0 SoA terminal grid rasterizer writing strictly to Ring 2's WB-RAM surface.
///
/// Every cell color pair passes through [`ClientColorResolver::resolve_pair`], guaranteeing:
/// - Trusted color indices (`240..=246`) and out-of-range indices clamp to client `Fg`/`Bg`.
/// - Zero-contrast invisible text (`fg == bg`) is remapped to canonical `(Fg, Bg)`.
pub fn rasterize_l0_grid_diff(
    params: &RasterGridParams<'_>,
    pixels: &mut [u32],
    out_rects: &mut [DirtyRectV2],
) -> (usize, u64) {
    if params.cols == 0 || params.rows == 0 || params.dirty_rows == 0 {
        return (0, 0);
    }
    let pad_x = usize::from(params.theme.pad_x_px);
    let pad_y = usize::from(params.theme.pad_y_px);
    let gw = usize::from(UI_GLYPH_WIDTH_PX);
    let gh = usize::from(UI_GLYPH_HEIGHT_PX);
    let fb_w = usize::from(params.fb_width);
    let fb_h = usize::from(params.fb_height);

    let mut raw_rects = [DirtyRectV2::default(); 64];
    let mut raw_count = 0usize;
    let mut px_count = 0u64;
    let mut row_bits = params.dirty_rows;

    while row_bits != 0 {
        let vis_row = row_bits.trailing_zeros() as usize;
        row_bits &= row_bits - 1;
        if vis_row >= params.rows || vis_row >= params.dirty_spans.len() {
            continue;
        }
        let (c0_u8, c1_u8) = params.dirty_spans[vis_row];
        let c0 = usize::from(c0_u8).min(params.cols.saturating_sub(1));
        let c1 = usize::from(c1_u8).min(params.cols.saturating_sub(1));
        if c0 > c1 {
            continue;
        }
        let py = pad_y + vis_row * gh;
        if py + gh > fb_h {
            continue;
        }
        let phys_row = (params.ring_top + vis_row) % params.rows;
        let row_base = phys_row * params.cols;
        let cur_px = encode_pixel_v2(params.theme.color(PAL_CURSOR), params.pixel_format);
        let bar_w = usize::from(params.theme.cursor_bar_width_px).clamp(1, 3);

        for col in c0..=c1 {
            let px = pad_x + col * gw;
            if px + gw > fb_w {
                break;
            }
            let idx = row_base + col;
            let cp = params.cells_glyph.get(idx).copied().unwrap_or(0x20);
            let (fg_rgb, bg_rgb) = ClientColorResolver::resolve_pair(
                params.theme,
                params.cells_fg.get(idx).copied().unwrap_or(PAL_FG),
                params.cells_bg.get(idx).copied().unwrap_or(PAL_BG),
            );
            let fg = encode_pixel_v2(fg_rgb, params.pixel_format);
            let bg = encode_pixel_v2(bg_rgb, params.pixel_format);
            let bits = glyph_8x16(cp);
            let draw_cursor =
                params.cursor_visible && vis_row == params.cursor_row && col == params.cursor_col;

            for (r, &row_mask) in bits.iter().enumerate() {
                let off = (py + r) * params.fb_stride + px;
                if let Some(dst) = pixels.get_mut(off..off + gw) {
                    for (bit_i, slot) in dst.iter_mut().enumerate() {
                        *slot = if draw_cursor && bit_i < bar_w && (1..14).contains(&r) {
                            cur_px
                        } else if (row_mask & (0x80 >> bit_i)) != 0 {
                            fg
                        } else {
                            bg
                        };
                    }
                    px_count = px_count.saturating_add(gw as u64);
                }
            }
        }

        let rect_x = (pad_x + c0 * gw).min(fb_w) as u16;
        let rect_w = ((c1 - c0 + 1) * gw).min(fb_w.saturating_sub(usize::from(rect_x))) as u16;
        if rect_w > 0 && raw_count < raw_rects.len() {
            raw_rects[raw_count] = DirtyRectV2 {
                x: rect_x,
                y: py as u16,
                width: rect_w,
                height: UI_GLYPH_HEIGHT_PX,
            };
            raw_count += 1;
        }
    }

    let merged = coalesce_dirty_rects(&raw_rects[..raw_count], out_rects);
    (merged, px_count)
}
