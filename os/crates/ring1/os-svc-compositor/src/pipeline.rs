//! DOD compositor rasterization engine (`CompositorEngine`, `TextSurfaceRasterizer`),
//! Direct-Blit fastpath, Layer 2 T2 Approval overlay rasterizer, and zero-alloc `FocusLeaseTable`.

use os_abi::constants::{
    RING0_CONSOLE_APPROVAL_HINT, RING0_CONSOLE_APPROVAL_TITLE, RING0_GLYPH_HEIGHT_PX,
    RING0_GLYPH_WIDTH_PX,
};
use os_abi::display_abi::DirtyRectV2;
use os_abi::display_geom::encode_pixel_v2;
use os_abi::error::KernelErrorCode;
use os_abi::theme_abi::{
    ConsoleThemeConfigV2, PAL_APPROVAL_BG, PAL_APPROVAL_BORDER, PAL_APPROVAL_TITLE, PAL_CURSOR,
    PAL_FG,
};

use crate::glyph_atlas::glyph_8x16;
use crate::scene::LayerScene;

/// Canonical Ring 1 text & trusted-approval surface rasterizer facade.
#[derive(Debug, Clone, Copy, Default)]
pub struct TextSurfaceRasterizer;

impl TextSurfaceRasterizer {
    pub fn rasterize_grid_diff(
        params: &RasterGridParams<'_>,
        pixels: &mut [u32],
        out_rects: &mut [DirtyRectV2],
    ) -> (usize, u64) {
        rasterize_soa_grid_diff(params, pixels, out_rects)
    }

    pub fn rasterize_approval_card(
        pixels: &mut [u32],
        fb_stride: usize,
        card: DirtyRectV2,
        pixel_format: u16,
        theme: ConsoleThemeConfigV2,
        summary_line: &str,
    ) -> u64 {
        rasterize_approval_card_overlay(pixels, fb_stride, card, pixel_format, theme, summary_line)
    }
}

/// Live compositor pipeline metrics exported to `compositor.stats` (zero hardcoded numbers).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CompositorStatsSnapshot {
    pub frames_committed: u64,
    pub direct_blit_hits: u64,
    pub multi_layer_composites: u64,
    pub dirty_rects_emitted: u64,
    pub pixels_rasterized: u64,
    pub approval_occlusions: u64,
    pub active_layers: u8,
}

/// Parameters describing an incremental SoA terminal grid rasterization pass.
#[derive(Debug, Clone, Copy)]
pub struct RasterGridParams<'a> {
    pub cols: usize,
    pub rows: usize,
    pub ring_top: usize,
    pub dirty_rows: u64,
    pub dirty_spans: &'a [(u8, u8)],
    pub cells_glyph: &'a [u16],
    pub cells_fg: &'a [u8],
    pub cells_bg: &'a [u8],
    pub cursor_col: usize,
    pub cursor_row: usize,
    pub cursor_visible: bool,
    pub fb_width: u16,
    pub fb_height: u16,
    pub fb_stride: usize,
    pub pixel_format: u16,
    pub theme: ConsoleThemeConfigV2,
}

/// Incremental DOD SoA rasterizer: touches ONLY `dirty_rows` and `(min_col..=max_col)` spans,
/// writing straight to WB-RAM `pixels` and emitting clipped dirty rectangles into `out_rects`.
pub fn rasterize_soa_grid_diff(
    params: &RasterGridParams<'_>,
    pixels: &mut [u32],
    out_rects: &mut [DirtyRectV2],
) -> (usize, u64) {
    if params.cols == 0 || params.rows == 0 || params.dirty_rows == 0 {
        return (0, 0);
    }
    let pad_x = usize::from(params.theme.pad_x_px);
    let pad_y = usize::from(params.theme.pad_y_px);
    let gw = usize::from(RING0_GLYPH_WIDTH_PX);
    let gh = usize::from(RING0_GLYPH_HEIGHT_PX);
    let fb_w = usize::from(params.fb_width);
    let fb_h = usize::from(params.fb_height);

    let mut rects_written = 0usize;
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

        for col in c0..=c1 {
            let px = pad_x + col * gw;
            if px + gw > fb_w {
                break;
            }
            let idx = row_base + col;
            let cp = params.cells_glyph.get(idx).copied().unwrap_or(0x20);
            let fg_rgb = params
                .theme
                .color(params.cells_fg.get(idx).copied().unwrap_or(PAL_FG));
            let bg_rgb = params
                .theme
                .color(params.cells_bg.get(idx).copied().unwrap_or(0));
            let fg = encode_pixel_v2(fg_rgb, params.pixel_format);
            let bg = encode_pixel_v2(bg_rgb, params.pixel_format);
            let bits = glyph_8x16(cp);
            let draw_bar_cursor =
                params.cursor_visible && vis_row == params.cursor_row && col == params.cursor_col;
            let bar_w = usize::from(params.theme.cursor_bar_width_px).clamp(1, 3);
            let cur_px = encode_pixel_v2(params.theme.color(PAL_CURSOR), params.pixel_format);

            for (r, &row_mask) in bits.iter().enumerate() {
                let off = (py + r) * params.fb_stride + px;
                if let Some(dst) = pixels.get_mut(off..off + gw) {
                    for (bit_i, slot) in dst.iter_mut().enumerate() {
                        *slot = if draw_bar_cursor && bit_i < bar_w && (1..14).contains(&r) {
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
        if rect_w > 0 && rects_written < out_rects.len() {
            out_rects[rects_written] = DirtyRectV2 {
                x: rect_x,
                y: py as u16,
                width: rect_w,
                height: RING0_GLYPH_HEIGHT_PX,
            };
            rects_written += 1;
        }
    }
    (rects_written, px_count)
}

/// Draw a Layer 2 Trusted Human Approval Card directly into WB-RAM pixels with crisp border.
pub fn rasterize_approval_card_overlay(
    pixels: &mut [u32],
    fb_stride: usize,
    card: DirtyRectV2,
    pixel_format: u16,
    theme: ConsoleThemeConfigV2,
    summary_line: &str,
) -> u64 {
    if card.is_empty() {
        return 0;
    }
    let bg = encode_pixel_v2(theme.color(PAL_APPROVAL_BG), pixel_format);
    let border = encode_pixel_v2(theme.color(PAL_APPROVAL_BORDER), pixel_format);
    let title_fg = encode_pixel_v2(theme.color(PAL_APPROVAL_TITLE), pixel_format);
    let body_fg = encode_pixel_v2(theme.color(PAL_FG), pixel_format);
    let x0 = usize::from(card.x);
    let y0 = usize::from(card.y);
    let w = usize::from(card.width);
    let h = usize::from(card.height);
    let mut written = 0u64;

    for row in 0..h {
        let off = (y0 + row) * fb_stride + x0;
        if let Some(dst) = pixels.get_mut(off..off + w) {
            if row < 2 || row + 2 >= h {
                dst.fill(border);
            } else {
                dst.fill(bg);
                if w >= 4 {
                    dst[0] = border;
                    dst[1] = border;
                    dst[w - 2] = border;
                    dst[w - 1] = border;
                }
            }
            written = written.saturating_add(w as u64);
        }
    }
    draw_ascii_clipped(
        pixels,
        fb_stride,
        x0 + 16,
        y0 + 12,
        x0 + w.saturating_sub(16),
        RING0_CONSOLE_APPROVAL_TITLE,
        title_fg,
        bg,
    );
    draw_ascii_clipped(
        pixels,
        fb_stride,
        x0 + 16,
        y0 + 36,
        x0 + w.saturating_sub(16),
        summary_line,
        body_fg,
        bg,
    );
    draw_ascii_clipped(
        pixels,
        fb_stride,
        x0 + 16,
        y0 + 64,
        x0 + w.saturating_sub(16),
        RING0_CONSOLE_APPROVAL_HINT,
        border,
        bg,
    );
    written
}

// ALLOW_REASON: internal raster helper passes pixel slice + coordinates without heap struct wrapper.
#[allow(clippy::too_many_arguments)]
fn draw_ascii_clipped(
    pixels: &mut [u32],
    fb_stride: usize,
    mut px: usize,
    py: usize,
    max_x: usize,
    text: &str,
    fg: u32,
    bg: u32,
) {
    let gw = usize::from(RING0_GLYPH_WIDTH_PX);
    for &b in text.as_bytes() {
        if px + gw > max_x {
            break;
        }
        let bits = glyph_8x16(u16::from(b));
        for (r, &mask) in bits.iter().enumerate() {
            let off = (py + r) * fb_stride + px;
            if let Some(dst) = pixels.get_mut(off..off + gw) {
                for (c, slot) in dst.iter_mut().enumerate() {
                    *slot = if (mask & (0x80 >> c)) != 0 { fg } else { bg };
                }
            }
        }
        px += gw;
    }
}

/// Stateful DOD compositor engine managing direct-blit fastpath and multi-layer clipping.
#[derive(Debug, Clone)]
pub struct CompositorEngine<const LAYERS: usize = 8> {
    scene: LayerScene<LAYERS>,
    stats: CompositorStatsSnapshot,
}

impl<const LAYERS: usize> Default for CompositorEngine<LAYERS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const LAYERS: usize> CompositorEngine<LAYERS> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            scene: LayerScene::new(),
            stats: CompositorStatsSnapshot {
                frames_committed: 0,
                direct_blit_hits: 0,
                multi_layer_composites: 0,
                dirty_rects_emitted: 0,
                pixels_rasterized: 0,
                approval_occlusions: 0,
                active_layers: 0,
            },
        }
    }

    #[inline]
    #[must_use]
    pub const fn scene(&self) -> &LayerScene<LAYERS> {
        &self.scene
    }

    #[inline]
    pub fn scene_mut(&mut self) -> &mut LayerScene<LAYERS> {
        &mut self.scene
    }

    /// Process a frame's client dirty rects through Direct-Blit fastpath or Layer 2 occlusion clip.
    pub fn plan_frame_blits(
        &mut self,
        fb_w: u16,
        fb_h: u16,
        client_rects: &[DirtyRectV2],
        pixels_touched: u64,
        out_rects: &mut [DirtyRectV2],
    ) -> usize {
        self.stats.frames_committed = self.stats.frames_committed.saturating_add(1);
        self.stats.pixels_rasterized = self.stats.pixels_rasterized.saturating_add(pixels_touched);
        self.stats.active_layers = self.scene.layer_count() as u8;

        let n = if self.scene.is_direct_blit_eligible() {
            self.stats.direct_blit_hits = self.stats.direct_blit_hits.saturating_add(1);
            let mut w = 0usize;
            for &r in client_rects {
                let c = r.clip(fb_w, fb_h);
                if !c.is_empty() && w < out_rects.len() {
                    out_rects[w] = c;
                    w += 1;
                }
            }
            w
        } else {
            self.stats.multi_layer_composites = self.stats.multi_layer_composites.saturating_add(1);
            if self.scene.active_trusted_approval_rect().is_some() {
                self.stats.approval_occlusions = self.stats.approval_occlusions.saturating_add(1);
            }
            self.scene
                .clip_client_damage(fb_w, fb_h, client_rects, out_rects)
        };
        self.stats.dirty_rects_emitted = self.stats.dirty_rects_emitted.saturating_add(n as u64);
        n
    }

    #[must_use]
    pub const fn snapshot_stats(&self) -> CompositorStatsSnapshot {
        self.stats
    }
}

/// Zero-alloc fixed-capacity focus-free background edit lease table (`FocusLeaseTable`).
#[derive(Debug, Clone)]
pub struct FocusLeaseTable<const N: usize = 16> {
    human_focused_window: Option<u32>,
    object_ids: [u64; N],
    agent_ids: [u32; N],
}

impl<const N: usize> Default for FocusLeaseTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> FocusLeaseTable<N> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            human_focused_window: None,
            object_ids: [0u64; N],
            agent_ids: [0u32; N],
        }
    }

    pub fn set_human_focus(&mut self, window_id: u32) {
        self.human_focused_window = Some(window_id);
    }

    #[must_use]
    pub const fn human_focused_window(&self) -> Option<u32> {
        self.human_focused_window
    }

    pub fn acquire_background_agent_edit(
        &mut self,
        agent_id: u32,
        object_id: u64,
    ) -> Result<(), KernelErrorCode> {
        if agent_id == 0 || object_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let mut free_idx = None;
        for i in 0..N {
            if self.object_ids[i] == object_id {
                if self.agent_ids[i] != agent_id {
                    return Err(KernelErrorCode::ProviderConflict);
                }
                return Ok(());
            }
            if self.object_ids[i] == 0 && free_idx.is_none() {
                free_idx = Some(i);
            }
        }
        let Some(slot) = free_idx else {
            return Err(KernelErrorCode::BackpressureFull);
        };
        self.object_ids[slot] = object_id;
        self.agent_ids[slot] = agent_id;
        Ok(())
    }

    pub fn release_background_agent_edit(&mut self, agent_id: u32, object_id: u64) {
        for i in 0..N {
            if self.object_ids[i] == object_id && self.agent_ids[i] == agent_id {
                self.object_ids[i] = 0;
                self.agent_ids[i] = 0;
                return;
            }
        }
    }
}
