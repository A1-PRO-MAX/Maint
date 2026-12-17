//! Pure safe RAM shadow framebuffer rasterizer (`ShadowSurface`, `0` unsafe, `0` alloc).
//!
//! Renders all fills, borders, and 8x16 text glyphs into regular WB system RAM and records
//! coalesced dirty rectangles for zero-VRAM-readback PAT-WC blits.

use os_abi::constants::{RING0_GLYPH_HEIGHT_PX, RING0_GLYPH_WIDTH_PX, RING0_PIXEL_FMT_RGBX8888};
use os_abi::display_abi::DirtyRectV2;
use os_abi::error::KernelErrorCode;

use crate::dirty_rect::DirtyRectCoalescer;
use crate::font_8x16::glyph_8x8;

/// Convert canonical `0x00RRGGBB` into target scanout pixel format (`BGRX` vs `RGBX`).
#[inline(always)]
#[must_use]
pub const fn encode_pixel(rgb: u32, pixel_format: u16) -> u32 {
    let r = (rgb >> 16) & 0xFF;
    let g = (rgb >> 8) & 0xFF;
    let b = rgb & 0xFF;
    match pixel_format {
        RING0_PIXEL_FMT_RGBX8888 => r | (g << 8) | (b << 16),
        _ => b | (g << 8) | (r << 16),
    }
}

/// Safe hardware-neutral WC scanout commit sink implemented by Ring 0 / CPL3 display harness.
pub trait SurfaceBlitPort {
    fn commit_dirty_rects(
        &mut self,
        shadow_pixels: &[u32],
        stride_px: usize,
        width_px: usize,
        height_px: usize,
        rects: &[DirtyRectV2],
    ) -> Result<usize, KernelErrorCode>;
}

/// Borrowed WB-RAM shadow framebuffer with automatic dirty-rectangle coalescing.
pub struct ShadowSurface<'a> {
    pixels: &'a mut [u32],
    width: u16,
    height: u16,
    stride: usize,
    pixel_format: u16,
    dirty: DirtyRectCoalescer,
}

impl<'a> ShadowSurface<'a> {
    pub fn new(
        pixels: &'a mut [u32],
        width: u16,
        height: u16,
        stride: usize,
        pixel_format: u16,
    ) -> Result<Self, KernelErrorCode> {
        let min_len = stride
            .checked_mul(usize::from(height))
            .ok_or(KernelErrorCode::InvalidLength)?;
        if width == 0 || height == 0 || stride < usize::from(width) || pixels.len() < min_len {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(Self {
            pixels,
            width,
            height,
            stride,
            pixel_format,
            dirty: DirtyRectCoalescer::new(width, height),
        })
    }

    #[must_use]
    pub const fn dirty_count(&self) -> usize {
        self.dirty.len()
    }

    /// Fill a clipped pixel rectangle in RAM and mark it dirty.
    pub fn fill_rect(&mut self, rect: DirtyRectV2, rgb: u32) {
        let c = rect.clip(self.width, self.height);
        if c.is_empty() {
            return;
        }
        let px = encode_pixel(rgb, self.pixel_format);
        let x0 = usize::from(c.x);
        let y0 = usize::from(c.y);
        let w = usize::from(c.width);
        let h = usize::from(c.height);
        for row in 0..h {
            let off = (y0 + row) * self.stride + x0;
            if let Some(dst) = self.pixels.get_mut(off..off + w) {
                dst.fill(px);
            }
        }
        self.dirty.push(c);
    }

    /// Rasterize a single 8x16 monospace glyph cell at pixel `(px_x, px_y)` in RAM.
    pub fn draw_glyph_8x16(&mut self, px_x: u16, px_y: u16, ch: u8, fg_rgb: u32, bg_rgb: u32) {
        if px_x.saturating_add(RING0_GLYPH_WIDTH_PX) > self.width
            || px_y.saturating_add(RING0_GLYPH_HEIGHT_PX) > self.height
        {
            return;
        }
        let fg = encode_pixel(fg_rgb, self.pixel_format);
        let bg = encode_pixel(bg_rgb, self.pixel_format);
        let rows = glyph_8x8(ch);
        let base_x = usize::from(px_x);
        let base_y = usize::from(px_y);
        for (r_idx, &bits) in rows.iter().enumerate() {
            let y_top = base_y + r_idx * 2;
            for sub in 0..2usize {
                let off = (y_top + sub) * self.stride + base_x;
                if let Some(dst) = self.pixels.get_mut(off..off + 8) {
                    for (col, slot) in dst.iter_mut().enumerate() {
                        *slot = if (bits & (0x80 >> col)) != 0 { fg } else { bg };
                    }
                }
            }
        }
        self.dirty.push(DirtyRectV2 {
            x: px_x,
            y: px_y,
            width: RING0_GLYPH_WIDTH_PX,
            height: RING0_GLYPH_HEIGHT_PX,
        });
    }

    /// Rasterize an ASCII text line starting at pixel `(px_x, px_y)` and coalesce its damage box.
    pub fn draw_text_line(
        &mut self,
        px_x: u16,
        px_y: u16,
        text: &str,
        fg_rgb: u32,
        bg_rgb: u32,
    ) -> usize {
        let mut cur_x = px_x;
        let mut drawn = 0usize;
        for &b in text.as_bytes() {
            if cur_x.saturating_add(RING0_GLYPH_WIDTH_PX) > self.width {
                break;
            }
            self.draw_glyph_8x16(cur_x, px_y, b, fg_rgb, bg_rgb);
            cur_x = cur_x.saturating_add(RING0_GLYPH_WIDTH_PX);
            drawn += 1;
        }
        drawn
    }

    /// Flush all coalesced dirty rectangles to the WC scanout sink (zero VRAM reads).
    pub fn flush_dirty<S: SurfaceBlitPort>(
        &mut self,
        sink: &mut S,
    ) -> Result<usize, KernelErrorCode> {
        if self.dirty.is_empty() {
            return Ok(0);
        }
        let mut batch = [DirtyRectV2::default(); 16];
        let n = self.dirty.drain_into(&mut batch);
        sink.commit_dirty_rects(
            self.pixels,
            self.stride,
            usize::from(self.width),
            usize::from(self.height),
            &batch[..n],
        )
    }
}
