//! `os-svc-compositor`: bare-metal `#![no_std]`, `#![forbid(unsafe_code)]`, zero-alloc DOD
//! Ring 1 Render Compositor.
//!
//! Features:
//! - 3-layer Z-order scene table with mathematical Layer 2 Trusted Approval occlusion subtraction.
//! - Direct-Blit fastpath when only a single fullscreen Layer 0 surface is active.
//! - Native 8x16 crisp monospace bitmap glyph atlas (distinct upper/lowercase + modern prompt glyphs).
//! - Incremental SoA dirty-row/span rasterizer writing strictly to WB RAM (zero VRAM readback).

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

pub mod clip;
pub mod glyph_atlas;
pub mod pipeline;
pub mod scene;

pub use clip::{OcclusionClipper, intersect_rect, subtract_occluder_rect};
pub use glyph_atlas::{
    GLYPH_CHECK, GLYPH_CHEVRON, GLYPH_CROSS, GLYPH_DOT, GLYPH_ELLIPSIS, GLYPH_OS_BADGE,
    GlyphAtlas8x16, encode_pixel_v2, glyph_8x16,
};
pub use pipeline::{
    CompositorEngine, CompositorStatsSnapshot, FocusLeaseTable, RasterGridParams,
    TextSurfaceRasterizer, rasterize_approval_card_overlay, rasterize_soa_grid_diff,
};
pub use scene::LayerScene;
