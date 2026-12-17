//! Centralized UEFI GOP framebuffer, display surface grant, and dirty-rect constants.

/// Canonical higher-half virtual base where linear framebuffer VRAM is mapped (PAT WC + NX).
pub const RING0_FB_BASE_VA: u64 = 0xFFFF_B000_0000_0000;
/// Maximum linear framebuffer bytes mapped at boot (32 MiB supports up to 4K 32bpp).
pub const RING0_FB_MAX_BYTES: u64 = 32 * 1024 * 1024;
/// Preferred boot framebuffer geometry (1024x768x32bpp = 3 MiB).
pub const RING0_FB_PREF_WIDTH: u32 = 1024;
pub const RING0_FB_PREF_HEIGHT: u32 = 768;

/// Pixel format identifiers (`BootFramebufferDescV2::pixel_format`).
pub const RING0_PIXEL_FMT_BGRX8888: u16 = 1;
pub const RING0_PIXEL_FMT_RGBX8888: u16 = 2;

/// Framebuffer descriptor flags (`BootFramebufferDescV2::flags`).
pub const RING0_FB_FLAG_PAT_WC_MAPPED: u16 = 1 << 0;
pub const RING0_FB_FLAG_VIRTIO_GPU: u16 = 1 << 1;
pub const RING0_FB_FLAG_ALL: u16 = 0x0003;

/// Maximum dirty rectangles batched into one `SurfaceCommitReqV2`.
pub const RING0_MAX_DIRTY_RECTS: usize = 16;
/// Fixed bitmap glyph cell size in pixels (8x16 monospace).
pub const RING0_GLYPH_WIDTH_PX: u16 = 8;
pub const RING0_GLYPH_HEIGHT_PX: u16 = 16;

/// OASIS VirtIO 1.2 standard PCI transport identifiers for declarative matching.
pub const VIRTIO_SPEC_PCI_VENDOR_ID: u16 = 0x1AF4;
pub const VIRTIO_SPEC_DEV_GPU: u16 = 0x1050;
pub const VIRTIO_SPEC_DEV_INPUT: u16 = 0x1052;
