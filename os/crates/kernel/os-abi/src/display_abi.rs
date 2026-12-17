//! Strict display framebuffer, dirty-rectangle commit, and surface grant ABI (`#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap, CRC32C-sealed 64 B descriptors).

use crate::codec::{crc32c_abi, read_u16_le, read_u32_le, read_u64_le, write_bytes};
use crate::constants::{
    RING0_ABI_VERSION, RING0_DISPLAY_GRANT_MAGIC, RING0_FB_DESC_MAGIC, RING0_FB_FLAG_ALL,
    RING0_FB_MAX_BYTES, RING0_MAX_DIRTY_RECTS, RING0_PIXEL_FMT_BGRX8888, RING0_PIXEL_FMT_RGBX8888,
};
use crate::error::KernelErrorCode;

/// 64-byte CRC32C-sealed linear framebuffer handoff descriptor produced by boot firmware.
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootFramebufferDescV2 {
    pub magic: u32,
    pub abi_version: u16,
    pub pixel_format: u16,
    pub flags: u16,
    pub reserved0: u16,
    pub width: u32,
    pub height: u32,
    pub stride_pixels: u32,
    pub phys_base: u64,
    pub virt_base: u64,
    pub size_bytes: u64,
    pub reserved1: u64,
    pub reserved2: u32,
    pub crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<BootFramebufferDescV2>() == 64);
    assert!(core::mem::align_of::<BootFramebufferDescV2>() == 8);
    assert!(core::mem::offset_of!(BootFramebufferDescV2, crc32c) == 60);
};

impl BootFramebufferDescV2 {
    #[inline]
    fn encode_body(&self) -> [u8; 60] {
        let mut out = [0u8; 60];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.pixel_format.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.flags.to_le_bytes());
        let _ = write_bytes(&mut out, 10, &self.reserved0.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.width.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.height.to_le_bytes());
        let _ = write_bytes(&mut out, 20, &self.stride_pixels.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.phys_base.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.virt_base.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.size_bytes.to_le_bytes());
        let _ = write_bytes(&mut out, 48, &self.reserved1.to_le_bytes());
        let _ = write_bytes(&mut out, 56, &self.reserved2.to_le_bytes());
        out
    }

    #[must_use]
    pub fn seal(mut self) -> Self {
        self.magic = RING0_FB_DESC_MAGIC;
        self.abi_version = RING0_ABI_VERSION;
        self.crc32c = crc32c_abi(&self.encode_body());
        self
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 64]) -> Self {
        Self {
            magic: read_u32_le(buf, 0),
            abi_version: read_u16_le(buf, 4),
            pixel_format: read_u16_le(buf, 6),
            flags: read_u16_le(buf, 8),
            reserved0: read_u16_le(buf, 10),
            width: read_u32_le(buf, 12),
            height: read_u32_le(buf, 16),
            stride_pixels: read_u32_le(buf, 20),
            phys_base: read_u64_le(buf, 24),
            virt_base: read_u64_le(buf, 32),
            size_bytes: read_u64_le(buf, 40),
            reserved1: read_u64_le(buf, 48),
            reserved2: read_u32_le(buf, 56),
            crc32c: read_u32_le(buf, 60),
        }
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != RING0_FB_DESC_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != RING0_ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if !matches!(
            self.pixel_format,
            RING0_PIXEL_FMT_BGRX8888 | RING0_PIXEL_FMT_RGBX8888
        ) {
            return Err(KernelErrorCode::Unsupported);
        }
        if (self.flags & !RING0_FB_FLAG_ALL) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        if self.reserved0 != 0 || self.reserved1 != 0 || self.reserved2 != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if self.width == 0
            || self.height == 0
            || self.stride_pixels < self.width
            || self.phys_base == 0
            || self.virt_base == 0
            || self.size_bytes == 0
            || self.size_bytes > RING0_FB_MAX_BYTES
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let min_bytes = u64::from(self.stride_pixels)
            .checked_mul(u64::from(self.height))
            .and_then(|px| px.checked_mul(4))
            .ok_or(KernelErrorCode::InvalidLength)?;
        if self.size_bytes < min_bytes {
            return Err(KernelErrorCode::InvalidLength);
        }
        if crc32c_abi(&self.encode_body()) != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}

/// Pixel-coordinate dirty rectangle for zero-VRAM-readback incremental blits.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DirtyRectV2 {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
}

impl DirtyRectV2 {
    #[inline]
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.width == 0 || self.height == 0
    }

    #[inline]
    #[must_use]
    pub const fn right(self) -> u32 {
        self.x as u32 + self.width as u32
    }

    #[inline]
    #[must_use]
    pub const fn bottom(self) -> u32 {
        self.y as u32 + self.height as u32
    }

    /// Clip this rectangle cleanly against `(max_w, max_h)` without overflow.
    #[must_use]
    pub const fn clip(self, max_w: u16, max_h: u16) -> Self {
        if self.is_empty() || self.x >= max_w || self.y >= max_h {
            return Self {
                x: 0,
                y: 0,
                width: 0,
                height: 0,
            };
        }
        let avail_w = max_w - self.x;
        let avail_h = max_h - self.y;
        Self {
            x: self.x,
            y: self.y,
            width: if self.width < avail_w {
                self.width
            } else {
                avail_w
            },
            height: if self.height < avail_h {
                self.height
            } else {
                avail_h
            },
        }
    }
}

/// Batched dirty-rect surface commit request for `ClosedSyscallOp::SurfaceCommitOp` (21).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SurfaceCommitReqV2 {
    pub surface_cap_slot: u32,
    pub surface_cap_gen: u32,
    pub frame_seq: u64,
    pub rect_count: u8,
    pub rects: [DirtyRectV2; RING0_MAX_DIRTY_RECTS],
}

/// 64-byte exclusive display surface grant issued by Ring 0 to `os-drv-display`.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DisplaySurfaceGrantV2 {
    pub magic: u32,
    pub abi_version: u16,
    pub pixel_format: u16,
    pub owner_domain_id: u32,
    pub surface_cap_slot: u32,
    pub surface_cap_gen: u32,
    pub revocation_epoch: u32,
    pub width: u32,
    pub height: u32,
    pub stride_pixels: u32,
    pub flags: u16,
    pub reserved0: u16,
    pub fb_virt_base: u64,
    pub fb_size_bytes: u64,
    pub reserved1: u32,
    pub crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<DisplaySurfaceGrantV2>() == 64);
    assert!(core::mem::align_of::<DisplaySurfaceGrantV2>() == 64);
    assert!(core::mem::offset_of!(DisplaySurfaceGrantV2, crc32c) == 60);
};

impl DisplaySurfaceGrantV2 {
    #[inline]
    fn encode_body(&self) -> [u8; 60] {
        let mut out = [0u8; 60];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.pixel_format.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.owner_domain_id.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.surface_cap_slot.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.surface_cap_gen.to_le_bytes());
        let _ = write_bytes(&mut out, 20, &self.revocation_epoch.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.width.to_le_bytes());
        let _ = write_bytes(&mut out, 28, &self.height.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.stride_pixels.to_le_bytes());
        let _ = write_bytes(&mut out, 36, &self.flags.to_le_bytes());
        let _ = write_bytes(&mut out, 38, &self.reserved0.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.fb_virt_base.to_le_bytes());
        let _ = write_bytes(&mut out, 48, &self.fb_size_bytes.to_le_bytes());
        let _ = write_bytes(&mut out, 56, &self.reserved1.to_le_bytes());
        out
    }

    #[must_use]
    pub fn seal(mut self) -> Self {
        self.magic = RING0_DISPLAY_GRANT_MAGIC;
        self.abi_version = RING0_ABI_VERSION;
        self.crc32c = crc32c_abi(&self.encode_body());
        self
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != RING0_DISPLAY_GRANT_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != RING0_ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if (self.flags & !RING0_FB_FLAG_ALL) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        if self.reserved0 != 0 || self.reserved1 != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if self.owner_domain_id == 0
            || self.surface_cap_slot == 0
            || self.width == 0
            || self.height == 0
            || self.stride_pixels < self.width
            || self.fb_virt_base == 0
            || self.fb_size_bytes == 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if crc32c_abi(&self.encode_body()) != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}
