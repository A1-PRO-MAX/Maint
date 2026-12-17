//! `os-drv-display`: Isolated CPL3 Display Driver Domain (`#![no_std]`, `#![forbid(unsafe_code)]`,
//! zero heap, depends strictly on `os-abi`).

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

pub mod class_mgr;
pub mod dirty_rect;
pub mod font_8x16;
pub mod host_loop;
pub mod surface;

pub use class_mgr::{DisplayClassManager, default_display_match_rules};
pub use dirty_rect::DirtyRectCoalescer;
pub use font_8x16::glyph_8x8;
pub use host_loop::{DisplayDamageReq, DisplayLoopHost};
pub use surface::{ShadowSurface, SurfaceBlitPort, encode_pixel};
