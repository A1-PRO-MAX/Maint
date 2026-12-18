//! `os-drv-display`: Isolated CPL3 Display Scanout Driver Domain (`#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap, zero font/glyph logic, depends strictly on `os-abi`).

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

pub mod class_mgr;
pub mod dirty_rect;
pub mod host_loop;
pub mod surface;

pub use class_mgr::{DisplayClassManager, default_display_match_rules};
pub use dirty_rect::DamageCoalescer;
pub use host_loop::{DisplayDamageReq, DisplayDriverHost};
pub use surface::{ScanoutBlitPort, ShadowFramebuffer};
