//! Minimal integer-only context switch frame and lazy `XSAVEOPT` FPU/SSE ownership tracker.

pub mod switch;

pub use switch::{ContextFrame, XSaveArea512, XSaveOwnerTracker};
