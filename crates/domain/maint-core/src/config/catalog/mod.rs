//! Canonical production filesystem layout, binary catalog, IPC names, and path resolvers (Single Source of Truth).

mod constants;
mod limits;
#[doc(hidden)]
pub mod paths;
mod specs;

pub use constants::*;
pub use limits::*;
pub use paths::*;
pub use specs::*;
