//! Re-export facade for jitter-free frame allocators (`remote_inbox` + `prezero_pool`).

pub use super::prezero_pool::{MAX_BG_SCRUB_PER_QUANTUM, PreZeroedFramePool};
pub use super::remote_inbox::{HysteresisFrameMagazine, RemoteFreeInbox};
