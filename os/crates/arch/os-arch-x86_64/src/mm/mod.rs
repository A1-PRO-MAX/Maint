//! Zero-heap physical frame allocator and 12-bit x86_64 PCID pool (`0` additional unsafe blocks).

pub mod frame_alloc;
pub mod pcid;

pub use frame_alloc::StaticFrameAllocator;
pub use pcid::{CR3_PCID_NO_FLUSH, MAX_PCID, PcidPool, encode_cr3_with_pcid};
