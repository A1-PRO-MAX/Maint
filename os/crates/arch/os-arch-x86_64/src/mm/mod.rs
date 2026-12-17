//! Zero-heap physical frame allocators (`StaticFrameAllocator`, `BuddyFrameAllocator`,
//! `PerCpuFrameMagazine`) and 12-bit x86_64 PCID pool + LRU cache (`INVPCID`).

pub mod buddy_alloc;
pub mod frame_alloc;
pub mod pcid;

pub use buddy_alloc::{
    BUDDY_MAX_ORDER, BUDDY_ZONE_PAGES, BuddyFrameAllocator, PerCpuFrameMagazine,
};
pub use frame_alloc::StaticFrameAllocator;
pub use pcid::{
    CR3_PCID_NO_FLUSH, MAX_PCID, PcidPool, PcidSwitchPlan, PerCpuPcidCache, encode_cr3_with_pcid,
};
