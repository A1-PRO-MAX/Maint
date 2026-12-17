//! Zero-heap physical frame allocators (`BuddyFrameAllocator`, `PerCpuFrameMagazine`,
//! `PreZeroedFramePool`, `HysteresisFrameMagazine`) and 12-bit x86_64 PCID cache (`INVPCID`).

pub mod buddy_alloc;
pub mod cluster_pool;
pub mod jitter_free;
pub mod pcid;
pub mod prezero_pool;
pub mod remote_inbox;

pub use buddy_alloc::{
    BUDDY_MAX_ORDER, BUDDY_ZONE_PAGES, BuddyFrameAllocator, PerCpuFrameMagazine,
};
pub use cluster_pool::{HUGE_PAGE_2M_BYTES, HugeFrameMagazine, PerClusterFramePool, ScrubWorkItem};
pub use pcid::{
    CR3_PCID_NO_FLUSH, MAX_PCID, PcidPool, PcidSwitchPlan, PerCpuPcidCache, encode_cr3_with_pcid,
};
pub use prezero_pool::{MAX_BG_SCRUB_PER_QUANTUM, PreZeroedFramePool};
pub use remote_inbox::{HysteresisFrameMagazine, RemoteFreeInbox};
