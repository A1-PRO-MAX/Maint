//! Arch-neutral two-phase virtual/physical memory commit types (`#![no_std]`, `#![forbid(unsafe_code)]`).

use os_abi::arch_port::PagePerms;

pub(super) const PAGE_BYTES: u64 = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct VmaEntry {
    pub(super) active: bool,
    pub(super) generation: u32,
    pub(super) domain_id: u32,
    pub(super) base_vaddr: u64,
    pub(super) reserved_pages: u64,
    pub(super) committed_pages: u64,
    pub(super) class: MemoryClass,
    pub(super) perms: PagePerms,
    pub(super) shared_slot: u16,
    pub(super) shared_gen: u32,
}

impl VmaEntry {
    pub(super) const fn empty() -> Self {
        Self {
            active: false,
            generation: 0,
            domain_id: 0,
            base_vaddr: 0,
            reserved_pages: 0,
            committed_pages: 0,
            class: MemoryClass::Private,
            perms: PagePerms(0),
            shared_slot: u16::MAX,
            shared_gen: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct SharedRegionEntry {
    pub(super) active: bool,
    pub(super) generation: u32,
    pub(super) owner_domain_id: u32,
    pub(super) owner_held: bool,
    pub(super) pages: u64,
    pub(super) refcount: u32,
}

impl SharedRegionEntry {
    pub(super) const fn empty() -> Self {
        Self {
            active: false,
            generation: 0,
            owner_domain_id: 0,
            owner_held: false,
            pages: 0,
            refcount: 0,
        }
    }
}

#[inline]
pub(super) const fn va_ranges_overlap(
    a_base: u64,
    a_pages: u64,
    b_base: u64,
    b_pages: u64,
) -> bool {
    let Some(a_len) = a_pages.checked_mul(PAGE_BYTES) else {
        return true;
    };
    let Some(b_len) = b_pages.checked_mul(PAGE_BYTES) else {
        return true;
    };
    let Some(a_end) = a_base.checked_add(a_len) else {
        return true;
    };
    let Some(b_end) = b_base.checked_add(b_len) else {
        return true;
    };
    a_base < b_end && b_base < a_end
}

/// Memory accounting class separating Private, CoW, Pinned, Shared, and Reclaimable regions.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryClass {
    /// Exclusive domain private memory (anonymous heap/stack; charged strictly to PrivateCommit).
    Private = 1,
    /// Copy-on-Write private reservation; breaks into `Private` on write with strict quota check.
    PrivateCow = 2,
    /// DMA / GPU / Ring 0 pinned frames; non-evictable and charged to `PinnedCommit`.
    Pinned = 3,
    /// Cross-domain shared backing region; charged ONCE globally (never double-charged as private).
    Shared = 4,
    /// Clean reclaimable cache; deterministically shed before failing commits under `BoundedReclaimable`.
    ReclaimableCache = 5,
}

/// Global physical memory commitment policy.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitPolicy {
    /// Default: hard zero-overcommit invariant (`sum(committed) <= total_physical_pages`); zero OOM killer.
    StrictNoOvercommit = 0,
    /// Enforces the same physical ceiling, but deterministically sheds `ReclaimableCache` pages first.
    BoundedReclaimable = 1,
}

/// Generation-stamped handle to a reserved/committed Virtual Memory Area (`VMA`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmaHandle {
    pub slot: u16,
    pub generation: u32,
    pub domain_id: u32,
}

/// Generation-stamped handle to a refcounted cross-domain shared backing memory region.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SharedRegionHandle {
    pub slot: u16,
    pub generation: u32,
}

/// Per-domain memory accounting ledger separating Reserved VA, Private, Pinned, and Shared caps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DomainMemoryLedger {
    pub active: bool,
    pub domain_id: u32,
    pub max_private_pages: u64,
    pub max_pinned_pages: u64,
    pub max_shared_pages: u64,
    pub reserved_virtual_pages: u64,
    pub private_committed_pages: u64,
    pub pinned_committed_pages: u64,
    pub shared_owned_pages: u64,
    pub shared_mapped_pages: u64,
    pub reclaimable_committed_pages: u64,
}

impl DomainMemoryLedger {
    pub(super) const fn empty() -> Self {
        Self {
            active: false,
            domain_id: 0,
            max_private_pages: 0,
            max_pinned_pages: 0,
            max_shared_pages: 0,
            reserved_virtual_pages: 0,
            private_committed_pages: 0,
            pinned_committed_pages: 0,
            shared_owned_pages: 0,
            shared_mapped_pages: 0,
            reclaimable_committed_pages: 0,
        }
    }
}

/// Snapshot of global physical & virtual memory accounting satisfying exact conservation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GlobalMemoryAccounting {
    pub total_physical_pages: u64,
    pub total_private_pages: u64,
    pub total_pinned_pages: u64,
    pub total_shared_pages: u64,
    pub total_reclaimable_pages: u64,
    pub free_physical_pages: u64,
    pub total_reserved_virtual_pages: u64,
    pub total_reclaimed_events: u64,
}

impl GlobalMemoryAccounting {
    /// Total physically committed pages across all four non-overlapping ledgers.
    #[inline(always)]
    #[must_use]
    pub const fn total_committed_pages(&self) -> u64 {
        self.total_private_pages
            + self.total_pinned_pages
            + self.total_shared_pages
            + self.total_reclaimable_pages
    }

    /// Exact conservation invariant check (must ALWAYS be `true`).
    #[inline(always)]
    #[must_use]
    pub const fn is_conserved(&self) -> bool {
        self.total_committed_pages() <= self.total_physical_pages
            && self.total_committed_pages() + self.free_physical_pages == self.total_physical_pages
    }
}
