//! Zero-heap physical 4 KiB frame allocator seeded strictly from validated `MemoryMapEntryV2`.

use os_abi::arch_port::FrameId;
use os_abi::boot::MemoryMapEntryV2;
use os_abi::boot_handoff::BOOT_NULL_PAGE_BYTES;
use os_abi::constants::RING0_MEM_TYPE_USABLE;
use os_abi::error::KernelErrorCode;

use crate::paging::PAGE_BYTES;

#[derive(Debug, Clone, Copy, Default)]
struct UsableRegion {
    next_phys: u64,
    end_phys: u64,
}

/// Deterministic bump + bounded free-list physical frame allocator (zero heap, zero unsafe).
#[derive(Debug, Clone)]
pub struct StaticFrameAllocator<const REGIONS: usize = 32, const FREELIST: usize = 64> {
    regions: [UsableRegion; REGIONS],
    region_count: usize,
    cursor: usize,
    freelist: [u64; FREELIST],
    freelist_len: usize,
    allocated_frames: u64,
}

impl<const REGIONS: usize, const FREELIST: usize> Default
    for StaticFrameAllocator<REGIONS, FREELIST>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<const REGIONS: usize, const FREELIST: usize> StaticFrameAllocator<REGIONS, FREELIST> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            regions: [UsableRegion {
                next_phys: 0,
                end_phys: 0,
            }; REGIONS],
            region_count: 0,
            cursor: 0,
            freelist: [0; FREELIST],
            freelist_len: 0,
            allocated_frames: 0,
        }
    }

    /// Seed allocator from validated `MemoryMapEntryV2` entries; clips physical page 0 null page.
    pub fn from_memmap(entries: &[MemoryMapEntryV2]) -> Result<Self, KernelErrorCode> {
        let mut alloc = Self::new();
        for entry in entries {
            if entry.mem_type != RING0_MEM_TYPE_USABLE || entry.len_bytes < PAGE_BYTES {
                continue;
            }
            let raw_start = entry.base_phys.max(BOOT_NULL_PAGE_BYTES);
            let Some(raw_end) = entry.base_phys.checked_add(entry.len_bytes) else {
                return Err(KernelErrorCode::InvalidField);
            };
            let aligned_start = (raw_start.saturating_add(PAGE_BYTES - 1)) & !(PAGE_BYTES - 1);
            let aligned_end = raw_end & !(PAGE_BYTES - 1);
            if aligned_end <= aligned_start {
                continue;
            }
            if alloc.region_count >= REGIONS {
                break;
            }
            alloc.regions[alloc.region_count] = UsableRegion {
                next_phys: aligned_start,
                end_phys: aligned_end,
            };
            alloc.region_count += 1;
        }
        Ok(alloc)
    }

    /// Allocate one 4 KiB-aligned non-zero physical frame (reusing freed frames first).
    pub fn alloc_frame(&mut self) -> Result<FrameId, KernelErrorCode> {
        if self.freelist_len > 0 {
            self.freelist_len -= 1;
            let phys = self.freelist[self.freelist_len];
            self.allocated_frames = self.allocated_frames.saturating_add(1);
            return Ok(FrameId(phys));
        }
        while self.cursor < self.region_count {
            let reg = &mut self.regions[self.cursor];
            if let Some(next) = reg.next_phys.checked_add(PAGE_BYTES)
                && next <= reg.end_phys
            {
                let phys = reg.next_phys;
                reg.next_phys = next;
                self.allocated_frames = self.allocated_frames.saturating_add(1);
                return Ok(FrameId(phys));
            }
            self.cursor += 1;
        }
        Err(KernelErrorCode::QuotaExceeded)
    }

    /// Return a previously allocated 4 KiB frame to the bounded recycle list.
    pub fn free_frame(&mut self, frame: FrameId) -> Result<(), KernelErrorCode> {
        if frame.0 < BOOT_NULL_PAGE_BYTES || !frame.0.is_multiple_of(PAGE_BYTES) {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.freelist_len >= FREELIST {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        self.freelist[self.freelist_len] = frame.0;
        self.freelist_len += 1;
        self.allocated_frames = self.allocated_frames.saturating_sub(1);
        Ok(())
    }

    #[must_use]
    pub const fn allocated_frames(&self) -> u64 {
        self.allocated_frames
    }
}
