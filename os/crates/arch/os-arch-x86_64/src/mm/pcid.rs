//! 12-bit x86_64 PCID (`1..=4095`) allocator and `CR3` encoding helpers (zero unsafe).

use os_abi::error::KernelErrorCode;

use crate::paging::PAGE_BYTES;

/// Maximum hardware 12-bit x86_64 PCID (`0` is reserved for kernel/boot).
pub const MAX_PCID: u16 = 4095;
/// CR3 bit 63: preserve TLB entries tagged with this PCID when switching CR3.
pub const CR3_PCID_NO_FLUSH: u64 = 1 << 63;

/// Encode a 4 KiB-aligned PML4 physical address + 12-bit PCID into a CR3 value.
pub const fn encode_cr3_with_pcid(
    pml4_phys: u64,
    pcid: u16,
    no_flush: bool,
) -> Result<u64, KernelErrorCode> {
    if pml4_phys == 0 || !pml4_phys.is_multiple_of(PAGE_BYTES) || pcid > MAX_PCID {
        return Err(KernelErrorCode::InvalidField);
    }
    let mut val = (pml4_phys & 0x000F_FFFF_FFFF_F000) | (pcid as u64);
    if no_flush {
        val |= CR3_PCID_NO_FLUSH;
    }
    Ok(val)
}

/// Monotonic 12-bit PCID pool with epoch wrap detection (forces global flush on wrap).
#[derive(Debug, Clone, Copy)]
pub struct PcidPool {
    next_pcid: u16,
    generation: u64,
}

impl Default for PcidPool {
    fn default() -> Self {
        Self::new()
    }
}

impl PcidPool {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            next_pcid: 1,
            generation: 1,
        }
    }

    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Allocate the next PCID (`(pcid, needs_global_tlb_flush)`).
    pub fn allocate(&mut self) -> Result<(u16, bool), KernelErrorCode> {
        if self.next_pcid > MAX_PCID {
            self.generation = self
                .generation
                .checked_add(1)
                .ok_or(KernelErrorCode::QuotaExceeded)?;
            self.next_pcid = 2;
            return Ok((1, true));
        }
        let pcid = self.next_pcid;
        self.next_pcid = self.next_pcid.saturating_add(1);
        Ok((pcid, false))
    }
}
