//! `ArchPort` implementation for x86_64 (minimal audited boot skeleton, fail-closed).

use maint_ring0_abi::arch_port::{
    ArchPort, AsidPoolId, FrameId, IommuDomainId, PagePerms, VSpaceId,
};
use maint_ring0_abi::error::KernelErrorCode;

use crate::paging;

/// Maximum explicitly registered VSpace roots in the minimal boot skeleton.
const MAX_VSPACES: usize = 8;

/// Dedicated Fixed-IPI vector for SMP TLB shootdowns (vectors `0x00..0x1F` are CPU exceptions).
pub const TLB_SHOOTDOWN_IPI_VECTOR: u8 = 0xFE;

/// Encode xAPIC `(ICR_HIGH, ICR_LOW)` for a Fixed IPI (Delivery Mode `0b000`, Level Assert,
/// Physical destination). Never encodes INIT (`0b101` / `0x4500`) which resets target CPUs.
pub const fn encode_fixed_ipi_icr(
    target_cpu: u16,
    vector: u8,
) -> Result<(u32, u32), KernelErrorCode> {
    if target_cpu >= 256 || vector < 0x20 {
        return Err(KernelErrorCode::InvalidField);
    }
    let icr_high = (target_cpu as u32) << 24;
    let icr_low = 0x0000_4000u32 | (vector as u32);
    Ok((icr_high, icr_low))
}

/// Minimal complete x86_64 `ArchPort` skeleton with explicit multi-VSpace table support.
///
/// Boot contract: `hhdm_offset` and `pml4_phys` are 4 KiB-aligned non-zero addresses, and
/// `[hhdm_offset, hhdm_offset + phys_range)` maps all physical memory (including the page
/// tables and any MMIO bases supplied for LAPIC/IOAPIC). Unregistered VSpaces and IOMMU
/// operations remain strictly fail-closed (`Unsupported`).
#[derive(Debug, Clone, Copy)]
pub struct X86_64Arch {
    hhdm_offset: u64,
    pml4_phys: u64,
    vspaces: [(u64, u64); MAX_VSPACES],
    lapic_base: Option<u64>,
    ioapic_base: Option<u64>,
    iommu_enabled: bool,
    next_asid: u32,
    tsc_offset: u64,
    last_tsc: u64,
}

impl X86_64Arch {
    /// Construct an x86_64 arch port for the minimal boot skeleton (`VSpaceId(1)` pre-bound).
    #[must_use]
    pub const fn new(
        hhdm_offset: u64,
        pml4_phys: u64,
        lapic_base: Option<u64>,
        ioapic_base: Option<u64>,
        iommu_enabled: bool,
    ) -> Self {
        let mut vspaces = [(0u64, 0u64); MAX_VSPACES];
        vspaces[0] = (1, pml4_phys);
        Self {
            hhdm_offset,
            pml4_phys,
            vspaces,
            lapic_base,
            ioapic_base,
            iommu_enabled,
            next_asid: 1,
            tsc_offset: 0,
            last_tsc: 0,
        }
    }

    /// Explicitly register an additional VSpace root PML4 (4 KiB-aligned, non-zero).
    pub fn register_vspace(
        &mut self,
        vspace: VSpaceId,
        pml4_phys: u64,
    ) -> Result<(), KernelErrorCode> {
        if vspace.0 == 0 || pml4_phys == 0 || !pml4_phys.is_multiple_of(paging::PAGE_BYTES) {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.vspaces.iter().any(|&(id, _)| id == vspace.0) {
            return Err(KernelErrorCode::ProviderConflict);
        }
        let Some(slot) = self.vspaces.iter_mut().find(|(id, _)| *id == 0) else {
            return Err(KernelErrorCode::QuotaExceeded);
        };
        *slot = (vspace.0, pml4_phys);
        Ok(())
    }

    fn pml4_for_vspace(&self, vspace: VSpaceId) -> Result<u64, KernelErrorCode> {
        if vspace.0 == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        self.vspaces
            .iter()
            .find(|&&(id, _)| id == vspace.0)
            .map(|&(_, pml4)| pml4)
            .ok_or(KernelErrorCode::Unsupported)
    }

    #[must_use]
    pub const fn hhdm_offset(&self) -> u64 {
        self.hhdm_offset
    }

    #[must_use]
    pub const fn pml4_phys(&self) -> u64 {
        self.pml4_phys
    }

    /// True when IOMMU hardware programming is enabled in this configuration.
    #[must_use]
    pub const fn iommu_enabled(&self) -> bool {
        self.iommu_enabled
    }

    fn validate_mmio(base: u64) -> Result<(), KernelErrorCode> {
        if base == 0 || !base.is_multiple_of(16) {
            return Err(KernelErrorCode::UnsupportedArch);
        }
        Ok(())
    }

    fn rdrand64() -> Result<u64, KernelErrorCode> {
        // CPUID leaf 1 is architectural on x86_64; reading ECX reports CPU features.
        let ecx = core::arch::x86_64::__cpuid(1).ecx;
        if (ecx & (1 << 30)) == 0 {
            return Err(KernelErrorCode::EntropyUnavailable);
        }
        for _ in 0..8 {
            let mut value = 0u64;
            // SAFETY: RDRAND support was verified via CPUID leaf 1 ECX bit 30; destination
            // pointer is a valid stack slot and hardware sets CF via return value.
            let ok = unsafe { core::arch::x86_64::_rdrand64_step(&mut value) };
            if ok != 0 {
                return Ok(value);
            }
        }
        Err(KernelErrorCode::EntropyUnavailable)
    }

    fn entropy_healthy(bytes: &[u8]) -> bool {
        if bytes.len() < 8 {
            return false;
        }
        let first = bytes.first().copied().unwrap_or(0);
        let mut differing = false;
        let mut any_nonzero = false;
        for b in bytes {
            if *b != 0 {
                any_nonzero = true;
            }
            if *b != first {
                differing = true;
            }
        }
        any_nonzero && differing
    }

    fn read_tsc() -> u64 {
        // SAFETY: RDTSC is architecturally available on x86_64 and has no memory operands.
        unsafe { core::arch::x86_64::_rdtsc() }
    }
}

impl ArchPort for X86_64Arch {
    type Error = KernelErrorCode;

    fn zero_frame(&mut self, frame: FrameId) -> Result<(), Self::Error> {
        paging::zero_frame(self.hhdm_offset, frame)
    }

    fn map_frame(
        &mut self,
        vspace: VSpaceId,
        vaddr: u64,
        frame: FrameId,
        page_shift: u8,
        perms: PagePerms,
    ) -> Result<(), Self::Error> {
        let pml4 = self.pml4_for_vspace(vspace)?;
        paging::map_page(
            self.hhdm_offset,
            pml4,
            vspace,
            vaddr,
            frame,
            page_shift,
            perms,
        )
    }

    fn unmap_range(&mut self, vspace: VSpaceId, vaddr: u64, len: u64) -> Result<(), Self::Error> {
        let pml4 = self.pml4_for_vspace(vspace)?;
        paging::unmap_range(self.hhdm_offset, pml4, vspace, vaddr, len)
    }

    fn tlb_invalidate_range(
        &mut self,
        vspace: VSpaceId,
        _asid: u16,
        vaddr: u64,
        len: u64,
    ) -> Result<(), Self::Error> {
        let pml4 = self.pml4_for_vspace(vspace)?;
        paging::validate_paging_config(self.hhdm_offset, pml4)?;
        paging::invalidate_range_for_active(self.pml4_phys, pml4, vaddr, len)
    }

    fn asid_assign(&mut self, vspace: VSpaceId, pool: AsidPoolId) -> Result<u16, Self::Error> {
        if vspace.0 == 0 || pool.0 == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.next_asid > u32::from(u16::MAX) {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let asid = self.next_asid as u16;
        self.next_asid = self.next_asid.saturating_add(1);
        Ok(asid)
    }

    fn iommu_map(
        &mut self,
        domain: IommuDomainId,
        iova: u64,
        frame: FrameId,
        len: u64,
        perms: PagePerms,
    ) -> Result<(), Self::Error> {
        // Fail-closed: the minimal skeleton never claims IOMMU programming success without
        // hardware table support; callers must treat `Unsupported` as not mapped.
        if domain.0 == 0
            || iova == 0
            || !iova.is_multiple_of(paging::PAGE_BYTES)
            || frame.0 == 0
            || !frame.0.is_multiple_of(paging::PAGE_BYTES)
            || len == 0
            || !len.is_multiple_of(paging::PAGE_BYTES)
            || !perms.is_valid()
            || perms.has_write_exec()
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let _ = self.iommu_enabled;
        Err(KernelErrorCode::Unsupported)
    }

    fn iommu_unmap(
        &mut self,
        domain: IommuDomainId,
        iova: u64,
        len: u64,
    ) -> Result<(), Self::Error> {
        if domain.0 == 0 || iova == 0 || len == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        Err(KernelErrorCode::Unsupported)
    }

    fn iommu_invalidate(&mut self, domain: IommuDomainId) -> Result<(), Self::Error> {
        if domain.0 == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        Err(KernelErrorCode::Unsupported)
    }

    fn irq_mask(&mut self, irq: u16) -> Result<(), Self::Error> {
        if irq == 0 || irq >= 24 {
            return Err(KernelErrorCode::InvalidField);
        }
        let Some(base) = self.ioapic_base else {
            return Err(KernelErrorCode::UnsupportedArch);
        };
        Self::validate_mmio(base)?;
        let reg_sel = base;
        let reg_win = base
            .checked_add(0x10)
            .ok_or(KernelErrorCode::InvalidField)?;
        let entry = u32::from(irq) * 2 + 0x10;
        // SAFETY: IOAPIC MMIO window (`reg_sel`/`reg_win`) is mapped through the boot HHDM
        // contract; volatile 32-bit MMIO sequence selects the IRQ redirection entry and masks it.
        unsafe {
            core::ptr::write_volatile(reg_sel as *mut u32, entry);
            let low = core::ptr::read_volatile(reg_win as *const u32);
            core::ptr::write_volatile(reg_win as *mut u32, low | (1 << 16));
        }
        Ok(())
    }

    fn irq_ack(&mut self, irq: u16) -> Result<(), Self::Error> {
        if irq == 0 || irq > 1023 {
            return Err(KernelErrorCode::InvalidField);
        }
        let Some(base) = self.lapic_base else {
            return Err(KernelErrorCode::UnsupportedArch);
        };
        Self::validate_mmio(base)?;
        let eoi = base
            .checked_add(0xB0)
            .ok_or(KernelErrorCode::InvalidField)?;
        // SAFETY: LAPIC EOI register is mapped via the boot HHDM contract; a volatile 32-bit
        // zero write signals end-of-interrupt and has no other memory side effects.
        unsafe {
            core::ptr::write_volatile(eoi as *mut u32, 0u32);
        }
        Ok(())
    }

    fn smp_fence_acquire(&mut self) {
        core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
    }

    fn smp_fence_release(&mut self) {
        core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
    }

    fn ipi_send(&mut self, target_cpu: u16) {
        let Ok((icr_high_val, icr_low_val)) =
            encode_fixed_ipi_icr(target_cpu, TLB_SHOOTDOWN_IPI_VECTOR)
        else {
            return;
        };
        let Some(base) = self.lapic_base else {
            return;
        };
        if Self::validate_mmio(base).is_err() {
            return;
        }
        let Some(icr_low) = base.checked_add(0x300) else {
            return;
        };
        let Some(icr_high) = base.checked_add(0x310) else {
            return;
        };
        // SAFETY: LAPIC ICR registers are mapped via the boot HHDM contract; volatile writes
        // address `target_cpu` and issue a Fixed IPI (delivery mode 0b000, vector 0xFE).
        unsafe {
            core::ptr::write_volatile(icr_high as *mut u32, icr_high_val);
            core::ptr::write_volatile(icr_low as *mut u32, icr_low_val);
        }
    }

    fn fill_random(&mut self, out: &mut [u8]) -> Result<(), Self::Error> {
        if out.is_empty() {
            return Err(KernelErrorCode::InvalidLength);
        }
        let mut pos = 0usize;
        while pos < out.len() {
            let word = match Self::rdrand64() {
                Ok(word) => word,
                Err(err) => {
                    for b in out.iter_mut() {
                        // SAFETY: writing zero to each byte of a valid mutable slice.
                        unsafe { core::ptr::write_volatile(b as *mut u8, 0) };
                    }
                    return Err(err);
                }
            };
            let bytes = word.to_le_bytes();
            let take = (out.len() - pos).min(8);
            if let Some(dst) = out.get_mut(pos..pos + take) {
                dst.copy_from_slice(&bytes[..take]);
            }
            pos += take;
        }
        if !Self::entropy_healthy(out) {
            for b in out.iter_mut() {
                // SAFETY: writing zero to each byte of a valid mutable slice.
                unsafe { core::ptr::write_volatile(b as *mut u8, 0) };
            }
            return Err(KernelErrorCode::EntropyUnavailable);
        }
        Ok(())
    }

    fn zeroize_secret(&mut self, bytes: &mut [u8]) {
        for b in bytes.iter_mut() {
            // SAFETY: `b` is a valid mutable reference-derived pointer; volatile write of 0
            // prevents compiler elision of secret wiping.
            unsafe { core::ptr::write_volatile(b as *mut u8, 0) };
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }

    fn monotonic_ticks(&mut self) -> u64 {
        let tsc = Self::read_tsc().wrapping_add(self.tsc_offset);
        if tsc < self.last_tsc {
            // Wrap/backward anomaly: clamp to preserve kernel monotonicity.
            self.last_tsc
        } else {
            self.last_tsc = tsc;
            tsc
        }
    }
}

const _: () = {
    assert!(core::mem::size_of::<Option<u64>>() == 16);
};
