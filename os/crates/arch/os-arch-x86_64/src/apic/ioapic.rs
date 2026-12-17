//! IOAPIC redirection entry encoder & default-masked MMIO programmer (`apic` unsafe budget).

use os_abi::error::KernelErrorCode;

pub const IOAPIC_REDIR_MASKED: u64 = 1 << 16;

/// Pure host-testable 64-bit IOAPIC Redirection Table Entry (RTE) encoder.
pub const fn encode_ioapic_redir(
    vector: u8,
    dest_apic_id: u8,
    masked: bool,
) -> Result<u64, KernelErrorCode> {
    if vector < 0x20 {
        return Err(KernelErrorCode::InvalidField);
    }
    let mut rte = (vector as u64) | ((dest_apic_id as u64) << 56);
    if masked {
        rte |= IOAPIC_REDIR_MASKED;
    }
    Ok(rte)
}

/// Mask a single IOAPIC IRQ line via its HHDM-mapped MMIO window (`reg_sel`/`reg_win`).
///
/// # Safety
/// Caller guarantees `ioapic_virt_base` is a valid HHDM-mapped IOAPIC MMIO page at CPL0.
pub unsafe fn ioapic_mask_irq(ioapic_virt_base: u64, irq: u16) -> Result<(), KernelErrorCode> {
    if irq >= 24 {
        return Err(KernelErrorCode::InvalidField);
    }
    if ioapic_virt_base == 0 || !ioapic_virt_base.is_multiple_of(16) {
        return Err(KernelErrorCode::UnsupportedArch);
    }
    let reg_win = ioapic_virt_base
        .checked_add(0x10)
        .ok_or(KernelErrorCode::InvalidField)?;
    let entry = u32::from(irq) * 2 + 0x10;
    // SAFETY: Caller guarantees valid HHDM-mapped IOAPIC MMIO window; sets mask bit 16.
    unsafe {
        core::ptr::write_volatile(ioapic_virt_base as *mut u32, entry);
        let low = core::ptr::read_volatile(reg_win as *const u32);
        core::ptr::write_volatile(reg_win as *mut u32, low | (1 << 16));
    }
    Ok(())
}
