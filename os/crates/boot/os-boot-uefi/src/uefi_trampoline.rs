//! Physical UEFI 4 KiB frame pool (`PageFrameSink`) and SMEP-safe higher-half CR3 jump trampoline.

use core::arch::asm;

use os_abi::error::KernelErrorCode;
use os_boot_uefi::PageFrameSink;

const PAGE_BYTES: usize = 4096;

/// Physical 4 KiB frame pool implementing [`PageFrameSink`] directly over identity-mapped UEFI RAM.
pub struct PhysPoolFrameSink {
    base_phys: u64,
    total_pages: usize,
    used_pages: usize,
}

impl PhysPoolFrameSink {
    pub const fn new(base_phys: u64, total_pages: usize) -> Self {
        Self {
            base_phys,
            total_pages,
            used_pages: 0,
        }
    }

    fn is_in_pool(&self, table_phys: u64) -> bool {
        let end = self
            .base_phys
            .saturating_add((self.used_pages * PAGE_BYTES) as u64);
        table_phys >= self.base_phys
            && table_phys < end
            && table_phys.is_multiple_of(PAGE_BYTES as u64)
    }
}

impl PageFrameSink for PhysPoolFrameSink {
    fn alloc_zeroed_table(&mut self) -> Result<u64, KernelErrorCode> {
        if self.used_pages >= self.total_pages {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let phys = self
            .base_phys
            .saturating_add((self.used_pages * PAGE_BYTES) as u64);
        self.used_pages += 1;
        // SAFETY: `phys` lies inside our exclusive UEFI `AllocatePages` pool, 4 KiB aligned.
        unsafe {
            core::ptr::write_bytes(phys as *mut u8, 0, PAGE_BYTES);
        }
        Ok(phys)
    }

    fn read_entry(&self, table_phys: u64, index: usize) -> Result<u64, KernelErrorCode> {
        if index >= 512 || !self.is_in_pool(table_phys) {
            return Err(KernelErrorCode::InvalidField);
        }
        // SAFETY: `table_phys` is a valid allocated pool page and `index < 512`.
        Ok(unsafe { core::ptr::read_volatile((table_phys as *const u64).add(index)) })
    }

    fn write_entry(
        &mut self,
        table_phys: u64,
        index: usize,
        value: u64,
    ) -> Result<(), KernelErrorCode> {
        if index >= 512 || !self.is_in_pool(table_phys) {
            return Err(KernelErrorCode::InvalidField);
        }
        // SAFETY: `table_phys` is a valid allocated pool page and `index < 512`.
        unsafe {
            core::ptr::write_volatile((table_phys as *mut u64).add(index), value);
        }
        Ok(())
    }
}

/// 15-byte x86_64 machine-code trampoline: `cli; mov cr3, rdi; mov rsp, rsi; mov rdi, rdx; call rcx; hlt; jmp -3`.
const CR3_JUMP_TRAMPOLINE: [u8; 15] = [
    0xFA, // cli
    0x0F, 0x22, 0xDF, // mov cr3, rdi
    0x48, 0x89, 0xF4, // mov rsp, rsi
    0x48, 0x89, 0xD7, // mov rdi, rdx
    0xFF, 0xD1, // call rcx
    0xF4, // hlt
    0xEB, 0xFD, // jmp short -3
];

/// Enable `CR0.WP` + `IA32_EFER.NXE`, install the 15-byte identity-mapped trampoline, and
/// jump cleanly into higher-half `os-kernel::_start(boot_info_hhdm_va)`.
///
/// # Safety
/// Must be called ONLY after `ExitBootServices` and `audit_page_tables_strict` pass; `tramp_phys`
/// must be identity-mapped `R|X` (supervisor, `PTE_USER == 0`) in `pml4_phys`.
pub unsafe fn switch_cr3_and_jump_higher_half(
    tramp_phys: u64,
    pml4_phys: u64,
    kernel_stack_top: u64,
    boot_info_hhdm_va: u64,
    kernel_entry_va: u64,
) -> ! {
    // SAFETY: `tramp_phys` is our exclusive `EFI_LOADER_CODE` 4 KiB page.
    unsafe {
        core::ptr::copy_nonoverlapping(
            CR3_JUMP_TRAMPOLINE.as_ptr(),
            tramp_phys as *mut u8,
            CR3_JUMP_TRAMPOLINE.len(),
        );
    }
    // SAFETY: Ensure `CR0.WP` (bit 16) and `IA32_EFER.NXE` (bit 11) are enabled at CPL0 before
    // activating W^X page tables carrying `PTE_NX`.
    unsafe {
        asm!(
            "mov rax, cr0",
            "or rax, 0x10000",
            "mov cr0, rax",
            "mov ecx, 0xC0000080",
            "rdmsr",
            "or eax, 0x800",
            "wrmsr",
            out("rax") _,
            out("rcx") _,
            out("rdx") _,
            options(nostack)
        );
    }
    // SAFETY: `tramp_phys` contains valid 64-bit `sysv64` trampoline code mapped `R|X` in both
    // current OVMF page tables and `pml4_phys`.
    let tramp: extern "sysv64" fn(u64, u64, u64, u64) -> ! =
        unsafe { core::mem::transmute(tramp_phys as usize) };
    tramp(
        pml4_phys,
        kernel_stack_top,
        boot_info_hhdm_va,
        kernel_entry_va,
    )
}
