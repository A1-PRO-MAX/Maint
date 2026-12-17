//! Hardware `FSGSBASE` TLS switching & adaptive `PAUSE`/`WAITPKG` (`TPAUSE`) spin-wait
//! (`cpu` unsafe bucket: 5 audited bare-metal blocks, zero unsafe on host tests).
//!
//! `WRFSBASE`/`WRGSBASE` replace ~25-cycle `WRMSR(IA32_FS_BASE)` with ~1-cycle user/kernel
//! register writes once `CR4.FSGSBASE` is enabled at boot. `adaptive_spin_wait` reduces SMT
//! sibling contention and power draw during lock-free ring polling.

use os_abi::error::KernelErrorCode;

use super::features::CpuFeatures;
use crate::paging::is_canonical_vaddr;

/// Validate that a candidate `FSBASE`/`GSBASE` pointer is a canonical 48-bit x86_64 address.
#[inline(always)]
#[must_use]
pub const fn is_valid_fsgs_base(addr: u64) -> bool {
    is_canonical_vaddr(addr)
}

/// Read `FSBASE` via hardware `RDFSBASE` on bare-metal (`CR4.FSGSBASE` enabled).
#[inline]
pub fn read_fs_base_hw() -> Result<u64, KernelErrorCode> {
    if !CpuFeatures::detect().has_fsgsbase() {
        return Err(KernelErrorCode::Unsupported);
    }
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        let val: u64;
        // SAFETY: `CpuFeatures::detect().has_fsgsbase()` verified `CPUID.07H:EBX[0]` and bare-metal
        // boot enables `CR4.FSGSBASE`; `rdfsbase` reads only the current CPU's FS base register.
        unsafe {
            core::arch::asm!(
                "rdfsbase {}",
                out(reg) val,
                options(nomem, nostack, preserves_flags)
            );
        }
        Ok(val)
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        Err(KernelErrorCode::Unsupported)
    }
}

/// Write a validated canonical `FSBASE` via hardware `WRFSBASE` on bare-metal.
#[inline]
pub fn write_fs_base_hw(base: u64) -> Result<(), KernelErrorCode> {
    if !is_valid_fsgs_base(base) {
        return Err(KernelErrorCode::InvalidField);
    }
    if !CpuFeatures::detect().has_fsgsbase() {
        return Err(KernelErrorCode::Unsupported);
    }
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        // SAFETY: `base` was verified 48-bit canonical (cannot #GP) and CPUID reported FSGSBASE.
        unsafe {
            core::arch::asm!(
                "wrfsbase {}",
                in(reg) base,
                options(nomem, nostack, preserves_flags)
            );
        }
        Ok(())
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        Err(KernelErrorCode::Unsupported)
    }
}

/// Read `GSBASE` via hardware `RDGSBASE` on bare-metal (`CR4.FSGSBASE` enabled).
#[inline]
pub fn read_gs_base_hw() -> Result<u64, KernelErrorCode> {
    if !CpuFeatures::detect().has_fsgsbase() {
        return Err(KernelErrorCode::Unsupported);
    }
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        let val: u64;
        // SAFETY: `CpuFeatures::detect().has_fsgsbase()` verified `CPUID.07H:EBX[0]` and bare-metal
        // boot enables `CR4.FSGSBASE`; `rdgsbase` reads only the current CPU's GS base register.
        unsafe {
            core::arch::asm!(
                "rdgsbase {}",
                out(reg) val,
                options(nomem, nostack, preserves_flags)
            );
        }
        Ok(val)
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        Err(KernelErrorCode::Unsupported)
    }
}

/// Write a validated canonical `GSBASE` via hardware `WRGSBASE` on bare-metal.
#[inline]
pub fn write_gs_base_hw(base: u64) -> Result<(), KernelErrorCode> {
    if !is_valid_fsgs_base(base) {
        return Err(KernelErrorCode::InvalidField);
    }
    if !CpuFeatures::detect().has_fsgsbase() {
        return Err(KernelErrorCode::Unsupported);
    }
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        // SAFETY: `base` was verified 48-bit canonical (cannot #GP) and CPUID reported FSGSBASE.
        unsafe {
            core::arch::asm!(
                "wrgsbase {}",
                in(reg) base,
                options(nomem, nostack, preserves_flags)
            );
        }
        Ok(())
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        Err(KernelErrorCode::Unsupported)
    }
}

/// Adaptive bounded backoff for lock-free ring polling: short exponential `PAUSE`, escalating
/// to C0.2 `TPAUSE` on bare-metal CPUs advertising `WAITPKG` (`CPUID.07H:ECX[5]`).
#[inline]
pub fn adaptive_spin_wait(spin_iter: u32, max_tpause_cycles: u64) {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        if spin_iter >= 16 && max_tpause_cycles > 0 && CpuFeatures::detect().has_waitpkg() {
            // SAFETY: CPUID verified WAITPKG support; RDTSC + TPAUSE C0.2 (`ctrl = 0`) parks only
            // until the bounded TSC deadline (`<= 100_000` cycles) without touching memory or stack.
            unsafe {
                let now = core::arch::x86_64::_rdtsc();
                let deadline = now.saturating_add(max_tpause_cycles.min(100_000));
                let lo = deadline as u32;
                let hi = (deadline >> 32) as u32;
                core::arch::asm!(
                    "tpause {ctrl:e}",
                    ctrl = in(reg) 0u32,
                    in("eax") lo,
                    in("edx") hi,
                    options(nomem, nostack)
                );
            }
            return;
        }
    }
    let _ = max_tpause_cycles;
    let pauses = 1u32 << spin_iter.min(4);
    for _ in 0..pauses {
        core::hint::spin_loop();
    }
}

/// Read current logical CPU ID / `IA32_TSC_AUX` in ~3 cycles via `RDPID` (`CPUID.07H:ECX[22]`),
/// avoiding serializing `CPUID` on per-CPU scheduler / QSBR hot paths (`cpu` unsafe bucket: +1).
#[inline]
pub fn read_current_cpu_id_hw() -> Result<u32, KernelErrorCode> {
    if !CpuFeatures::detect().has_rdpid() {
        return Err(KernelErrorCode::Unsupported);
    }
    #[cfg(all(target_arch = "x86_64", not(miri)))]
    {
        let aux: u64;
        // SAFETY: `CpuFeatures::detect().has_rdpid()` verified CPUID.07H:ECX[22] support;
        // `rdpid` reads only the architectural `IA32_TSC_AUX` register with zero memory access.
        unsafe {
            core::arch::asm!(
                "rdpid {}",
                out(reg) aux,
                options(nomem, nostack, preserves_flags)
            );
        }
        Ok(aux as u32)
    }
    #[cfg(not(all(target_arch = "x86_64", not(miri))))]
    {
        Err(KernelErrorCode::Unsupported)
    }
}

/// Power-efficient cache-line address monitor/wait (`UMONITOR` + `UMWAIT` C0.2 under `WAITPKG`)
/// for idle Ring 0/1 MPSC consumers (`cpu` unsafe bucket: +1, bare-metal only).
#[inline]
pub fn umonitor_umwait_hw(watch_addr: *const u64, max_cycles: u64) -> Result<(), KernelErrorCode> {
    let raw = watch_addr as u64;
    if raw == 0 || !is_valid_fsgs_base(raw) || !raw.is_multiple_of(8) {
        return Err(KernelErrorCode::InvalidField);
    }
    if max_cycles == 0 || !CpuFeatures::detect().has_waitpkg() {
        return Err(KernelErrorCode::Unsupported);
    }
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        // SAFETY: `watch_addr` is non-null, 8-byte aligned, canonical; CPUID verified WAITPKG;
        // `umonitor` arms the address monitor and `umwait` parks in C0.2 until write or TSC deadline.
        unsafe {
            let now = core::arch::x86_64::_rdtsc();
            let deadline = now.saturating_add(max_cycles.min(100_000));
            let lo = deadline as u32;
            let hi = (deadline >> 32) as u32;
            core::arch::asm!(
                "umonitor {addr}",
                "umwait {ctrl:e}",
                addr = in(reg) raw,
                ctrl = in(reg) 0u32,
                in("eax") lo,
                in("edx") hi,
                options(nostack)
            );
        }
        Ok(())
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        Err(KernelErrorCode::Unsupported)
    }
}
