//! Audited bare-metal x86_64 CPL3 `SYSCALL` primitive (1 audited `unsafe` block total).

use os_abi::console_shm::RING0_USER_EXIT_SYSCALL_OP;
use os_abi::display_abi::DirtyRectV2;
use os_abi::syscall_abi::{
    RING0_SYS_CLOCK_READ, RING0_SYS_IDL_CHANNEL_CALL, RING0_SYS_INPUT_QUEUE_OP,
    RING0_SYS_SURFACE_COMMIT_OP, RING0_SYS_USER_WAIT_NOTIFY, pack_dirty_rect_u64,
};

/// Pack a `DirtyRectV2` into one 64-bit register via `os-abi` SSOT (`x | y<<16 | w<<32 | h<<48`).
#[inline(always)]
#[must_use]
pub const fn pack_dirty_rect_arg(rect: DirtyRectV2) -> u64 {
    pack_dirty_rect_u64(rect)
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
#[inline(always)]
fn raw_syscall5(op: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> u64 {
    let ret: u64;
    // SAFETY: CPL3 x86_64 `syscall` invokes Ring 0 `os_arch_syscall_entry` (clobbering rcx/r11
    // per AMD64 System V ABI); kernel preserves callee-saved registers and returns status in rax.
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") op => ret,
            in("rdi") a0,
            in("rsi") a1,
            in("rdx") a2,
            in("r10") a3,
            in("r8") a4,
            out("rcx") _,
            out("r11") _,
            options(nostack)
        );
    }
    ret
}

#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
#[inline(always)]
fn raw_syscall5(_op: u64, _a0: u64, _a1: u64, _a2: u64, _a3: u64, _a4: u64) -> u64 {
    0
}

/// Read monotonic hardware ticks via Ring 0 `ClosedSyscallOp::ClockRead` (7).
#[inline]
#[must_use]
pub fn sys_clock_read() -> u64 {
    raw_syscall5(RING0_SYS_CLOCK_READ, 0, 0, 0, 0, 0)
}

/// Commit one WB-RAM dirty rectangle to PAT-WC VRAM via `ClosedSyscallOp::SurfaceCommitOp` (21).
#[inline]
#[must_use]
pub fn sys_surface_commit_rect(rect: DirtyRectV2, frame_seq: u64) -> u64 {
    raw_syscall5(
        RING0_SYS_SURFACE_COMMIT_OP,
        pack_dirty_rect_arg(rect),
        frame_seq,
        0,
        0,
        0,
    )
}

/// Notify Ring 0 input focus router of a new monotonic `focus_generation` (22).
#[inline]
#[must_use]
pub fn sys_input_focus_bump(new_focus_gen: u64) -> u64 {
    raw_syscall5(RING0_SYS_INPUT_QUEUE_OP, new_focus_gen, 0, 0, 0, 0)
}

/// Query live Ring 0 + Ring 1 telemetry for `(domain_id, operation_id)` into `idl_rep_offset` (23).
#[inline]
#[must_use]
pub fn sys_idl_query_live(domain_id: u16, operation_id: u32, req_len: u32) -> u64 {
    raw_syscall5(
        RING0_SYS_IDL_CHANNEL_CALL,
        u64::from(domain_id),
        u64::from(operation_id),
        u64::from(req_len),
        0,
        0,
    )
}

/// Sleep/pump Ring 0 input & tick loop when the zero-syscall `InputRing` is empty (24).
#[inline]
#[must_use]
pub fn sys_wait_notify(deadline_ticks: u64) -> u64 {
    raw_syscall5(RING0_SYS_USER_WAIT_NOTIFY, deadline_ticks, 0, 0, 0, 0)
}

/// Cleanly hand control back to Ring 0 after self-check completion or approved `power.halt`.
pub fn sys_exit_console(reason: u64) -> ! {
    let _ = raw_syscall5(RING0_USER_EXIT_SYSCALL_OP, reason, 0, 0, 0, 0);
    loop {
        core::hint::spin_loop();
    }
}
