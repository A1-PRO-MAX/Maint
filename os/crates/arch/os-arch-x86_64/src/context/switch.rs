//! Callee-saved x86_64 `ContextFrame` and lazy `XSAVEOPT` ownership tracker (`<= 8` unsafe).
//!
//! Ring 0 integer capability fastpaths NEVER touch XMM/YMM/AVX registers; floating-point /
//! SIMD context save/restore is strictly deferred to userspace CPL3 task switches via `CR0.TS`.

use os_abi::error::KernelErrorCode;

/// Architectural x86_64 callee-saved register frame for cooperative/direct-IPC thread switches.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ContextFrame {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub rbp: u64,
    pub rbx: u64,
    pub rip: u64,
    pub rsp: u64,
    pub rflags: u64,
}

const _: () = {
    assert!(core::mem::size_of::<ContextFrame>() == 72);
    assert!(core::mem::offset_of!(ContextFrame, r15) == 0);
    assert!(core::mem::offset_of!(ContextFrame, rip) == 48);
    assert!(core::mem::offset_of!(ContextFrame, rsp) == 56);
};

impl ContextFrame {
    /// Initialize a new kernel/user entry frame with canonical 16-byte-aligned stack.
    pub const fn new_entry(entry_rip: u64, stack_top: u64) -> Result<Self, KernelErrorCode> {
        if entry_rip == 0 || stack_top == 0 || !stack_top.is_multiple_of(16) {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(Self {
            r15: 0,
            r14: 0,
            r13: 0,
            r12: 0,
            rbp: 0,
            rbx: 0,
            rip: entry_rip,
            rsp: stack_top,
            rflags: 0x0202, // IF=1, reserved bit 1=1
        })
    }

    /// Perform a low-level callee-saved context switch on bare-metal x86_64 CPL0 (`1` unsafe).
    ///
    /// # Safety
    /// `prev` and `next` must point to valid, distinct, non-overlapping `ContextFrame` instances
    /// whose `rsp`/`rip` point to valid mapped stacks and executable code in the active address space.
    #[cfg(target_os = "none")]
    pub unsafe fn switch_to(prev: *mut Self, next: *const Self) {
        // SAFETY: Caller upholds valid distinct `prev`/`next` pointers and mapped kernel stacks;
        // only integer GPRs are touched so lazy FPU/XSAVE state remains untouched.
        unsafe {
            core::arch::asm!(
                "mov [rdi + 0], r15",
                "mov [rdi + 8], r14",
                "mov [rdi + 16], r13",
                "mov [rdi + 24], r12",
                "mov [rdi + 32], rbp",
                "mov [rdi + 40], rbx",
                "mov [rdi + 56], rsp",
                "lea rax, [rip + 2f]",
                "mov [rdi + 48], rax",
                "mov r15, [rsi + 0]",
                "mov r14, [rsi + 8]",
                "mov r13, [rsi + 16]",
                "mov r12, [rsi + 24]",
                "mov rbp, [rsi + 32]",
                "mov rbx, [rsi + 40]",
                "mov rsp, [rsi + 56]",
                "jmp [rsi + 48]",
                "2:",
                in("rdi") prev,
                in("rsi") next,
                out("rax") _,
                clobber_abi("sysv64")
            );
        }
    }
}

/// Lazy FPU/SIMD state tracker enforcing zero XMM/YMM cost on integer-only kernel/IPC paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct XSaveOwnerTracker {
    current_owner_tcb: Option<u32>,
    ts_trapped: bool,
    save_count: u64,
    restore_count: u64,
}

impl XSaveOwnerTracker {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            current_owner_tcb: None,
            ts_trapped: true,
            save_count: 0,
            restore_count: 0,
        }
    }

    /// On context switch to `next_tcb`, simply arm `CR0.TS` without touching XSAVE buffers.
    pub fn on_task_switch(&mut self, next_tcb: u32) -> bool {
        let same_owner = self.current_owner_tcb == Some(next_tcb);
        self.ts_trapped = !same_owner;
        self.ts_trapped
    }

    /// On `#NM` (`VEC_DEVICE_NOT_AVAILABLE`), switch FPU ownership lazily and record save/restore.
    pub fn on_device_not_available_trap(&mut self, faulting_tcb: u32) -> (Option<u32>, u32) {
        let prev = self.current_owner_tcb;
        if prev.is_some() && prev != Some(faulting_tcb) {
            self.save_count = self.save_count.saturating_add(1);
        }
        if prev != Some(faulting_tcb) {
            self.restore_count = self.restore_count.saturating_add(1);
            self.current_owner_tcb = Some(faulting_tcb);
        }
        self.ts_trapped = false;
        (prev, faulting_tcb)
    }

    #[must_use]
    pub const fn is_ts_armed(&self) -> bool {
        self.ts_trapped
    }

    #[must_use]
    pub const fn save_restore_counts(&self) -> (u64, u64) {
        (self.save_count, self.restore_count)
    }
}
