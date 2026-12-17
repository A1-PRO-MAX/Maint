//! Non-blocking bounded i8042 PS/2 keyboard scancode reader (`0` blocking busy-wait).

#[cfg(target_os = "none")]
use crate::cpu::msr::{X86_PORT_PS2_DATA, X86_PORT_PS2_STATUS};

const PS2_STATUS_OBF: u8 = 1 << 0;
const PS2_STATUS_AUX_DATA: u8 = 1 << 5;

/// Poll one raw PS/2 keyboard scancode byte without blocking (ignores mouse AUX bytes).
#[must_use]
pub fn try_read_ps2_scancode() -> Option<u8> {
    #[cfg(target_os = "none")]
    {
        let status: u8;
        let data: u8;
        // SAFETY: Reading i8042 status port (`X86_PORT_PS2_STATUS`) and data port (`X86_PORT_PS2_DATA`)
        // when OBF is set and AUX is clear is non-blocking and valid at CPL0.
        unsafe {
            core::arch::asm!(
                "in al, dx",
                in("dx") X86_PORT_PS2_STATUS,
                out("al") status,
                options(nomem, nostack, preserves_flags)
            );
            if (status & PS2_STATUS_OBF) == 0 || (status & PS2_STATUS_AUX_DATA) != 0 {
                return None;
            }
            core::arch::asm!(
                "in al, dx",
                in("dx") X86_PORT_PS2_DATA,
                out("al") data,
                options(nomem, nostack, preserves_flags)
            );
        }
        Some(data)
    }
    #[cfg(not(target_os = "none"))]
    {
        let _ = (PS2_STATUS_OBF, PS2_STATUS_AUX_DATA);
        None
    }
}
