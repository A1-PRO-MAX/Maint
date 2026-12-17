//! Zero-copy shared-memory console telemetry & SPSC input ring layout (`#![no_std]`,
//! `#![forbid(unsafe_code)]`, 128 B CRC32C-sealed `ConsoleLiveTelemetryV2`).

use crate::codec::{crc32c_abi, write_bytes};
use crate::constants::{RING0_ABI_VERSION, RING0_CONSOLE_PORTAL_MAGIC};
use crate::error::KernelErrorCode;

/// Syscall completion op code returned by CPL3 console to exit back to Ring 0 cleanly.
pub const RING0_USER_EXIT_SYSCALL_OP: u64 = 0x5E1F_0001;
/// Reason codes passed in `rdi` to `RING0_USER_EXIT_SYSCALL_OP`.
pub const RING0_USER_EXIT_SELFCHECK_OK: u64 = 1;
pub const RING0_USER_EXIT_POWER_HALT: u64 = 2;
pub const RING0_USER_EXIT_PORTAL_ERR: u64 = 3;

/// Byte offsets within the SPSC `InputRing` region at `portal.input_ring_offset`.
pub const SHM_INPUT_RING_PROD_HEAD_OFF: usize = 0;
pub const SHM_INPUT_RING_CONS_TAIL_OFF: usize = 64;
pub const SHM_INPUT_RING_SLOTS_OFF: usize = 128;

/// 128-byte CRC32C-sealed live Ring 0 + Ring 1 telemetry snapshot written by Ring 0 into
/// `portal.idl_rep_offset` on `IdlChannelCall` (zero hardcoded numbers in Ring 2).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ConsoleLiveTelemetryV2 {
    pub magic: u32,
    pub abi_version: u16,
    pub active_procs: u16,
    pub ticks_executed: u64,
    pub runnable_rt: u16,
    pub runnable_fair: u16,
    pub active_timers: u16,
    pub async_pending: u16,
    pub direct_ipc_switches: u64,
    pub async_completed: u64,
    pub devices_discovered: u16,
    pub devices_online: u16,
    pub fw_nodes_verified: u16,
    pub disks_online: u16,
    pub mem_committed_pages: u64,
    pub mem_total_pages: u64,
    pub fb_width: u32,
    pub fb_height: u32,
    pub policy_epoch: u64,
    pub pool_used_blocks: u64,
    pub pool_total_blocks: u64,
    pub last_op_id: u32,
    pub last_status: u16,
    pub theme_preset_id: u16,
    pub reserved0: [u32; 5],
    pub crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<ConsoleLiveTelemetryV2>() == 128);
    assert!(core::mem::align_of::<ConsoleLiveTelemetryV2>() == 64);
    assert!(core::mem::offset_of!(ConsoleLiveTelemetryV2, crc32c) == 124);
};

impl ConsoleLiveTelemetryV2 {
    #[inline]
    fn encode_body(&self) -> [u8; 124] {
        let mut out = [0u8; 124];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.active_procs.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.ticks_executed.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.runnable_rt.to_le_bytes());
        let _ = write_bytes(&mut out, 18, &self.runnable_fair.to_le_bytes());
        let _ = write_bytes(&mut out, 20, &self.active_timers.to_le_bytes());
        let _ = write_bytes(&mut out, 22, &self.async_pending.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.direct_ipc_switches.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.async_completed.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.devices_discovered.to_le_bytes());
        let _ = write_bytes(&mut out, 42, &self.devices_online.to_le_bytes());
        let _ = write_bytes(&mut out, 44, &self.fw_nodes_verified.to_le_bytes());
        let _ = write_bytes(&mut out, 46, &self.disks_online.to_le_bytes());
        let _ = write_bytes(&mut out, 48, &self.mem_committed_pages.to_le_bytes());
        let _ = write_bytes(&mut out, 56, &self.mem_total_pages.to_le_bytes());
        let _ = write_bytes(&mut out, 64, &self.fb_width.to_le_bytes());
        let _ = write_bytes(&mut out, 68, &self.fb_height.to_le_bytes());
        let _ = write_bytes(&mut out, 72, &self.policy_epoch.to_le_bytes());
        let _ = write_bytes(&mut out, 80, &self.pool_used_blocks.to_le_bytes());
        let _ = write_bytes(&mut out, 88, &self.pool_total_blocks.to_le_bytes());
        let _ = write_bytes(&mut out, 96, &self.last_op_id.to_le_bytes());
        let _ = write_bytes(&mut out, 100, &self.last_status.to_le_bytes());
        let _ = write_bytes(&mut out, 102, &self.theme_preset_id.to_le_bytes());
        for (i, w) in self.reserved0.iter().enumerate() {
            let _ = write_bytes(&mut out, 104 + i * 4, &w.to_le_bytes());
        }
        out
    }

    #[must_use]
    pub fn seal(mut self) -> Self {
        self.magic = RING0_CONSOLE_PORTAL_MAGIC;
        self.abi_version = RING0_ABI_VERSION;
        self.crc32c = crc32c_abi(&self.encode_body());
        self
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != RING0_CONSOLE_PORTAL_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != RING0_ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if self.reserved0.iter().any(|w| *w != 0) {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if crc32c_abi(&self.encode_body()) != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}
