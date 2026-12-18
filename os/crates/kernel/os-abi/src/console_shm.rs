//! Zero-copy shared-memory console telemetry & SPSC input ring layout (`#![no_std]`,
//! `#![forbid(unsafe_code)]`, 128 B CRC32C-sealed `ConsoleLiveTelemetryV2`).

use crate::codec::{crc32c_abi, write_bytes};
use crate::constants::{ABI_CONSOLE_PORTAL_MAGIC, ABI_VERSION};
use crate::error::KernelErrorCode;

/// Syscall completion op code returned by CPL3 console to exit back to Ring 0 cleanly.
pub const KERN_USER_EXIT_SYSCALL_OP: u64 = 0x5E1F_0001;
/// Reason codes passed in `rdi` to `KERN_USER_EXIT_SYSCALL_OP`.
pub const KERN_USER_EXIT_SELFCHECK_OK: u64 = 1;
pub const KERN_USER_EXIT_POWER_HALT: u64 = 2;
pub const KERN_USER_EXIT_PORTAL_ERR: u64 = 3;
pub const KERN_USER_EXIT_RING2_TERMINATED: u64 = 4;

/// Wakeup reason returned to Ring 1 `SYSD.ELF` from `UserWaitNotify` on Dual-CPL3 IPC handoff.
pub const SYSD_WAKE_IDLE_TICK: u64 = 0;
pub const SYSD_WAKE_IDL_REQUEST: u64 = 1;
pub const SYSD_WAKE_RING2_EXITED: u64 = 2;
pub const SYSD_WAKE_RING2_FAULTED: u64 = 3;
pub const SYSD_WAKE_WATCHDOG_TICK: u64 = 4;

/// Compact inline stream chunk (`64 B` header + `128 B` sanitized UTF-8 row line = `192 B`).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsoleStreamChunkInlineV2 {
    pub header: crate::stream_abi::StreamChunkHeaderV2,
    pub payload: [u8; 128],
}

impl ConsoleStreamChunkInlineV2 {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            header: crate::stream_abi::StreamChunkHeaderV2 {
                magic: 0,
                abi_version: 0,
                flags: 0,
                stream_id: 0,
                job_id: 0,
                req_seq: 0,
                chunk_seq: 0,
                origin_domain_id: 0,
                origin_realm: 0,
                freshness: 0,
                backpressure_mode: 0,
                payload_len: 0,
                row_offset: 0,
                row_count: 0,
                reserved0: 0,
                dropped_chunks_total: 0,
                render_epoch: 1,
                reserved1: 0,
                produced_tick: 0,
                reserved2: 0,
                crc32c: 0,
            },
            payload: [0; 128],
        }
    }
}

/// Strongly-typed Ring 2 -> Ring 1 request frame written at `KERN_CONSOLE_SHM_IDL_REQ_OFF`.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsoleIpcRequestV2 {
    pub req_seq: u32,
    pub domain_id: u16,
    pub wire_len: u16,
    pub operation_id: u32,
    pub schema_fingerprint: u64,
    pub pipe_stages: crate::pipe_stage_abi::PipeStageList,
    pub wire_args: [u8; 256],
}

impl Default for ConsoleIpcRequestV2 {
    fn default() -> Self {
        Self::empty()
    }
}

impl ConsoleIpcRequestV2 {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            req_seq: 0,
            domain_id: 0,
            wire_len: 0,
            operation_id: 0,
            schema_fingerprint: 0,
            pipe_stages: crate::pipe_stage_abi::PipeStageList::new(),
            wire_args: [0; 256],
        }
    }
}

/// Strongly-typed Ring 1 -> Ring 2 streaming reply batch written at `KERN_CONSOLE_SHM_IPC_REPLY_OFF`.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsoleIpcReplyV2 {
    pub req_seq: u32,
    pub status: u16,
    pub chunk_count: u16,
    pub freshness: u8,
    pub stream_complete: u8,
    pub approval_applied: u8,
    pub reserved0: u8,
    pub render_epoch: u32,
    pub origin_badge: crate::stream_abi::StreamOriginBadge,
    pub chunks: [ConsoleStreamChunkInlineV2; 16],
}

impl Default for ConsoleIpcReplyV2 {
    fn default() -> Self {
        Self::empty()
    }
}

impl ConsoleIpcReplyV2 {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            req_seq: 0,
            status: 0,
            chunk_count: 0,
            freshness: crate::operation_abi::DataFreshness::Unavailable as u8,
            stream_complete: 1,
            approval_applied: 0,
            reserved0: 0,
            render_epoch: 1,
            origin_badge: crate::stream_abi::StreamOriginBadge {
                origin_domain_id: 0,
                origin_realm: 0,
                freshness: 0,
                job_id: 0,
            },
            chunks: [const { ConsoleStreamChunkInlineV2::empty() }; 16],
        }
    }
}

const _: () = {
    assert!(core::mem::size_of::<ConsoleIpcRequestV2>() <= 4096);
    assert!(core::mem::size_of::<ConsoleIpcReplyV2>() <= 8192);
    assert!(
        crate::constants::KERN_CONSOLE_SHM_CATALOG_OFF
            + core::mem::size_of::<crate::catalog_view::CatalogProjectionView<32>>()
            <= crate::constants::KERN_CONSOLE_SHM_SURFACE_OFF as usize
    );
};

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
    /// Echoed caller request correlation sequence (rejects out-of-order/stale replies).
    pub req_seq: u32,
    /// Responding service domain ID (validated against caller request domain).
    pub response_domain_id: u16,
    /// Explicit provenance (`DataFreshness`: Live / BootSnapshot / Stale / Unavailable).
    pub freshness: u8,
    /// Bitmask of provider readiness flags for this snapshot.
    pub provider_ready_flags: u8,
    /// Monotonic kernel fact snapshot sequence (read-only replays never inflate activity).
    pub snapshot_seq: u32,
    /// Bitmask of domains actually attached and live in Ring 0/Ring 1.
    pub attached_domains_mask: u32,
    pub reserved0: u32,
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
        let _ = write_bytes(&mut out, 104, &self.req_seq.to_le_bytes());
        let _ = write_bytes(&mut out, 108, &self.response_domain_id.to_le_bytes());
        out[110] = self.freshness;
        out[111] = self.provider_ready_flags;
        let _ = write_bytes(&mut out, 112, &self.snapshot_seq.to_le_bytes());
        let _ = write_bytes(&mut out, 116, &self.attached_domains_mask.to_le_bytes());
        let _ = write_bytes(&mut out, 120, &self.reserved0.to_le_bytes());
        out
    }

    #[must_use]
    pub fn seal(mut self) -> Self {
        self.magic = ABI_CONSOLE_PORTAL_MAGIC;
        self.abi_version = ABI_VERSION;
        self.crc32c = crc32c_abi(&self.encode_body());
        self
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_CONSOLE_PORTAL_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if self.reserved0 != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if crc32c_abi(&self.encode_body()) != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}
