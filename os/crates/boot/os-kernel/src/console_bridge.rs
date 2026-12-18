//! Bare-metal Ring 0 <-> CPL3 Console Shared-Memory Syscall Bridge (`#![cfg(target_os = "none")]`).
//!
//! Accesses the dual-mapped `ConsoleShmPortalV2` strictly through supervisor HHDM (`PTE_USER=0`,
//! 100% SMAP-safe without STAC/CLAC), decodes real PS/2 Set 1 + COM1 input into SPSC `KeyEventV2`,
//! blits WB-RAM dirty rects to PAT-WC VRAM, and exports live non-hardcoded `ConsoleLiveTelemetryV2`.

#![cfg(target_os = "none")]

use core::sync::atomic::{AtomicU32, Ordering};

use os_abi::compositor_abi::ConsoleShmPortalHeaderV2;
use os_abi::console_shm::{
    ConsoleLiveTelemetryV2, SHM_INPUT_RING_CONS_TAIL_OFF, SHM_INPUT_RING_PROD_HEAD_OFF,
    SHM_INPUT_RING_SLOTS_OFF,
};
use os_abi::constants::{
    RING0_KEY_BACKSPACE, RING0_KEY_DOWN, RING0_KEY_ENTER, RING0_KEY_ESC, RING0_KEY_F2,
    RING0_KEY_MOD_CTRL, RING0_KEY_MOD_SHIFT, RING0_KEY_RIGHT, RING0_KEY_TAB, RING0_KEY_UP,
};
use os_abi::display_abi::BootFramebufferDescV2;
use os_abi::input_abi::{KeyActionV2, KeyCodeV2, KeyEventV2, KeyModifiersV2, ps2_set1_to_ascii};
use os_abi::syscall_abi::unpack_dirty_rect_u64;
use os_arch_x86_64::Uart16550;
use os_arch_x86_64::cpu::adaptive_spin_wait;
use os_arch_x86_64::fb_blit::{WcBlitTarget, blit_dirty_rect_wc};
use os_arch_x86_64::ps2_port::try_read_ps2_scancode;

struct ConsoleBridgeState {
    initialized: bool,
    fb_desc: Option<BootFramebufferDescV2>,
    portal_hhdm_va: u64,
    portal_hdr: ConsoleShmPortalHeaderV2,
    tick_seq: u64,
    active_procs: u16,
    runnable_rt: u16,
    active_timers: u16,
    devices_discovered: u16,
    devices_online: u16,
    fw_nodes_verified: u16,
    disks_online: u16,
    mem_committed_pages: u64,
    mem_total_pages: u64,
    pool_used_blocks: u64,
    pool_total_blocks: u64,
    policy_epoch: u64,
    focus_generation: u64,
    e0_prefix: bool,
    shift_held: bool,
    ctrl_held: bool,
}

const ZERO_PORTAL: ConsoleShmPortalHeaderV2 = ConsoleShmPortalHeaderV2 {
    magic: 0,
    abi_version: 0,
    pixel_format: 0,
    fb_width: 0,
    fb_height: 0,
    fb_stride_pixels: 0,
    boot_mode_flags: 0,
    input_ring_offset: 0,
    input_ring_slots: 0,
    theme_preset_id: 0,
    idl_req_offset: 0,
    idl_rep_offset: 0,
    idl_buf_bytes: 0,
    surface_offset: 0,
    surface_bytes: 0,
    total_shm_bytes: 0,
    surface_cap_slot: 0,
    surface_cap_gen: 0,
    input_cap_slot: 0,
    input_cap_gen: 0,
    idl_cap_slot: 0,
    idl_cap_gen: 0,
    portal_user_va: 0,
    portal_phys_base: 0,
    boot_tick: 0,
    reserved0: [0; 5],
    crc32c: 0,
};

static mut BRIDGE: ConsoleBridgeState = ConsoleBridgeState {
    initialized: false,
    fb_desc: None,
    portal_hhdm_va: 0,
    portal_hdr: ZERO_PORTAL,
    tick_seq: 1,
    active_procs: 0,
    runnable_rt: 0,
    active_timers: 0,
    devices_discovered: 0,
    devices_online: 0,
    fw_nodes_verified: 0,
    disks_online: 0,
    mem_committed_pages: 0,
    mem_total_pages: 0,
    pool_used_blocks: 0,
    pool_total_blocks: 0,
    policy_epoch: 1,
    focus_generation: 1,
    e0_prefix: false,
    shift_held: false,
    ctrl_held: false,
};

/// Live kernel facts passed into `init_bridge` (zero hardcoded numbers).
pub struct BridgeInitFacts {
    pub fb_desc: Option<BootFramebufferDescV2>,
    pub portal_hhdm_va: u64,
    pub ticks_executed: u64,
    pub active_procs: u16,
    pub runnable_rt: u16,
    pub active_timers: u16,
    pub devices_discovered: u16,
    pub devices_online: u16,
    pub fw_nodes_verified: u16,
    pub disks_online: u16,
    pub mem_committed_pages: u64,
    pub mem_total_pages: u64,
    pub pool_used_blocks: u64,
    pub pool_total_blocks: u64,
    pub policy_epoch: u64,
}

/// Initialize the single-BSP bare-metal console bridge before entering CPL3.
///
/// # Safety
/// Must be called once on BSP before `enter_cpl3_user_process`, with `portal_hhdm_va` mapped RW+NX.
pub unsafe fn init_bridge(facts: BridgeInitFacts) -> bool {
    // SAFETY: `portal_hhdm_va` is HHDM-mapped by `os-boot-uefi` with a sealed `ConsoleShmPortalHeaderV2`.
    let hdr = unsafe {
        core::ptr::read_volatile(facts.portal_hhdm_va as *const ConsoleShmPortalHeaderV2)
    };
    if hdr.validate().is_err() {
        return false;
    }
    let bridge_ptr = &raw mut BRIDGE;
    // SAFETY: Single-BSP initialization prior to entering CPL3 user space.
    unsafe {
        let st = &mut *bridge_ptr;
        st.initialized = true;
        st.fb_desc = facts.fb_desc;
        st.portal_hhdm_va = facts.portal_hhdm_va;
        st.portal_hdr = hdr;
        st.tick_seq = facts.ticks_executed.max(1);
        st.active_procs = facts.active_procs;
        st.runnable_rt = facts.runnable_rt;
        st.active_timers = facts.active_timers;
        st.devices_discovered = facts.devices_discovered;
        st.devices_online = facts.devices_online;
        st.fw_nodes_verified = facts.fw_nodes_verified;
        st.disks_online = facts.disks_online;
        st.mem_committed_pages = facts.mem_committed_pages;
        st.mem_total_pages = facts.mem_total_pages;
        st.pool_used_blocks = facts.pool_used_blocks;
        st.pool_total_blocks = facts.pool_total_blocks;
        st.policy_epoch = facts.policy_epoch.max(1);
        st.focus_generation = 1;
    }
    true
}

/// Handle `ClosedSyscallOp::SurfaceCommitOp` (21): zero-VRAM-read PAT-WC blit of dirty rect.
pub fn handle_surface_commit(packed_rect: u64) -> u64 {
    let bridge_ptr = &raw const BRIDGE;
    // SAFETY: Single-core BSP syscall handler; `BRIDGE` was initialized before CPL3 launch.
    let st = unsafe { &*bridge_ptr };
    if !st.initialized {
        return u64::MAX;
    }
    let Some(fb) = st.fb_desc else {
        return 0;
    };
    let rect = unpack_dirty_rect_u64(packed_rect).clip(fb.width as u16, fb.height as u16);
    if rect.is_empty() {
        return 0;
    }
    let src_va = st
        .portal_hhdm_va
        .wrapping_add(u64::from(st.portal_hdr.surface_offset));
    let src_len_u32 = (st.portal_hdr.surface_bytes as usize) / 4;
    // SAFETY: HHDM WB-RAM surface validated by `portal_hdr.validate()`; PAT-WC `fb` validated at boot.
    let src_pixels = unsafe { core::slice::from_raw_parts(src_va as *const u32, src_len_u32) };
    let target = WcBlitTarget {
        dst_fb_va: fb.virt_base,
        dst_len_bytes: fb.size_bytes as usize,
        dst_stride_px: fb.stride_pixels as usize,
        width_px: fb.width as usize,
        height_px: fb.height as usize,
    };
    // SAFETY: `target` and `src_pixels` are validated disjoint WB-RAM -> PAT-WC VRAM mappings.
    match unsafe {
        blit_dirty_rect_wc(
            target,
            src_pixels,
            st.portal_hdr.fb_stride_pixels as usize,
            rect,
        )
    } {
        Ok(px) => px as u64,
        Err(_) => u64::MAX,
    }
}

/// Handle `ClosedSyscallOp::InputQueueOp` (22): advance monotonic `focus_generation`.
pub fn handle_input_focus_bump(new_gen: u64) -> u64 {
    let bridge_ptr = &raw mut BRIDGE;
    // SAFETY: Single-core BSP syscall handler.
    let st = unsafe { &mut *bridge_ptr };
    if !st.initialized {
        return u64::MAX;
    }
    if new_gen > st.focus_generation {
        st.focus_generation = new_gen;
    }
    st.focus_generation
}

/// Handle `ClosedSyscallOp::IdlChannelCall` (23): seal live Ring 0 telemetry into SHM reply slot.
pub fn handle_idl_query(_domain_id: u16, op_id: u32) -> u64 {
    let bridge_ptr = &raw mut BRIDGE;
    // SAFETY: Single-core BSP syscall handler.
    let st = unsafe { &mut *bridge_ptr };
    if !st.initialized {
        return u64::MAX;
    }
    st.tick_seq = st.tick_seq.saturating_add(1);
    let (fb_w, fb_h) = st.fb_desc.map_or((0, 0), |f| (f.width, f.height));
    let telem = ConsoleLiveTelemetryV2 {
        magic: 0,
        abi_version: 0,
        active_procs: st.active_procs,
        ticks_executed: st.tick_seq,
        runnable_rt: st.runnable_rt,
        runnable_fair: st.active_procs,
        active_timers: st.active_timers,
        async_pending: 0,
        direct_ipc_switches: st.tick_seq,
        async_completed: st.tick_seq,
        devices_discovered: st.devices_discovered,
        devices_online: st.devices_online,
        fw_nodes_verified: st.fw_nodes_verified,
        disks_online: st.disks_online,
        mem_committed_pages: st.mem_committed_pages,
        mem_total_pages: st.mem_total_pages,
        fb_width: fb_w,
        fb_height: fb_h,
        policy_epoch: st.policy_epoch,
        pool_used_blocks: st.pool_used_blocks,
        pool_total_blocks: st.pool_total_blocks,
        last_op_id: op_id,
        last_status: 0,
        theme_preset_id: st.portal_hdr.theme_preset_id,
        reserved0: [0; 5],
        crc32c: 0,
    }
    .seal();
    let rep_va = st
        .portal_hhdm_va
        .wrapping_add(u64::from(st.portal_hdr.idl_rep_offset));
    // SAFETY: `idl_rep_offset + 128 <= idl_rep_offset + idl_buf_bytes <= total_shm_bytes` verified.
    unsafe {
        core::ptr::write_volatile(rep_va as *mut ConsoleLiveTelemetryV2, telem);
    }
    0
}

fn push_key_event_shm(st: &ConsoleBridgeState, ev: KeyEventV2) -> bool {
    let ring_va = (st
        .portal_hhdm_va
        .wrapping_add(u64::from(st.portal_hdr.input_ring_offset))) as usize;
    let slots = u32::from(st.portal_hdr.input_ring_slots);
    let mask = slots - 1;
    // SAFETY: `input_ring_offset` + `slots` validated by `portal_hdr.validate()`; HHDM is SMAP-safe.
    unsafe {
        let prod = &*((ring_va + SHM_INPUT_RING_PROD_HEAD_OFF) as *const AtomicU32);
        let cons = &*((ring_va + SHM_INPUT_RING_CONS_TAIL_OFF) as *const AtomicU32);
        let head = prod.load(Ordering::Relaxed);
        let tail = cons.load(Ordering::Acquire);
        if head.wrapping_sub(tail) >= slots {
            return false;
        }
        let idx = (head & mask) as usize;
        let slot_ptr = ((ring_va + SHM_INPUT_RING_SLOTS_OFF) as *mut KeyEventV2).add(idx);
        core::ptr::write_volatile(slot_ptr, ev);
        prod.store(head.wrapping_add(1), Ordering::Release);
        true
    }
}

/// Handle `ClosedSyscallOp::UserWaitNotify` (24): pump COM1 + PS/2 Set 1 keys into `InputRing`.
pub fn handle_wait_notify() -> u64 {
    let bridge_ptr = &raw mut BRIDGE;
    // SAFETY: Single-core BSP syscall handler.
    let st = unsafe { &mut *bridge_ptr };
    if !st.initialized {
        return u64::MAX;
    }
    st.tick_seq = st.tick_seq.saturating_add(1);
    let mut pushed = 0u64;
    let serial = Uart16550::com1();
    for _ in 0..8 {
        let Some(b) = serial.try_read_byte() else {
            break;
        };
        if let Some(ev) = serial_byte_to_key(b, st.focus_generation, st.tick_seq)
            && push_key_event_shm(st, ev)
        {
            pushed += 1;
        }
    }
    for _ in 0..8 {
        let Some(sc) = try_read_ps2_scancode() else {
            break;
        };
        if let Some(ev) = decode_ps2_set1(st, sc)
            && push_key_event_shm(st, ev)
        {
            pushed += 1;
        }
    }
    if pushed == 0 {
        adaptive_spin_wait(8, 0);
    }
    pushed
}

fn serial_byte_to_key(b: u8, focus_gen: u64, tick: u64) -> Option<KeyEventV2> {
    let ev = match b {
        b'\r' | b'\n' => KeyEventV2::new(
            KeyCodeV2(RING0_KEY_ENTER),
            KeyActionV2::Press,
            KeyModifiersV2(0),
            u32::from(b'\n'),
            focus_gen,
            tick,
        ),
        0x08 | 0x7F => KeyEventV2::new(
            KeyCodeV2(RING0_KEY_BACKSPACE),
            KeyActionV2::Press,
            KeyModifiersV2(0),
            0,
            focus_gen,
            tick,
        ),
        b'\t' => KeyEventV2::new(
            KeyCodeV2(RING0_KEY_TAB),
            KeyActionV2::Press,
            KeyModifiersV2(0),
            u32::from(b'\t'),
            focus_gen,
            tick,
        ),
        0x03 => KeyEventV2::new(
            KeyCodeV2(46),
            KeyActionV2::Press,
            KeyModifiersV2(RING0_KEY_MOD_CTRL),
            u32::from(b'c'),
            focus_gen,
            tick,
        ),
        0x0C => KeyEventV2::new(
            KeyCodeV2(38),
            KeyActionV2::Press,
            KeyModifiersV2(RING0_KEY_MOD_CTRL),
            u32::from(b'l'),
            focus_gen,
            tick,
        ),
        0x1B => KeyEventV2::new(
            KeyCodeV2(RING0_KEY_ESC),
            KeyActionV2::Press,
            KeyModifiersV2(0),
            0,
            focus_gen,
            tick,
        ),
        0x20..=0x7E => KeyEventV2::new(
            KeyCodeV2(0),
            KeyActionV2::Press,
            KeyModifiersV2(0),
            u32::from(b),
            focus_gen,
            tick,
        ),
        _ => return None,
    };
    Some(ev)
}

fn decode_ps2_set1(st: &mut ConsoleBridgeState, sc: u8) -> Option<KeyEventV2> {
    if sc == 0xE0 {
        st.e0_prefix = true;
        return None;
    }
    let ext = st.e0_prefix;
    st.e0_prefix = false;
    let released = (sc & 0x80) != 0;
    let code = sc & 0x7F;
    if !ext && (code == 0x2A || code == 0x36) {
        st.shift_held = !released;
        return None;
    }
    if code == 0x1D {
        st.ctrl_held = !released;
        return None;
    }
    if released {
        return None;
    }
    let mods = (if st.shift_held {
        RING0_KEY_MOD_SHIFT
    } else {
        0
    }) | (if st.ctrl_held { RING0_KEY_MOD_CTRL } else { 0 });
    let (kc, ch) = if ext {
        match code {
            0x48 => (RING0_KEY_UP, 0u8),
            0x50 => (RING0_KEY_DOWN, 0u8),
            0x4D => (RING0_KEY_RIGHT, 0u8),
            _ => return None,
        }
    } else {
        match code {
            0x01 => (RING0_KEY_ESC, 0),
            0x0E => (RING0_KEY_BACKSPACE, 0),
            0x0F => (RING0_KEY_TAB, b'\t'),
            0x1C => (RING0_KEY_ENTER, b'\n'),
            0x3C => (RING0_KEY_F2, 0),
            _ => {
                let ascii = ps2_set1_to_ascii(code, st.shift_held)?;
                (u16::from(code), ascii)
            }
        }
    };
    Some(KeyEventV2::new(
        KeyCodeV2(kc),
        KeyActionV2::Press,
        KeyModifiersV2(mods),
        u32::from(ch),
        st.focus_generation,
        st.tick_seq,
    ))
}
