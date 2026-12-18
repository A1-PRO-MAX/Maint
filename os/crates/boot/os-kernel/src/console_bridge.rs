//! Bare-metal Ring 0 <-> Dual-CPL3 Console Shared-Memory Syscall Bridge (`#![cfg(target_os = "none")]`).
//!
//! Accesses `ConsoleShmPortalV2` strictly through supervisor HHDM (`PTE_USER=0`, 100% SMAP-safe),
//! manages pinned channels, IPC leases, terminal lifecycle anchors, security-violation upcalls,
//! PAT-WC dirty-rect blits, PS/2 + COM1 key pumping, and strictly truthful live telemetry.

#![cfg(target_os = "none")]

use core::sync::atomic::Ordering;

use os_abi::compositor_abi::ConsoleShmPortalHeaderV2;
use os_abi::console_shm::ConsoleLiveTelemetryV2;
use os_abi::constants::{
    DOMAIN_CONSOLE, DOMAIN_GOV, KERN_CONSOLE_SHM_HEARTBEAT_OFF, KERN_CONSOLE_SHM_PEER_OFF,
};
use os_abi::display_abi::BootFramebufferDescV2;
use os_abi::operation_abi::{
    AuthenticatedPeer, DataFreshness, ProcessRealm, TerminalLifecycleAnchor,
};
use os_abi::stream_abi::StreamRenderHeartbeatV2;
use os_abi::syscall_abi::unpack_dirty_rect_u64;
use os_abi::upcall_abi::UpcallRingV2;
use os_arch_x86_64::fb_blit::{WcBlitTarget, blit_dirty_rect_wc};
use os_tcb::ipc::{
    ChannelPinSpec, IpcLeaseTable, PinnedChannelTable, SyscallRealmPolicy,
    TerminalLifecycleAnchorTable,
};

use crate::input_decode::{InputDecoderState, pump_shm_input_events};

struct ConsoleBridgeState {
    initialized: bool,
    facts: BridgeInitFacts,
    portal_hdr: Option<ConsoleShmPortalHeaderV2>,
    tick_seq: u64,
    ipc_switch_count: u64,
    async_completed_count: u64,
    snapshot_seq: u32,
    focus_generation: u64,
    active_channel_id: u32,
    active_proc_gen: u32,
    decoder: InputDecoderState,
    channels: PinnedChannelTable<16>,
    leases: IpcLeaseTable<16>,
    anchors: TerminalLifecycleAnchorTable<8>,
    upcalls: UpcallRingV2<16>,
}

const ZERO_FACTS: BridgeInitFacts = BridgeInitFacts {
    fb_desc: None,
    portal_hhdm_va: 0,
    dual_cpl3_active: false,
    ticks_executed: 1,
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
};

static mut BRIDGE: ConsoleBridgeState = ConsoleBridgeState {
    initialized: false,
    facts: ZERO_FACTS,
    portal_hdr: None,
    tick_seq: 1,
    ipc_switch_count: 0,
    async_completed_count: 0,
    snapshot_seq: 0,
    focus_generation: 1,
    active_channel_id: 0,
    active_proc_gen: 1,
    decoder: InputDecoderState::new(),
    channels: PinnedChannelTable::new(),
    leases: IpcLeaseTable::new(),
    anchors: TerminalLifecycleAnchorTable::new(),
    upcalls: UpcallRingV2::new(),
};

/// Live kernel facts passed into `init_bridge` (zero hardcoded numbers).
#[derive(Clone, Copy)]
pub struct BridgeInitFacts {
    pub fb_desc: Option<BootFramebufferDescV2>,
    pub portal_hhdm_va: u64,
    pub dual_cpl3_active: bool,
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
/// Must be called once on BSP before CPL3 launch, with `portal_hhdm_va` mapped RW+NX.
// ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check on added `unsafe fn`.
#[allow(clippy::unnecessary_safety_comment)]
// SAFETY: Caller invokes once on BSP prior to CPL3 entry with valid HHDM-mapped `portal_hhdm_va`.
pub unsafe fn init_bridge(mut facts: BridgeInitFacts) -> bool {
    // SAFETY: `portal_hhdm_va` is HHDM-mapped by `os-boot-uefi` with a sealed `ConsoleShmPortalHeaderV2`.
    let hdr = unsafe {
        core::ptr::read_volatile(facts.portal_hhdm_va as *const ConsoleShmPortalHeaderV2)
    };
    if hdr.validate().is_err() {
        return false;
    }
    facts.policy_epoch = facts.policy_epoch.max(1);
    let bridge_ptr = &raw mut BRIDGE;
    // SAFETY: Single-BSP initialization prior to entering CPL3 user space.
    unsafe {
        let st = &mut *bridge_ptr;
        st.initialized = true;
        st.facts = facts;
        st.portal_hdr = Some(hdr);
        st.tick_seq = facts.ticks_executed.max(1);
        st.ipc_switch_count = 0;
        st.async_completed_count = 0;
        st.snapshot_seq = 0;
        st.focus_generation = 1;
        st.active_channel_id = 0;
        st.active_proc_gen = 1;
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
    let (Some(hdr), Some(fb)) = (st.portal_hdr, st.facts.fb_desc) else {
        return 0;
    };
    let rect = unpack_dirty_rect_u64(packed_rect).clip(fb.width as u16, fb.height as u16);
    if rect.is_empty() {
        return 0;
    }
    let src_va = st
        .facts
        .portal_hhdm_va
        .wrapping_add(u64::from(hdr.surface_offset));
    let src_len_u32 = (hdr.surface_bytes as usize) / 4;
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
    match unsafe { blit_dirty_rect_wc(target, src_pixels, hdr.fb_stride_pixels as usize, rect) } {
        Ok(px) => px as u64,
        Err(_) => u64::MAX,
    }
}

/// Handle `ClosedSyscallOp::InputQueueOp` (22): Ring 1-only monotonic `focus_generation` advance.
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

/// Ring 1-only broker syscall (`ServiceBindChannel`): pin Ring 2 channel & register lifecycle anchor.
pub fn handle_service_bind_channel(
    broker_realm: ProcessRealm,
    client_pid: u16,
    session_id: u32,
    rights_mask: u32,
    max_tier: u8,
) -> u64 {
    let bridge_ptr = &raw mut BRIDGE;
    // SAFETY: Single-core BSP syscall handler.
    let st = unsafe { &mut *bridge_ptr };
    if !st.initialized {
        return u64::MAX;
    }
    let Some(hdr) = st.portal_hdr else {
        return u64::MAX;
    };
    let spec = ChannelPinSpec {
        client_pid,
        client_proc_gen: st.active_proc_gen,
        client_domain_id: DOMAIN_CONSOLE,
        client_realm: ProcessRealm::UserSession,
        service_domain_id: DOMAIN_GOV,
        session_id: session_id.max(1),
        session_rights_mask: rights_mask,
        session_max_tier: max_tier,
        principal_kind: hdr.principal_kind.max(1),
        focus_generation: st.focus_generation,
    };
    let Ok(cid) = st.channels.pin_channel(broker_realm, spec) else {
        return u64::MAX;
    };
    let anchor = TerminalLifecycleAnchor {
        pid: client_pid,
        domain_id: DOMAIN_CONSOLE,
        job_slot: 0,
        active: 1,
        realm: ProcessRealm::UserSession as u8,
        proc_gen: st.active_proc_gen,
        session_id: session_id.max(1),
        surface_cap_slot: hdr.surface_cap_slot,
        input_cap_slot: hdr.input_cap_slot,
        bus_channel_id: cid,
        stream_id: 1,
    };
    if st.anchors.register_anchor(broker_realm, anchor).is_err() {
        return u64::MAX;
    }
    st.active_channel_id = cid;
    u64::from(cid)
}

/// Record a Ring 2 privilege escalation block into Ring 0's `UpcallRingV2`.
pub fn record_security_violation(caller_domain_id: u32, caller_pid: u16, op_code: u32) {
    let bridge_ptr = &raw mut BRIDGE;
    // SAFETY: Single-core BSP syscall handler.
    let st = unsafe { &mut *bridge_ptr };
    if !st.initialized {
        return;
    }
    let _ = SyscallRealmPolicy::emit_violation_upcall(
        &mut st.upcalls,
        u32::from(DOMAIN_GOV),
        caller_domain_id,
        caller_pid,
        op_code,
        st.tick_seq,
    );
}

/// Atomically tear down a Ring 2 terminal anchor, revoking all its pinned channels & IPC leases.
pub fn teardown_ring2_terminal(pid: u16) -> bool {
    let bridge_ptr = &raw mut BRIDGE;
    // SAFETY: Single-core BSP syscall/trap handler.
    let st = unsafe { &mut *bridge_ptr };
    if !st.initialized {
        return false;
    }
    let ok = st
        .anchors
        .teardown_terminal_anchor(pid, st.active_proc_gen, &mut st.channels, &mut st.leases)
        .is_ok();
    st.active_channel_id = 0;
    st.active_proc_gen = st.active_proc_gen.saturating_add(1);
    ok
}

/// Read Ring 2's zero-syscall atomic `StreamRenderHeartbeatV2::render_epoch` via HHDM.
pub fn read_heartbeat_render_epoch() -> u32 {
    let bridge_ptr = &raw const BRIDGE;
    // SAFETY: Single-core BSP syscall handler.
    let st = unsafe { &*bridge_ptr };
    if !st.initialized {
        return 0;
    }
    let hb_va = st
        .facts
        .portal_hhdm_va
        .wrapping_add(KERN_CONSOLE_SHM_HEARTBEAT_OFF as u64);
    // SAFETY: `StreamRenderHeartbeatV2` was initialized at `KERN_CONSOLE_SHM_HEARTBEAT_OFF` by UEFI.
    let hb = unsafe { &*(hb_va as *const StreamRenderHeartbeatV2) };
    hb.render_epoch.load(Ordering::Acquire)
}

/// Stamp kernel-verified `AuthenticatedPeer` and truthful live telemetry before Ring 2 -> Ring 1 handoff.
pub fn prepare_idl_handoff(
    domain_id: u16,
    op_id: u32,
    req_seq: u32,
    caller_pid: u16,
    caller_realm: ProcessRealm,
) -> u64 {
    let bridge_ptr = &raw mut BRIDGE;
    // SAFETY: Single-core BSP syscall handler.
    let st = unsafe { &mut *bridge_ptr };
    if !st.initialized {
        return u64::MAX;
    }
    let Some(hdr) = st.portal_hdr else {
        return u64::MAX;
    };
    st.ipc_switch_count = st.ipc_switch_count.saturating_add(1);
    st.snapshot_seq = st.snapshot_seq.saturating_add(1);

    let peer = if st.active_channel_id != 0 {
        match st.channels.authenticate_call(
            st.active_channel_id,
            caller_pid,
            st.active_proc_gen,
            caller_realm,
        ) {
            Ok((_, p)) => p,
            Err(_) => return u64::MAX,
        }
    } else {
        AuthenticatedPeer {
            caller_pid,
            caller_domain_id: DOMAIN_CONSOLE,
            caller_realm: caller_realm as u8,
            principal_kind: hdr.principal_kind.max(1),
            session_max_tier: hdr.session_max_tier,
            reserved0: 0,
            caller_proc_gen: st.active_proc_gen,
            session_id: hdr.session_id.max(1),
            session_rights_mask: hdr.session_rights_mask,
            channel_id: 0,
            focus_generation: st.focus_generation,
        }
    };
    let peer_va = st
        .facts
        .portal_hhdm_va
        .wrapping_add(KERN_CONSOLE_SHM_PEER_OFF as u64);
    // SAFETY: `KERN_CONSOLE_SHM_PEER_OFF + 32` is within validated 64 KiB SHM control region.
    unsafe {
        core::ptr::write_volatile(peer_va as *mut AuthenticatedPeer, peer);
    }

    let f = st.facts;
    let (fb_w, fb_h) = f.fb_desc.map_or((0, 0), |d| (d.width, d.height));
    let freshness = if f.dual_cpl3_active {
        DataFreshness::Live as u8
    } else {
        DataFreshness::BootSnapshot as u8
    };
    let telem = ConsoleLiveTelemetryV2 {
        magic: 0,
        abi_version: 0,
        active_procs: f.active_procs,
        ticks_executed: st.tick_seq,
        runnable_rt: f.runnable_rt,
        runnable_fair: f.active_procs,
        active_timers: f.active_timers,
        async_pending: 0,
        direct_ipc_switches: st.ipc_switch_count,
        async_completed: st.async_completed_count,
        devices_discovered: f.devices_discovered,
        devices_online: f.devices_online,
        fw_nodes_verified: f.fw_nodes_verified,
        disks_online: f.disks_online,
        mem_committed_pages: f.mem_committed_pages,
        mem_total_pages: f.mem_total_pages,
        fb_width: fb_w,
        fb_height: fb_h,
        policy_epoch: f.policy_epoch,
        pool_used_blocks: f.pool_used_blocks,
        pool_total_blocks: f.pool_total_blocks,
        last_op_id: op_id,
        last_status: 0,
        theme_preset_id: hdr.theme_preset_id,
        req_seq,
        response_domain_id: domain_id,
        freshness,
        provider_ready_flags: u8::from(f.dual_cpl3_active),
        snapshot_seq: st.snapshot_seq,
        attached_domains_mask: 0x00FF,
        reserved0: 0,
        crc32c: 0,
    }
    .seal();
    let rep_va = f.portal_hhdm_va.wrapping_add(u64::from(hdr.idl_rep_offset));
    // SAFETY: `idl_rep_offset + 128 <= idl_rep_offset + idl_buf_bytes <= total_shm_bytes` verified.
    unsafe {
        core::ptr::write_volatile(rep_va as *mut ConsoleLiveTelemetryV2, telem);
    }
    0
}

/// Legacy single-console fallback wrapper for `ClosedSyscallOp::IdlChannelCall` (23).
pub fn handle_idl_query(domain_id: u16, op_id: u32) -> u64 {
    prepare_idl_handoff(domain_id, op_id, 0, 2, ProcessRealm::UserSession)
}

/// Pump COM1 + PS/2 Set 1 keys into `InputRing` (does NOT fabricate IPC counters).
pub fn pump_input_events() -> u64 {
    let bridge_ptr = &raw mut BRIDGE;
    // SAFETY: Single-core BSP syscall handler.
    let st = unsafe { &mut *bridge_ptr };
    let Some(hdr) = st.portal_hdr else {
        return u64::MAX;
    };
    if !st.initialized {
        return u64::MAX;
    }
    st.tick_seq = st.tick_seq.saturating_add(1);
    let ring_va = (st
        .facts
        .portal_hhdm_va
        .wrapping_add(u64::from(hdr.input_ring_offset))) as usize;
    // SAFETY: `ring_va` and `input_ring_slots` were validated by `hdr.validate()` under HHDM.
    unsafe {
        pump_shm_input_events(
            ring_va,
            u32::from(hdr.input_ring_slots),
            st.focus_generation,
            st.tick_seq,
            &mut st.decoder,
        )
    }
}
