//! Zero-unsafe Ring 2 CPL3 fullscreen Catppuccin Mocha console runtime library (`os-console-bin`).

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

use os_abi::compositor_abi::{
    CONSOLE_PORTAL_FLAG_HAS_GOP, CONSOLE_PORTAL_FLAG_SELFCHECK, CompositorLayerKind,
    SURFACE_LAYER_FLAG_DIRECT_BLIT_ELIGIBLE, SURFACE_LAYER_FLAG_TRUSTED_OVERLAY,
    SurfaceLayerDescV2,
};
use os_abi::console_shm::{
    ConsoleLiveTelemetryV2, RING0_USER_EXIT_PORTAL_ERR, RING0_USER_EXIT_POWER_HALT,
    RING0_USER_EXIT_SELFCHECK_OK,
};
use os_abi::constants::{
    RING0_APPROVAL_DECISION_APPROVE, RING0_CAP_RIGHT_ALL, RING0_DOMAIN_CONSOLE, RING0_DOMAIN_GOV,
    RING0_OP_CONSOLE_POWER_HALT, RING0_TIER_MAX, RING0_USER_CONSOLE_SHM_VA,
};
use os_abi::display_abi::DirtyRectV2;
use os_abi::native_bus::ApprovalAuthority;
use os_abi::theme_abi::{ConsoleThemePreset, PAL_BG};
use os_console::{ConsoleLoopEvent, FullscreenModernConsole};
use os_svc_bus::SystemLiveSnapshot;
use os_svc_compositor::{
    CompositorPipeline, encode_pixel_rgb, rasterize_approval_card_overlay, rasterize_soa_grid_diff,
};
use os_user_rt::{
    ConsoleShmPortalView, sys_clock_read, sys_exit_console, sys_idl_query_live,
    sys_input_focus_bump, sys_surface_commit_rect, sys_wait_notify,
};

#[must_use]
pub fn telemetry_to_snapshot(
    t: ConsoleLiveTelemetryV2,
    comp: &CompositorPipeline<8>,
) -> SystemLiveSnapshot {
    let cs = comp.snapshot_stats();
    SystemLiveSnapshot {
        ticks_executed: t.ticks_executed,
        active_procs: t.active_procs,
        runnable_rt: t.runnable_rt,
        runnable_fair: t.runnable_fair,
        active_timers: t.active_timers,
        direct_ipc_switches: t.direct_ipc_switches,
        async_pending: t.async_pending,
        async_completed: t.async_completed,
        devices_discovered: t.devices_discovered,
        devices_online: t.devices_online,
        fw_nodes_verified: t.fw_nodes_verified,
        mem_committed_pages: t.mem_committed_pages,
        mem_total_pages: t.mem_total_pages,
        fb_width: t.fb_width,
        fb_height: t.fb_height,
        compositor_frames: cs.frames_committed,
        compositor_direct_blits: cs.direct_blit_hits,
        compositor_occlusions: cs.approval_occlusions,
        policy_epoch: t.policy_epoch,
        disks_online: t.disks_online,
        pool_used_blocks: t.pool_used_blocks,
        pool_total_blocks: t.pool_total_blocks,
        theme_preset_id: t.theme_preset_id,
    }
}

fn fill_backdrop_and_flush(
    portal: &mut ConsoleShmPortalView,
    console: &mut FullscreenModernConsole,
    comp: &mut CompositorPipeline<8>,
    frame_seq: &mut u64,
) {
    let hdr = *portal.header();
    if (hdr.boot_mode_flags & CONSOLE_PORTAL_FLAG_HAS_GOP) == 0 {
        return;
    }
    let fb_w = hdr.fb_width as u16;
    let fb_h = hdr.fb_height as u16;
    let bg_px = encode_pixel_rgb(console.theme.color(PAL_BG), hdr.pixel_format);
    portal.with_surface_and_telemetry(|pixels, _| {
        pixels.fill(bg_px);
    });
    let full = DirtyRectV2 {
        x: 0,
        y: 0,
        width: fb_w,
        height: fb_h,
    };
    let mut blits = [DirtyRectV2::default(); 8];
    let n = comp.plan_frame_blits(
        fb_w,
        fb_h,
        &[full],
        u64::from(fb_w) * u64::from(fb_h),
        &mut blits,
    );
    for r in blits.iter().take(n) {
        *frame_seq = frame_seq.saturating_add(1);
        let _ = sys_surface_commit_rect(*r, *frame_seq);
    }
    console.grid.mark_all_dirty();
    flush_dirty_grid(portal, console, comp, frame_seq);
}

fn flush_dirty_grid(
    portal: &mut ConsoleShmPortalView,
    console: &mut FullscreenModernConsole,
    comp: &mut CompositorPipeline<8>,
    frame_seq: &mut u64,
) {
    let hdr = *portal.header();
    if (hdr.boot_mode_flags & CONSOLE_PORTAL_FLAG_HAS_GOP) == 0 || console.grid.dirty_rows() == 0 {
        return;
    }
    let fb_w = hdr.fb_width as u16;
    let fb_h = hdr.fb_height as u16;
    let stride = hdr.fb_stride_pixels as usize;
    let mut raw_rects = [DirtyRectV2::default(); 48];
    let (raw_n, px_touched) = portal.with_surface_and_telemetry(|pixels, _| {
        let params =
            console
                .grid
                .raster_params(fb_w, fb_h, stride, hdr.pixel_format, console.theme);
        rasterize_soa_grid_diff(&params, pixels, &mut raw_rects)
    });
    console.grid.clear_dirty();
    if raw_n == 0 {
        return;
    }
    let mut out_blits = [DirtyRectV2::default(); 48];
    let n = comp.plan_frame_blits(fb_w, fb_h, &raw_rects[..raw_n], px_touched, &mut out_blits);
    for r in out_blits.iter().take(n) {
        *frame_seq = frame_seq.saturating_add(1);
        let _ = sys_surface_commit_rect(*r, *frame_seq);
    }
}

fn handle_loop_event(
    ev: ConsoleLoopEvent,
    portal: &mut ConsoleShmPortalView,
    console: &mut FullscreenModernConsole,
    comp: &mut CompositorPipeline<8>,
    frame_seq: &mut u64,
) -> bool {
    match ev {
        ConsoleLoopEvent::ApprovalRequired {
            approval_id,
            focus_generation,
        } => {
            let _ = sys_input_focus_bump(focus_generation);
            let hdr = *portal.header();
            let card = DirtyRectV2 {
                x: ((hdr.fb_width as u16).saturating_sub(520)) / 2,
                y: ((hdr.fb_height as u16).saturating_sub(112)) / 2,
                width: 520.min(hdr.fb_width as u16),
                height: 112.min(hdr.fb_height as u16),
            };
            let l2 = SurfaceLayerDescV2 {
                magic: 0,
                abi_version: 0,
                z_layer: CompositorLayerKind::Layer2TrustedApproval as u8,
                visible: 1,
                surface_id: 2,
                owner_domain_id: u32::from(RING0_DOMAIN_GOV),
                clip_rect: card,
                shm_va_or_phys: hdr.portal_user_va,
                width: hdr.fb_width,
                height: hdr.fb_height,
                stride_pixels: hdr.fb_stride_pixels,
                pixel_format: hdr.pixel_format,
                flags: SURFACE_LAYER_FLAG_TRUSTED_OVERLAY,
                generation: approval_id,
                reserved0: 0,
                crc32c: 0,
            }
            .seal();
            let _ = comp.scene_mut().upsert_layer(l2);
            if (hdr.boot_mode_flags & CONSOLE_PORTAL_FLAG_HAS_GOP) != 0 {
                portal.with_surface_and_telemetry(|pixels, _| {
                    let _ = rasterize_approval_card_overlay(
                        pixels,
                        hdr.fb_stride_pixels as usize,
                        card,
                        hdr.pixel_format,
                        console.theme,
                        "Destructive T2 op requires explicit [A] Approve or [D] Deny",
                    );
                });
                *frame_seq = frame_seq.saturating_add(1);
                let _ = sys_surface_commit_rect(card, *frame_seq);
            }
            false
        }
        ConsoleLoopEvent::ApprovalSealed(resp) => {
            let _ = sys_input_focus_bump(console.focus_generation());
            let _ = comp
                .scene_mut()
                .remove_layer(2, u32::from(RING0_DOMAIN_GOV));
            fill_backdrop_and_flush(portal, console, comp, frame_seq);
            resp.decision == RING0_APPROVAL_DECISION_APPROVE
        }
        ConsoleLoopEvent::IdlDispatched(inv) => {
            if inv.header.operation_id == RING0_OP_CONSOLE_POWER_HALT {
                return true;
            }
            let _ = sys_idl_query_live(
                inv.header.domain_id,
                inv.header.operation_id,
                inv.payload_len as u32,
            );
            let telem = portal.with_surface_and_telemetry(|_, t| t);
            if let Some(t) = telem {
                let snap = telemetry_to_snapshot(t, comp);
                let _ = console.render_live_query(inv.header.operation_id, &snap);
            }
            false
        }
        _ => false,
    }
}

/// Safe entry point executed by `_start(portal_va)` inside hardware CPL3 (`\EFI\OS\CONSOLE.ELF`).
pub fn run_user_console(portal_va: u64) -> ! {
    let va = if portal_va != 0 {
        portal_va
    } else {
        RING0_USER_CONSOLE_SHM_VA
    };
    let Ok(mut portal) = ConsoleShmPortalView::from_user_va(va) else {
        sys_exit_console(RING0_USER_EXIT_PORTAL_ERR);
    };
    let hdr = *portal.header();
    let preset = ConsoleThemePreset::from_u16(hdr.theme_preset_id)
        .unwrap_or(ConsoleThemePreset::CatppuccinMocha);
    let fb_w = hdr.fb_width.max(320) as u16;
    let fb_h = hdr.fb_height.max(200) as u16;
    let mut console = FullscreenModernConsole::<124, 46, 5704>::new_const();
    if console
        .init_in_place(fb_w, fb_h, preset, RING0_TIER_MAX, RING0_CAP_RIGHT_ALL, 1)
        .is_err()
    {
        sys_exit_console(RING0_USER_EXIT_PORTAL_ERR);
    }
    let mut comp: CompositorPipeline<8> = CompositorPipeline::new();
    let l0 = SurfaceLayerDescV2 {
        magic: 0,
        abi_version: 0,
        z_layer: CompositorLayerKind::Layer0ClientFullscreen as u8,
        visible: 1,
        surface_id: 1,
        owner_domain_id: u32::from(RING0_DOMAIN_CONSOLE),
        clip_rect: DirtyRectV2 {
            x: 0,
            y: 0,
            width: fb_w,
            height: fb_h,
        },
        shm_va_or_phys: hdr.portal_user_va,
        width: u32::from(fb_w),
        height: u32::from(fb_h),
        stride_pixels: hdr.fb_stride_pixels.max(u32::from(fb_w)),
        pixel_format: hdr.pixel_format,
        flags: SURFACE_LAYER_FLAG_DIRECT_BLIT_ELIGIBLE,
        generation: 1,
        reserved0: 0,
        crc32c: 0,
    }
    .seal();
    let _ = comp.scene_mut().upsert_layer(l0);

    let mut frame_seq = 0u64;
    fill_backdrop_and_flush(&mut portal, &mut console, &mut comp, &mut frame_seq);

    if (hdr.boot_mode_flags & CONSOLE_PORTAL_FLAG_SELFCHECK) != 0 {
        for &b in b"sys.status\n" {
            let tick = sys_clock_read();
            let ev = console.feed_serial_byte(b, tick, ApprovalAuthority::HumanSupervisor);
            let _ = handle_loop_event(ev, &mut portal, &mut console, &mut comp, &mut frame_seq);
        }
        flush_dirty_grid(&mut portal, &mut console, &mut comp, &mut frame_seq);
        sys_exit_console(RING0_USER_EXIT_SELFCHECK_OK);
    }

    let mut pending_halt_approval = false;
    loop {
        let mut drained = false;
        while let Some(key) = portal.poll_key_event() {
            drained = true;
            let tick = sys_clock_read();
            let ev = console.feed_key_event(key, tick, ApprovalAuthority::HumanSupervisor);
            if matches!(ev, ConsoleLoopEvent::ApprovalRequired { .. })
                && console
                    .overlay
                    .active_prompt()
                    .is_some_and(|p| p.operation_id == RING0_OP_CONSOLE_POWER_HALT)
            {
                pending_halt_approval = true;
            }
            let should_halt =
                handle_loop_event(ev, &mut portal, &mut console, &mut comp, &mut frame_seq);
            flush_dirty_grid(&mut portal, &mut console, &mut comp, &mut frame_seq);
            if should_halt
                || (pending_halt_approval
                    && matches!(
                        ev,
                        ConsoleLoopEvent::ApprovalSealed(r)
                            if r.decision == RING0_APPROVAL_DECISION_APPROVE
                    ))
            {
                sys_exit_console(RING0_USER_EXIT_POWER_HALT);
            }
            if matches!(ev, ConsoleLoopEvent::ApprovalSealed(_)) {
                pending_halt_approval = false;
            }
        }
        if !drained {
            let now = sys_clock_read();
            let _ = sys_wait_notify(now.saturating_add(1));
        }
    }
}
