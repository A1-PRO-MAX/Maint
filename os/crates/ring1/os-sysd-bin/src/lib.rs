//! Zero-unsafe Ring 1 CPL3 System & Governance Daemon runtime (`os-sysd-bin`, `\EFI\OS\SYSD.ELF`).
//!
//! Executes strictly in isolated hardware address space `CR3 #1 / ASID=1` (`ProcessRealm::GovernanceControl`):
//! - Owns `IdlSchemaRegistry<32>`, `CompositorEngine<8>`, `TrustedColorPipeline`,
//!   `ApprovalCardOverlay`, `Ring1ApprovalChannel<8>`, `RenderLivenessWatchdog`,
//!   `MemoryVolumeTable<8, 16>`, `OperationReceiptLedger<32>`, and `OutputStreamRing<32>`.
//! - Projects read-only `CatalogProjectionView<32>` to Ring 2 `CONSOLE.ELF` (`CR3 #2 / ASID=2`).
//! - Exclusively handles Layer 2 T2 human approval cards (+ 50% L0 dim veil + `[A]`/`[D]` keys)
//!   and is the SOLE CPL3 process permitted to invoke hardware `SystemPowerHalt` on exact `power.halt` permit.

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

mod dispatch;
mod fmt_util;
mod modal;

use os_abi::color_abi::ConsoleThemePreset;
use os_abi::compositor_abi::{
    CONSOLE_PORTAL_FLAG_HAS_GOP, CONSOLE_PORTAL_FLAG_SELFCHECK, CompositorLayerKind,
    SURFACE_LAYER_FLAG_DIRECT_BLIT_ELIGIBLE, SurfaceLayerDescV2,
};
use os_abi::console_shm::{
    ConsoleLiveTelemetryV2, KERN_USER_EXIT_PORTAL_ERR, KERN_USER_EXIT_SELFCHECK_OK,
    SYSD_WAKE_IDL_REQUEST, SYSD_WAKE_RING2_EXITED, SYSD_WAKE_RING2_FAULTED,
    SYSD_WAKE_WATCHDOG_TICK,
};
use os_abi::constants::{
    DOMAIN_CONSOLE, DOMAIN_GOV, IDL_CONTRACT_REQUIRES_APPROVAL, KERN_USER_CONSOLE_SHM_VA,
};
use os_abi::display_abi::DirtyRectV2;
use os_abi::error::KernelErrorCode;
use os_abi::stream_abi::{
    RenderWatchdogAction, STREAM_FLAG_RERENDER_EPOCH, StreamBackpressureMode,
};
use os_svc_bus::{
    IdlSchemaRegistry, OperationReceiptLedger, OutputStreamRing, project_registry_to_view,
};
use os_svc_compositor::{ApprovalCardOverlay, CompositorEngine, TrustedColorPipeline};
use os_svc_governance::{RenderLivenessWatchdog, RenderWatchdogConfig, Ring1ApprovalChannel};
use os_svc_storage::MemoryVolumeTable;
use os_user_rt::{
    ConsoleShmPortalView, sys_clock_read, sys_exit_console, sys_service_bind_channel,
    sys_surface_commit_rect, sys_wait_notify,
};

/// Aggregated zero-heap Ring 1 daemon runtime state (`0` unsafe, `0` alloc).
pub struct SysdRuntimeState {
    pub registry: IdlSchemaRegistry<32>,
    pub compositor: CompositorEngine<8>,
    pub color_pipeline: TrustedColorPipeline,
    pub overlay: ApprovalCardOverlay,
    pub approvals: Ring1ApprovalChannel<8>,
    pub watchdog: RenderLivenessWatchdog,
    pub volumes: MemoryVolumeTable<8, 16>,
    pub receipts: OperationReceiptLedger<32>,
    pub stream_ring: OutputStreamRing<32>,
    pub focus_gen: u64,
    pub frame_seq: u64,
    pub nonce_counter: u64,
}

impl Default for SysdRuntimeState {
    fn default() -> Self {
        Self::new()
    }
}

impl SysdRuntimeState {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            registry: IdlSchemaRegistry::new(),
            compositor: CompositorEngine::new(),
            color_pipeline: TrustedColorPipeline::from_preset(ConsoleThemePreset::SlateDark),
            overlay: ApprovalCardOverlay::new(),
            approvals: Ring1ApprovalChannel::new(),
            watchdog: RenderLivenessWatchdog::new(RenderWatchdogConfig {
                l1_stall_ticks: 500_000_000,
                l2_stall_ticks: 1_500_000_000,
                l3_stall_ticks: 5_000_000_000,
                max_consecutive_l2: 2,
            }),
            volumes: MemoryVolumeTable::new(),
            receipts: OperationReceiptLedger::new(),
            stream_ring: OutputStreamRing::new(StreamBackpressureMode::DropOldestWithGapMarker),
            focus_gen: 1,
            frame_seq: 0,
            nonce_counter: 1,
        }
    }

    pub fn init_default(&mut self) -> Result<(), KernelErrorCode> {
        self.registry.populate_builtins()?;
        let _ = self
            .volumes
            .register_volume(10, 7, "data-vol", false, false);
        let _ = self
            .volumes
            .register_volume(11, 1, "work-vol", false, false);
        Ok(())
    }
}

/// Safe entry point executed by `_start(portal_va)` inside Ring 1 CPL3 (`CR3 #1 / ASID=1`).
pub fn run_sysd(portal_va: u64) -> ! {
    let va = if portal_va != 0 {
        portal_va
    } else {
        KERN_USER_CONSOLE_SHM_VA
    };
    let Ok(mut portal) = ConsoleShmPortalView::from_user_va(va) else {
        sys_exit_console(KERN_USER_EXIT_PORTAL_ERR);
    };
    let hdr = *portal.header();
    let mut state = SysdRuntimeState::new();
    if state.init_default().is_err() {
        sys_exit_console(KERN_USER_EXIT_PORTAL_ERR);
    }
    let preset =
        ConsoleThemePreset::from_u16(hdr.theme_preset_id).unwrap_or(ConsoleThemePreset::SlateDark);
    state.color_pipeline.set_preset(preset);

    let l0 = SurfaceLayerDescV2 {
        magic: 0,
        abi_version: 0,
        z_layer: CompositorLayerKind::Layer0ClientFullscreen as u8,
        visible: 1,
        surface_id: 1,
        owner_domain_id: u32::from(DOMAIN_CONSOLE),
        clip_rect: DirtyRectV2 {
            x: 0,
            y: 0,
            width: hdr.fb_width.max(320) as u16,
            height: hdr.fb_height.max(200) as u16,
        },
        shm_va_or_phys: hdr.portal_user_va,
        width: hdr.fb_width.max(320),
        height: hdr.fb_height.max(200),
        stride_pixels: hdr.fb_stride_pixels.max(320),
        pixel_format: hdr.pixel_format,
        flags: SURFACE_LAYER_FLAG_DIRECT_BLIT_ELIGIBLE,
        generation: 1,
        reserved0: 0,
        crc32c: 0,
    }
    .seal();
    let _ = state.compositor.scene_mut().upsert_layer(l0);

    // Project capability-scoped read-only catalog for Ring 2 `CONSOLE.ELF` and pin its channel.
    portal.with_regions(|r| {
        let _ = project_registry_to_view(
            &state.registry,
            hdr.session_max_tier,
            hdr.session_rights_mask,
            u32::MAX,
            r.catalog,
        );
    });
    let _ = sys_service_bind_channel(
        2,
        hdr.session_id.max(1),
        hdr.session_rights_mask,
        hdr.session_max_tier,
    );

    let selfcheck_mode = (hdr.boot_mode_flags & CONSOLE_PORTAL_FLAG_SELFCHECK) != 0;
    let mut selfcheck_watchdog_injected = false;

    loop {
        let wake = sys_wait_notify(1);
        let now_tick = sys_clock_read();

        if wake == SYSD_WAKE_RING2_EXITED || wake == SYSD_WAKE_RING2_FAULTED {
            let _ = state.volumes.teardown_session_mounts(hdr.session_id.max(1));
            let _ = state.approvals.expire_for_session(hdr.session_id.max(1));
            let _ = state
                .receipts
                .expire_pending_for_principal(hdr.session_id.max(1), now_tick);
            if selfcheck_mode && wake == SYSD_WAKE_RING2_EXITED {
                sys_exit_console(KERN_USER_EXIT_SELFCHECK_OK);
            }
            continue;
        }

        if wake == SYSD_WAKE_WATCHDOG_TICK {
            let directive =
                portal.with_regions(|r| state.watchdog.poll_heartbeat(r.heartbeat, now_tick));
            if directive.action != RenderWatchdogAction::None {
                let _ = state.stream_ring.force_rerender_resync(
                    directive.action != RenderWatchdogAction::ThrottleAndResync,
                    DOMAIN_GOV,
                    now_tick,
                );
                if (hdr.boot_mode_flags & CONSOLE_PORTAL_FLAG_HAS_GOP) != 0 {
                    let banner = portal.with_regions(|r| {
                        state.color_pipeline.rasterize_watchdog_banner(
                            r.surface,
                            hdr.fb_stride_pixels as usize,
                            hdr.fb_width as u16,
                            hdr.pixel_format,
                            directive.state,
                        )
                    });
                    if !banner.is_empty() {
                        state.frame_seq = state.frame_seq.saturating_add(1);
                        let _ = sys_surface_commit_rect(banner, state.frame_seq);
                    }
                }
            }
            continue;
        }

        if wake == SYSD_WAKE_IDL_REQUEST {
            let (req, peer, telem) = portal.with_regions(|r| {
                (
                    *r.ipc_req,
                    *r.peer,
                    r.telemetry.unwrap_or_else(ConsoleLiveTelemetryV2::default),
                )
            });
            let is_t2 = state
                .registry
                .lookup_by_id(req.domain_id, req.operation_id)
                .is_some_and(|c| (c.contract_flags & IDL_CONTRACT_REQUIRES_APPROVAL) != 0);
            if is_t2 {
                let wire_len = usize::from(req.wire_len).min(req.wire_args.len());
                let _ = state.run_t2_approval_modal(
                    &mut portal,
                    peer,
                    req.domain_id,
                    req.operation_id,
                    req.req_seq,
                    &req.wire_args[..wire_len],
                    telem.policy_epoch.max(1),
                );
            } else {
                let inject_rerender = selfcheck_mode && !selfcheck_watchdog_injected;
                if inject_rerender {
                    selfcheck_watchdog_injected = true;
                    let next_ep = state
                        .stream_ring
                        .force_rerender_resync(false, DOMAIN_GOV, now_tick);
                    portal.with_regions(|r| {
                        r.heartbeat.request_rerender_epoch(next_ep);
                    });
                }
                portal.with_regions(|r| {
                    let _ = state.handle_non_t2_request(&req, peer, telem, now_tick, r.ipc_reply);
                    if inject_rerender && r.ipc_reply.chunk_count > 0 {
                        r.ipc_reply.chunks[0].header.flags |= STREAM_FLAG_RERENDER_EPOCH;
                        r.ipc_reply.chunks[0].header = r.ipc_reply.chunks[0].header.seal();
                    }
                });
            }
        }
    }
}
