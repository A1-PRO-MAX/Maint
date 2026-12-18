//! Ring 1 exclusive Layer 2 T2 human approval modal & 50% L0 dim veil (`os-sysd-bin`, `CR3 #1`).

use os_abi::compositor_abi::{
    CONSOLE_PORTAL_FLAG_HAS_GOP, CompositorLayerKind, SURFACE_LAYER_FLAG_TRUSTED_OVERLAY,
    SurfaceLayerDescV2,
};
use os_abi::console_shm::ConsoleIpcReplyV2;
use os_abi::constants::{DOMAIN_GOV, OP_CONSOLE_POWER_HALT, SVC_APPROVAL_DECISION_APPROVE};
use os_abi::crypto::Sha256;
use os_abi::display_abi::DirtyRectV2;
use os_abi::native_bus::ApprovalAuthority;
use os_abi::operation_abi::{AuthenticatedPeer, DataFreshness, ProcessRealm};
use os_svc_compositor::{
    ApprovalKeyOutcome, ApprovalPromptSpec, ApprovalPromptView, rasterize_approval_card_overlay,
};
use os_svc_governance::{Ring1ApprovalChannel, StageApprovalSpec};
use os_user_rt::{
    ConsoleShmPortalView, sys_clock_read, sys_input_focus_bump, sys_power_halt_request,
    sys_surface_commit_rect, sys_wait_notify,
};

use crate::SysdRuntimeState;
use crate::dispatch::{finalize_reply_eof, push_reply_line};

impl SysdRuntimeState {
    fn derive_hw_nonce(&mut self, lo: u32, hi: u32, tick: u64) -> [u8; 16] {
        self.nonce_counter = self.nonce_counter.saturating_add(1);
        let mut h = Sha256::new();
        h.update(b"OS-RING1-NONCE-V2");
        h.update(&lo.to_le_bytes());
        h.update(&hi.to_le_bytes());
        h.update(&tick.to_le_bytes());
        h.update(&self.nonce_counter.to_le_bytes());
        let d = h.finalize();
        let mut out = [0u8; 16];
        out.copy_from_slice(&d[..16]);
        out
    }

    // ALLOW_REASON: bare-metal Ring 1 modal passes scalar IPC args without heap struct overhead.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn run_t2_approval_modal(
        &mut self,
        portal: &mut ConsoleShmPortalView,
        peer: AuthenticatedPeer,
        domain_id: u16,
        operation_id: u32,
        req_seq: u32,
        wire_args: &[u8],
        policy_epoch: u64,
    ) -> Option<u64> {
        let hdr = *portal.header();
        let now_tick = sys_clock_read();
        let nonce = self.derive_hw_nonce(hdr.session_entropy_lo, hdr.session_entropy_hi, now_tick);

        let mut uh = Sha256::new();
        uh.update(b"OS-URI-V2");
        uh.update(&domain_id.to_le_bytes());
        uh.update(&operation_id.to_le_bytes());
        let uri_sha = uh.finalize();

        let mut ah = Sha256::new();
        ah.update(b"OS-ARGS-V2");
        ah.update(wire_args);
        let args_sha = ah.finalize();

        let mut ph = Sha256::new();
        ph.update(b"OS-PROFILE-V2");
        ph.update(&policy_epoch.to_le_bytes());
        ph.update(&peer.session_id.to_le_bytes());
        let profile_sha = ph.finalize();

        let Ok(intent) = self.approvals.stage_t2_plan(StageApprovalSpec {
            peer,
            domain_id,
            operation_id,
            policy_epoch,
            bound_uri_sha256: uri_sha,
            bound_args_sha256: args_sha,
            bound_profile_sha256: profile_sha,
            hw_nonce: nonce,
            now_tick,
            ttl_ticks: 10_000_000_000,
        }) else {
            return None;
        };

        let Ok(prompt) = ApprovalPromptView::try_from_spec(ApprovalPromptSpec {
            approval_id: intent.approval_id,
            policy_epoch,
            session_badge: u64::from(peer.session_id.max(1)),
            domain_id,
            operation_id,
            bound_uri_sha256: uri_sha,
            bound_args_sha256: args_sha,
            bound_profile_sha256: profile_sha,
            nonce,
        }) else {
            return None;
        };

        self.focus_gen = self.focus_gen.saturating_add(1);
        let _ = sys_input_focus_bump(self.focus_gen);
        if self.overlay.open(prompt, self.focus_gen, now_tick).is_err() {
            return None;
        }

        let fb_w = hdr.fb_width as u16;
        let fb_h = hdr.fb_height as u16;
        let card = DirtyRectV2 {
            x: fb_w.saturating_sub(520) / 2,
            y: fb_h.saturating_sub(112) / 2,
            width: 520.min(fb_w),
            height: 112.min(fb_h),
        };
        let l2 = SurfaceLayerDescV2 {
            magic: 0,
            abi_version: 0,
            z_layer: CompositorLayerKind::Layer2TrustedApproval as u8,
            visible: 1,
            surface_id: 2,
            owner_domain_id: u32::from(DOMAIN_GOV),
            clip_rect: card,
            shm_va_or_phys: hdr.portal_user_va,
            width: hdr.fb_width,
            height: hdr.fb_height,
            stride_pixels: hdr.fb_stride_pixels,
            pixel_format: hdr.pixel_format,
            flags: SURFACE_LAYER_FLAG_TRUSTED_OVERLAY,
            generation: intent.approval_id,
            reserved0: 0,
            crc32c: 0,
        }
        .seal();
        let _ = self.compositor.scene_mut().upsert_layer(l2);

        if (hdr.boot_mode_flags & CONSOLE_PORTAL_FLAG_HAS_GOP) != 0 {
            let summary = if operation_id == OP_CONSOLE_POWER_HALT {
                "RING1 T2 POWER HALT: Press [A] Approve or [D] Deny (Enter blocked)"
            } else {
                "RING1 T2 MUTATION: Press [A] Approve or [D] Deny (Enter blocked)"
            };
            let trusted = self.color_pipeline.trusted_palette();
            portal.with_regions(|r| {
                let _ = self.color_pipeline.apply_l0_half_dim_veil(
                    r.surface,
                    hdr.fb_stride_pixels as usize,
                    fb_w,
                    fb_h,
                    card,
                );
                let _ = rasterize_approval_card_overlay(
                    r.surface,
                    hdr.fb_stride_pixels as usize,
                    card,
                    hdr.pixel_format,
                    trusted,
                    summary,
                );
            });
            self.frame_seq = self.frame_seq.saturating_add(1);
            let _ = sys_surface_commit_rect(
                DirtyRectV2 {
                    x: 0,
                    y: 0,
                    width: fb_w,
                    height: fb_h,
                },
                self.frame_seq,
            );
        }

        // Isolated Ring 1 modal decision loop: Ring 2 NEVER receives [A]/[D] keystrokes.
        let mut decided_permit_id = None;
        let mut modal_tick = now_tick;
        loop {
            while let Some(key) = portal.poll_key_event() {
                modal_tick = sys_clock_read().max(modal_tick.saturating_add(10));
                if let ApprovalKeyOutcome::Decided(resp) = self.overlay.handle_key_event(
                    key,
                    modal_tick,
                    ApprovalAuthority::HumanSupervisor,
                ) {
                    let verified = self.approvals.verify_and_consume(
                        &resp,
                        domain_id,
                        operation_id,
                        policy_epoch,
                        modal_tick,
                    );
                    if let Ok(permit) = verified
                        && resp.decision == SVC_APPROVAL_DECISION_APPROVE
                    {
                        decided_permit_id = Some(permit.approval_id);
                        if Ring1ApprovalChannel::<8>::authorize_power_halt_permit(
                            &permit,
                            ProcessRealm::GovernanceControl,
                        )
                        .is_ok()
                        {
                            let _ = self.volumes.teardown_session_mounts(peer.session_id);
                            let _ = self.approvals.expire_for_session(peer.session_id);
                            let _ = sys_power_halt_request(permit.approval_id);
                        }
                    }
                    self.focus_gen = self.focus_gen.saturating_add(1);
                    let _ = sys_input_focus_bump(self.focus_gen);
                    let _ = self
                        .compositor
                        .scene_mut()
                        .remove_layer(2, u32::from(DOMAIN_GOV));
                    let msg: &[u8] = if decided_permit_id.is_some() {
                        b"RING1 T2 APPROVED (NON-HALT PERMIT CONSUMED)"
                    } else {
                        b"RING1 T2 DENIED BY HUMAN SUPERVISOR"
                    };
                    let render_ep = self.stream_ring.render_epoch();
                    portal.with_regions(|r| {
                        *r.ipc_reply = ConsoleIpcReplyV2::empty();
                        r.ipc_reply.req_seq = req_seq;
                        r.ipc_reply.approval_applied = 1;
                        r.ipc_reply.render_epoch = render_ep;
                        push_reply_line(
                            r.ipc_reply,
                            req_seq,
                            domain_id,
                            DataFreshness::Live,
                            render_ep,
                            modal_tick,
                            msg,
                        );
                        finalize_reply_eof(r.ipc_reply);
                    });
                    return decided_permit_id;
                }
            }
            let _ = sys_wait_notify(0);
        }
    }
}
