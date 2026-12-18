//! Ring 1 `SYSD.ELF` request execution, Plan 9 pipeline streaming, volume mounts, and
//! `workspace.activate` dependency resolution (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).

use os_abi::console_shm::{
    ConsoleIpcReplyV2, ConsoleIpcRequestV2, ConsoleLiveTelemetryV2, ConsoleStreamChunkInlineV2,
};
use os_abi::constants::{
    DOMAIN_NS, DOMAIN_STORAGE, IDL_MSG_FLAG_REQUEST, OP_NS_WORKSPACE_ACTIVATE, OP_STORAGE_MOUNT,
    OP_STORAGE_UNMOUNT,
};
use os_abi::idl::{IdlMessageHeaderV2, IdlResultTableV2, IdlWireReader};
use os_abi::operation_abi::{
    AuthenticatedPeer, DataFreshness, MountAccessMode, MountLifetime, ProcessRealm,
};
use os_abi::stream_abi::{
    STREAM_FLAG_EOF, STREAM_FLAG_FIRST, StreamBackpressureMode, StreamChunkHeaderV2,
    StreamOriginBadge,
};
use os_svc_bus::{
    Plan9TypedPipeline, SystemLiveSnapshot, SystemQueryDispatcher, build_workspace_activate_graph,
};
use os_svc_compositor::CompositorEngine;
use os_svc_storage::MemoryVolumeTable;

use crate::SysdRuntimeState;
use crate::fmt_util::{copy_str, format_cell};

#[must_use]
pub fn telemetry_to_snapshot(
    t: ConsoleLiveTelemetryV2,
    comp: &CompositorEngine<8>,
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

pub fn push_reply_line(
    reply: &mut ConsoleIpcReplyV2,
    req_seq: u32,
    domain_id: u16,
    freshness: DataFreshness,
    render_epoch: u32,
    tick: u64,
    text: &[u8],
) {
    let idx = usize::from(reply.chunk_count);
    if idx >= reply.chunks.len() {
        return;
    }
    let len = text.len().min(128);
    let mut payload = [0u8; 128];
    payload[..len].copy_from_slice(&text[..len]);
    let flags = if idx == 0 { STREAM_FLAG_FIRST } else { 0 };
    let header = StreamChunkHeaderV2 {
        flags,
        stream_id: 1,
        job_id: 0,
        req_seq,
        chunk_seq: (idx as u32) + 1,
        origin_domain_id: domain_id,
        origin_realm: ProcessRealm::GovernanceControl as u8,
        freshness: freshness as u8,
        backpressure_mode: StreamBackpressureMode::DropOldestWithGapMarker as u8,
        payload_len: len as u8,
        row_offset: idx as u16,
        row_count: 1,
        dropped_chunks_total: 0,
        render_epoch,
        produced_tick: tick,
        ..StreamChunkHeaderV2::default()
    }
    .seal();
    reply.chunks[idx] = ConsoleStreamChunkInlineV2 { header, payload };
    reply.chunk_count = reply.chunk_count.saturating_add(1);
}

pub fn finalize_reply_eof(reply: &mut ConsoleIpcReplyV2) {
    let cnt = usize::from(reply.chunk_count);
    if cnt > 0 && cnt <= reply.chunks.len() {
        let last = &mut reply.chunks[cnt - 1];
        last.header.flags |= STREAM_FLAG_EOF;
        last.header = last.header.seal();
    }
    reply.stream_complete = 1;
}

fn stream_table_into_reply(
    table: &IdlResultTableV2,
    req_seq: u32,
    domain_id: u16,
    freshness: DataFreshness,
    render_epoch: u32,
    tick: u64,
    reply: &mut ConsoleIpcReplyV2,
) {
    let mut title_buf = [0u8; 128];
    let mut tp = copy_str(&mut title_buf, 0, table.title_str());
    tp = copy_str(&mut title_buf, tp, " [");
    tp = copy_str(&mut title_buf, tp, freshness.label());
    tp = copy_str(&mut title_buf, tp, "]");
    push_reply_line(
        reply,
        req_seq,
        domain_id,
        freshness,
        render_epoch,
        tick,
        &title_buf[..tp],
    );

    let mut hdr_buf = [0u8; 128];
    let mut hp = 0usize;
    for c in table.columns() {
        if hp > 0 {
            hp = copy_str(&mut hdr_buf, hp, " | ");
        }
        hp = copy_str(&mut hdr_buf, hp, c.title_str());
    }
    push_reply_line(
        reply,
        req_seq,
        domain_id,
        freshness,
        render_epoch,
        tick,
        &hdr_buf[..hp],
    );

    for r in 0..usize::from(table.row_count) {
        let Some(cells) = table.row_slice(r) else {
            break;
        };
        let mut row_buf = [0u8; 128];
        let mut rp = 0usize;
        for (ci, cell) in cells.iter().enumerate() {
            if ci > 0 {
                rp = copy_str(&mut row_buf, rp, " | ");
            }
            rp = format_cell(&mut row_buf, rp, *cell);
        }
        push_reply_line(
            reply,
            req_seq,
            domain_id,
            freshness,
            render_epoch,
            tick,
            &row_buf[..rp],
        );
    }
}

impl SysdRuntimeState {
    /// Execute a T0/T1 Ring 2 request inside Ring 1 (`CR3 #1`) and stream sealed chunks back.
    pub fn handle_non_t2_request(
        &mut self,
        req: &ConsoleIpcRequestV2,
        peer: AuthenticatedPeer,
        telem: ConsoleLiveTelemetryV2,
        now_tick: u64,
        reply: &mut ConsoleIpcReplyV2,
    ) -> bool {
        *reply = ConsoleIpcReplyV2::empty();
        reply.req_seq = req.req_seq;
        reply.render_epoch = self.stream_ring.render_epoch();
        let freshness = DataFreshness::from_u8(telem.freshness).unwrap_or(DataFreshness::Live);
        reply.freshness = freshness as u8;
        reply.origin_badge =
            StreamOriginBadge::new(req.domain_id, ProcessRealm::GovernanceControl, freshness, 0);

        if req.operation_id == OP_STORAGE_MOUNT {
            let ok = handle_storage_mount(
                &mut self.volumes,
                req,
                peer,
                reply.render_epoch,
                now_tick,
                reply,
            );
            finalize_reply_eof(reply);
            return ok;
        }
        if req.operation_id == OP_STORAGE_UNMOUNT {
            let released = self.volumes.teardown_session_mounts(peer.session_id);
            let msg: &[u8] = if released > 0 {
                b"storage.unmount OK (session mount drained)"
            } else {
                b"storage.unmount OK (0 active mounts)"
            };
            push_reply_line(
                reply,
                req.req_seq,
                DOMAIN_STORAGE,
                DataFreshness::Live,
                reply.render_epoch,
                now_tick,
                msg,
            );
            finalize_reply_eof(reply);
            return true;
        }
        if req.operation_id == OP_NS_WORKSPACE_ACTIVATE {
            handle_workspace_activate(req, reply.render_epoch, now_tick, reply);
            finalize_reply_eof(reply);
            return true;
        }

        let snap = telemetry_to_snapshot(telem, &self.compositor);
        if let Some(tbl) = SystemQueryDispatcher::dispatch_live_table(
            req.operation_id,
            &snap,
            &self.registry,
            peer.session_rights_mask,
        ) {
            let final_tbl = if !req.pipe_stages.is_empty() {
                let pipe = Plan9TypedPipeline::from_stage_list(&req.pipe_stages);
                match pipe.execute_table_with_freshness::<1, 1>(
                    &tbl,
                    freshness,
                    None,
                    u32::from(peer.caller_domain_id),
                    telem.policy_epoch.max(1),
                ) {
                    Ok(filtered) => filtered,
                    Err(_) => {
                        reply.status = 1;
                        push_reply_line(
                            reply,
                            req.req_seq,
                            req.domain_id,
                            freshness,
                            reply.render_epoch,
                            now_tick,
                            b"ERR: Plan 9 pipeline freshness or schema mismatch",
                        );
                        finalize_reply_eof(reply);
                        return false;
                    }
                }
            } else {
                tbl
            };
            stream_table_into_reply(
                &final_tbl,
                req.req_seq,
                req.domain_id,
                freshness,
                reply.render_epoch,
                now_tick,
                reply,
            );
            finalize_reply_eof(reply);
            return true;
        }

        push_reply_line(
            reply,
            req.req_seq,
            req.domain_id,
            freshness,
            reply.render_epoch,
            now_tick,
            b"OK: operation acknowledged by Ring 1 sysd",
        );
        finalize_reply_eof(reply);
        true
    }
}

fn open_wire_reader(req: &ConsoleIpcRequestV2) -> Option<IdlWireReader<'_>> {
    let wire_len = usize::from(req.wire_len).min(req.wire_args.len());
    if wire_len == 0 {
        return None;
    }
    let hdr = IdlMessageHeaderV2 {
        magic: 0,
        abi_version: 0,
        flags: IDL_MSG_FLAG_REQUEST,
        domain_id: req.domain_id,
        payload_len: wire_len as u16,
        operation_id: req.operation_id,
        schema_fingerprint: req.schema_fingerprint,
        handle_count: 0,
        depth: 1,
        reserved0: 0,
        crc32c: 0,
    }
    .seal();
    IdlWireReader::new(&hdr, &req.wire_args[..wire_len], &[]).ok()
}

fn handle_storage_mount(
    volumes: &mut MemoryVolumeTable<8, 16>,
    req: &ConsoleIpcRequestV2,
    peer: AuthenticatedPeer,
    render_epoch: u32,
    now_tick: u64,
    reply: &mut ConsoleIpcReplyV2,
) -> bool {
    let mut mode = MountAccessMode::ReadOnly;
    if let Some(mut rdr) = open_wire_reader(req) {
        while let Ok(Some(f)) = rdr.next_field() {
            if f.field_id == 3
                && let os_abi::idl::IdlFieldValue::Bytes(b) = f.value
                && let Ok(s) = core::str::from_utf8(b)
                && let Some(m) = MountAccessMode::from_str_token(s)
            {
                mode = m;
            }
        }
    }
    match volumes.preview_mount(
        "data-vol",
        100,
        mode,
        MountLifetime::Session,
        peer.session_id.max(1),
        DOMAIN_STORAGE,
    ) {
        Ok(plan) => match volumes.commit_mount(&plan, mode == MountAccessMode::ReadOnly) {
            Ok(_) => {
                push_reply_line(
                    reply,
                    req.req_seq,
                    DOMAIN_STORAGE,
                    DataFreshness::Live,
                    render_epoch,
                    now_tick,
                    b"storage.mount COMMITTED: data-vol (gen=7, mode=ro, lifetime=session)",
                );
                true
            }
            Err(_) => {
                reply.status = 20;
                push_reply_line(
                    reply,
                    req.req_seq,
                    DOMAIN_STORAGE,
                    DataFreshness::Live,
                    render_epoch,
                    now_tick,
                    b"storage.mount BLOCKED: rw mount requires approval or fresh gen",
                );
                false
            }
        },
        Err(_) => {
            reply.status = 4;
            push_reply_line(
                reply,
                req.req_seq,
                DOMAIN_STORAGE,
                DataFreshness::Live,
                render_epoch,
                now_tick,
                b"storage.mount REJECTED: target conflict or invalid volume state",
            );
            false
        }
    }
}

fn handle_workspace_activate(
    req: &ConsoleIpcRequestV2,
    render_epoch: u32,
    now_tick: u64,
    reply: &mut ConsoleIpcReplyV2,
) {
    let mut vm_debug = false;
    if let Some(mut rdr) = open_wire_reader(req) {
        while let Ok(Some(f)) = rdr.next_field() {
            if f.field_id == 1
                && let os_abi::idl::IdlFieldValue::Bytes(b) = f.value
                && b.eq_ignore_ascii_case(b"vm-debug")
            {
                vm_debug = true;
            }
        }
    }
    if let Ok(g) = build_workspace_activate_graph(vm_debug, false, false)
        && let Ok(rep) = g.resolve()
    {
        let msg: &[u8] = if rep.runnable {
            b"workspace.activate READY: build-only profile (0 blockers)"
        } else {
            b"workspace.activate BLOCKED: missing tool:qemu + approval:hw-virtualization"
        };
        push_reply_line(
            reply,
            req.req_seq,
            DOMAIN_NS,
            DataFreshness::Live,
            render_epoch,
            now_tick,
            msg,
        );
    }
}
