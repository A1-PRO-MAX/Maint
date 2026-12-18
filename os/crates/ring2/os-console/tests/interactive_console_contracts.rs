//! Contract tests for Ring 2 unprivileged fullscreen console:
//! capability-scoped syntax highlighting, multi-candidate LCP Tab completion, parse-fail history
//! isolation, session-switch history wipe, L0 color isolation, streaming consumer & watchdog redraw.

use os_abi::catalog_view::CatalogProjectionView;
use os_abi::color_abi::{
    ConsoleThemePreset, PAL_BG, PAL_FG, PAL_TOK_COMMAND, PAL_TOK_DURATION, PAL_TOK_ERROR,
    PAL_TOK_NUMBER, PAL_TOK_PARAM, PAL_TOK_TYPE, TRUSTED_COLOR_BASE,
};
use os_abi::constants::{
    DOMAIN_DEVMGR, KERN_CAP_RIGHT_ALL, KERN_CAP_RIGHT_READ, KEY_F2, KEY_RIGHT, KEY_TAB,
    SVC_TIER_MAX, SVC_TIER_T0_READ_ONLY, UI_CONSOLE_GLYPH_CHEVRON, UI_CONSOLE_GLYPH_OS_BADGE,
};
use os_abi::display_abi::DirtyRectV2;
use os_abi::input_abi::{KeyActionV2, KeyCodeV2, KeyEventV2, KeyModifiersV2};
use os_abi::operation_abi::{DataFreshness, ProcessRealm};
use os_abi::pipeline_abi::UserSessionScopeV2;
use os_abi::stream_abi::{
    STREAM_FLAG_BACKPRESSURE_DROPPED, STREAM_FLAG_FIRST, STREAM_FLAG_RERENDER_EPOCH,
    StreamBackpressureMode, StreamChunkHeaderV2, StreamOriginBadge, StreamRenderHeartbeatV2,
};
use os_console::{
    ConsoleLoopEvent, InteractiveConsole, PredictionViewMode, StreamConsumeOutcome,
    StyledTokenSpan, format_compact_ns_path, highlight_input_line, is_sensitive_history_line,
    rasterize_l0_grid_diff,
};
use os_svc_bus::{
    IdlSchemaRegistry, Plan9TypedPipeline, SystemLiveSnapshot, SystemQueryDispatcher,
    project_registry_to_view,
};

fn build_catalog(max_tier: u8, rights: u32) -> CatalogProjectionView<32> {
    let reg = IdlSchemaRegistry::<32>::with_builtins()
        .ok()
        .unwrap_or_default();
    let mut view = CatalogProjectionView::<32>::new();
    let _ = project_registry_to_view(&reg, max_tier, rights, u32::MAX, &mut view);
    view
}

fn make_scope(session_id: u32, max_tier: u8, rights: u32, epoch: u64) -> UserSessionScopeV2 {
    UserSessionScopeV2 {
        principal_kind: 1,
        max_tier,
        session_id,
        max_rights_mask: rights,
        session_badge: u64::from(session_id),
        ns_epoch: epoch,
        max_mem_pages: 1024,
        max_concurrent_jobs: 8,
        focus_window_id: 1,
        ..UserSessionScopeV2::empty()
    }
    .seal()
}

#[test]
fn fullscreen_console_highlights_lcp_tab_history_hygiene_and_session_switch() {
    let cat = build_catalog(SVC_TIER_MAX, KERN_CAP_RIGHT_ALL);
    let scope = make_scope(1, SVC_TIER_MAX, KERN_CAP_RIGHT_ALL, 3);
    let c_res = InteractiveConsole::<124, 46, 5704>::new(
        1024,
        768,
        ConsoleThemePreset::SlateDark,
        scope,
        cat,
    );
    assert!(c_res.is_ok());
    let Ok(mut c) = c_res else {
        return;
    };

    // Row 0 = crisp single-line header (NO top tab bar!), Row 1 starts with OS badge glyph.
    assert_eq!(c.grid.cell_at(0, 0).map(|t| t.0), Some(u16::from(b'G')));
    assert_eq!(
        c.grid.cell_at(1, 0).map(|t| t.0),
        Some(UI_CONSOLE_GLYPH_OS_BADGE)
    );

    // Multi-candidate Tab on "storage." MUST extend strictly to LCP ("storage."), NOT pick index 0!
    for &b in b"stor" {
        let _ = c.feed_serial_byte(b, 5);
    }
    let tab_ev = KeyEventV2::new(
        KeyCodeV2(KEY_TAB),
        KeyActionV2::Press,
        KeyModifiersV2(0),
        u32::from(b'\t'),
        c.focus_generation(),
        6,
    );
    let tab_out = c.feed_key_event(tab_ev, 6);
    assert!(matches!(tab_out, ConsoleLoopEvent::Completed(n) if n > 1));
    assert_eq!(c.input_str(), "storage.");
    assert_eq!(c.predict_mode, PredictionViewMode::ListView);

    // Cancel and verify parse failure NEVER enters history.
    let _ = c.feed_serial_byte(0x03, 7);
    for &b in b"nonexistent.cmd\n" {
        let ev = c.feed_serial_byte(b, 8);
        if b == b'\n' {
            assert!(matches!(ev, ConsoleLoopEvent::ParseRejected(_)));
        }
    }
    assert!(c.history.is_empty());

    // Type "sys.st" -> Right arrow accepts ghost prediction -> "sys.status"
    for &b in b"sys.st" {
        let _ = c.feed_serial_byte(b, 10);
    }
    let right_ev = KeyEventV2::new(
        KeyCodeV2(KEY_RIGHT),
        KeyActionV2::Press,
        KeyModifiersV2(0),
        0,
        c.focus_generation(),
        11,
    );
    assert_eq!(
        c.feed_key_event(right_ev, 11),
        ConsoleLoopEvent::Completed(1)
    );
    assert_eq!(c.input_str(), "sys.status");

    // Toggle F2 prediction view mode.
    let f2 = KeyEventV2::new(
        KeyCodeV2(KEY_F2),
        KeyActionV2::Press,
        KeyModifiersV2(0),
        0,
        c.focus_generation(),
        12,
    );
    let _ = c.feed_key_event(f2, 12);

    // Submit Enter -> 0ms transient prompt fold + valid verb recorded in history.
    let ev = c.feed_serial_byte(b'\n', 13);
    assert!(matches!(ev, ConsoleLoopEvent::IdlDispatched(_)));
    assert_eq!(c.history.len(), 1);
    assert_eq!(c.history.get(0), Some("sys.status"));
    assert_eq!(
        c.grid.cell_at(1, 0).map(|t| t.0),
        Some(UI_CONSOLE_GLYPH_CHEVRON)
    );
    assert_eq!(c.grid.cell_at(1, 2).map(|t| t.0), Some(u16::from(b's')));

    // Render Ring 1 live query table with provenance badge and Live freshness.
    let reg = IdlSchemaRegistry::<32>::with_builtins()
        .ok()
        .unwrap_or_default();
    let snap = SystemLiveSnapshot {
        ticks_executed: 42,
        active_procs: 7,
        fb_width: 1024,
        fb_height: 768,
        policy_epoch: 3,
        ..SystemLiveSnapshot::default()
    };
    let tbl_opt = SystemQueryDispatcher::dispatch_live_table(
        os_abi::OP_CONSOLE_STATUS,
        &snap,
        &reg,
        KERN_CAP_RIGHT_ALL,
    );
    assert!(tbl_opt.is_some());
    if let Some(tbl) = tbl_opt {
        c.render_table_with_provenance(
            &tbl,
            DataFreshness::Live,
            StreamOriginBadge::new(1, ProcessRealm::GovernanceControl, DataFreshness::Live, 0),
        );
    }

    // switch_session wipes history & draft input cleanly.
    for &b in b"draft" {
        let _ = c.feed_serial_byte(b, 14);
    }
    let scope2 = make_scope(2, SVC_TIER_T0_READ_ONLY, KERN_CAP_RIGHT_READ, 4);
    let cat2 = build_catalog(SVC_TIER_T0_READ_ONLY, KERN_CAP_RIGHT_READ);
    assert_eq!(c.switch_session(scope2, cat2), Ok(()));
    assert!(c.history.is_empty());
    assert_eq!(c.input_str(), "");
}

#[test]
fn capability_scoped_highlighter_l0_renderer_and_streaming_watchdog_work() {
    let full_cat = build_catalog(SVC_TIER_MAX, KERN_CAP_RIGHT_ALL);
    let mut spans = [StyledTokenSpan::default(); 8];
    let n = highlight_input_line(
        "storage.cache.plan --older-than 30d --limit 256MiB",
        &full_cat,
        SVC_TIER_MAX,
        KERN_CAP_RIGHT_ALL,
        &mut spans,
    );
    assert_eq!(n, 5);
    assert_eq!(spans[0].pal_fg, PAL_TOK_COMMAND);
    assert_eq!(spans[1].pal_fg, PAL_TOK_PARAM);
    assert_eq!(spans[2].pal_fg, PAL_TOK_DURATION);
    assert_eq!(spans[3].pal_fg, PAL_TOK_PARAM);
    assert_eq!(spans[4].pal_fg, PAL_TOK_NUMBER);

    // Capability-scoped highlighter treats T2 format verb as ERROR for a T0 read-only caller.
    let n_unauth = highlight_input_line(
        "storage.disk.format",
        &full_cat,
        SVC_TIER_T0_READ_ONLY,
        KERN_CAP_RIGHT_READ,
        &mut spans,
    );
    assert_eq!(n_unauth, 1);
    assert_eq!(spans[0].pal_fg, PAL_TOK_ERROR);

    let mut folded = [0u8; 48];
    let len = format_compact_ns_path("kern.storage://system/pool/cache", &mut folded);
    assert_eq!(&folded[..len], b"kern.storage://..\\cache");
    assert!(is_sensitive_history_line(
        "storage.disk.format --approval-id 99"
    ));
    assert!(!is_sensitive_history_line("sys.status"));

    // L0 renderer clamps trusted color slots (240) and invisible fg==bg cleanly.
    let scope = make_scope(1, SVC_TIER_MAX, KERN_CAP_RIGHT_ALL, 1);
    let c_res = InteractiveConsole::<40, 12, 480>::new(
        352,
        216,
        ConsoleThemePreset::SlateDark,
        scope,
        full_cat,
    );
    assert!(c_res.is_ok());
    let Ok(mut c) = c_res else {
        return;
    };
    c.grid
        .put_cell(2, 0, u16::from(b'X'), TRUSTED_COLOR_BASE, PAL_BG, 0);
    assert_eq!(c.grid.cell_at(2, 0).map(|t| t.1), Some(PAL_FG));
    let mut fb = vec![0u32; 352 * 216];
    let mut rects = [DirtyRectV2::default(); 16];
    let params = c.grid.raster_params(352, 216, 352, 0, c.theme);
    let (rn, px) = rasterize_l0_grid_diff(&params, &mut fb, &mut rects);
    assert!(rn > 0 && px > 0);

    // Streaming consumer enforces req_seq filtering, gap markers, and watchdog rerender epoch.
    let hb = StreamRenderHeartbeatV2::new();
    c.stream_consumer.bind_request(5);
    let stale_hdr = StreamChunkHeaderV2 {
        flags: STREAM_FLAG_FIRST,
        stream_id: 1,
        job_id: 1,
        req_seq: 4,
        chunk_seq: 1,
        origin_domain_id: DOMAIN_DEVMGR,
        origin_realm: ProcessRealm::GovernanceControl as u8,
        freshness: DataFreshness::Live as u8,
        backpressure_mode: StreamBackpressureMode::DropOldestWithGapMarker as u8,
        payload_len: 4,
        row_count: 1,
        render_epoch: 1,
        ..StreamChunkHeaderV2::default()
    }
    .seal();
    assert_eq!(
        c.apply_stream_chunk(&stale_hdr, b"old!", 1, Some(&hb)),
        Ok(StreamConsumeOutcome::IgnoredStaleRequest)
    );

    let live_hdr = StreamChunkHeaderV2 {
        flags: STREAM_FLAG_FIRST | STREAM_FLAG_BACKPRESSURE_DROPPED | STREAM_FLAG_RERENDER_EPOCH,
        req_seq: 5,
        chunk_seq: 2,
        dropped_chunks_total: 3,
        render_epoch: 2,
        ..stale_hdr
    }
    .seal();
    assert_eq!(
        c.apply_stream_chunk(&live_hdr, b"live", 1, Some(&hb)),
        Ok(StreamConsumeOutcome::Accepted {
            chunk_seq: 2,
            dropped_gap: 3,
            rerender_triggered: true,
        })
    );
    assert_eq!(c.stream_consumer.local_render_epoch(), 2);
}

#[test]
fn plan9_typed_pipeline_and_ring2_user_jobs_work_and_reject_single_pipe() {
    let cat = build_catalog(SVC_TIER_MAX, KERN_CAP_RIGHT_ALL);
    let scope = make_scope(1, SVC_TIER_MAX, KERN_CAP_RIGHT_ALL, 5);
    let c_res = InteractiveConsole::<124, 46, 5704>::new(
        1024,
        768,
        ConsoleThemePreset::SlateDark,
        scope,
        cat,
    );
    assert!(c_res.is_ok());
    let Ok(mut c) = c_res else {
        return;
    };

    // Single UNIX pipe `|` MUST stay rejected.
    for &b in b"dev.list | where domain == ring1.devmgr\n" {
        let ev = c.feed_serial_byte(b, 20);
        if b == b'\n' {
            assert!(matches!(ev, ConsoleLoopEvent::ParseRejected(_)));
        }
    }

    // Syntax highlighting marks `|>` as TYPE and stage ops as COMMAND.
    let mut spans = [StyledTokenSpan::default(); 16];
    let n = highlight_input_line(
        "dev.list |> where domain == ring1.devmgr |> select metric value",
        &c.catalog,
        SVC_TIER_MAX,
        KERN_CAP_RIGHT_ALL,
        &mut spans,
    );
    assert_eq!(n, 10);
    assert_eq!(spans[0].pal_fg, PAL_TOK_COMMAND);
    assert_eq!(spans[1].pal_fg, PAL_TOK_TYPE);
    assert_eq!(spans[2].pal_fg, PAL_TOK_COMMAND);

    // Submit Plan 9 typed pipeline -> stages travel wire-only to Ring 1 for execution.
    for &b in b"dev.list |> where metric == devices_online |> select metric value\n" {
        let ev = c.feed_serial_byte(b, 30);
        if b == b'\n' {
            assert!(matches!(ev, ConsoleLoopEvent::IdlDispatched(_)));
        }
    }
    let stages = c.take_active_pipe_stages();
    assert!(stages.is_some());
    if let Some(st) = stages {
        let reg = IdlSchemaRegistry::<32>::with_builtins()
            .ok()
            .unwrap_or_default();
        let snap = SystemLiveSnapshot {
            devices_discovered: 3,
            devices_online: 3,
            ..SystemLiveSnapshot::default()
        };
        let tbl = SystemQueryDispatcher::dispatch_live_table(
            os_abi::OP_DEVMGR_PROBE,
            &snap,
            &reg,
            KERN_CAP_RIGHT_ALL,
        );
        assert!(tbl.is_some());
        if let Some(t) = tbl {
            let pipe = Plan9TypedPipeline::from_stage_list(&st);
            let out =
                pipe.execute_table_with_freshness::<1, 1>(&t, DataFreshness::Live, None, 1, 5);
            assert!(out.is_ok());
            if let Ok(filtered) = out {
                assert_eq!(filtered.row_count, 1);
                c.render_table_with_provenance(
                    &filtered,
                    DataFreshness::Live,
                    StreamOriginBadge::new(
                        DOMAIN_DEVMGR,
                        ProcessRealm::SystemDaemon,
                        DataFreshness::Live,
                        0,
                    ),
                );
            }
        }
    }
    assert_eq!(c.user_procmgr.stats().total_completed, 1);

    // `jobs.list` renders Ring 2 user jobs directly via `os-user-procmgr`.
    for &b in b"jobs.list\n" {
        let ev = c.feed_serial_byte(b, 40);
        if b == b'\n' {
            assert!(matches!(ev, ConsoleLoopEvent::IdlDispatched(_)));
        }
    }
    assert_eq!(c.user_procmgr.stats().total_completed, 2);

    // Start a foreground command and press Ctrl+C -> foreground Ring 2 job atomically cancelled.
    for &b in b"sys.status\n" {
        let _ = c.feed_serial_byte(b, 50);
    }
    assert_eq!(c.user_procmgr.stats().foreground_jobs, 1);
    assert_eq!(
        c.feed_serial_byte(0x03, 51),
        ConsoleLoopEvent::CancelDispatched
    );
    assert_eq!(c.user_procmgr.stats().foreground_jobs, 0);
    assert_eq!(c.user_procmgr.stats().total_cancelled, 1);
}
