//! Contract tests for fullscreen Catppuccin Mocha modern console, syntax highlighting,
//! ghost/ListView prediction, agnoster_short folding, secret redaction, and transient prompt.

use os_abi::constants::{
    RING0_CAP_RIGHT_ALL, RING0_CONSOLE_GLYPH_CHEVRON, RING0_CONSOLE_GLYPH_OS_BADGE, RING0_KEY_F2,
    RING0_KEY_RIGHT, RING0_TIER_MAX,
};
use os_abi::input_abi::{KeyActionV2, KeyCodeV2, KeyEventV2, KeyModifiersV2};
use os_abi::native_bus::ApprovalAuthority;
use os_abi::theme_abi::{
    ConsoleThemePreset, PAL_TOK_COMMAND, PAL_TOK_DURATION, PAL_TOK_ERROR, PAL_TOK_NUMBER,
    PAL_TOK_PARAM,
};
use os_console::{
    ConsoleLoopEvent, FullscreenModernConsole, PredictionViewMode, StyledTokenSpan,
    format_agnoster_short_ns, highlight_input_line, is_sensitive_history_line,
};
use os_svc_bus::SystemLiveSnapshot;

#[test]
fn catppuccin_fullscreen_console_highlights_predicts_and_folds_transient_prompt() {
    let mut c: FullscreenModernConsole = FullscreenModernConsole::new(
        1024,
        768,
        ConsoleThemePreset::CatppuccinMocha,
        RING0_TIER_MAX,
        RING0_CAP_RIGHT_ALL,
        3,
    )
    .ok()
    .unwrap_or_else(|| unreachable!());

    // Row 0 = crisp single-line header (NO top tab bar!), Row 1 starts with OS badge glyph.
    assert_eq!(c.grid.cell_at(0, 0).map(|t| t.0), Some(u16::from(b'G')));
    assert_eq!(
        c.grid.cell_at(1, 0).map(|t| t.0),
        Some(RING0_CONSOLE_GLYPH_OS_BADGE)
    );

    // Type "sys.st" -> Right arrow accepts ghost prediction -> "sys.status"
    for &b in b"sys.st" {
        let _ = c.feed_serial_byte(b, 10, ApprovalAuthority::HumanSupervisor);
    }
    assert_eq!(c.input_str(), "sys.st");
    let right_ev = KeyEventV2::new(
        KeyCodeV2(RING0_KEY_RIGHT),
        KeyActionV2::Press,
        KeyModifiersV2(0),
        0,
        c.focus_generation(),
        11,
    );
    assert_eq!(
        c.feed_key_event(right_ev, 11, ApprovalAuthority::HumanSupervisor),
        ConsoleLoopEvent::Completed(1)
    );
    assert_eq!(c.input_str(), "sys.status");

    // Toggle F2 prediction view mode.
    let f2 = KeyEventV2::new(
        KeyCodeV2(RING0_KEY_F2),
        KeyActionV2::Press,
        KeyModifiersV2(0),
        0,
        c.focus_generation(),
        12,
    );
    let _ = c.feed_key_event(f2, 12, ApprovalAuthority::HumanSupervisor);
    assert_eq!(c.predict_mode, PredictionViewMode::ListView);

    // Submit Enter -> 0ms transient prompt fold collapses Row 1 to `❯ sys.status`!
    let ev = c.feed_serial_byte(b'\n', 13, ApprovalAuthority::HumanSupervisor);
    assert!(matches!(ev, ConsoleLoopEvent::IdlDispatched(_)));
    assert_eq!(
        c.grid.cell_at(1, 0).map(|t| t.0),
        Some(RING0_CONSOLE_GLYPH_CHEVRON)
    );
    assert_eq!(c.grid.cell_at(1, 2).map(|t| t.0), Some(u16::from(b's')));

    // Render live query table from real snapshot.
    let snap = SystemLiveSnapshot {
        ticks_executed: 42,
        active_procs: 7,
        fb_width: 1024,
        fb_height: 768,
        policy_epoch: 3,
        ..SystemLiveSnapshot::default()
    };
    assert!(c.render_live_query(os_abi::RING0_OP_CONSOLE_STATUS, &snap));
}

#[test]
fn syntax_highlighter_agnoster_short_and_secret_filter_work() {
    let reg = os_svc_bus::IdlSchemaRegistry::<32>::with_builtins()
        .ok()
        .unwrap_or_default();
    let mut spans = [StyledTokenSpan::default(); 8];
    let n = highlight_input_line(
        "storage.cache.plan --older-than 30d --limit 256MiB",
        &reg,
        &mut spans,
    );
    assert_eq!(n, 5);
    assert_eq!(spans[0].pal_fg, PAL_TOK_COMMAND);
    assert_eq!(spans[1].pal_fg, PAL_TOK_PARAM);
    assert_eq!(spans[2].pal_fg, PAL_TOK_DURATION);
    assert_eq!(spans[3].pal_fg, PAL_TOK_PARAM);
    assert_eq!(spans[4].pal_fg, PAL_TOK_NUMBER);

    let n_bad = highlight_input_line("sys.status | cat", &reg, &mut spans);
    assert_eq!(n_bad, 3);
    assert_eq!(spans[1].pal_fg, PAL_TOK_ERROR);

    let mut folded = [0u8; 48];
    let len = format_agnoster_short_ns("kern.storage://system/pool/cache", &mut folded);
    assert_eq!(&folded[..len], b"kern.storage://..\\cache");

    assert!(is_sensitive_history_line(
        "storage.disk.format --approval-id 99"
    ));
    assert!(is_sensitive_history_line("auth --token secret123"));
    assert!(!is_sensitive_history_line("sys.status"));
}

#[test]
fn plan9_typed_pipeline_and_ring2_user_jobs_work_and_reject_single_pipe() {
    let mut c: FullscreenModernConsole = FullscreenModernConsole::new(
        1024,
        768,
        ConsoleThemePreset::CatppuccinMocha,
        RING0_TIER_MAX,
        RING0_CAP_RIGHT_ALL,
        5,
    )
    .ok()
    .unwrap_or_else(|| unreachable!());

    // Single UNIX pipe `|` MUST stay rejected.
    for &b in b"dev.list | where domain == ring1.devmgr\n" {
        let ev = c.feed_serial_byte(b, 20, ApprovalAuthority::HumanSupervisor);
        if b == b'\n' {
            assert!(matches!(ev, ConsoleLoopEvent::ParseRejected(_)));
        }
    }

    // Syntax highlighting marks `|>` as TYPE and stage ops as COMMAND.
    let mut spans = [StyledTokenSpan::default(); 16];
    let n = highlight_input_line(
        "dev.list |> where domain == ring1.devmgr |> select metric value",
        &c.registry,
        &mut spans,
    );
    assert_eq!(n, 10);
    assert_eq!(spans[0].pal_fg, PAL_TOK_COMMAND);
    assert_eq!(spans[1].pal_fg, os_abi::theme_abi::PAL_TOK_TYPE);
    assert_eq!(spans[2].pal_fg, PAL_TOK_COMMAND);
    assert_eq!(spans[4].pal_fg, os_abi::theme_abi::PAL_TOK_TYPE);
    assert_eq!(spans[6].pal_fg, os_abi::theme_abi::PAL_TOK_TYPE);
    assert_eq!(spans[7].pal_fg, PAL_TOK_COMMAND);

    // Submit Plan 9 typed pipeline -> live table filtered & projected cleanly, job completed.
    for &b in b"dev.list |> where metric == devices_online |> select metric value\n" {
        let ev = c.feed_serial_byte(b, 30, ApprovalAuthority::HumanSupervisor);
        if b == b'\n' {
            assert!(matches!(ev, ConsoleLoopEvent::IdlDispatched(_)));
        }
    }
    let snap = SystemLiveSnapshot {
        devices_discovered: 3,
        devices_online: 3,
        ..SystemLiveSnapshot::default()
    };
    assert!(c.render_live_query(os_abi::RING0_OP_DEVMGR_PROBE, &snap));
    assert_eq!(c.user_procmgr.stats().total_completed, 1);

    // `jobs.list` renders Ring 2 user jobs directly via `os-user-procmgr`.
    for &b in b"jobs.list\n" {
        let ev = c.feed_serial_byte(b, 40, ApprovalAuthority::HumanSupervisor);
        if b == b'\n' {
            assert!(matches!(ev, ConsoleLoopEvent::IdlDispatched(_)));
        }
    }
    assert_eq!(c.user_procmgr.stats().total_completed, 2);

    // Start a foreground command and press Ctrl+C -> foreground Ring 2 job atomically cancelled.
    for &b in b"sys.status\n" {
        let _ = c.feed_serial_byte(b, 50, ApprovalAuthority::HumanSupervisor);
    }
    assert_eq!(c.user_procmgr.stats().foreground_jobs, 1);
    let cancel_ev = c.feed_serial_byte(0x03, 51, ApprovalAuthority::HumanSupervisor);
    assert_eq!(cancel_ev, ConsoleLoopEvent::CancelDispatched);
    assert_eq!(c.user_procmgr.stats().foreground_jobs, 0);
    assert_eq!(c.user_procmgr.stats().total_cancelled, 1);
}
