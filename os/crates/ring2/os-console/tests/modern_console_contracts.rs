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
