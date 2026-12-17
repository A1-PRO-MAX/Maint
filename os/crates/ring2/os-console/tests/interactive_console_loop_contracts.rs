#![allow(clippy::panic_in_result_fn)]
//! End-to-end tests for Ring 2 `ConsoleSessionLoop`, dynamic IDL parsing/completion,
//! `IdlResultTableV2` rendering, and anti-stale-Enter `ApprovalCardOverlay`.

use os_abi::constants::{
    RING0_APPROVAL_ARM_DELAY_TICKS, RING0_CAP_RIGHT_ALL, RING0_KEY_ENTER, RING0_TIER_MAX,
};
use os_abi::input_abi::{KeyActionV2, KeyCodeV2, KeyEventV2, KeyModifiersV2};
use os_abi::native_bus::ApprovalAuthority;
use os_console::{ApprovalKeyOutcome, ConsoleLoopEvent, ConsoleSessionLoop};

fn type_line(
    loop_ctl: &mut ConsoleSessionLoop<80, 24>,
    line: &str,
    tick: &mut u64,
) -> ConsoleLoopEvent {
    for &b in line.as_bytes() {
        *tick += 1;
        let _ = loop_ctl.feed_serial_byte(b, *tick, ApprovalAuthority::HumanSupervisor);
    }
    *tick += 1;
    loop_ctl.feed_serial_byte(b'\n', *tick, ApprovalAuthority::HumanSupervisor)
}

#[test]
fn interactive_console_idl_completion_cancel_and_anti_stale_enter_approval() -> Result<(), String> {
    let mut ctl = ConsoleSessionLoop::<80, 24>::new(
        "HUMAN_SUPERVISOR",
        RING0_TIER_MAX,
        RING0_CAP_RIGHT_ALL,
        7,
    )
    .map_err(|e| format!("{e:?}"))?;
    let mut tick = 10u64;

    // 1. Dynamic IDL completion (Tab on "storage.disk.") completes unambiguously to "storage.disk.format".
    for &b in b"storage.disk." {
        tick += 1;
        let _ = ctl.feed_serial_byte(b, tick, ApprovalAuthority::None);
    }
    tick += 1;
    assert_eq!(
        ctl.feed_serial_byte(b'\t', tick, ApprovalAuthority::None),
        ConsoleLoopEvent::Completed(1)
    );
    assert_eq!(ctl.input_str(), "storage.disk.format");

    // 2. Ctrl+C emits non-POSIX NativeOpKind::Cancel and clears line.
    tick += 1;
    assert_eq!(
        ctl.feed_serial_byte(0x03, tick, ApprovalAuthority::None),
        ConsoleLoopEvent::CancelDispatched
    );
    assert_eq!(ctl.input_str(), "");

    // 3. Built-in `console.help` renders structured `IdlResultTableV2` into viewport.
    let help_ev = type_line(&mut ctl, "console.help", &mut tick);
    assert!(matches!(help_ev, ConsoleLoopEvent::IdlDispatched(_)));
    let mut dirty_lines = 0usize;
    let _ = ctl.screen.flush_dirty_rows(|_, _, _, _| dirty_lines += 1);
    assert!(dirty_lines >= 4);

    // 4. Shell metacharacter injection rejected at Ring 2 with zero dispatch.
    let bad_ev = type_line(&mut ctl, "sys.status | sh", &mut tick);
    assert!(matches!(bad_ev, ConsoleLoopEvent::ParseRejected(_)));

    // 5. T2 destructive `storage.disk.format --device 1` opens trusted ApprovalCardOverlay with bumped focus_gen.
    let prev_gen = ctl.focus_generation();
    let t2_ev = type_line(&mut ctl, "storage.disk.format --device 1", &mut tick);
    let ConsoleLoopEvent::ApprovalRequired {
        focus_generation: modal_gen,
        ..
    } = t2_ev
    else {
        return Err(format!("expected ApprovalRequired, got {t2_ev:?}"));
    };
    assert_eq!(modal_gen, prev_gen + 1);

    // 5a. Stale focus_generation Enter MUST be rejected!
    let stale_enter = KeyEventV2::new(
        KeyCodeV2(RING0_KEY_ENTER),
        KeyActionV2::Press,
        KeyModifiersV2(0),
        u32::from(b'\n'),
        prev_gen,
        tick + 10,
    );
    assert_eq!(
        ctl.feed_key_event(stale_enter, tick + 10, ApprovalAuthority::HumanSupervisor),
        ConsoleLoopEvent::ApprovalOutcome(ApprovalKeyOutcome::RejectedStaleFocus)
    );

    // 5b. Even with fresh focus_gen after arming delay, blind Enter is FORBIDDEN!
    tick += RING0_APPROVAL_ARM_DELAY_TICKS + 1;
    let fresh_enter = KeyEventV2::new(
        KeyCodeV2(RING0_KEY_ENTER),
        KeyActionV2::Press,
        KeyModifiersV2(0),
        u32::from(b'\n'),
        modal_gen,
        tick,
    );
    assert_eq!(
        ctl.feed_key_event(fresh_enter, tick, ApprovalAuthority::HumanSupervisor),
        ConsoleLoopEvent::ApprovalOutcome(ApprovalKeyOutcome::IgnoredEnterForbidden)
    );

    // 5c. Ordinary caller (`ApprovalAuthority::None`) cannot approve even by pressing 'A'!
    let key_a = KeyEventV2::new(
        KeyCodeV2(30),
        KeyActionV2::Press,
        KeyModifiersV2(0),
        u32::from(b'a'),
        modal_gen,
        tick,
    );
    assert!(matches!(
        ctl.feed_key_event(key_a, tick, ApprovalAuthority::None),
        ConsoleLoopEvent::ApprovalOutcome(ApprovalKeyOutcome::AuthorityDenied(_))
    ));

    // 5d. Dedicated HumanSupervisor pressing explicit 'A' seals 184 B CRC32C approval response!
    let sealed = ctl.feed_key_event(key_a, tick, ApprovalAuthority::HumanSupervisor);
    assert!(matches!(sealed, ConsoleLoopEvent::ApprovalSealed(_)));
    assert!(!ctl.overlay.is_active());
    Ok(())
}
