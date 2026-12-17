//! Dual-channel Zero-PTY Interactive Console Session Main Loop (`ConsoleSessionLoop`, `0` unsafe, `0` alloc).
//!
//! Unifies keyboard input (`KeyEventV2` from `os-drv-input`) and COM1 typed serial input against
//! `os-svc-bus::IdlSchemaRegistry`, capability-scoped Tab completion, `ConsoleScreenModel`, and
//! the anti-focus-stealing `ApprovalCardOverlay` for T2 destructive operations.

use os_abi::bus_payload::ElicitationRespondPayloadV2;
use os_abi::constants::{
    RING0_CAP_RIGHT_ALL, RING0_COLOR_ACCENT, RING0_COLOR_DANGER_FG, RING0_CONSOLE_CANCEL_MSG,
    RING0_IDL_CONTRACT_REQUIRES_APPROVAL, RING0_KEY_BACKSPACE, RING0_KEY_ENTER, RING0_KEY_MOD_CTRL,
    RING0_KEY_TAB, RING0_OP_CONSOLE_CLEAR, RING0_OP_CONSOLE_HELP, RING0_OP_IDL_SCHEMA_LIST,
    RING0_TIER_MAX,
};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{IdlCellV2, IdlColumnDescV2, IdlOpContractV2, IdlResultTableV2};
use os_abi::input_abi::{KeyActionV2, KeyCodeV2, KeyEventV2, KeyModifiersV2};
use os_abi::native_bus::ApprovalAuthority;
use os_svc_bus::IdlSchemaRegistry;

use crate::approval_overlay::{ApprovalCardOverlay, ApprovalKeyOutcome};
use crate::approval_proxy::{ApprovalPromptSpec, ApprovalPromptView};
use crate::console::{
    ConsoleParseError, MAX_CONSOLE_LINE_BYTES, ParsedIdlInvocation, complete_idl_prefix,
    parse_idl_command,
};
use crate::console_history::ConsoleHistory;
use crate::screen_model::ConsoleScreenModel;

/// Structured outcome emitted by a single [`ConsoleSessionLoop`] input step.
// ALLOW_REASON: `#![no_std]` zero-alloc Ring 2 loop event cannot `Box` the sealed 184B approval payload.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsoleLoopEvent {
    NoOp,
    Edited,
    Completed(usize),
    CancelDispatched,
    ParseRejected(ConsoleParseError),
    ApprovalRequired {
        approval_id: u64,
        focus_generation: u64,
    },
    ApprovalOutcome(ApprovalKeyOutcome),
    ApprovalSealed(ElicitationRespondPayloadV2),
    IdlDispatched(ParsedIdlInvocation),
}

/// Complete Ring 2 Dual-Channel Interactive Console Session Loop (works 100% offline/no-AI).
pub struct ConsoleSessionLoop<const COLS: usize = 80, const ROWS: usize = 24> {
    pub registry: IdlSchemaRegistry<32>,
    pub screen: ConsoleScreenModel<COLS, ROWS>,
    pub overlay: ApprovalCardOverlay,
    pub history: ConsoleHistory<16>,
    input_buf: [u8; MAX_CONSOLE_LINE_BYTES],
    input_len: usize,
    wire_scratch: [u8; 512],
    principal_max_tier: u8,
    held_rights: u32,
    policy_epoch: u64,
    focus_generation: u64,
    next_approval_id: u64,
}

impl<const COLS: usize, const ROWS: usize> ConsoleSessionLoop<COLS, ROWS> {
    pub fn new(
        principal_label: &str,
        principal_max_tier: u8,
        held_rights: u32,
        policy_epoch: u64,
    ) -> Result<Self, KernelErrorCode> {
        let registry = IdlSchemaRegistry::with_builtins()?;
        let mut screen = ConsoleScreenModel::new();
        screen.render_status_bar(principal_label, policy_epoch, 1);
        screen.render_input_bar("", "TAB: capability-scoped IDL completion | Ctrl+C: Cancel");
        Ok(Self {
            registry,
            screen,
            overlay: ApprovalCardOverlay::new(),
            history: ConsoleHistory::new(),
            input_buf: [0u8; MAX_CONSOLE_LINE_BYTES],
            input_len: 0,
            wire_scratch: [0u8; 512],
            principal_max_tier: principal_max_tier.min(RING0_TIER_MAX),
            held_rights: held_rights & RING0_CAP_RIGHT_ALL,
            policy_epoch,
            focus_generation: 1,
            next_approval_id: 1,
        })
    }

    #[must_use]
    pub const fn focus_generation(&self) -> u64 {
        self.focus_generation
    }

    #[must_use]
    pub fn input_str(&self) -> &str {
        core::str::from_utf8(&self.input_buf[..self.input_len]).unwrap_or("")
    }

    /// Feed a typed COM1 serial byte by projecting it onto the identical [`KeyEventV2`] path.
    pub fn feed_serial_byte(
        &mut self,
        byte: u8,
        now_tick: u64,
        authority: ApprovalAuthority,
    ) -> ConsoleLoopEvent {
        let ev = match byte {
            b'\r' | b'\n' => KeyEventV2::new(
                KeyCodeV2(RING0_KEY_ENTER),
                KeyActionV2::Press,
                KeyModifiersV2(0),
                u32::from(b'\n'),
                self.focus_generation,
                now_tick,
            ),
            0x08 | 0x7F => KeyEventV2::new(
                KeyCodeV2(RING0_KEY_BACKSPACE),
                KeyActionV2::Press,
                KeyModifiersV2(0),
                0,
                self.focus_generation,
                now_tick,
            ),
            b'\t' => KeyEventV2::new(
                KeyCodeV2(RING0_KEY_TAB),
                KeyActionV2::Press,
                KeyModifiersV2(0),
                u32::from(b'\t'),
                self.focus_generation,
                now_tick,
            ),
            0x03 => KeyEventV2::new(
                KeyCodeV2(46),
                KeyActionV2::Press,
                KeyModifiersV2(RING0_KEY_MOD_CTRL),
                u32::from(b'c'),
                self.focus_generation,
                now_tick,
            ),
            0x20..=0x7E => KeyEventV2::new(
                KeyCodeV2(0),
                KeyActionV2::Press,
                KeyModifiersV2(0),
                u32::from(byte),
                self.focus_generation,
                now_tick,
            ),
            _ => return ConsoleLoopEvent::NoOp,
        };
        self.feed_key_event(ev, now_tick, authority)
    }

    /// Feed a hardware-neutral [`KeyEventV2`] into the interactive console loop.
    pub fn feed_key_event(
        &mut self,
        ev: KeyEventV2,
        now_tick: u64,
        authority: ApprovalAuthority,
    ) -> ConsoleLoopEvent {
        if ev.action != KeyActionV2::Press as u8 {
            return ConsoleLoopEvent::NoOp;
        }
        if self.overlay.is_active() {
            let outcome = self.overlay.handle_key_event(ev, now_tick, authority);
            return match outcome {
                ApprovalKeyOutcome::Decided(resp) => {
                    self.focus_generation = self.focus_generation.saturating_add(1);
                    self.screen
                        .push_viewport_line("APPROVAL SEALED -> RING 0", RING0_COLOR_ACCENT);
                    self.screen.render_input_bar("", "Ready");
                    ConsoleLoopEvent::ApprovalSealed(resp)
                }
                other => ConsoleLoopEvent::ApprovalOutcome(other),
            };
        }

        // Ctrl+C -> typed non-POSIX NativeOpKind::Cancel (zero POSIX SIGINT!).
        if (ev.modifiers & RING0_KEY_MOD_CTRL) != 0
            && (ev.utf8_scalar == u32::from(b'c') || ev.utf8_scalar == u32::from(b'C'))
        {
            self.input_len = 0;
            self.screen
                .push_viewport_line(RING0_CONSOLE_CANCEL_MSG, RING0_COLOR_DANGER_FG);
            self.screen.render_input_bar("", "Cancelled");
            return ConsoleLoopEvent::CancelDispatched;
        }

        if ev.keycode == RING0_KEY_BACKSPACE {
            if self.input_len > 0 {
                self.input_len -= 1;
            }
            self.refresh_input_bar("Editing...");
            return ConsoleLoopEvent::Edited;
        }

        if ev.keycode == RING0_KEY_TAB {
            let mut matches = [IdlOpContractV2::empty(); 8];
            let prefix = core::str::from_utf8(&self.input_buf[..self.input_len]).unwrap_or("");
            let n = complete_idl_prefix(
                prefix,
                &self.registry,
                self.principal_max_tier,
                self.held_rights,
                &mut matches,
            );
            if n == 1 {
                let full = matches[0].name_str().as_bytes();
                let copy_len = full.len().min(MAX_CONSOLE_LINE_BYTES);
                self.input_buf[..copy_len].copy_from_slice(&full[..copy_len]);
                self.input_len = copy_len;
                self.refresh_input_bar(matches[0].summary_str());
            } else if n > 1 {
                self.refresh_input_bar("Multiple capability-scoped IDL matches (see console.help)");
            } else {
                self.refresh_input_bar("No authorized IDL operations match prefix");
            }
            return ConsoleLoopEvent::Completed(n);
        }

        if ev.keycode == RING0_KEY_ENTER || ev.utf8_scalar == u32::from(b'\n') {
            return self.submit_current_line(now_tick);
        }

        if ev.utf8_scalar >= 0x20
            && ev.utf8_scalar < 0x7F
            && self.input_len < MAX_CONSOLE_LINE_BYTES
        {
            self.input_buf[self.input_len] = ev.utf8_scalar as u8;
            self.input_len += 1;
            self.refresh_input_bar("TAB: complete | Enter: validate & submit");
            return ConsoleLoopEvent::Edited;
        }
        ConsoleLoopEvent::NoOp
    }

    fn refresh_input_bar(&mut self, hint: &str) {
        let mut copy = [0u8; MAX_CONSOLE_LINE_BYTES];
        let n = self.input_len;
        copy[..n].copy_from_slice(&self.input_buf[..n]);
        let s = core::str::from_utf8(&copy[..n]).unwrap_or("");
        self.screen.render_input_bar(s, hint);
    }

    fn submit_current_line(&mut self, now_tick: u64) -> ConsoleLoopEvent {
        let mut line_copy = [0u8; MAX_CONSOLE_LINE_BYTES];
        let len = self.input_len;
        line_copy[..len].copy_from_slice(&self.input_buf[..len]);
        self.input_len = 0;
        let line = core::str::from_utf8(&line_copy[..len]).unwrap_or("");
        if !line.is_empty() {
            let head = line.split(' ').next().unwrap_or("");
            self.history.record_redacted_head(head);
        }

        let inv = match parse_idl_command(line, &self.registry, &mut self.wire_scratch) {
            Ok(inv) => inv,
            Err(err) => {
                self.screen.render_parse_error(line, err);
                self.screen
                    .render_input_bar("", "Syntax/Policy error (zero kernel dispatch)");
                return ConsoleLoopEvent::ParseRejected(err);
            }
        };

        if inv.header.operation_id == RING0_OP_CONSOLE_CLEAR {
            self.screen.clear_viewport();
            self.screen.render_input_bar("", "Cleared");
            return ConsoleLoopEvent::IdlDispatched(inv);
        }
        if matches!(
            inv.header.operation_id,
            RING0_OP_CONSOLE_HELP | RING0_OP_IDL_SCHEMA_LIST
        ) {
            self.render_scoped_help_table();
            self.screen.render_input_bar("", "IDL catalog rendered");
            return ConsoleLoopEvent::IdlDispatched(inv);
        }

        if (inv.contract_flags & RING0_IDL_CONTRACT_REQUIRES_APPROVAL) != 0 {
            let approval_id = self.next_approval_id;
            self.next_approval_id = self.next_approval_id.saturating_add(1);
            self.focus_generation = self.focus_generation.saturating_add(1);
            let prompt = ApprovalPromptView::from_spec(ApprovalPromptSpec {
                approval_id,
                policy_epoch: self.policy_epoch,
                session_badge: 1,
                domain_id: inv.header.domain_id,
                operation_id: inv.header.operation_id,
                bound_uri_sha256: [0x11; 32],
                bound_args_sha256: [0x22; 32],
                bound_profile_sha256: [0x33; 32],
                nonce: [0x44; 16],
            });
            if self
                .overlay
                .open(prompt, self.focus_generation, now_tick)
                .is_ok()
            {
                self.screen
                    .render_approval_card(&prompt, self.focus_generation);
                self.screen
                    .render_input_bar("", "APPROVAL MODAL LOCKED: Press [A] or [D]");
                return ConsoleLoopEvent::ApprovalRequired {
                    approval_id,
                    focus_generation: self.focus_generation,
                };
            }
        }

        self.screen.push_viewport_line(line, RING0_COLOR_ACCENT);
        self.screen
            .render_input_bar("", "Dispatched IDL binary frame");
        ConsoleLoopEvent::IdlDispatched(inv)
    }

    fn render_scoped_help_table(&mut self) {
        let mut tbl = IdlResultTableV2::new("AUTHORIZED IDL OPERATIONS");
        let _ = tbl.add_column(IdlColumnDescV2::new("OPERATION", 24));
        let _ = tbl.add_column(IdlColumnDescV2::new("TIER", 6));
        let _ = tbl.add_column(IdlColumnDescV2::new("OP_ID", 10));
        let mut contracts = [IdlOpContractV2::empty(); 16];
        let n = complete_idl_prefix(
            "",
            &self.registry,
            self.principal_max_tier,
            self.held_rights,
            &mut contracts,
        );
        for c in &contracts[..n] {
            let _ = tbl.push_row(&[
                IdlCellV2::text(c.name_str()),
                IdlCellV2::U64(u64::from(c.required_tier)),
                IdlCellV2::Hex32(c.operation_id),
            ]);
        }
        self.screen.render_table(&tbl);
    }
}
