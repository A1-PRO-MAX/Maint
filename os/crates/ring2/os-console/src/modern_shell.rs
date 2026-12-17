//! Pure Fullscreen Frameless Catppuccin Mocha Modern Ring 2 Console (`FullscreenModernConsole`).

use os_abi::constants::{
    RING0_CAP_RIGHT_ALL, RING0_CONSOLE_CANCEL_MSG, RING0_IDL_CONTRACT_REQUIRES_APPROVAL,
    RING0_KEY_BACKSPACE, RING0_KEY_DOWN, RING0_KEY_ENTER, RING0_KEY_F2, RING0_KEY_MOD_CTRL,
    RING0_KEY_RIGHT, RING0_KEY_TAB, RING0_KEY_UP, RING0_OP_CONSOLE_CLEAR, RING0_OP_CONSOLE_HELP,
    RING0_OP_CONSOLE_THEME, RING0_OP_IDL_SCHEMA_LIST, RING0_TIER_MAX,
};
use os_abi::error::KernelErrorCode;
use os_abi::idl::IdlOpContractV2;
use os_abi::input_abi::{KeyActionV2, KeyCodeV2, KeyEventV2, KeyModifiersV2};
use os_abi::native_bus::ApprovalAuthority;
use os_abi::theme_abi::{ConsoleThemeConfigV2, ConsoleThemePreset, PAL_TOK_ERROR, PAL_TOK_PARAM};
use os_svc_bus::{IdlSchemaRegistry, SystemLiveSnapshot, SystemQueryDispatcher};

use crate::approval_overlay::{ApprovalCardOverlay, ApprovalKeyOutcome};
use crate::approval_proxy::{ApprovalPromptSpec, ApprovalPromptView};
use crate::console::{MAX_CONSOLE_LINE_BYTES, complete_idl_prefix, parse_idl_command};
use crate::console_history::ConsoleHistory;
use crate::highlight_predict::{
    PredictionViewMode, compute_predictions, is_sensitive_history_line,
};
use crate::session_loop::ConsoleLoopEvent;
use crate::terminal_grid::{
    DEFAULT_GRID_CELLS, DEFAULT_GRID_COLS, DEFAULT_GRID_ROWS, TerminalGridSoA,
};

/// Fullscreen frameless modern Ring 2 console engine (`0` unsafe, `0` alloc).
pub struct FullscreenModernConsole<
    const COLS: usize = DEFAULT_GRID_COLS,
    const ROWS: usize = DEFAULT_GRID_ROWS,
    const CELLS: usize = DEFAULT_GRID_CELLS,
> {
    pub registry: IdlSchemaRegistry<32>,
    pub grid: TerminalGridSoA<COLS, ROWS, CELLS>,
    pub theme: ConsoleThemeConfigV2,
    pub overlay: ApprovalCardOverlay,
    pub history: ConsoleHistory<16>,
    pub predict_mode: PredictionViewMode,
    pub(crate) input_buf: [u8; MAX_CONSOLE_LINE_BYTES],
    pub(crate) input_len: usize,
    wire_scratch: [u8; 512],
    history_nav: Option<usize>,
    pub(crate) principal_max_tier: u8,
    pub(crate) held_rights: u32,
    pub(crate) policy_epoch: u64,
    focus_generation: u64,
    next_approval_id: u64,
    pub(crate) last_cmd_ok: bool,
    pub(crate) prompt_row: usize,
}

impl<const COLS: usize, const ROWS: usize, const CELLS: usize>
    FullscreenModernConsole<COLS, ROWS, CELLS>
{
    /// Construct an empty const-initialized instance (zero stack copy during bare-metal bring-up).
    #[must_use]
    pub const fn new_const() -> Self {
        Self {
            registry: IdlSchemaRegistry::new(),
            grid: TerminalGridSoA::new(COLS as u16, ROWS as u16),
            theme: ConsoleThemeConfigV2::catppuccin_mocha(),
            overlay: ApprovalCardOverlay::new(),
            history: ConsoleHistory::new(),
            predict_mode: PredictionViewMode::Inline,
            input_buf: [0u8; MAX_CONSOLE_LINE_BYTES],
            input_len: 0,
            wire_scratch: [0u8; 512],
            history_nav: None,
            principal_max_tier: RING0_TIER_MAX,
            held_rights: RING0_CAP_RIGHT_ALL,
            policy_epoch: 1,
            focus_generation: 1,
            next_approval_id: 1,
            last_cmd_ok: true,
            prompt_row: 1,
        }
    }

    /// Initialize registry, theme, dynamic framebuffer geometry, and header in place (0 large copies).
    pub fn init_in_place(
        &mut self,
        fb_width: u16,
        fb_height: u16,
        preset: ConsoleThemePreset,
        principal_max_tier: u8,
        held_rights: u32,
        policy_epoch: u64,
    ) -> Result<(), KernelErrorCode> {
        self.theme = ConsoleThemeConfigV2::by_preset(preset);
        self.principal_max_tier = principal_max_tier.min(RING0_TIER_MAX);
        self.held_rights = held_rights & RING0_CAP_RIGHT_ALL;
        self.policy_epoch = policy_epoch.max(1);
        self.grid.set_visible_for_framebuffer(
            fb_width,
            fb_height,
            self.theme.pad_x_px,
            self.theme.pad_y_px,
        );
        self.registry.populate_builtins()?;
        self.reset_fullscreen_header();
        Ok(())
    }

    pub fn new(
        fb_width: u16,
        fb_height: u16,
        preset: ConsoleThemePreset,
        principal_max_tier: u8,
        held_rights: u32,
        policy_epoch: u64,
    ) -> Result<Self, KernelErrorCode> {
        let mut this = Self::new_const();
        this.init_in_place(
            fb_width,
            fb_height,
            preset,
            principal_max_tier,
            held_rights,
            policy_epoch,
        )?;
        Ok(this)
    }

    #[must_use]
    pub const fn focus_generation(&self) -> u64 {
        self.focus_generation
    }

    #[must_use]
    pub fn input_str(&self) -> &str {
        core::str::from_utf8(&self.input_buf[..self.input_len]).unwrap_or("")
    }

    /// Switch theme preset live at runtime and mark the whole grid dirty for instant recolor.
    pub fn set_theme_preset(&mut self, preset: ConsoleThemePreset) {
        self.theme = ConsoleThemeConfigV2::by_preset(preset);
        self.grid.mark_all_dirty();
    }

    /// Execute a live snapshot query and paint its structured colored table immediately.
    pub fn render_live_query(&mut self, op_id: u32, snap: &SystemLiveSnapshot) -> bool {
        if let Some(tbl) = SystemQueryDispatcher::dispatch_live_table(
            op_id,
            snap,
            &self.registry,
            self.held_rights,
        ) {
            self.render_result_table(&tbl);
            true
        } else {
            false
        }
    }

    /// Project a COM1 serial byte onto the identical hardware-neutral [`KeyEventV2`] path.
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
            0x0C => KeyEventV2::new(
                KeyCodeV2(38),
                KeyActionV2::Press,
                KeyModifiersV2(RING0_KEY_MOD_CTRL),
                u32::from(b'l'),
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

    /// Process one [`KeyEventV2`] with live syntax highlighting, predictions, transient folding,
    /// and trusted Layer 2 approval handling.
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
                    self.grid.mark_all_dirty();
                    self.push_status_line("APPROVAL SEALED -> RING 0", PAL_TOK_PARAM);
                    self.advance_to_new_prompt();
                    ConsoleLoopEvent::ApprovalSealed(resp)
                }
                other => ConsoleLoopEvent::ApprovalOutcome(other),
            };
        }

        if (ev.modifiers & RING0_KEY_MOD_CTRL) != 0
            && (ev.utf8_scalar == u32::from(b'l') || ev.utf8_scalar == u32::from(b'L'))
        {
            self.input_len = 0;
            self.reset_fullscreen_header();
            return ConsoleLoopEvent::Edited;
        }
        if (ev.modifiers & RING0_KEY_MOD_CTRL) != 0
            && (ev.utf8_scalar == u32::from(b'c') || ev.utf8_scalar == u32::from(b'C'))
        {
            self.fold_prompt_transient(false);
            self.input_len = 0;
            self.last_cmd_ok = false;
            self.push_status_line(RING0_CONSOLE_CANCEL_MSG, PAL_TOK_ERROR);
            self.advance_to_new_prompt();
            return ConsoleLoopEvent::CancelDispatched;
        }
        if ev.keycode == RING0_KEY_F2 {
            self.predict_mode = self.predict_mode.toggle();
            self.redraw_active_prompt();
            return ConsoleLoopEvent::Edited;
        }
        if ev.keycode == RING0_KEY_RIGHT {
            let pred = compute_predictions(
                self.input_str(),
                &self.registry,
                &self.history,
                self.principal_max_tier,
                self.held_rights,
            );
            let suf = pred.ghost_suffix().as_bytes();
            let avail = MAX_CONSOLE_LINE_BYTES.saturating_sub(self.input_len);
            let n = suf.len().min(avail);
            if n > 0 {
                self.input_buf[self.input_len..self.input_len + n].copy_from_slice(&suf[..n]);
                self.input_len += n;
                self.redraw_active_prompt();
                return ConsoleLoopEvent::Completed(1);
            }
            return ConsoleLoopEvent::NoOp;
        }
        if ev.keycode == RING0_KEY_UP || ev.keycode == RING0_KEY_DOWN {
            return self.navigate_history(ev.keycode == RING0_KEY_UP);
        }
        if ev.keycode == RING0_KEY_BACKSPACE {
            if self.input_len > 0 {
                self.input_len -= 1;
            }
            self.history_nav = None;
            self.redraw_active_prompt();
            return ConsoleLoopEvent::Edited;
        }
        if ev.keycode == RING0_KEY_TAB {
            let mut matches = [IdlOpContractV2::empty(); 8];
            let n = complete_idl_prefix(
                self.input_str(),
                &self.registry,
                self.principal_max_tier,
                self.held_rights,
                &mut matches,
            );
            if n >= 1 {
                let full = matches[0].name_str().as_bytes();
                let copy_len = full.len().min(MAX_CONSOLE_LINE_BYTES);
                self.input_buf[..copy_len].copy_from_slice(&full[..copy_len]);
                self.input_len = copy_len;
                self.redraw_active_prompt();
            }
            return ConsoleLoopEvent::Completed(n);
        }
        if ev.keycode == RING0_KEY_ENTER || ev.utf8_scalar == u32::from(b'\n') {
            return self.submit_line(now_tick);
        }
        if ev.utf8_scalar >= 0x20
            && ev.utf8_scalar < 0x7F
            && self.input_len < MAX_CONSOLE_LINE_BYTES
        {
            self.input_buf[self.input_len] = ev.utf8_scalar as u8;
            self.input_len += 1;
            self.history_nav = None;
            self.redraw_active_prompt();
            return ConsoleLoopEvent::Edited;
        }
        ConsoleLoopEvent::NoOp
    }

    fn navigate_history(&mut self, up: bool) -> ConsoleLoopEvent {
        let len = self.history.len();
        if len == 0 {
            return ConsoleLoopEvent::NoOp;
        }
        let next = match (self.history_nav, up) {
            (None, true) => Some(len - 1),
            (Some(i), true) => Some(i.saturating_sub(1)),
            (Some(i), false) if i + 1 < len => Some(i + 1),
            _ => None,
        };
        self.history_nav = next;
        if let Some(idx) = next
            && let Some(entry) = self.history.get(idx)
        {
            let b = entry.as_bytes();
            let n = b.len().min(MAX_CONSOLE_LINE_BYTES);
            self.input_buf[..n].copy_from_slice(&b[..n]);
            self.input_len = n;
        } else {
            self.input_len = 0;
        }
        self.redraw_active_prompt();
        ConsoleLoopEvent::Edited
    }

    fn submit_line(&mut self, now_tick: u64) -> ConsoleLoopEvent {
        let mut line_copy = [0u8; MAX_CONSOLE_LINE_BYTES];
        let len = self.input_len;
        line_copy[..len].copy_from_slice(&self.input_buf[..len]);
        let line = core::str::from_utf8(&line_copy[..len]).unwrap_or("");
        if !line.is_empty() && !is_sensitive_history_line(line) {
            let head = line.split(' ').next().unwrap_or("");
            self.history.record_redacted_head(head);
        }

        let inv = match parse_idl_command(line, &self.registry, &mut self.wire_scratch) {
            Ok(inv) => inv,
            Err(err) => {
                self.fold_prompt_transient(false);
                self.input_len = 0;
                self.last_cmd_ok = false;
                self.render_parse_err(err);
                self.advance_to_new_prompt();
                return ConsoleLoopEvent::ParseRejected(err);
            }
        };

        self.fold_prompt_transient(true);
        self.input_len = 0;
        self.last_cmd_ok = true;

        if inv.header.operation_id == RING0_OP_CONSOLE_CLEAR {
            self.reset_fullscreen_header();
            return ConsoleLoopEvent::IdlDispatched(inv);
        }
        if inv.header.operation_id == RING0_OP_CONSOLE_THEME {
            if let Some(theme_arg) = line.split("--name").nth(1) {
                let name = theme_arg.trim();
                if let Some(preset) = ConsoleThemePreset::from_name_bytes(name.as_bytes()) {
                    self.set_theme_preset(preset);
                    self.push_status_line(preset.name(), PAL_TOK_PARAM);
                } else {
                    self.push_status_line(
                        "Unknown theme (catppuccin-mocha | tokyo-night | high-contrast)",
                        PAL_TOK_ERROR,
                    );
                }
            }
            self.advance_to_new_prompt();
            return ConsoleLoopEvent::IdlDispatched(inv);
        }
        if matches!(
            inv.header.operation_id,
            RING0_OP_CONSOLE_HELP | RING0_OP_IDL_SCHEMA_LIST
        ) {
            let snap = SystemLiveSnapshot::default();
            let _ = self.render_live_query(inv.header.operation_id, &snap);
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
                return ConsoleLoopEvent::ApprovalRequired {
                    approval_id,
                    focus_generation: self.focus_generation,
                };
            }
        }
        ConsoleLoopEvent::IdlDispatched(inv)
    }
}
