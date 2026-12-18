//! Local Ring 2 console built-in commands, serial-to-KeyEvent projection, and Plan 9
//! typed pipeline execution helpers for [`FullscreenModernConsole`].

use os_abi::constants::{
    RING0_DOMAIN_USER_PROCMGR, RING0_KEY_BACKSPACE, RING0_KEY_ENTER, RING0_KEY_MOD_CTRL,
    RING0_KEY_TAB, RING0_OP_CONSOLE_CLEAR, RING0_OP_CONSOLE_HELP, RING0_OP_CONSOLE_THEME,
    RING0_OP_IDL_SCHEMA_LIST, RING0_OP_USER_JOB_CANCEL, RING0_OP_USER_JOBS_LIST,
};
use os_abi::idl::IdlResultTableV2;
use os_abi::input_abi::{KeyActionV2, KeyCodeV2, KeyEventV2, KeyModifiersV2};
use os_abi::native_bus::ApprovalAuthority;
use os_abi::theme_abi::{ConsoleThemePreset, PAL_TOK_ERROR, PAL_TOK_PARAM};
use os_svc_bus::SystemLiveSnapshot;

use crate::console::{ConsoleParseError, parse_ascii_u64};
use crate::modern_shell::FullscreenModernConsole;
use crate::session_loop::ConsoleLoopEvent;

impl<const COLS: usize, const ROWS: usize, const CELLS: usize>
    FullscreenModernConsole<COLS, ROWS, CELLS>
{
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

    pub(crate) fn finish_active_job(&mut self, exit_code: i32) {
        if let Some(jid) = self.active_job_id.take() {
            let _ = self.user_procmgr.finish_job(jid, exit_code, self.last_tick);
        }
    }

    pub(crate) fn reject_parse_err(&mut self, err: ConsoleParseError) -> ConsoleLoopEvent {
        self.fold_prompt_transient(false);
        self.input_len = 0;
        self.last_cmd_ok = false;
        self.render_parse_err(err);
        self.advance_to_new_prompt();
        ConsoleLoopEvent::ParseRejected(err)
    }

    pub(crate) fn render_table_with_active_pipeline(&mut self, table: &IdlResultTableV2) {
        if let Some(pipe) = self.active_pipeline.take() {
            match pipe.execute_table::<1, 1>(
                table,
                None,
                u32::from(RING0_DOMAIN_USER_PROCMGR),
                self.policy_epoch,
            ) {
                Ok(transformed) => {
                    self.render_result_table(&transformed);
                    self.finish_active_job(0);
                }
                Err(_) => {
                    self.last_cmd_ok = false;
                    self.push_status_line(
                        "ERR: Plan 9 typed pipeline column/type mismatch",
                        PAL_TOK_ERROR,
                    );
                    self.finish_active_job(-1);
                    self.advance_to_new_prompt();
                }
            }
        } else {
            self.render_result_table(table);
            self.finish_active_job(0);
        }
    }

    /// Execute Ring 2 local console / user-job built-ins, returning `true` if handled locally.
    pub(crate) fn try_handle_local_builtin(
        &mut self,
        op_id: u32,
        source_line: &str,
        now_tick: u64,
    ) -> bool {
        if op_id == RING0_OP_CONSOLE_CLEAR {
            self.active_pipeline = None;
            self.finish_active_job(0);
            self.reset_fullscreen_header();
            return true;
        }
        if op_id == RING0_OP_CONSOLE_THEME {
            self.active_pipeline = None;
            if let Some(theme_arg) = source_line.split("--name").nth(1) {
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
            self.finish_active_job(0);
            self.advance_to_new_prompt();
            return true;
        }
        if op_id == RING0_OP_USER_JOBS_LIST {
            let tbl = self.user_procmgr.export_jobs_table(1);
            self.render_table_with_active_pipeline(&tbl);
            return true;
        }
        if op_id == RING0_OP_USER_JOB_CANCEL {
            self.active_pipeline = None;
            let mut ok = false;
            if let Some(arg) = source_line.split("--job-id").nth(1) {
                let tok = arg.trim().split(' ').next().unwrap_or("");
                if let Some(jid) = parse_ascii_u64(tok.as_bytes())
                    && self
                        .user_procmgr
                        .cancel_job(1, jid as u32, now_tick)
                        .is_ok()
                {
                    ok = true;
                }
            }
            if ok {
                self.push_status_line("RING 2 USER JOB CANCELLED", PAL_TOK_PARAM);
                self.finish_active_job(0);
            } else {
                self.push_status_line("ERR: job not found or already inactive", PAL_TOK_ERROR);
                self.finish_active_job(-1);
            }
            self.advance_to_new_prompt();
            return true;
        }
        if matches!(op_id, RING0_OP_CONSOLE_HELP | RING0_OP_IDL_SCHEMA_LIST) {
            let snap = SystemLiveSnapshot::default();
            let _ = self.render_live_query(op_id, &snap);
            return true;
        }
        false
    }
}
