//! Local Ring 2 console built-ins, serial-to-KeyEvent projection, freshness-tagged rendering,
//! and default streaming chunk ingestion for [`InteractiveConsole`].

use os_abi::color_abi::{
    ConsoleThemePreset, PAL_TOK_COMMAND, PAL_TOK_ERROR, PAL_TOK_MUTED, PAL_TOK_PARAM,
    PAL_TOK_STRING,
};
use os_abi::constants::{
    KEY_BACKSPACE, KEY_ENTER, KEY_MOD_CTRL, KEY_TAB, OP_CONSOLE_CLEAR, OP_CONSOLE_HELP,
    OP_CONSOLE_THEME, OP_IDL_SCHEMA_LIST, OP_USER_JOB_CANCEL, OP_USER_JOBS_LIST,
};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{IdlCellV2, IdlColumnDescV2, IdlResultTableV2};
use os_abi::input_abi::{KeyActionV2, KeyCodeV2, KeyEventV2, KeyModifiersV2};
use os_abi::operation_abi::{CatalogEntryState, DataFreshness};
use os_abi::stream_abi::{StreamChunkHeaderV2, StreamOriginBadge, StreamRenderHeartbeatV2};

use crate::console::{ConsoleParseError, parse_ascii_u64};
use crate::headless_session::ConsoleLoopEvent;
use crate::interactive_console::InteractiveConsole;
use crate::stream_consumer::StreamConsumeOutcome;

impl<const COLS: usize, const ROWS: usize, const CELLS: usize>
    InteractiveConsole<COLS, ROWS, CELLS>
{
    /// Project a COM1 serial byte onto the identical hardware-neutral [`KeyEventV2`] path.
    pub fn feed_serial_byte(&mut self, byte: u8, now_tick: u64) -> ConsoleLoopEvent {
        let ev = match byte {
            b'\r' | b'\n' => KeyEventV2::new(
                KeyCodeV2(KEY_ENTER),
                KeyActionV2::Press,
                KeyModifiersV2(0),
                u32::from(b'\n'),
                self.focus_generation,
                now_tick,
            ),
            0x08 | 0x7F => KeyEventV2::new(
                KeyCodeV2(KEY_BACKSPACE),
                KeyActionV2::Press,
                KeyModifiersV2(0),
                0,
                self.focus_generation,
                now_tick,
            ),
            b'\t' => KeyEventV2::new(
                KeyCodeV2(KEY_TAB),
                KeyActionV2::Press,
                KeyModifiersV2(0),
                u32::from(b'\t'),
                self.focus_generation,
                now_tick,
            ),
            0x03 => KeyEventV2::new(
                KeyCodeV2(46),
                KeyActionV2::Press,
                KeyModifiersV2(KEY_MOD_CTRL),
                u32::from(b'c'),
                self.focus_generation,
                now_tick,
            ),
            0x0C => KeyEventV2::new(
                KeyCodeV2(38),
                KeyActionV2::Press,
                KeyModifiersV2(KEY_MOD_CTRL),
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
        self.feed_key_event(ev, now_tick)
    }

    pub fn finish_active_job(&mut self, exit_code: i32) {
        if let Some(jid) = self.active_job_id.take() {
            let _ = self.user_procmgr.finish_job(jid, exit_code, self.last_tick);
        }
    }

    /// Finish active remote stream job and paint a fresh live interactive prompt row.
    pub fn finish_stream_and_prompt(&mut self, exit_code: i32) {
        self.last_cmd_ok = exit_code == 0;
        self.finish_active_job(exit_code);
        self.advance_to_new_prompt();
    }

    pub(crate) fn reject_parse_err(&mut self, err: ConsoleParseError) -> ConsoleLoopEvent {
        self.fold_prompt_transient(false);
        self.input_len = 0;
        self.last_cmd_ok = false;
        self.render_parse_err(err);
        self.advance_to_new_prompt();
        ConsoleLoopEvent::ParseRejected(err)
    }

    /// Render a Ring 1-delivered [`IdlResultTableV2`] with explicit provenance badge and freshness tag.
    pub fn render_table_with_provenance(
        &mut self,
        table: &IdlResultTableV2,
        freshness: DataFreshness,
        badge: StreamOriginBadge,
    ) {
        let mut tag_buf = [0u8; 64];
        let mut pos = badge.format_prefix(&mut tag_buf);
        let sep = b" freshness=";
        let sn = sep.len().min(tag_buf.len().saturating_sub(pos));
        tag_buf[pos..pos + sn].copy_from_slice(&sep[..sn]);
        pos += sn;
        let fl = freshness.label().as_bytes();
        let fn_len = fl.len().min(tag_buf.len().saturating_sub(pos));
        tag_buf[pos..pos + fn_len].copy_from_slice(&fl[..fn_len]);
        pos += fn_len;
        let header_s = core::str::from_utf8(&tag_buf[..pos]).unwrap_or("[R1]");
        let pal = if freshness.is_computable() {
            PAL_TOK_MUTED
        } else {
            PAL_TOK_ERROR
        };
        self.push_status_line(header_s, pal);
        self.render_result_table(table);
        self.finish_active_job(0);
    }

    /// Ingest one sealed Ring 1 streaming output chunk, enforcing frame pacing, origin badges,
    /// backpressure gap markers, and watchdog-forced full viewport rerenders.
    pub fn apply_stream_chunk(
        &mut self,
        header: &StreamChunkHeaderV2,
        payload: &[u8],
        elapsed_ticks: u64,
        hb: Option<&StreamRenderHeartbeatV2>,
    ) -> Result<StreamConsumeOutcome, KernelErrorCode> {
        let outcome = self
            .stream_consumer
            .accept_chunk(header, elapsed_ticks, hb)?;
        match outcome {
            StreamConsumeOutcome::WatchdogRerenderRequested(_) => {
                self.grid.mark_all_dirty();
                self.push_status_line("[WATCHDOG] FORCED FULL VIEWPORT RERENDER", PAL_TOK_PARAM);
            }
            StreamConsumeOutcome::Accepted {
                dropped_gap,
                rerender_triggered,
                ..
            } => {
                if rerender_triggered {
                    self.grid.mark_all_dirty();
                }
                if dropped_gap > 0 {
                    self.push_status_line(
                        "[STREAM BACKPRESSURE: OLDEST CHUNKS SKIPPED]",
                        PAL_TOK_MUTED,
                    );
                }
                let mut line_buf = [0u8; 128];
                let mut pos = header.origin_badge().format_prefix(&mut line_buf);
                if pos < line_buf.len() {
                    line_buf[pos] = b' ';
                    pos += 1;
                }
                let plen = usize::from(header.payload_len)
                    .min(payload.len())
                    .min(line_buf.len().saturating_sub(pos));
                line_buf[pos..pos + plen].copy_from_slice(&payload[..plen]);
                pos += plen;
                let text = core::str::from_utf8(&line_buf[..pos]).unwrap_or("");
                let pal = if rerender_triggered {
                    PAL_TOK_COMMAND
                } else {
                    PAL_TOK_STRING
                };
                self.push_status_line(text, pal);
            }
            StreamConsumeOutcome::IgnoredStaleRequest | StreamConsumeOutcome::BudgetYielded => {}
        }
        Ok(outcome)
    }

    /// Render the capability-scoped read-only [`CatalogProjectionView`] for `console.help`/`idl.list`.
    pub fn render_projected_catalog_help(&mut self) {
        let mut tbl = IdlResultTableV2::new("CAPABILITY-SCOPED NATIVE IDL COMMANDS");
        let _ = tbl.add_column(IdlColumnDescV2::new("VERB", 24));
        let _ = tbl.add_column(IdlColumnDescV2::new("TIER", 5));
        let _ = tbl.add_column(IdlColumnDescV2::new("STATE", 6));
        let _ = tbl.add_column(IdlColumnDescV2::new("SUMMARY", 30));
        self.catalog
            .for_each_scoped(self.principal_max_tier, self.held_rights, "", |c| {
                let tier = match c.required_tier {
                    0 => "T0",
                    1 => "T1",
                    _ => "T2",
                };
                let state = match c.entry_state {
                    CatalogEntryState::ExecutableNow => "exec",
                    CatalogEntryState::ProviderAvailable => "prov",
                    CatalogEntryState::Discoverable => "disc",
                    CatalogEntryState::Declared => "decl",
                };
                tbl.push_row(&[
                    IdlCellV2::text(c.name_str()),
                    IdlCellV2::text(tier),
                    IdlCellV2::text(state),
                    IdlCellV2::text(c.summary_str()),
                ])
                .is_ok()
            });
        self.render_result_table(&tbl);
        self.finish_active_job(0);
    }

    /// Execute Ring 2 local console / user-job built-ins, returning `true` if handled locally.
    pub(crate) fn try_handle_local_builtin(
        &mut self,
        op_id: u32,
        source_line: &str,
        now_tick: u64,
    ) -> bool {
        if op_id == OP_CONSOLE_CLEAR {
            self.active_pipe_stages = None;
            self.finish_active_job(0);
            self.reset_fullscreen_header();
            return true;
        }
        if op_id == OP_CONSOLE_THEME {
            self.active_pipe_stages = None;
            if let Some(theme_arg) = source_line.split("--name").nth(1) {
                let name = theme_arg.trim();
                if let Some(preset) = ConsoleThemePreset::from_name_bytes(name.as_bytes()) {
                    self.set_theme_preset(preset);
                    self.push_status_line(preset.name(), PAL_TOK_PARAM);
                } else {
                    self.push_status_line(
                        "Unknown theme (slate-dark | midnight | high-contrast)",
                        PAL_TOK_ERROR,
                    );
                }
            }
            self.finish_active_job(0);
            self.advance_to_new_prompt();
            return true;
        }
        if op_id == OP_USER_JOBS_LIST {
            let tbl = self.user_procmgr.export_jobs_table(self.active_session_id);
            self.render_result_table(&tbl);
            self.finish_active_job(0);
            return true;
        }
        if op_id == OP_USER_JOB_CANCEL {
            self.active_pipe_stages = None;
            let mut ok = false;
            if let Some(arg) = source_line.split("--job-id").nth(1) {
                let tok = arg.trim().split(' ').next().unwrap_or("");
                if let Some(jid) = parse_ascii_u64(tok.as_bytes())
                    && self
                        .user_procmgr
                        .cancel_job(self.active_session_id, jid as u32, now_tick)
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
        if matches!(op_id, OP_CONSOLE_HELP | OP_IDL_SCHEMA_LIST) {
            self.active_pipe_stages = None;
            self.render_projected_catalog_help();
            return true;
        }
        false
    }
}
