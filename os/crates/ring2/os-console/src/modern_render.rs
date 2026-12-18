//! Prompt, transient folding, syntax coloring, and structured `IdlResultTableV2` rendering
//! helpers for [`FullscreenModernConsole`] (kept modular under `<= 450` lines).

use os_abi::constants::{
    RING0_CONSOLE_DEFAULT_NS_PATH, RING0_CONSOLE_GLYPH_CHEVRON, RING0_CONSOLE_GLYPH_OS_BADGE,
    RING0_CONSOLE_HEADER_LINE,
};
use os_abi::idl::{IdlCellV2, IdlResultTableV2};
use os_abi::theme_abi::{
    PAL_BG, PAL_CONTEXT_FG, PAL_FG, PAL_GHOST_PREDICT, PAL_LIST_FG, PAL_LIST_SEL_BG, PAL_OS_BADGE,
    PAL_PATH_FG, PAL_PROMPT_ERR, PAL_PROMPT_OK, PAL_TOK_COMMAND, PAL_TOK_DURATION, PAL_TOK_ERROR,
    PAL_TOK_MUTED, PAL_TOK_NUMBER, PAL_TOK_STRING, PAL_TOK_TYPE,
};

use crate::console::{ConsoleParseError, ConsoleParseErrorKind, MAX_CONSOLE_LINE_BYTES};
use crate::highlight_predict::{
    PredictionViewMode, StyledTokenSpan, compute_predictions, format_agnoster_short_ns,
    highlight_input_line,
};
use crate::modern_shell::FullscreenModernConsole;

impl<const COLS: usize, const ROWS: usize, const CELLS: usize>
    FullscreenModernConsole<COLS, ROWS, CELLS>
{
    /// Paint pure frameless header (`GateOS Native Console 0.1.0`) + initial live prompt.
    pub fn reset_fullscreen_header(&mut self) {
        self.grid.clear_all(PAL_BG);
        let _ = self
            .grid
            .write_str_at(0, 0, RING0_CONSOLE_HEADER_LINE, PAL_FG, PAL_BG);
        self.prompt_row = 1;
        self.grid.cursor_row = 1;
        self.redraw_active_prompt();
    }

    /// Render a live `IdlResultTableV2` in Catppuccin Mocha semantic colors straight to the grid.
    pub fn render_result_table(&mut self, table: &IdlResultTableV2) {
        self.push_status_line(table.title_str(), PAL_TOK_COMMAND);
        let row = self.grid.newline(PAL_BG);
        let mut col = 0usize;
        for c in table.columns() {
            let start = col;
            col = self
                .grid
                .write_str_at(row, col, c.title_str(), PAL_TOK_TYPE, PAL_BG);
            let target = start.saturating_add(usize::from(c.min_width).max(6));
            col = col.max(target).saturating_add(1);
        }
        for r in 0..usize::from(table.row_count) {
            let Some(cells) = table.row_slice(r) else {
                break;
            };
            let vr = self.grid.newline(PAL_BG);
            let mut cc = 0usize;
            for (ci, cell) in cells.iter().enumerate() {
                let start = cc;
                let min_w = table
                    .columns()
                    .get(ci)
                    .map_or(8, |d| usize::from(d.min_width).max(6));
                let mut tmp = [0u8; 40];
                let (s, pal) = format_cell_colored(*cell, &mut tmp);
                cc = self.grid.write_str_at(vr, cc, s, pal, PAL_BG);
                cc = cc.max(start.saturating_add(min_w)).saturating_add(1);
            }
        }
        self.advance_to_new_prompt();
    }

    pub(crate) fn push_status_line(&mut self, text: &str, fg: u8) {
        let row = self.grid.newline(PAL_BG);
        let _ = self.grid.write_str_at(row, 0, text, fg, PAL_BG);
    }

    pub(crate) fn advance_to_new_prompt(&mut self) {
        self.prompt_row = self.grid.newline(PAL_BG);
        self.redraw_active_prompt();
    }

    /// 0ms transient prompt folding: replaces multi-segment prompt on `prompt_row` with `❯ <cmd>`.
    pub(crate) fn fold_prompt_transient(&mut self, ok: bool) {
        if self.theme.transient_prompt_enabled == 0 {
            return;
        }
        let r = self.prompt_row;
        self.grid.clear_row(r, PAL_BG);
        let chevron_pal = if ok { PAL_PROMPT_OK } else { PAL_PROMPT_ERR };
        self.grid
            .put_cell(r, 0, RING0_CONSOLE_GLYPH_CHEVRON, chevron_pal, PAL_BG, 0);
        self.paint_highlighted_input(r, 2);
        let vr = self.grid.visible_rows();
        let mut clear_r = r + 1;
        while clear_r < vr && clear_r <= r + 6 {
            self.grid.clear_row(clear_r, PAL_BG);
            clear_r += 1;
        }
    }

    pub(crate) fn redraw_active_prompt(&mut self) {
        let r = self.prompt_row;
        self.grid.clear_row(r, PAL_BG);
        let mut col = 0usize;
        self.grid.put_cell(
            r,
            col,
            RING0_CONSOLE_GLYPH_OS_BADGE,
            PAL_OS_BADGE,
            PAL_BG,
            0,
        );
        col += 2;
        let mut path_buf = [0u8; 48];
        let plen = format_agnoster_short_ns(RING0_CONSOLE_DEFAULT_NS_PATH, &mut path_buf);
        let path_s = core::str::from_utf8(&path_buf[..plen]).unwrap_or("ns://");
        col = self.grid.write_str_at(r, col, path_s, PAL_PATH_FG, PAL_BG);
        col += 1;
        let mut ep_buf = [0u8; 24];
        let ep_s = format_epoch_tag(self.policy_epoch, &mut ep_buf);
        col = self.grid.write_str_at(r, col, ep_s, PAL_CONTEXT_FG, PAL_BG);
        col += 1;
        let chevron_pal = if self.last_cmd_ok {
            PAL_PROMPT_OK
        } else {
            PAL_PROMPT_ERR
        };
        self.grid
            .put_cell(r, col, RING0_CONSOLE_GLYPH_CHEVRON, chevron_pal, PAL_BG, 0);
        col += 2;
        let end_col = self.paint_highlighted_input(r, col);
        self.grid.cursor_row = r as u16;
        self.grid.cursor_col = end_col.min(self.grid.visible_cols().saturating_sub(1)) as u16;
        self.grid.mark_row_dirty(r);

        let pred = compute_predictions(
            self.input_str(),
            &self.registry,
            &self.history,
            self.principal_max_tier,
            self.held_rights,
        );
        let ghost = pred.ghost_suffix();
        if !ghost.is_empty() {
            let _ = self
                .grid
                .write_str_at(r, end_col, ghost, PAL_GHOST_PREDICT, PAL_BG);
        }
        let vr = self.grid.visible_rows();
        for i in 0..6usize {
            let draw_r = r + 1 + i;
            if draw_r >= vr {
                break;
            }
            self.grid.clear_row(draw_r, PAL_BG);
            if self.predict_mode == PredictionViewMode::ListView
                && let Some(item) = pred.list_item(i)
            {
                let bg = if i == 0 { PAL_LIST_SEL_BG } else { PAL_BG };
                let _ = self.grid.write_str_at(draw_r, 2, "> ", PAL_PROMPT_OK, bg);
                let _ = self.grid.write_str_at(draw_r, 4, item, PAL_LIST_FG, bg);
            }
        }
    }

    pub(crate) fn paint_highlighted_input(&mut self, row: usize, start_col: usize) -> usize {
        let mut copy = [0u8; MAX_CONSOLE_LINE_BYTES];
        let n = self.input_len;
        copy[..n].copy_from_slice(&self.input_buf[..n]);
        let input = core::str::from_utf8(&copy[..n]).unwrap_or("");
        let mut spans = [StyledTokenSpan::default(); 24];
        let span_n = highlight_input_line(input, &self.registry, &mut spans);
        let _ = self
            .grid
            .write_str_at(row, start_col, input, PAL_FG, PAL_BG);
        for sp in spans.iter().take(span_n) {
            let s = usize::from(sp.start);
            let e = s.saturating_add(usize::from(sp.len)).min(n);
            if s < e
                && let Ok(sub) = core::str::from_utf8(&copy[s..e])
            {
                let _ = self
                    .grid
                    .write_str_at(row, start_col + s, sub, sp.pal_fg, PAL_BG);
            }
        }
        start_col + n
    }

    pub(crate) fn render_parse_err(&mut self, err: ConsoleParseError) {
        let msg = match err.kind {
            ConsoleParseErrorKind::ShellMetacharForbidden => {
                "ERR: shell metacharacters forbidden (Zero-PTY typed IDL only)"
            }
            ConsoleParseErrorKind::UnknownCommand => {
                "ERR: unknown IDL verb (run console.help or press Tab)"
            }
            ConsoleParseErrorKind::UnknownFlag => "ERR: unknown --flag for verb",
            ConsoleParseErrorKind::MissingRequiredFlag => "ERR: missing required --flag",
            _ => "ERR: invalid typed IDL syntax (zero kernel dispatch)",
        };
        self.push_status_line(msg, PAL_TOK_ERROR);
    }
}

fn format_epoch_tag(epoch: u64, buf: &mut [u8; 24]) -> &str {
    buf[0] = b'e';
    buf[1] = b'p';
    buf[2] = b':';
    let n = write_u64_ascii(epoch, &mut buf[3..]);
    core::str::from_utf8(&buf[..3 + n]).unwrap_or("ep:1")
}

fn format_cell_colored(cell: IdlCellV2, buf: &mut [u8; 40]) -> (&str, u8) {
    match cell {
        IdlCellV2::Empty => ("-", PAL_TOK_MUTED),
        IdlCellV2::Bool(b) => (if b { "true" } else { "false" }, PAL_TOK_TYPE),
        IdlCellV2::U64(v) => {
            let n = write_u64_ascii(v, buf);
            (
                core::str::from_utf8(&buf[..n]).unwrap_or("0"),
                PAL_TOK_NUMBER,
            )
        }
        IdlCellV2::Bytes(v) => {
            let n = write_u64_ascii(v, buf);
            if n < buf.len() {
                buf[n] = b'B';
            }
            (
                core::str::from_utf8(&buf[..(n + 1).min(buf.len())]).unwrap_or("0B"),
                PAL_TOK_NUMBER,
            )
        }
        IdlCellV2::DurationSecs(v) => {
            let n = write_u64_ascii(v, buf);
            if n < buf.len() {
                buf[n] = b's';
            }
            (
                core::str::from_utf8(&buf[..(n + 1).min(buf.len())]).unwrap_or("0s"),
                PAL_TOK_DURATION,
            )
        }
        IdlCellV2::Hex32(v) => {
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            buf[0] = b'0';
            buf[1] = b'x';
            for i in 0..8 {
                buf[2 + i] = HEX[((v >> ((7 - i) * 4)) & 0xF) as usize];
            }
            (
                core::str::from_utf8(&buf[..10]).unwrap_or("0x0"),
                PAL_TOK_NUMBER,
            )
        }
        IdlCellV2::Status(st) => {
            let n = write_u64_ascii(u64::from(st.as_u16()), buf);
            (core::str::from_utf8(&buf[..n]).unwrap_or("0"), PAL_TOK_TYPE)
        }
        IdlCellV2::Text(bytes, len) => {
            let n = usize::from(len).min(bytes.len()).min(buf.len());
            buf[..n].copy_from_slice(&bytes[..n]);
            (
                core::str::from_utf8(&buf[..n]).unwrap_or(""),
                PAL_TOK_STRING,
            )
        }
    }
}

fn write_u64_ascii(mut v: u64, dst: &mut [u8]) -> usize {
    if dst.is_empty() {
        return 0;
    }
    if v == 0 {
        dst[0] = b'0';
        return 1;
    }
    let mut tmp = [0u8; 20];
    let mut i = 20usize;
    while v > 0 && i > 0 {
        i -= 1;
        tmp[i] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    let n = (20 - i).min(dst.len());
    dst[..n].copy_from_slice(&tmp[i..i + n]);
    n
}
