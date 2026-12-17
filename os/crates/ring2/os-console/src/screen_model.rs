//! Data-oriented zero-heap 3-region console screen model (`ConsoleScreenModel`, `0` unsafe).
//!
//! Renders trusted status chrome, structured [`IdlResultTableV2`] viewports, byte-span parse
//! diagnostics, completion drawers, and trusted approval overlays identically for both GOP
//! graphical surfaces and Zero-ANSI COM1 serial streams.

use os_abi::constants::{
    RING0_COLOR_ACCENT, RING0_COLOR_BG, RING0_COLOR_DANGER_BG, RING0_COLOR_DANGER_FG,
    RING0_COLOR_FG, RING0_COLOR_MUTED, RING0_COLOR_STATUS_BG, RING0_COLOR_STATUS_FG,
    RING0_CONSOLE_APPROVAL_HINT, RING0_CONSOLE_APPROVAL_TITLE, RING0_CONSOLE_BANNER,
    RING0_CONSOLE_PROMPT,
};
use os_abi::idl::{IdlCellV2, IdlResultTableV2};

use crate::approval_proxy::ApprovalPromptView;
use crate::console::ConsoleParseError;

/// One styled text row stored inside [`ConsoleScreenModel`] (zero heap).
#[derive(Debug, Clone, Copy)]
pub struct StyledRow<const COLS: usize> {
    pub bytes: [u8; COLS],
    pub len: u16,
    pub fg_rgb: u32,
    pub bg_rgb: u32,
    pub dirty: bool,
}

impl<const COLS: usize> StyledRow<COLS> {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            bytes: [b' '; COLS],
            len: 0,
            fg_rgb: RING0_COLOR_FG,
            bg_rgb: RING0_COLOR_BG,
            dirty: false,
        }
    }

    pub fn write_str(&mut self, text: &str, fg_rgb: u32, bg_rgb: u32) {
        self.bytes.fill(b' ');
        let raw = text.as_bytes();
        let n = raw.len().min(COLS);
        self.bytes[..n].copy_from_slice(&raw[..n]);
        self.len = n as u16;
        self.fg_rgb = fg_rgb;
        self.bg_rgb = bg_rgb;
        self.dirty = true;
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        let end = usize::from(self.len).min(COLS);
        core::str::from_utf8(&self.bytes[..end]).unwrap_or("")
    }
}

/// Fixed-capacity 3-region screen model (Status Bar + Structured Viewport + Input/Completion).
#[derive(Debug, Clone)]
pub struct ConsoleScreenModel<const COLS: usize = 80, const ROWS: usize = 24> {
    rows: [StyledRow<COLS>; ROWS],
    viewport_cursor: usize,
}

impl<const COLS: usize, const ROWS: usize> Default for ConsoleScreenModel<COLS, ROWS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const COLS: usize, const ROWS: usize> ConsoleScreenModel<COLS, ROWS> {
    #[must_use]
    pub const fn new() -> Self {
        assert!(ROWS >= 10 && COLS >= 40);
        Self {
            rows: [const { StyledRow::empty() }; ROWS],
            viewport_cursor: 2,
        }
    }

    #[must_use]
    pub fn row(&self, idx: usize) -> Option<&StyledRow<COLS>> {
        self.rows.get(idx)
    }

    #[must_use]
    pub const fn viewport_end(&self) -> usize {
        ROWS - 3
    }

    pub fn clear_viewport(&mut self) {
        for r in 2..self.viewport_end() {
            self.rows[r].write_str("", RING0_COLOR_FG, RING0_COLOR_BG);
        }
        self.viewport_cursor = 2;
    }

    /// Update the Ring 1/Compositor-owned top trusted status bar (Row 0..1).
    pub fn render_status_bar(&mut self, principal: &str, policy_epoch: u64, focus_gen: u64) {
        self.rows[0].write_str(
            RING0_CONSOLE_BANNER,
            RING0_COLOR_STATUS_FG,
            RING0_COLOR_STATUS_BG,
        );
        let mut buf = [b' '; COLS];
        let mut pos = 0usize;
        pos = push_ascii(&mut buf, pos, "PRINCIPAL=");
        pos = push_ascii(&mut buf, pos, principal);
        pos = push_ascii(&mut buf, pos, "  EPOCH=");
        pos = push_u64(&mut buf, pos, policy_epoch);
        pos = push_ascii(&mut buf, pos, "  FOCUS_GEN=");
        pos = push_u64(&mut buf, pos, focus_gen);
        let s = core::str::from_utf8(&buf[..pos]).unwrap_or("");
        self.rows[1].write_str(s, RING0_COLOR_ACCENT, RING0_COLOR_STATUS_BG);
    }

    /// Append one styled line into the center viewport ring (scrolls in RAM, zero VRAM read).
    pub fn push_viewport_line(&mut self, text: &str, fg_rgb: u32) {
        let end = self.viewport_end();
        if self.viewport_cursor >= end {
            for r in 2..end - 1 {
                self.rows[r] = self.rows[r + 1];
                self.rows[r].dirty = true;
            }
            self.viewport_cursor = end - 1;
        }
        self.rows[self.viewport_cursor].write_str(text, fg_rgb, RING0_COLOR_BG);
        self.viewport_cursor += 1;
    }

    /// Render a strongly-typed [`IdlResultTableV2`] cleanly into the center viewport.
    pub fn render_table(&mut self, table: &IdlResultTableV2) {
        self.push_viewport_line(table.title_str(), RING0_COLOR_STATUS_FG);
        let mut line = [b' '; COLS];
        let mut pos = 0usize;
        for col in table.columns() {
            pos = push_ascii(&mut line, pos, col.title_str());
            pos = push_ascii(&mut line, pos, " | ");
        }
        let hdr = core::str::from_utf8(&line[..pos]).unwrap_or("");
        self.push_viewport_line(hdr, RING0_COLOR_ACCENT);

        for r in 0..usize::from(table.row_count) {
            let Some(cells) = table.row_slice(r) else {
                break;
            };
            let mut rbuf = [b' '; COLS];
            let mut rpos = 0usize;
            for cell in cells {
                match cell {
                    IdlCellV2::Empty => rpos = push_ascii(&mut rbuf, rpos, "-"),
                    IdlCellV2::U64(v) => rpos = push_u64(&mut rbuf, rpos, *v),
                    IdlCellV2::Hex32(v) => {
                        rpos = push_ascii(&mut rbuf, rpos, "0x");
                        rpos = push_hex32(&mut rbuf, rpos, *v);
                    }
                    IdlCellV2::Bytes(v) => {
                        rpos = push_u64(&mut rbuf, rpos, *v);
                        rpos = push_ascii(&mut rbuf, rpos, "B");
                    }
                    IdlCellV2::DurationSecs(v) => {
                        rpos = push_u64(&mut rbuf, rpos, *v);
                        rpos = push_ascii(&mut rbuf, rpos, "s");
                    }
                    IdlCellV2::Bool(b) => {
                        rpos = push_ascii(&mut rbuf, rpos, if *b { "true" } else { "false" });
                    }
                    IdlCellV2::Status(st) => {
                        rpos = push_u64(&mut rbuf, rpos, u64::from(st.as_u16()));
                    }
                    IdlCellV2::Text(_, _) => {
                        rpos = push_ascii(&mut rbuf, rpos, cell.as_text().unwrap_or(""));
                    }
                }
                rpos = push_ascii(&mut rbuf, rpos, " | ");
            }
            let row_s = core::str::from_utf8(&rbuf[..rpos]).unwrap_or("");
            self.push_viewport_line(row_s, RING0_COLOR_FG);
        }
    }

    /// Render a precise byte-span parse diagnostic into the viewport.
    pub fn render_parse_error(&mut self, input: &str, err: ConsoleParseError) {
        self.push_viewport_line(input, RING0_COLOR_MUTED);
        let mut caret = [b' '; COLS];
        let start = err.offset.min(COLS.saturating_sub(1));
        let span = err.len.max(1).min(COLS.saturating_sub(start));
        for slot in &mut caret[start..start + span] {
            *slot = b'^';
        }
        let s = core::str::from_utf8(&caret[..start + span]).unwrap_or("^");
        self.push_viewport_line(s, RING0_COLOR_DANGER_FG);
    }

    /// Paint the isolated trusted T2 Human Approval overlay card cleanly in the viewport.
    pub fn render_approval_card(&mut self, prompt: &ApprovalPromptView, focus_gen: u64) {
        let base = self.viewport_end().saturating_sub(5).max(3);
        self.rows[base].write_str(
            RING0_CONSOLE_APPROVAL_TITLE,
            RING0_COLOR_DANGER_FG,
            RING0_COLOR_DANGER_BG,
        );
        let mut info = [b' '; COLS];
        let mut p = 0usize;
        p = push_ascii(&mut info, p, "APPROVAL_ID=");
        p = push_u64(&mut info, p, prompt.approval_id);
        p = push_ascii(&mut info, p, "  OP=0x");
        p = push_hex32(&mut info, p, prompt.operation_id);
        p = push_ascii(&mut info, p, "  FOCUS_GEN=");
        p = push_u64(&mut info, p, focus_gen);
        let s = core::str::from_utf8(&info[..p]).unwrap_or("");
        self.rows[base + 1].write_str(s, RING0_COLOR_FG, RING0_COLOR_DANGER_BG);
        self.rows[base + 2].write_str(
            RING0_CONSOLE_APPROVAL_HINT,
            RING0_COLOR_STATUS_FG,
            RING0_COLOR_DANGER_BG,
        );
    }

    /// Update the bottom command prompt & completion drawer (`ROWS-3..ROWS`).
    pub fn render_input_bar(&mut self, input_line: &str, completions_hint: &str) {
        self.rows[ROWS - 3].write_str(completions_hint, RING0_COLOR_MUTED, RING0_COLOR_BG);
        let mut buf = [b' '; COLS];
        let mut p = push_ascii(&mut buf, 0, RING0_CONSOLE_PROMPT);
        p = push_ascii(&mut buf, p, input_line);
        let s = core::str::from_utf8(&buf[..p]).unwrap_or(RING0_CONSOLE_PROMPT);
        self.rows[ROWS - 2].write_str(s, RING0_COLOR_FG, RING0_COLOR_STATUS_BG);
    }

    /// Visit every dirty row since last flush (and clear dirty flags).
    pub fn flush_dirty_rows(&mut self, mut emit: impl FnMut(usize, &str, u32, u32)) -> usize {
        let mut count = 0usize;
        for (idx, row) in self.rows.iter_mut().enumerate() {
            if row.dirty {
                emit(idx, row.as_str(), row.fg_rgb, row.bg_rgb);
                row.dirty = false;
                count += 1;
            }
        }
        count
    }
}

fn push_ascii(buf: &mut [u8], pos: usize, s: &str) -> usize {
    let raw = s.as_bytes();
    let avail = buf.len().saturating_sub(pos);
    let n = raw.len().min(avail);
    buf[pos..pos + n].copy_from_slice(&raw[..n]);
    pos + n
}

fn push_u64(buf: &mut [u8], pos: usize, mut v: u64) -> usize {
    let mut tmp = [0u8; 20];
    let mut i = 20usize;
    if v == 0 {
        return push_ascii(buf, pos, "0");
    }
    while v > 0 && i > 0 {
        i -= 1;
        tmp[i] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    let s = core::str::from_utf8(&tmp[i..]).unwrap_or("0");
    push_ascii(buf, pos, s)
}

fn push_hex32(buf: &mut [u8], pos: usize, v: u32) -> usize {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut tmp = [b'0'; 8];
    let mut i = 0usize;
    while i < 8 {
        let shift = (7 - i) * 4;
        tmp[i] = HEX[((v >> shift) & 0xF) as usize];
        i += 1;
    }
    let s = core::str::from_utf8(&tmp).unwrap_or("00000000");
    push_ascii(buf, pos, s)
}
