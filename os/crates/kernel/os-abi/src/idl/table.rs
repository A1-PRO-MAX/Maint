//! Zero-heap strongly-typed structured result table (`IdlResultTableV2`) shared identically
//! by the human interactive console, COM1 rescue terminal, and AI agent/SDK consumers.

use crate::constants::{RING0_IDL_MAX_TABLE_COLS, RING0_IDL_MAX_TABLE_ROWS};
use crate::error::KernelErrorCode;
use crate::idl::types::copy_fixed_ascii;

/// Compact typed cell stored inside [`IdlResultTableV2`] (zero heap, Copy).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdlCellV2 {
    Empty,
    U64(u64),
    Hex32(u32),
    Bytes(u64),
    DurationSecs(u64),
    Bool(bool),
    Status(KernelErrorCode),
    Text([u8; 32], u8),
}

impl IdlCellV2 {
    #[must_use]
    pub const fn text(s: &str) -> Self {
        let (buf, len) = copy_fixed_ascii::<32>(s);
        Self::Text(buf, len)
    }

    #[must_use]
    pub fn as_text(&self) -> Option<&str> {
        if let Self::Text(buf, len) = self {
            let end = usize::from(*len).min(buf.len());
            core::str::from_utf8(&buf[..end]).ok()
        } else {
            None
        }
    }
}

/// Column header metadata for [`IdlResultTableV2`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdlColumnDescV2 {
    pub title: [u8; 16],
    pub title_len: u8,
    pub min_width: u8,
}

impl IdlColumnDescV2 {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            title: [0u8; 16],
            title_len: 0,
            min_width: 0,
        }
    }

    #[must_use]
    pub const fn new(label: &str, min_width: u8) -> Self {
        let (title, title_len) = copy_fixed_ascii::<16>(label);
        Self {
            title,
            title_len,
            min_width,
        }
    }

    #[must_use]
    pub fn title_str(&self) -> &str {
        let end = usize::from(self.title_len).min(self.title.len());
        core::str::from_utf8(&self.title[..end]).unwrap_or("")
    }
}

/// Bounded zero-heap structured result table (`<= 8` cols x `<= 24` rows).
#[derive(Debug, Clone)]
pub struct IdlResultTableV2 {
    pub title: [u8; 48],
    pub title_len: u8,
    pub col_count: u8,
    pub row_count: u8,
    pub truncated: bool,
    pub columns: [IdlColumnDescV2; RING0_IDL_MAX_TABLE_COLS],
    pub rows: [[IdlCellV2; RING0_IDL_MAX_TABLE_COLS]; RING0_IDL_MAX_TABLE_ROWS],
}

impl IdlResultTableV2 {
    #[must_use]
    pub const fn new(title: &str) -> Self {
        let (buf, len) = copy_fixed_ascii::<48>(title);
        Self {
            title: buf,
            title_len: len,
            col_count: 0,
            row_count: 0,
            truncated: false,
            columns: [const { IdlColumnDescV2::empty() }; RING0_IDL_MAX_TABLE_COLS],
            rows: [[IdlCellV2::Empty; RING0_IDL_MAX_TABLE_COLS]; RING0_IDL_MAX_TABLE_ROWS],
        }
    }

    #[must_use]
    pub fn title_str(&self) -> &str {
        let end = usize::from(self.title_len).min(self.title.len());
        core::str::from_utf8(&self.title[..end]).unwrap_or("")
    }

    pub fn add_column(&mut self, col: IdlColumnDescV2) -> Result<usize, KernelErrorCode> {
        let idx = usize::from(self.col_count);
        if idx >= RING0_IDL_MAX_TABLE_COLS {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        self.columns[idx] = col;
        self.col_count += 1;
        Ok(idx)
    }

    pub fn push_row(&mut self, cells: &[IdlCellV2]) -> Result<(), KernelErrorCode> {
        let r = usize::from(self.row_count);
        if r >= RING0_IDL_MAX_TABLE_ROWS {
            self.truncated = true;
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let cols = usize::from(self.col_count).min(RING0_IDL_MAX_TABLE_COLS);
        let n = cells.len().min(cols);
        let mut c = 0usize;
        while c < n {
            self.rows[r][c] = cells[c];
            c += 1;
        }
        self.row_count += 1;
        Ok(())
    }

    #[must_use]
    pub fn columns(&self) -> &[IdlColumnDescV2] {
        &self.columns[..usize::from(self.col_count).min(RING0_IDL_MAX_TABLE_COLS)]
    }

    #[must_use]
    pub fn row_slice(&self, row: usize) -> Option<&[IdlCellV2]> {
        if row >= usize::from(self.row_count) {
            return None;
        }
        let cols = usize::from(self.col_count).min(RING0_IDL_MAX_TABLE_COLS);
        Some(&self.rows[row][..cols])
    }
}
