//! Strongly-typed Plan 9 pipeline stage spec & zero-copy cell comparison helpers
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).

use os_abi::constants::RING0_IDL_MAX_TABLE_COLS;
use os_abi::idl::{IdlCellV2, IdlResultTableV2, copy_fixed_ascii};
use os_abi::pipeline_abi::{PipeCmpOp, PipeStageOpKind};

pub const MAX_SELECT_COLS: usize = RING0_IDL_MAX_TABLE_COLS;

/// One strongly-typed transformation stage inside a [`crate::Plan9TypedPipeline`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipeStageSpec {
    Empty,
    FilterWhere {
        col: [u8; 16],
        col_len: u8,
        cmp: PipeCmpOp,
        val_text: [u8; 32],
        val_len: u8,
        val_u64: Option<u64>,
    },
    ProjectSelect {
        cols: [[u8; 16]; MAX_SELECT_COLS],
        col_lens: [u8; MAX_SELECT_COLS],
        col_count: u8,
    },
    SortBy {
        col: [u8; 16],
        col_len: u8,
        descending: bool,
    },
    LimitHead {
        max_rows: u8,
    },
    CountAgg,
    PlumbTee {
        rule_id: u32,
        event_kind: u16,
    },
}

impl PipeStageSpec {
    #[must_use]
    pub const fn op_kind(&self) -> Option<PipeStageOpKind> {
        match self {
            Self::Empty => None,
            Self::FilterWhere { .. } => Some(PipeStageOpKind::FilterWhere),
            Self::ProjectSelect { .. } => Some(PipeStageOpKind::ProjectSelect),
            Self::SortBy { .. } => Some(PipeStageOpKind::SortBy),
            Self::LimitHead { .. } => Some(PipeStageOpKind::LimitHead),
            Self::CountAgg => Some(PipeStageOpKind::CountAgg),
            Self::PlumbTee { .. } => Some(PipeStageOpKind::PlumbTee),
        }
    }

    #[must_use]
    pub const fn filter_where(
        col_name: &str,
        cmp: PipeCmpOp,
        val_str: &str,
        val_u64: Option<u64>,
    ) -> Self {
        let (col, col_len) = copy_fixed_ascii::<16>(col_name);
        let (val_text, val_len) = copy_fixed_ascii::<32>(val_str);
        Self::FilterWhere {
            col,
            col_len,
            cmp,
            val_text,
            val_len,
            val_u64,
        }
    }

    #[must_use]
    pub const fn sort_by(col_name: &str, descending: bool) -> Self {
        let (col, col_len) = copy_fixed_ascii::<16>(col_name);
        Self::SortBy {
            col,
            col_len,
            descending,
        }
    }

    #[must_use]
    pub fn project_select(col_names: &[&str]) -> Self {
        let mut cols = [[0u8; 16]; MAX_SELECT_COLS];
        let mut col_lens = [0u8; MAX_SELECT_COLS];
        let count = col_names.len().min(MAX_SELECT_COLS);
        let mut i = 0usize;
        while i < count {
            let (b, l) = copy_fixed_ascii::<16>(col_names[i]);
            cols[i] = b;
            col_lens[i] = l;
            i += 1;
        }
        Self::ProjectSelect {
            cols,
            col_lens,
            col_count: count as u8,
        }
    }
}

pub(crate) fn ascii_slice(buf: &[u8], len: u8) -> &str {
    let n = usize::from(len).min(buf.len());
    core::str::from_utf8(&buf[..n]).unwrap_or("")
}

pub(crate) fn find_col_ci(
    table: &IdlResultTableV2,
    active_cols: &[u8],
    name: &str,
) -> Option<usize> {
    for &cidx in active_cols {
        let idx = usize::from(cidx);
        if table.columns[idx].title_str().eq_ignore_ascii_case(name) {
            return Some(idx);
        }
    }
    None
}

fn cell_numeric(cell: &IdlCellV2) -> Option<u64> {
    match *cell {
        IdlCellV2::U64(v) | IdlCellV2::Bytes(v) | IdlCellV2::DurationSecs(v) => Some(v),
        IdlCellV2::Hex32(v) => Some(u64::from(v)),
        _ => None,
    }
}

pub(crate) fn cell_matches(
    cell: &IdlCellV2,
    cmp: PipeCmpOp,
    val_str: &str,
    val_u64: Option<u64>,
) -> bool {
    if let (Some(lhs), Some(rhs)) = (cell_numeric(cell), val_u64) {
        return match cmp {
            PipeCmpOp::Eq => lhs == rhs,
            PipeCmpOp::Ne => lhs != rhs,
            PipeCmpOp::Lt => lhs < rhs,
            PipeCmpOp::Le => lhs <= rhs,
            PipeCmpOp::Gt => lhs > rhs,
            PipeCmpOp::Ge => lhs >= rhs,
            PipeCmpOp::Prefix | PipeCmpOp::Contains => false,
        };
    }
    let Some(txt) = cell.as_text() else {
        return false;
    };
    match cmp {
        PipeCmpOp::Eq => txt.eq_ignore_ascii_case(val_str),
        PipeCmpOp::Ne => !txt.eq_ignore_ascii_case(val_str),
        PipeCmpOp::Prefix => {
            txt.len() >= val_str.len()
                && txt.as_bytes()[..val_str.len()].eq_ignore_ascii_case(val_str.as_bytes())
        }
        PipeCmpOp::Contains => contains_ci(txt.as_bytes(), val_str.as_bytes()),
        PipeCmpOp::Lt => txt.as_bytes() < val_str.as_bytes(),
        PipeCmpOp::Le => txt.as_bytes() <= val_str.as_bytes(),
        PipeCmpOp::Gt => txt.as_bytes() > val_str.as_bytes(),
        PipeCmpOp::Ge => txt.as_bytes() >= val_str.as_bytes(),
    }
}

fn contains_ci(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > hay.len() {
        return false;
    }
    let last = hay.len() - needle.len();
    let mut i = 0usize;
    while i <= last {
        if hay[i..i + needle.len()].eq_ignore_ascii_case(needle) {
            return true;
        }
        i += 1;
    }
    false
}

pub(crate) fn cmp_cells(a: &IdlCellV2, b: &IdlCellV2) -> core::cmp::Ordering {
    if let (Some(x), Some(y)) = (cell_numeric(a), cell_numeric(b)) {
        return x.cmp(&y);
    }
    let sa = a.as_text().unwrap_or("");
    let sb = b.as_text().unwrap_or("");
    sa.as_bytes().cmp(sb.as_bytes())
}
