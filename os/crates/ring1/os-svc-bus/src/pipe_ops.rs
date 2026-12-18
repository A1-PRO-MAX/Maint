//! Strongly-typed Plan 9 pipeline stage spec & zero-copy cell comparison helpers
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).

use os_abi::idl::{IdlCellV2, IdlResultTableV2};
pub use os_abi::pipe_stage_abi::{MAX_SELECT_COLS, PipeStageSpec};
use os_abi::pipeline_abi::PipeCmpOp;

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
