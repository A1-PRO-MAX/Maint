//! Zero-heap ASCII cell/integer formatting helpers for `os-sysd-bin` stream replies.

use os_abi::idl::IdlCellV2;

pub(crate) fn copy_str(dst: &mut [u8], pos: usize, s: &str) -> usize {
    let b = s.as_bytes();
    let n = b.len().min(dst.len().saturating_sub(pos));
    dst[pos..pos + n].copy_from_slice(&b[..n]);
    pos + n
}

pub(crate) fn format_cell(dst: &mut [u8], pos: usize, cell: IdlCellV2) -> usize {
    match cell {
        IdlCellV2::Empty => copy_str(dst, pos, "-"),
        IdlCellV2::Bool(b) => copy_str(dst, pos, if b { "true" } else { "false" }),
        IdlCellV2::U64(v) => write_u64(dst, pos, v),
        IdlCellV2::Bytes(v) => {
            let p = write_u64(dst, pos, v);
            copy_str(dst, p, "B")
        }
        IdlCellV2::DurationSecs(v) => {
            let p = write_u64(dst, pos, v);
            copy_str(dst, p, "s")
        }
        IdlCellV2::Hex32(v) => {
            let p = copy_str(dst, pos, "0x");
            write_u64(dst, p, u64::from(v))
        }
        IdlCellV2::Status(st) => write_u64(dst, pos, u64::from(st.as_u16())),
        IdlCellV2::Text(bytes, len) => {
            let n = usize::from(len).min(bytes.len());
            let s = core::str::from_utf8(&bytes[..n]).unwrap_or("");
            copy_str(dst, pos, s)
        }
    }
}

pub(crate) fn write_u64(dst: &mut [u8], pos: usize, mut v: u64) -> usize {
    if pos >= dst.len() {
        return pos;
    }
    if v == 0 {
        dst[pos] = b'0';
        return pos + 1;
    }
    let mut tmp = [0u8; 20];
    let mut i = 20usize;
    while v > 0 && i > 0 {
        i -= 1;
        tmp[i] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    let n = (20 - i).min(dst.len() - pos);
    dst[pos..pos + n].copy_from_slice(&tmp[i..i + n]);
    pos + n
}
