//! Ring 2 Typed Command Console (`#![no_std]`, zero alloc):
//! parses finite-grammar commands locally into strongly-typed native operations using a
//! compile-time Eytzinger binary-search index, 256-byte ASCII class LUT, and branchless decimal parser.
//!
//! Raw command strings NEVER cross into Ring 1 or Ring 0. Shell metacharacters are rejected
//! at parse time with exact byte spans and zero kernel dispatch.

use os_abi::constants::{
    RING0_DOMAIN_GOV, RING0_DOMAIN_NS, RING0_DOMAIN_STORAGE, RING0_OP_GOV_INSPECT,
    RING0_OP_NS_STAT, RING0_OP_STORAGE_CACHE_PLAN, RING0_OP_STORAGE_DISK_FORMAT,
    RING0_OP_STORAGE_POOL_INSPECT, RING0_OP_STORAGE_SNAPSHOT,
};
use os_abi::error::KernelErrorCode;
use os_abi::native_bus::{NativeOpKind, NativeOperationSpec};

use os_svc_bus::catalog::ServiceCatalog;

/// Maximum accepted input line length for Ring 2 finite-grammar console parsing.
pub const MAX_CONSOLE_LINE_BYTES: usize = 256;
/// Maximum accepted single flag value length.
pub const MAX_FLAG_VALUE_BYTES: usize = 32;

/// Concrete parse error with exact byte span inside the user's input line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsoleParseErrorKind {
    EmptyInput,
    LineTooLong,
    ShellMetacharForbidden,
    ControlCharForbidden,
    UnknownCommand,
    UnknownFlag,
    DuplicateFlag,
    MissingFlagValue,
    InvalidDuration,
    InvalidByteSize,
    InvalidInteger,
    TrailingArgs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsoleParseError {
    pub kind: ConsoleParseErrorKind,
    pub offset: usize,
    pub len: usize,
}

/// Strongly typed command produced by Ring 2 finite-grammar parser (zero raw command strings).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedConsoleCommand {
    pub domain_id: u16,
    pub operation_id: u32,
    pub op_kind: NativeOpKind,
    pub older_than_secs: Option<u64>,
    pub limit_bytes: Option<u64>,
    pub device_id: Option<u16>,
    pub approval_id: Option<u64>,
}

const FLAG_BIT_OLDER_THAN: u8 = 1 << 0;
const FLAG_BIT_LIMIT: u8 = 1 << 1;
const FLAG_BIT_DEVICE: u8 = 1 << 2;
const FLAG_BIT_APPROVAL_ID: u8 = 1 << 3;

const CHAR_OK: u8 = 0;
const CHAR_SHELL_META: u8 = 1;
const CHAR_CONTROL: u8 = 2;

const fn build_char_class_lut() -> [u8; 256] {
    let mut lut = [CHAR_OK; 256];
    let mut b = 0usize;
    while b < 256 {
        let ch = b as u8;
        if matches!(ch, b'|' | b';' | b'&' | b'$' | b'`' | b'>' | b'<') {
            lut[b] = CHAR_SHELL_META;
        } else if ch < 0x20 || ch == 0x7F {
            lut[b] = CHAR_CONTROL;
        }
        b += 1;
    }
    lut
}

static CHAR_CLASS_LUT: [u8; 256] = build_char_class_lut();

#[derive(Debug, Clone, Copy)]
struct CmdHotSpec {
    name: &'static str,
    domain_id: u16,
    operation_id: u32,
    op_kind: NativeOpKind,
}

/// Strictly lexicographically sorted static command vocabulary (`ParamSchema`-bound).
const COMMAND_SPECS: [CmdHotSpec; 6] = [
    CmdHotSpec {
        name: "gov.policy.inspect",
        domain_id: RING0_DOMAIN_GOV,
        operation_id: RING0_OP_GOV_INSPECT,
        op_kind: NativeOpKind::Read,
    },
    CmdHotSpec {
        name: "ns.mounts.stat",
        domain_id: RING0_DOMAIN_NS,
        operation_id: RING0_OP_NS_STAT,
        op_kind: NativeOpKind::Read,
    },
    CmdHotSpec {
        name: "storage.cache.plan",
        domain_id: RING0_DOMAIN_STORAGE,
        operation_id: RING0_OP_STORAGE_CACHE_PLAN,
        op_kind: NativeOpKind::Preview,
    },
    CmdHotSpec {
        name: "storage.disk.format",
        domain_id: RING0_DOMAIN_STORAGE,
        operation_id: RING0_OP_STORAGE_DISK_FORMAT,
        op_kind: NativeOpKind::Execute,
    },
    CmdHotSpec {
        name: "storage.object.snapshot",
        domain_id: RING0_DOMAIN_STORAGE,
        operation_id: RING0_OP_STORAGE_SNAPSHOT,
        op_kind: NativeOpKind::Execute,
    },
    CmdHotSpec {
        name: "storage.pool.inspect",
        domain_id: RING0_DOMAIN_STORAGE,
        operation_id: RING0_OP_STORAGE_POOL_INSPECT,
        op_kind: NativeOpKind::Read,
    },
];

const fn const_bytes_lt(a: &[u8], b: &[u8]) -> bool {
    let min_len = if a.len() < b.len() { a.len() } else { b.len() };
    let mut i = 0usize;
    while i < min_len {
        if a[i] != b[i] {
            return a[i] < b[i];
        }
        i += 1;
    }
    a.len() < b.len()
}

const fn build_eytzinger_order<const N: usize>() -> [usize; N] {
    const fn place(out: &mut [usize], n: usize, mut i: usize, k: usize) -> usize {
        if k <= n {
            i = place(out, n, i, k * 2);
            out[k - 1] = i;
            i += 1;
            i = place(out, n, i, k * 2 + 1);
        }
        i
    }
    let mut out = [0usize; N];
    let _ = place(&mut out, N, 0, 1);
    out
}

const EYTZINGER_CMD_ORDER: [usize; 6] = build_eytzinger_order::<6>();

const _: () = {
    let mut i = 1usize;
    while i < COMMAND_SPECS.len() {
        assert!(const_bytes_lt(
            COMMAND_SPECS[i - 1].name.as_bytes(),
            COMMAND_SPECS[i].name.as_bytes()
        ));
        i += 1;
    }
};

#[inline(always)]
fn lookup_command_eytzinger(verb: &[u8]) -> Option<&'static CmdHotSpec> {
    let n = EYTZINGER_CMD_ORDER.len();
    let mut k = 1usize;
    while k <= n {
        let idx = EYTZINGER_CMD_ORDER[k - 1];
        let spec = &COMMAND_SPECS[idx];
        match verb.cmp(spec.name.as_bytes()) {
            core::cmp::Ordering::Equal => return Some(spec),
            core::cmp::Ordering::Less => k *= 2,
            core::cmp::Ordering::Greater => k = k * 2 + 1,
        }
    }
    None
}

#[inline(always)]
fn parse_ascii_u64(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() || bytes.len() > 20 {
        return None;
    }
    let mut acc = 0u64;
    for &b in bytes {
        let d = b.wrapping_sub(b'0');
        if d > 9 {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u64::from(d))?;
    }
    Some(acc)
}

#[inline(always)]
fn parse_ascii_u16(bytes: &[u8]) -> Option<u16> {
    let v = parse_ascii_u64(bytes)?;
    u16::try_from(v).ok()
}

/// Scan raw input for forbidden shell metacharacters or terminal/ANSI control characters (LUT).
#[inline]
pub fn scan_forbidden_chars(input: &str) -> Result<(), ConsoleParseError> {
    let bytes = input.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() {
        let cls = CHAR_CLASS_LUT[usize::from(bytes[idx])];
        if cls != CHAR_OK {
            return Err(ConsoleParseError {
                kind: if cls == CHAR_SHELL_META {
                    ConsoleParseErrorKind::ShellMetacharForbidden
                } else {
                    ConsoleParseErrorKind::ControlCharForbidden
                },
                offset: idx,
                len: 1,
            });
        }
        idx += 1;
    }
    Ok(())
}

/// Parse bounded duration strings like `30d`, `12h`, `45m`, `60s`.
#[inline]
#[must_use]
pub fn parse_duration_secs(raw: &str) -> Option<u64> {
    let bytes = raw.as_bytes();
    if bytes.len() < 2 || bytes.len() > MAX_FLAG_VALUE_BYTES {
        return None;
    }
    let mult = match bytes[bytes.len() - 1] {
        b's' => 1u64,
        b'm' => 60,
        b'h' => 3_600,
        b'd' => 86_400,
        _ => return None,
    };
    parse_ascii_u64(&bytes[..bytes.len() - 1])?.checked_mul(mult)
}

/// Parse bounded byte sizes like `10GiB`, `256MiB`, `4KiB`, `512B`.
#[inline]
#[must_use]
pub fn parse_byte_size(raw: &str) -> Option<u64> {
    let bytes = raw.as_bytes();
    let len = bytes.len();
    if len == 0 || len > MAX_FLAG_VALUE_BYTES {
        return None;
    }
    let last = bytes[len - 1];
    if last.is_ascii_digit() {
        return parse_ascii_u64(bytes);
    }
    if last != b'B' {
        return None;
    }
    if len >= 4 && bytes[len - 2] == b'i' {
        let mult = match bytes[len - 3] {
            b'G' => 1_073_741_824u64,
            b'M' => 1_048_576,
            b'K' => 1_024,
            _ => return None,
        };
        return parse_ascii_u64(&bytes[..len - 3])?.checked_mul(mult);
    }
    if len >= 3 && bytes[len - 2] == b'G' {
        return parse_ascii_u64(&bytes[..len - 2])?.checked_mul(1_000_000_000);
    }
    parse_ascii_u64(&bytes[..len - 1])
}

#[inline(always)]
fn next_token_span<'a>(bytes: &'a [u8], cursor: &mut usize) -> Option<(usize, &'a [u8])> {
    let len = bytes.len();
    let mut pos = *cursor;
    while pos < len && bytes[pos] == b' ' {
        pos += 1;
    }
    if pos >= len {
        *cursor = pos;
        return None;
    }
    let start = pos;
    while pos < len && bytes[pos] != b' ' {
        pos += 1;
    }
    *cursor = pos;
    Some((start, &bytes[start..pos]))
}

/// Parse one finite-grammar Ring 2 command without allocation or shell execution.
pub fn parse_typed_command(input: &str) -> Result<ParsedConsoleCommand, ConsoleParseError> {
    if input.len() > MAX_CONSOLE_LINE_BYTES {
        return Err(ConsoleParseError {
            kind: ConsoleParseErrorKind::LineTooLong,
            offset: MAX_CONSOLE_LINE_BYTES,
            len: input.len() - MAX_CONSOLE_LINE_BYTES,
        });
    }
    scan_forbidden_chars(input)?;
    let bytes = input.as_bytes();
    let mut cursor = 0usize;
    let Some((cmd_off, cmd_verb)) = next_token_span(bytes, &mut cursor) else {
        return Err(ConsoleParseError {
            kind: ConsoleParseErrorKind::EmptyInput,
            offset: 0,
            len: 0,
        });
    };
    let Some(spec) = lookup_command_eytzinger(cmd_verb) else {
        return Err(ConsoleParseError {
            kind: ConsoleParseErrorKind::UnknownCommand,
            offset: cmd_off,
            len: cmd_verb.len(),
        });
    };

    let mut out = ParsedConsoleCommand {
        domain_id: spec.domain_id,
        operation_id: spec.operation_id,
        op_kind: spec.op_kind,
        older_than_secs: None,
        limit_bytes: None,
        device_id: None,
        approval_id: None,
    };
    let mut seen_flags = 0u8;

    while let Some((flag_off, flag)) = next_token_span(bytes, &mut cursor) {
        if flag.len() < 2 || flag[0] != b'-' || flag[1] != b'-' {
            return Err(ConsoleParseError {
                kind: ConsoleParseErrorKind::TrailingArgs,
                offset: flag_off,
                len: flag.len(),
            });
        }
        let bit = match flag {
            b"--older-than" => FLAG_BIT_OLDER_THAN,
            b"--limit" => FLAG_BIT_LIMIT,
            b"--device" => FLAG_BIT_DEVICE,
            b"--approval-id" => FLAG_BIT_APPROVAL_ID,
            _ => {
                return Err(ConsoleParseError {
                    kind: ConsoleParseErrorKind::UnknownFlag,
                    offset: flag_off,
                    len: flag.len(),
                });
            }
        };
        if (seen_flags & bit) != 0 {
            return Err(ConsoleParseError {
                kind: ConsoleParseErrorKind::DuplicateFlag,
                offset: flag_off,
                len: flag.len(),
            });
        }
        seen_flags |= bit;

        let Some((val_off, val_bytes)) = next_token_span(bytes, &mut cursor) else {
            return Err(ConsoleParseError {
                kind: ConsoleParseErrorKind::MissingFlagValue,
                offset: flag_off,
                len: flag.len(),
            });
        };
        let val = &input[val_off..val_off + val_bytes.len()];
        match bit {
            FLAG_BIT_OLDER_THAN => {
                out.older_than_secs = Some(parse_duration_secs(val).ok_or(ConsoleParseError {
                    kind: ConsoleParseErrorKind::InvalidDuration,
                    offset: val_off,
                    len: val_bytes.len(),
                })?);
            }
            FLAG_BIT_LIMIT => {
                out.limit_bytes = Some(parse_byte_size(val).ok_or(ConsoleParseError {
                    kind: ConsoleParseErrorKind::InvalidByteSize,
                    offset: val_off,
                    len: val_bytes.len(),
                })?);
            }
            FLAG_BIT_DEVICE => {
                out.device_id = Some(parse_ascii_u16(val_bytes).ok_or(ConsoleParseError {
                    kind: ConsoleParseErrorKind::InvalidInteger,
                    offset: val_off,
                    len: val_bytes.len(),
                })?);
            }
            _ => {
                out.approval_id = Some(parse_ascii_u64(val_bytes).ok_or(ConsoleParseError {
                    kind: ConsoleParseErrorKind::InvalidInteger,
                    offset: val_off,
                    len: val_bytes.len(),
                })?);
            }
        }
    }
    Ok(out)
}

/// Capability-scoped Tab completion against the live Ring 1 [`ServiceCatalog`] (zero temp buffer).
pub fn complete_command_prefix<const S: usize>(
    prefix: &str,
    catalog: &ServiceCatalog<S>,
    session_badge: u64,
    max_tier: u8,
    held_rights: u32,
    out: &mut [NativeOperationSpec],
) -> Result<usize, KernelErrorCode> {
    catalog.discover_by_prefix(session_badge, max_tier, held_rights, prefix, out)
}

pub use crate::console_history::{ConsoleHistory, escape_control_chars};
