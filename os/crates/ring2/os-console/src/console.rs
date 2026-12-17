//! Ring 2 Typed Command Console (`#![no_std]`, zero alloc):
//! parses finite-grammar commands locally into strongly-typed native operations using a
//! compile-time Eytzinger binary-search index and single-source `ParamSchema` bitmasks.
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

#[inline]
fn lookup_command_eytzinger(verb: &str) -> Option<&'static CmdHotSpec> {
    let n = EYTZINGER_CMD_ORDER.len();
    let mut k = 1usize;
    while k <= n {
        let idx = EYTZINGER_CMD_ORDER[k - 1];
        let spec = &COMMAND_SPECS[idx];
        match verb.as_bytes().cmp(spec.name.as_bytes()) {
            core::cmp::Ordering::Equal => return Some(spec),
            core::cmp::Ordering::Less => k *= 2,
            core::cmp::Ordering::Greater => k = k * 2 + 1,
        }
    }
    None
}

#[derive(Debug, Clone, Copy)]
enum ParamValueKind {
    DurationSecs,
    ByteSize,
    DeviceU16,
    ApprovalU64,
}

#[derive(Debug, Clone, Copy)]
struct ParamSchemaEntry {
    flag: &'static str,
    bit: u8,
    kind: ParamValueKind,
}

const PARAM_SCHEMA: [ParamSchemaEntry; 4] = [
    ParamSchemaEntry {
        flag: "--older-than",
        bit: FLAG_BIT_OLDER_THAN,
        kind: ParamValueKind::DurationSecs,
    },
    ParamSchemaEntry {
        flag: "--limit",
        bit: FLAG_BIT_LIMIT,
        kind: ParamValueKind::ByteSize,
    },
    ParamSchemaEntry {
        flag: "--device",
        bit: FLAG_BIT_DEVICE,
        kind: ParamValueKind::DeviceU16,
    },
    ParamSchemaEntry {
        flag: "--approval-id",
        bit: FLAG_BIT_APPROVAL_ID,
        kind: ParamValueKind::ApprovalU64,
    },
];

/// Scan raw input for forbidden shell metacharacters or terminal/ANSI control characters.
pub fn scan_forbidden_chars(input: &str) -> Result<(), ConsoleParseError> {
    for (idx, b) in input.bytes().enumerate() {
        if matches!(b, b'|' | b';' | b'&' | b'$' | b'`' | b'>' | b'<') {
            return Err(ConsoleParseError {
                kind: ConsoleParseErrorKind::ShellMetacharForbidden,
                offset: idx,
                len: 1,
            });
        }
        if b < 0x20 || b == 0x7F {
            return Err(ConsoleParseError {
                kind: ConsoleParseErrorKind::ControlCharForbidden,
                offset: idx,
                len: 1,
            });
        }
    }
    Ok(())
}

/// Parse bounded duration strings like `30d`, `12h`, `45m`, `60s`.
#[must_use]
pub fn parse_duration_secs(raw: &str) -> Option<u64> {
    if raw.len() < 2 || raw.len() > MAX_FLAG_VALUE_BYTES {
        return None;
    }
    let (num_s, unit) = raw.split_at(raw.len() - 1);
    let num: u64 = num_s.parse().ok()?;
    let mult = match unit {
        "s" => 1u64,
        "m" => 60,
        "h" => 3_600,
        "d" => 86_400,
        _ => return None,
    };
    num.checked_mul(mult)
}

/// Parse bounded byte sizes like `10GiB`, `256MiB`, `4KiB`, `512B`.
#[must_use]
pub fn parse_byte_size(raw: &str) -> Option<u64> {
    if raw.is_empty() || raw.len() > MAX_FLAG_VALUE_BYTES {
        return None;
    }
    let suffixes: [(&str, u64); 5] = [
        ("GiB", 1_073_741_824),
        ("MiB", 1_048_576),
        ("KiB", 1_024),
        ("GB", 1_000_000_000),
        ("B", 1),
    ];
    for (sfx, mult) in suffixes {
        if let Some(num_s) = raw.strip_suffix(sfx) {
            let num: u64 = num_s.parse().ok()?;
            return num.checked_mul(mult);
        }
    }
    raw.parse().ok()
}

fn next_token_span<'a>(input: &'a str, cursor: &mut usize) -> Option<(usize, &'a str)> {
    let bytes = input.as_bytes();
    while *cursor < bytes.len() && bytes[*cursor] == b' ' {
        *cursor += 1;
    }
    if *cursor >= bytes.len() {
        return None;
    }
    let start = *cursor;
    while *cursor < bytes.len() && bytes[*cursor] != b' ' {
        *cursor += 1;
    }
    Some((start, &input[start..*cursor]))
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
    let mut cursor = 0usize;
    let Some((cmd_off, cmd_verb)) = next_token_span(input, &mut cursor) else {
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

    while let Some((flag_off, flag)) = next_token_span(input, &mut cursor) {
        if !flag.starts_with("--") {
            return Err(ConsoleParseError {
                kind: ConsoleParseErrorKind::TrailingArgs,
                offset: flag_off,
                len: flag.len(),
            });
        }
        let Some(param) = PARAM_SCHEMA.iter().find(|p| p.flag == flag) else {
            return Err(ConsoleParseError {
                kind: ConsoleParseErrorKind::UnknownFlag,
                offset: flag_off,
                len: flag.len(),
            });
        };
        if (seen_flags & param.bit) != 0 {
            return Err(ConsoleParseError {
                kind: ConsoleParseErrorKind::DuplicateFlag,
                offset: flag_off,
                len: flag.len(),
            });
        }
        seen_flags |= param.bit;

        let Some((val_off, val)) = next_token_span(input, &mut cursor) else {
            return Err(ConsoleParseError {
                kind: ConsoleParseErrorKind::MissingFlagValue,
                offset: flag_off,
                len: flag.len(),
            });
        };
        match param.kind {
            ParamValueKind::DurationSecs => {
                out.older_than_secs = Some(parse_duration_secs(val).ok_or(ConsoleParseError {
                    kind: ConsoleParseErrorKind::InvalidDuration,
                    offset: val_off,
                    len: val.len(),
                })?);
            }
            ParamValueKind::ByteSize => {
                out.limit_bytes = Some(parse_byte_size(val).ok_or(ConsoleParseError {
                    kind: ConsoleParseErrorKind::InvalidByteSize,
                    offset: val_off,
                    len: val.len(),
                })?);
            }
            ParamValueKind::DeviceU16 => {
                out.device_id = Some(val.parse::<u16>().map_err(|_| ConsoleParseError {
                    kind: ConsoleParseErrorKind::InvalidInteger,
                    offset: val_off,
                    len: val.len(),
                })?);
            }
            ParamValueKind::ApprovalU64 => {
                out.approval_id = Some(val.parse::<u64>().map_err(|_| ConsoleParseError {
                    kind: ConsoleParseErrorKind::InvalidInteger,
                    offset: val_off,
                    len: val.len(),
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
