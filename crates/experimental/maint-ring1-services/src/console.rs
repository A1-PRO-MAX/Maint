//! Ring 2 Typed Command Console (`#![no_std]`, zero alloc):
//! parses finite-grammar commands locally into strongly-typed native operations.
//!
//! Raw command strings NEVER cross into Ring 1 or Ring 0. Shell metacharacters are rejected
//! at parse time with exact byte spans and zero kernel dispatch.

use maint_ring0_abi::constants::{
    RING0_DOMAIN_GOV, RING0_DOMAIN_NS, RING0_DOMAIN_STORAGE, RING0_OP_GOV_INSPECT,
    RING0_OP_NS_STAT, RING0_OP_STORAGE_CACHE_PLAN, RING0_OP_STORAGE_DISK_FORMAT,
    RING0_OP_STORAGE_POOL_INSPECT, RING0_OP_STORAGE_SNAPSHOT,
};
use maint_ring0_abi::error::KernelErrorCode;
use maint_ring0_abi::native_bus::{NativeOpKind, NativeOperationSpec};

use crate::catalog::ServiceCatalog;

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

/// Strongly-typed command output produced strictly in Ring 2 before any bus call.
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

/// Known static command vocabulary for Ring 2 finite-grammar parsing.
const COMMAND_TABLE: &[(&str, u16, u32, NativeOpKind)] = &[
    (
        "storage.cache.plan",
        RING0_DOMAIN_STORAGE,
        RING0_OP_STORAGE_CACHE_PLAN,
        NativeOpKind::Preview,
    ),
    (
        "storage.pool.inspect",
        RING0_DOMAIN_STORAGE,
        RING0_OP_STORAGE_POOL_INSPECT,
        NativeOpKind::Read,
    ),
    (
        "storage.object.snapshot",
        RING0_DOMAIN_STORAGE,
        RING0_OP_STORAGE_SNAPSHOT,
        NativeOpKind::Execute,
    ),
    (
        "storage.disk.format",
        RING0_DOMAIN_STORAGE,
        RING0_OP_STORAGE_DISK_FORMAT,
        NativeOpKind::Execute,
    ),
    (
        "gov.policy.inspect",
        RING0_DOMAIN_GOV,
        RING0_OP_GOV_INSPECT,
        NativeOpKind::Read,
    ),
    (
        "ns.mounts.stat",
        RING0_DOMAIN_NS,
        RING0_OP_NS_STAT,
        NativeOpKind::Read,
    ),
];

/// Reject control characters and forbidden shell metacharacters with exact byte offsets.
pub fn scan_forbidden_chars(input: &str) -> Result<(), ConsoleParseError> {
    let bytes = input.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b < 0x20 || b == 0x7F {
            return Err(ConsoleParseError {
                kind: ConsoleParseErrorKind::ControlCharForbidden,
                offset: i,
                len: 1,
            });
        }
        if matches!(b, b'|' | b';' | b'&' | b'`' | b'>' | b'<' | b'$') {
            return Err(ConsoleParseError {
                kind: ConsoleParseErrorKind::ShellMetacharForbidden,
                offset: i,
                len: 1,
            });
        }
    }
    Ok(())
}

/// Parse typed duration (`s`, `m`, `h`, `d`) into seconds with checked arithmetic.
pub fn parse_duration_secs(raw: &str) -> Option<u64> {
    let bytes = raw.as_bytes();
    let (&unit, digits) = bytes.split_last()?;
    if digits.is_empty() {
        return None;
    }
    let mut val = 0u64;
    for &b in digits {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    let mult: u64 = match unit {
        b's' => 1,
        b'm' => 60,
        b'h' => 3_600,
        b'd' => 86_400,
        _ => return None,
    };
    val.checked_mul(mult)
}

/// Parse typed IEC byte size (`B`, `KiB`, `MiB`, `GiB`, `TiB`) into bytes (checked).
pub fn parse_byte_size(raw: &str) -> Option<u64> {
    let (num_str, mult): (&str, u64) = if let Some(s) = raw.strip_suffix("TiB") {
        (s, 1u64 << 40)
    } else if let Some(s) = raw.strip_suffix("GiB") {
        (s, 1u64 << 30)
    } else if let Some(s) = raw.strip_suffix("MiB") {
        (s, 1u64 << 20)
    } else if let Some(s) = raw.strip_suffix("KiB") {
        (s, 1u64 << 10)
    } else {
        let s = raw.strip_suffix('B')?;
        (s, 1)
    };
    if num_str.is_empty() {
        return None;
    }
    let mut val = 0u64;
    for b in num_str.bytes() {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    val.checked_mul(mult)
}

fn parse_u64_ascii(raw: &str) -> Option<u64> {
    if raw.is_empty() {
        return None;
    }
    let mut val = 0u64;
    for b in raw.bytes() {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    Some(val)
}

fn reject_dup(present: bool, offset: usize, len: usize) -> Result<(), ConsoleParseError> {
    if present {
        return Err(ConsoleParseError {
            kind: ConsoleParseErrorKind::DuplicateFlag,
            offset,
            len,
        });
    }
    Ok(())
}

fn parse_err(kind: ConsoleParseErrorKind, offset: usize, len: usize) -> ConsoleParseError {
    ConsoleParseError { kind, offset, len }
}

fn next_ascii_token<'a>(input: &'a str, pos: &mut usize) -> Option<(usize, &'a str)> {
    let bytes = input.as_bytes();
    while *pos < bytes.len() && bytes[*pos].is_ascii_whitespace() {
        *pos += 1;
    }
    if *pos >= bytes.len() {
        return None;
    }
    let start = *pos;
    while *pos < bytes.len() && !bytes[*pos].is_ascii_whitespace() {
        *pos += 1;
    }
    let tok = input.get(start..*pos)?;
    Some((start, tok))
}

fn next_flag_val<'a>(
    input: &'a str,
    pos: &mut usize,
    flag: &str,
    f_off: usize,
) -> Result<(&'a str, usize), ConsoleParseError> {
    let (v_off, val) = next_ascii_token(input, pos)
        .ok_or_else(|| parse_err(ConsoleParseErrorKind::MissingFlagValue, f_off, flag.len()))?;
    if val.len() > MAX_FLAG_VALUE_BYTES {
        return Err(parse_err(
            ConsoleParseErrorKind::LineTooLong,
            v_off,
            val.len(),
        ));
    }
    Ok((val, v_off))
}

/// Parse a Ring 2 console command line strictly into a [`ParsedConsoleCommand`].
pub fn parse_typed_command(input: &str) -> Result<ParsedConsoleCommand, ConsoleParseError> {
    if input.len() > MAX_CONSOLE_LINE_BYTES {
        return Err(parse_err(
            ConsoleParseErrorKind::LineTooLong,
            MAX_CONSOLE_LINE_BYTES,
            input.len() - MAX_CONSOLE_LINE_BYTES,
        ));
    }
    scan_forbidden_chars(input)?;
    let mut pos = 0usize;
    let (head_offset, head) = next_ascii_token(input, &mut pos)
        .ok_or_else(|| parse_err(ConsoleParseErrorKind::EmptyInput, 0, 0))?;
    let &(_, domain_id, operation_id, op_kind) = COMMAND_TABLE
        .iter()
        .find(|&&(name, _, _, _)| name == head)
        .ok_or_else(|| {
            parse_err(
                ConsoleParseErrorKind::UnknownCommand,
                head_offset,
                head.len(),
            )
        })?;
    let mut cmd = ParsedConsoleCommand {
        domain_id,
        operation_id,
        op_kind,
        older_than_secs: None,
        limit_bytes: None,
        device_id: None,
        approval_id: None,
    };
    // Finite grammar defines 4 unique flags; bounding the outer scan at 8 iterations preserves
    // exact semantics (any 5th flag must already fail with DuplicateFlag or UnknownFlag).
    for _ in 0..8 {
        let Some((f_off, flag)) = next_ascii_token(input, &mut pos) else {
            break;
        };
        match flag {
            "--older-than" => {
                reject_dup(cmd.older_than_secs.is_some(), f_off, flag.len())?;
                let (val, v_off) = next_flag_val(input, &mut pos, flag, f_off)?;
                let secs = parse_duration_secs(val).ok_or_else(|| {
                    parse_err(ConsoleParseErrorKind::InvalidDuration, v_off, val.len())
                })?;
                cmd.older_than_secs = Some(secs);
            }
            "--limit" => {
                reject_dup(cmd.limit_bytes.is_some(), f_off, flag.len())?;
                let (val, v_off) = next_flag_val(input, &mut pos, flag, f_off)?;
                let bytes = parse_byte_size(val).ok_or_else(|| {
                    parse_err(ConsoleParseErrorKind::InvalidByteSize, v_off, val.len())
                })?;
                cmd.limit_bytes = Some(bytes);
            }
            "--device" => {
                reject_dup(cmd.device_id.is_some(), f_off, flag.len())?;
                let (val, v_off) = next_flag_val(input, &mut pos, flag, f_off)?;
                let parsed = parse_u64_ascii(val)
                    .and_then(|v| u16::try_from(v).ok())
                    .ok_or_else(|| {
                        parse_err(ConsoleParseErrorKind::InvalidInteger, v_off, val.len())
                    })?;
                cmd.device_id = Some(parsed);
            }
            "--approval-id" => {
                reject_dup(cmd.approval_id.is_some(), f_off, flag.len())?;
                let (val, v_off) = next_flag_val(input, &mut pos, flag, f_off)?;
                let parsed = parse_u64_ascii(val).ok_or_else(|| {
                    parse_err(ConsoleParseErrorKind::InvalidInteger, v_off, val.len())
                })?;
                cmd.approval_id = Some(parsed);
            }
            _ => {
                return Err(parse_err(
                    ConsoleParseErrorKind::UnknownFlag,
                    f_off,
                    flag.len(),
                ));
            }
        }
    }
    Ok(cmd)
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

/// Escape ASCII control characters (incl. ANSI ESC `0x1B`) before displaying output in Ring 2.
pub fn escape_control_chars(input: &[u8], out: &mut [u8]) -> Result<usize, KernelErrorCode> {
    let mut pos = 0usize;
    for &b in input {
        if b < 0x20 || b == 0x7F {
            if pos + 4 > out.len() {
                return Err(KernelErrorCode::BufferTooSmall);
            }
            let hex = b"0123456789ABCDEF";
            out[pos] = b'\\';
            out[pos + 1] = b'x';
            out[pos + 2] = hex[usize::from(b >> 4)];
            out[pos + 3] = hex[usize::from(b & 0x0F)];
            pos += 4;
        } else {
            if pos + 1 > out.len() {
                return Err(KernelErrorCode::BufferTooSmall);
            }
            out[pos] = b;
            pos += 1;
        }
    }
    Ok(pos)
}

/// Bounded session-local redacted console history (clears on principal switch or epoch change).
#[derive(Debug, Clone)]
pub struct ConsoleHistory<const N: usize = 16> {
    entries: [([u8; 48], u8); N],
    head: usize,
    len: usize,
    bound_session_badge: u64,
    bound_catalog_epoch: u64,
}

impl<const N: usize> Default for ConsoleHistory<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> ConsoleHistory<N> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [([0u8; 48], 0u8); N],
            head: 0,
            len: 0,
            bound_session_badge: 0,
            bound_catalog_epoch: 0,
        }
    }

    /// Zeroize and clear all recorded templates.
    pub fn clear(&mut self) {
        self.entries = [([0u8; 48], 0u8); N];
        self.head = 0;
        self.len = 0;
    }

    /// Clear history whenever the active principal session or catalog epoch changes (Plan E.1).
    pub fn sync_context(&mut self, session_badge: u64, catalog_epoch: u64) -> bool {
        if self.bound_session_badge != session_badge || self.bound_catalog_epoch != catalog_epoch {
            self.clear();
            self.bound_session_badge = session_badge;
            self.bound_catalog_epoch = catalog_epoch;
            return true;
        }
        false
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Record only the redacted command head (arguments/secrets are stripped).
    pub fn record_redacted_head(&mut self, command_head: &str) {
        if N == 0 {
            return;
        }
        let mut buf = [0u8; 48];
        let raw = command_head.as_bytes();
        let copy_len = raw.len().min(buf.len());
        buf[..copy_len].copy_from_slice(&raw[..copy_len]);
        let idx = (self.head + self.len) % N;
        if self.len == N {
            self.head = (self.head + 1) % N;
        } else {
            self.len += 1;
        }
        self.entries[idx] = (buf, copy_len as u8);
    }

    #[must_use]
    pub fn get(&self, index: usize) -> Option<&str> {
        if index >= self.len || N == 0 {
            return None;
        }
        let idx = (self.head + index) % N;
        let (buf, len) = &self.entries[idx];
        core::str::from_utf8(&buf[..usize::from(*len)]).ok()
    }
}
