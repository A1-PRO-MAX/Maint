//! Live semantic syntax highlighter, zero-blocking inline ghost & F2 ListView predictor,
//! secret-redacting history guard, and compact namespace path folding (`#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap).

use os_abi::catalog_view::CatalogProjectionView;
use os_abi::color_abi::{
    PAL_TOK_COMMAND, PAL_TOK_DURATION, PAL_TOK_ERROR, PAL_TOK_NUMBER, PAL_TOK_PARAM,
    PAL_TOK_STRING, PAL_TOK_TYPE,
};

use crate::console::{
    next_token_span, parse_ascii_u64, parse_byte_size, parse_duration_secs, scan_forbidden_chars,
};
use crate::console_history::ConsoleHistory;

/// One colored byte span inside the active command input line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StyledTokenSpan {
    pub start: u16,
    pub len: u16,
    pub pal_fg: u8,
}

/// Active prediction presentation mode toggled via `F2`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PredictionViewMode {
    #[default]
    Inline = 0,
    ListView = 1,
}

impl PredictionViewMode {
    #[must_use]
    pub const fn toggle(self) -> Self {
        match self {
            Self::Inline => Self::ListView,
            Self::ListView => Self::Inline,
        }
    }
}

/// Bounded zero-heap prediction output (inline ghost suffix + up to 6 ListView candidates).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PredictionResult {
    pub ghost_buf: [u8; 64],
    pub ghost_len: u8,
    pub list_count: u8,
    pub list_items: [[u8; 48]; 6],
    pub list_lens: [u8; 6],
}

impl Default for PredictionResult {
    fn default() -> Self {
        Self::empty()
    }
}

impl PredictionResult {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            ghost_buf: [0u8; 64],
            ghost_len: 0,
            list_count: 0,
            list_items: [[0u8; 48]; 6],
            list_lens: [0u8; 6],
        }
    }

    #[must_use]
    pub fn ghost_suffix(&self) -> &str {
        let end = usize::from(self.ghost_len).min(self.ghost_buf.len());
        core::str::from_utf8(&self.ghost_buf[..end]).unwrap_or("")
    }

    #[must_use]
    pub fn list_item(&self, idx: usize) -> Option<&str> {
        if idx >= usize::from(self.list_count) || idx >= 6 {
            return None;
        }
        let end = usize::from(self.list_lens[idx]).min(48);
        core::str::from_utf8(&self.list_items[idx][..end]).ok()
    }
}

/// Single-pass zero-alloc capability-scoped semantic syntax highlighter driven strictly by
/// Ring 1-projected [`CatalogProjectionView`] (never leaks unauthorized verb existence).
pub fn highlight_input_line<const CAP: usize>(
    input: &str,
    catalog: &CatalogProjectionView<CAP>,
    max_tier: u8,
    held_rights: u32,
    out: &mut [StyledTokenSpan],
) -> usize {
    let bytes = input.as_bytes();
    let mut cursor = 0usize;
    let mut count = 0usize;
    let mut active_contract = None;
    let mut in_pipeline = false;
    let mut expect_stage_op = false;
    let mut in_where_stage = false;

    while let Some((off, tok)) = next_token_span(bytes, &mut cursor) {
        if count >= out.len() {
            break;
        }
        let tok_str = core::str::from_utf8(tok).unwrap_or("");
        let pal = if tok == b"|>" {
            in_pipeline = true;
            expect_stage_op = true;
            in_where_stage = false;
            PAL_TOK_TYPE
        } else if in_pipeline && expect_stage_op {
            expect_stage_op = false;
            let is_stage = tok_str.eq_ignore_ascii_case("where")
                || tok_str.eq_ignore_ascii_case("select")
                || tok_str.eq_ignore_ascii_case("sort")
                || tok_str.eq_ignore_ascii_case("limit")
                || tok_str.eq_ignore_ascii_case("count")
                || tok_str.eq_ignore_ascii_case("plumb");
            in_where_stage = tok_str.eq_ignore_ascii_case("where");
            if is_stage {
                PAL_TOK_COMMAND
            } else {
                PAL_TOK_ERROR
            }
        } else if in_where_stage
            && matches!(
                tok,
                b"==" | b"=" | b"!=" | b"<" | b"<=" | b">" | b">=" | b"prefix" | b"contains"
            )
        {
            PAL_TOK_TYPE
        } else if scan_forbidden_chars(tok_str).is_err() {
            PAL_TOK_ERROR
        } else if count == 0 {
            if let Some(c) = catalog.lookup_by_name(tok_str)
                && c.required_tier <= max_tier
                && (held_rights & c.required_cap_rights) == c.required_cap_rights
            {
                active_contract = Some(c);
                PAL_TOK_COMMAND
            } else {
                let mut prefix_hit = false;
                catalog.for_each_scoped(max_tier, held_rights, tok_str, |_| {
                    prefix_hit = true;
                    false
                });
                if prefix_hit {
                    PAL_TOK_TYPE
                } else {
                    PAL_TOK_ERROR
                }
            }
        } else if tok.starts_with(b"--") {
            let fname = &tok_str[2..];
            let valid_param = active_contract.is_some_and(|c| {
                c.active_params()
                    .iter()
                    .any(|p| p.name_str() == fname || p.name_str().starts_with(fname))
            });
            if valid_param {
                PAL_TOK_PARAM
            } else {
                PAL_TOK_ERROR
            }
        } else if parse_duration_secs(tok_str).is_some() {
            PAL_TOK_DURATION
        } else if parse_ascii_u64(tok).is_some() || parse_byte_size(tok_str).is_some() {
            PAL_TOK_NUMBER
        } else {
            PAL_TOK_STRING
        };
        out[count] = StyledTokenSpan {
            start: off as u16,
            len: tok.len() as u16,
            pal_fg: pal,
        };
        count += 1;
    }
    count
}

/// Secret-redacting history guard: returns true if the line contains sensitive keywords/tokens
/// and must NOT be persisted in plaintext history.
#[must_use]
pub fn is_sensitive_history_line(line: &str) -> bool {
    let b = line.as_bytes();
    contains_ascii_ci(b, b"secret")
        || contains_ascii_ci(b, b"password")
        || contains_ascii_ci(b, b"token")
        || contains_ascii_ci(b, b"apikey")
        || contains_ascii_ci(b, b"bearer")
        || contains_ascii_ci(b, b"nonce")
        || contains_ascii_ci(b, b"approval-id")
}

fn contains_ascii_ci(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    let last = haystack.len() - needle.len();
    let mut i = 0usize;
    while i <= last {
        if haystack[i..i + needle.len()].eq_ignore_ascii_case(needle) {
            return true;
        }
        i += 1;
    }
    false
}

/// Compute zero-blocking inline ghost suffix and up to 6 ListView candidates scoped by
/// principal capabilities and redacted history.
#[must_use]
pub fn compute_predictions<const CAP: usize, const HIST: usize>(
    input: &str,
    catalog: &CatalogProjectionView<CAP>,
    history: &ConsoleHistory<HIST>,
    max_tier: u8,
    held_rights: u32,
) -> PredictionResult {
    let mut res = PredictionResult::empty();
    if input.is_empty() || input.contains(' ') {
        return res;
    }
    // 1. Prefer most-recent history command matching prefix for inline ghost prediction.
    for i in (0..history.len()).rev() {
        if let Some(entry) = history.get(i)
            && entry.len() > input.len()
            && entry.starts_with(input)
        {
            let suffix = &entry.as_bytes()[input.len()..];
            let n = suffix.len().min(res.ghost_buf.len());
            res.ghost_buf[..n].copy_from_slice(&suffix[..n]);
            res.ghost_len = n as u8;
            break;
        }
    }
    // 2. Gather capability-scoped IDL matches for ListView and fallback ghost.
    catalog.for_each_scoped(max_tier, held_rights, input, |c| {
        let name = c.name_str();
        if res.ghost_len == 0 && name.len() > input.len() {
            let suffix = &name.as_bytes()[input.len()..];
            let n = suffix.len().min(res.ghost_buf.len());
            res.ghost_buf[..n].copy_from_slice(&suffix[..n]);
            res.ghost_len = n as u8;
        }
        let idx = usize::from(res.list_count);
        if idx < 6 {
            let nb = name.as_bytes();
            let n = nb.len().min(48);
            res.list_items[idx][..n].copy_from_slice(&nb[..n]);
            res.list_lens[idx] = n as u8;
            res.list_count += 1;
        }
        usize::from(res.list_count) < 6
    });
    res
}

/// Fold a native namespace URI into compact form:
/// e.g., `kern.storage://system/pool/cache` -> `kern.storage://..\cache`.
pub fn format_compact_ns_path(uri: &str, out: &mut [u8]) -> usize {
    let b = uri.as_bytes();
    let Some(scheme_pos) = find_subslice(b, b"://") else {
        let n = b.len().min(out.len());
        out[..n].copy_from_slice(&b[..n]);
        return n;
    };
    let rest_start = scheme_pos + 3;
    let rest = &b[rest_start..];
    let mut last_slash = None;
    let mut slashes = 0usize;
    for (i, &ch) in rest.iter().enumerate() {
        if ch == b'/' {
            slashes += 1;
            last_slash = Some(i);
        }
    }
    if slashes == 0 {
        let n = b.len().min(out.len());
        out[..n].copy_from_slice(&b[..n]);
        return n;
    }
    let mut pos = 0usize;
    let prefix = &b[..rest_start];
    let pn = prefix.len().min(out.len());
    out[..pn].copy_from_slice(&prefix[..pn]);
    pos += pn;
    let dots = b"..\\";
    let dn = dots.len().min(out.len().saturating_sub(pos));
    out[pos..pos + dn].copy_from_slice(&dots[..dn]);
    pos += dn;
    if let Some(ls) = last_slash {
        let tail = &rest[ls + 1..];
        let tn = tail.len().min(out.len().saturating_sub(pos));
        out[pos..pos + tn].copy_from_slice(&tail[..tn]);
        pos += tn;
    }
    pos
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    let last = haystack.len() - needle.len();
    let mut i = 0usize;
    while i <= last {
        if &haystack[i..i + needle.len()] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}
