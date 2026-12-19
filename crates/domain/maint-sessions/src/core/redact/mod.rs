mod boilerplate;
mod scanners;

pub use boilerplate::{strip_boilerplate, strip_media_bloat};
pub use scanners::{
    for_each_md_heading, for_each_rel_file, for_each_symbol_err, for_each_win_path,
    redact_query_secrets,
};

use maint_core::FastHashSet;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const DISTILL_SCHEMA_VERSION: u32 = 3;

#[inline]
pub(super) fn starts_with_ascii_ci(haystack: &[u8], prefix: &[u8]) -> bool {
    haystack
        .get(..prefix.len())
        .is_some_and(|s| s.eq_ignore_ascii_case(prefix))
}

#[inline]
pub(super) fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

pub(super) fn find_ascii_ci(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    let first_lo = needle[0].to_ascii_lowercase();
    let first_hi = needle[0].to_ascii_uppercase();
    let limit = haystack.len() - needle.len();
    for i in 0..=limit {
        let b = haystack[i];
        if (b == first_lo || b == first_hi)
            && haystack[i..i + needle.len()].eq_ignore_ascii_case(needle)
        {
            return Some(i);
        }
    }
    None
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolCallSummary {
    pub tool: Box<str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<Box<str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<Box<str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub err: Option<Box<str>>,
}

#[must_use]
pub fn summarize_tool_call(
    name: &str,
    args_val: Option<&Value>,
    status: &str,
    error_text: &str,
) -> ToolCallSummary {
    let t_name = redact_secret_text(if name.is_empty() { "tool" } else { name }, 48, true);
    let mut target: Option<String> = None;
    if let Some(val) = args_val {
        if let Some(obj) = val.as_object() {
            if let Some(edits) = obj.get("edits").and_then(Value::as_array) {
                // INTEROP_EXTERNAL: external agent tool arguments vary between `path` and `Path`.
                let first_p = edits
                    .first()
                    .and_then(|e| e.get("path").or_else(|| e.get("Path")))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let s = if first_p.is_empty() {
                    format!("{} edit(s)", edits.len())
                } else {
                    format!("{} edit(s): {first_p}", edits.len())
                };
                target = Some(redact_secret_text(&s, 120, true));
            // INTEROP_EXTERNAL: external command runner tool args accept `{command}` object or string entry.
            } else if let Some(cmds) = obj.get("commands").and_then(Value::as_array) {
                let first_c = cmds
                    .first()
                    .and_then(|c| c.get("command").or_else(|| c.as_str().map(|_| c)))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let s = if first_c.is_empty() {
                    format!("{} cmd(s)", cmds.len())
                } else {
                    format!("{} cmd(s): {first_c}", cmds.len())
                };
                target = Some(redact_secret_text(&s, 120, true));
            } else if let Some(qs) = obj.get("queries").and_then(Value::as_array) {
                let first_q = qs
                    .first()
                    .and_then(|q| q.get("pattern"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let s = if first_q.is_empty() {
                    format!("{} query(ies)", qs.len())
                } else {
                    format!("{} query(ies): {first_q}", qs.len())
                };
                target = Some(redact_secret_text(&s, 120, true));
            // INTEROP_EXTERNAL: external batch file-tool logs accept `paths`, `outlines`, or `lineRanges`.
            } else if let Some(ps) = obj
                .get("paths")
                .or_else(|| obj.get("outlines"))
                .or_else(|| obj.get("lineRanges"))
                .and_then(Value::as_array)
            {
                let first_p = ps.first().and_then(Value::as_str).unwrap_or("");
                let s = if first_p.is_empty() {
                    format!("{} path(s)", ps.len())
                } else {
                    format!("{} path(s): {first_p}", ps.len())
                };
                target = Some(redact_secret_text(&s, 120, true));
            }
            if target.is_none() {
                for k in [
                    "CommandLine",
                    "command",
                    "Path",
                    "AbsolutePath",
                    "TargetFile",
                    "SearchPath",
                    "path",
                    "file",
                    "Query",
                    "query",
                    "pattern",
                    "Description",
                    "Role",
                ] {
                    if let Some(v) = obj.get(k) {
                        let s = match v {
                            Value::String(st) => st.clone(),
                            _ => v.to_string(),
                        };
                        if !s.is_empty() && s != "null" {
                            target = Some(redact_secret_text(&s, 120, true));
                            break;
                        }
                    }
                }
            }
            if target.is_none() {
                for (k, v) in obj {
                    if matches!(
                        k.as_str(),
                        "CodeContent"
                            | "Replacement"
                            | "Target"
                            | "Content"
                            | "content"
                            | "OldString"
                            | "NewString"
                            | "Script"
                            | "diff"
                            | "patch"
                    ) {
                        continue;
                    }
                    let s = match v {
                        Value::String(st) => st.clone(),
                        Value::Number(n) => n.to_string(),
                        Value::Bool(b) => b.to_string(),
                        _ => String::new(),
                    };
                    if !s.is_empty() {
                        target = Some(format!("{k}={}", redact_secret_text(&s, 90, true)));
                        break;
                    }
                }
            }
        } else if let Some(s) = val.as_str()
            && !s.is_empty()
        {
            target = Some(redact_secret_text(s, 120, true));
        }
    }
    let st_opt = if status.is_empty() {
        None
    } else {
        Some(status.chars().take(24).collect())
    };
    let err_opt = if error_text.is_empty() {
        None
    } else {
        Some(redact_secret_text(
            &strip_media_bloat(error_text),
            160,
            true,
        ))
    };
    ToolCallSummary {
        tool: t_name.into_boxed_str(),
        target: target.map(String::into_boxed_str),
        status: st_opt.map(String::into_boxed_str),
        err: err_opt.map(String::into_boxed_str),
    }
}

#[derive(Debug, Clone, Default)]
pub struct RawTurn {
    pub role: String,
    pub ts: String,
    pub model: String,
    pub text: String,
    pub tools: Vec<ToolCallSummary>,
    pub has_error: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompactTurn {
    pub i: usize,
    pub role: Box<str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ts: Option<Box<str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<Box<str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<Box<str>>,
    #[serde(skip_serializing_if = "slice_is_empty", default)]
    pub tools: Box<[ToolCallSummary]>,
    #[serde(
        rename = "hasError",
        skip_serializing_if = "std::ops::Not::not",
        default
    )]
    pub has_error: bool,
}

#[inline]
fn slice_is_empty<T>(s: &[T]) -> bool {
    s.is_empty()
}

#[inline]
fn prefix_chars_slice(s: &str, max_chars: usize) -> &str {
    match s.char_indices().nth(max_chars) {
        Some((idx, _)) => &s[..idx],
        None => s,
    }
}

#[must_use]
pub fn redact_secret_text(s: &str, limit: usize, collapse_ws: bool) -> String {
    if s.is_empty() {
        return String::new();
    }
    let redacted = maint_core::redaction::redact_text_cow(s);
    let q_clean = redact_query_secrets(redacted.as_ref());
    let norm = if collapse_ws {
        collapse_ws_trimmed(q_clean.as_ref())
    } else {
        q_clean.trim().to_owned()
    };
    maint_core::truncate_chars_ellipsis(&norm, limit)
}

fn collapse_ws_trimmed(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(512));
    for part in s.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(part);
    }
    out
}

/// Deduplicate prompt preambles, keep head + mid errors + tail within bounds (`compact_dialogue_turns`).
#[must_use]
pub fn compact_dialogue_turns(
    raw_turns: &[RawTurn],
    max_turns: usize,
    max_total_chars: usize,
) -> Vec<CompactTurn> {
    if raw_turns.is_empty() {
        return Vec::new();
    }
    let mut seen_hashes: FastHashSet<(u8, [u32; 5])> =
        FastHashSet::with_capacity_and_hasher(raw_turns.len().min(64), Default::default());
    let mut cleaned: Vec<CompactTurn> = Vec::with_capacity(raw_turns.len());
    for t in raw_turns {
        let role_str = if t.role.is_empty() {
            "agent"
        } else {
            t.role.as_str()
        };
        let stripped = strip_boilerplate(&t.text);
        let mut txt = redact_secret_text(&stripped, 1400, false);
        let tools_len = t.tools.len().min(6);
        if txt.is_empty() && tools_len == 0 {
            continue;
        }
        if txt.len() > 120 && txt.chars().count() > 120 {
            let pfx = prefix_chars_slice(&txt, 320);
            let role_tag = role_str.as_bytes().first().copied().unwrap_or(0);
            let words = maint_core::redaction::sha1_words(pfx);
            if !seen_hashes.insert((role_tag, words)) {
                let head_end = prefix_chars_slice(&txt, 140).len();
                txt.truncate(head_end);
                txt.push_str(" [dedup-preamble]");
            }
        }
        let tools: Box<[ToolCallSummary]> = if tools_len == 0 {
            Box::new([])
        } else {
            t.tools[..tools_len].to_vec().into_boxed_slice()
        };
        cleaned.push(CompactTurn {
            i: cleaned.len(),
            role: Box::from(role_str),
            ts: if t.ts.is_empty() {
                None
            } else {
                Some(Box::from(prefix_chars_slice(&t.ts, 25)))
            },
            model: if t.model.is_empty() {
                None
            } else {
                Some(Box::from(prefix_chars_slice(&t.model, 48)))
            },
            text: if txt.is_empty() {
                None
            } else {
                Some(txt.into_boxed_str())
            },
            tools,
            has_error: t.has_error,
        });
    }

    let mut kept = if cleaned.len() <= max_turns {
        cleaned
    } else {
        let total_len = cleaned.len();
        let head_n = 10.min(total_len);
        let tail_n = max_turns.saturating_sub(head_n);
        let mid_end = total_len.saturating_sub(tail_n);
        let mut mid_err_indices = [0usize; 6];
        let mut mid_err_cnt = 0usize;
        for (idx, item) in cleaned.iter().enumerate().take(mid_end).skip(head_n) {
            if item.has_error {
                mid_err_indices[mid_err_cnt] = idx;
                mid_err_cnt += 1;
                if mid_err_cnt == 6 {
                    break;
                }
            }
        }
        let tail_budget = tail_n.saturating_sub(mid_err_cnt).max(8);
        let tail_start = total_len.saturating_sub(tail_budget).max(head_n);
        let mut combined =
            Vec::with_capacity(head_n + mid_err_cnt + total_len.saturating_sub(tail_start));
        let mut mid_pos = 0usize;
        for (idx, item) in cleaned.into_iter().enumerate() {
            if idx < head_n || idx >= tail_start {
                combined.push(item);
            } else if mid_pos < mid_err_cnt && idx == mid_err_indices[mid_pos] {
                mid_pos += 1;
                combined.push(item);
            }
        }
        combined
    };

    let mut char_lens: Vec<usize> = kept
        .iter()
        .map(|k| k.text.as_deref().map_or(0, |t| t.chars().count()))
        .collect();
    let mut total_c: usize = char_lens.iter().sum();
    let mut dropped: Vec<bool> = vec![false; kept.len()];
    // Single-pass budget enforcement using Unicode character counts (CJK-safe, avoids O(N^2) Vec::remove).
    let mut alive_cnt = kept.len();
    while alive_cnt > 4 && total_c > max_total_chars {
        let mid_end = kept.len().saturating_sub(1);
        let Some(mid_idx) = (1..mid_end)
            .filter(|&i| !dropped[i] && char_lens[i] > 0)
            .max_by_key(|&i| char_lens[i])
        else {
            break;
        };
        let old_chars = char_lens[mid_idx];
        if old_chars <= 180 {
            dropped[mid_idx] = true;
            char_lens[mid_idx] = 0;
            total_c = total_c.saturating_sub(old_chars);
            alive_cnt -= 1;
        } else if let Some(ref mut t) = kept[mid_idx].text {
            let cut = prefix_chars_slice(t, 157);
            let mut new_t = String::with_capacity(cut.len() + 3);
            new_t.push_str(cut);
            new_t.push_str("...");
            let new_chars = 160;
            *t = new_t.into_boxed_str();
            char_lens[mid_idx] = new_chars;
            total_c = total_c.saturating_sub(old_chars.saturating_sub(new_chars));
        }
    }
    if dropped.iter().any(|&d| d) {
        let mut idx = 0usize;
        kept.retain(|_| {
            let keep = !dropped[idx];
            idx += 1;
            keep
        });
    }
    kept
}
