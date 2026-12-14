use maint_core::FastHashSet;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::borrow::Cow;
use std::sync::OnceLock;

pub const DISTILL_SCHEMA_VERSION: u32 = 3;

#[inline]
fn starts_with_ascii_ci(haystack: &[u8], prefix: &[u8]) -> bool {
    haystack
        .get(..prefix.len())
        .is_some_and(|s| s.eq_ignore_ascii_case(prefix))
}

#[inline]
fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn redact_query_secrets(s: &str) -> Cow<'_, str> {
    const KEYS: &[&[u8]] = &[
        b"token=",
        b"key=",
        b"secret=",
        b"auth=",
        b"sig=",
        b"password=",
    ];
    let bytes = s.as_bytes();
    if memchr::memchr(b'=', bytes).is_none() {
        return Cow::Borrowed(s);
    }
    let mut out = String::new();
    let mut copy_from = 0usize;
    let mut scan = 0usize;
    while let Some(rel) = memchr::memchr2(b'?', b'&', &bytes[scan..]) {
        let p = scan + rel;
        let rest = &bytes[p + 1..];
        let matched_len = KEYS
            .iter()
            .find(|k| starts_with_ascii_ci(rest, k))
            .map(|k| k.len());
        let Some(klen) = matched_len else {
            scan = p + 1;
            continue;
        };
        let val_start = p + 1 + klen;
        let tail = &s[val_start..];
        let mut val_len = 0usize;
        for (idx, ch) in tail.char_indices() {
            if ch == '&' || ch == '\'' || ch == '"' || ch.is_whitespace() {
                break;
            }
            val_len = idx + ch.len_utf8();
        }
        if val_len == 0 {
            scan = val_start;
            continue;
        }
        if copy_from == 0 {
            out.reserve(s.len());
        }
        out.push_str(&s[copy_from..val_start]);
        out.push_str("[REDACTED]");
        let end = val_start + val_len;
        copy_from = end;
        scan = end;
    }
    if copy_from == 0 {
        Cow::Borrowed(s)
    } else {
        out.push_str(&s[copy_from..]);
        Cow::Owned(out)
    }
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

fn strip_data_image_md(s: &str) -> Cow<'_, str> {
    let bytes = s.as_bytes();
    if find_ascii_ci(bytes, b"data:image/").is_none() {
        return Cow::Borrowed(s);
    }
    let mut out = String::new();
    let mut copy_from = 0usize;
    let mut scan = 0usize;
    while let Some(rel) = memchr::memmem::find(&bytes[scan..], b"](") {
        let pos = scan + rel;
        let uri_start = pos + 2;
        if !starts_with_ascii_ci(&bytes[uri_start..], b"data:image/") {
            scan = uri_start;
            continue;
        }
        let mut open_bracket = None;
        let mut i = pos;
        while i > copy_from {
            i -= 1;
            let b = bytes[i];
            if b == b']' {
                break;
            }
            if b == b'[' {
                if i > copy_from && bytes[i - 1] == b'!' {
                    open_bracket = Some(i - 1);
                }
                break;
            }
        }
        let Some(start) = open_bracket else {
            scan = uri_start;
            continue;
        };
        let Some(rel_close) = memchr::memchr(b')', &bytes[uri_start..]) else {
            scan = uri_start;
            continue;
        };
        let end = uri_start + rel_close + 1;
        if copy_from == 0 {
            out.reserve(s.len());
        }
        out.push_str(&s[copy_from..start]);
        out.push_str("[image-omitted]");
        copy_from = end;
        scan = end;
    }
    if copy_from == 0 {
        Cow::Borrowed(s)
    } else {
        out.push_str(&s[copy_from..]);
        Cow::Owned(out)
    }
}

fn strip_data_base64_uri(s: &str) -> Cow<'_, str> {
    const MEDIA_PREFIXES: &[&[u8]] = &[
        b"data:image",
        b"data:video",
        b"data:audio",
        b"data:application/octet-stream",
    ];
    let bytes = s.as_bytes();
    if memchr::memmem::find(bytes, b";base64,").is_none() {
        return Cow::Borrowed(s);
    }
    let mut out = String::new();
    let mut copy_from = 0usize;
    let mut scan = 0usize;
    while let Some(rel) = memchr::memmem::find(&bytes[scan..], b";base64,") {
        let semi = scan + rel;
        let b64_start = semi + 8;
        let mut b64_end = b64_start;
        while b64_end < bytes.len()
            && matches!(
                bytes[b64_end],
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' | b'='
            )
        {
            b64_end += 1;
        }
        if b64_end - b64_start < 32 {
            scan = semi + 8;
            continue;
        }
        let mut sub_start = semi;
        while sub_start > copy_from
            && matches!(
                bytes[sub_start - 1],
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'+' | b'-'
            )
        {
            sub_start -= 1;
        }
        if sub_start == semi || sub_start == copy_from || bytes[sub_start - 1] != b'/' {
            scan = semi + 8;
            continue;
        }
        let slash = sub_start - 1;
        let start = MEDIA_PREFIXES.iter().find_map(|pfx| {
            slash
                .checked_sub(pfx.len())
                .filter(|&st| st >= copy_from && bytes[st..slash].eq_ignore_ascii_case(pfx))
        });
        let Some(start) = start else {
            scan = semi + 8;
            continue;
        };
        if copy_from == 0 {
            out.reserve(s.len());
        }
        out.push_str(&s[copy_from..start]);
        out.push_str("[base64-media-omitted]");
        copy_from = b64_end;
        scan = b64_end;
    }
    if copy_from == 0 {
        Cow::Borrowed(s)
    } else {
        out.push_str(&s[copy_from..]);
        Cow::Owned(out)
    }
}

fn find_media_close_end(bytes: &[u8]) -> Option<usize> {
    const MEDIA_TAGS: &[&[u8]] = &[
        b"attachment_image",
        b"inline_media",
        b"thumbnail",
        b"image",
        b"img",
    ];
    let mut pos = 0usize;
    while let Some(rel) = memchr::memmem::find(&bytes[pos..], b"</") {
        let s = pos + rel + 2;
        let rest = &bytes[s..];
        if let Some(tag) = MEDIA_TAGS
            .iter()
            .find(|t| starts_with_ascii_ci(rest, t) && rest.get(t.len()) == Some(&b'>'))
        {
            return Some(s + tag.len() + 1);
        }
        pos = s;
    }
    None
}

fn strip_media_tags_fast(s: &str) -> Cow<'_, str> {
    const MEDIA_TAGS: &[&[u8]] = &[
        b"attachment_image",
        b"inline_media",
        b"thumbnail",
        b"image",
        b"img",
    ];
    let bytes = s.as_bytes();
    if memchr::memchr(b'<', bytes).is_none() {
        return Cow::Borrowed(s);
    }
    let mut out = String::new();
    let mut copy_from = 0usize;
    let mut scan = 0usize;
    while let Some(rel) = memchr::memchr(b'<', &bytes[scan..]) {
        let lt = scan + rel;
        let rest = &bytes[lt + 1..];
        let matched = MEDIA_TAGS.iter().find(|t| {
            starts_with_ascii_ci(rest, t) && rest.get(t.len()).is_some_and(|&b| !is_word_byte(b))
        });
        let Some(tag) = matched else {
            scan = lt + 1;
            continue;
        };
        let after_tag = lt + 1 + tag.len();
        let Some(gt_rel) = memchr::memchr(b'>', &bytes[after_tag..]) else {
            scan = after_tag;
            continue;
        };
        let open_end = after_tag + gt_rel + 1;
        let end = if let Some(close_rel) = find_media_close_end(&bytes[open_end..]) {
            open_end + close_rel
        } else if tag.eq_ignore_ascii_case(b"img") {
            open_end
        } else {
            scan = open_end;
            continue;
        };
        if copy_from == 0 {
            out.reserve(s.len());
        }
        out.push_str(&s[copy_from..lt]);
        out.push_str("[image-omitted]");
        copy_from = end;
        scan = end;
    }
    if copy_from == 0 {
        Cow::Borrowed(s)
    } else {
        out.push_str(&s[copy_from..]);
        Cow::Owned(out)
    }
}

fn is_xml_block_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')
}

fn parse_simple_xml_tag_end(bytes: &[u8], name_start: usize) -> Option<usize> {
    let max_end = bytes.len().min(name_start + 49);
    let mut i = name_start;
    while i < max_end {
        let b = bytes[i];
        if b == b'>' {
            return (i > name_start).then_some(i + 1);
        }
        if !is_xml_block_name_byte(b) {
            return None;
        }
        i += 1;
    }
    None
}

fn strip_user_req_or_xml_blocks(s: &str) -> Cow<'_, str> {
    let bytes = s.as_bytes();
    if let Some(u_open) = memchr::memmem::find(bytes, b"<USER_REQUEST>") {
        let body_start = u_open + b"<USER_REQUEST>".len();
        if let Some(u_close_rel) = memchr::memmem::find(&bytes[body_start..], b"</USER_REQUEST>") {
            return Cow::Borrowed(s[body_start..body_start + u_close_rel].trim());
        }
    }
    if memchr::memmem::find(bytes, b"</").is_none() {
        return Cow::Borrowed(s);
    }
    let mut out = String::new();
    let mut copy_from = 0usize;
    let mut scan = 0usize;
    while let Some(rel) = memchr::memchr(b'<', &bytes[scan..]) {
        let lt = scan + rel;
        let Some(open_end) = parse_simple_xml_tag_end(bytes, lt + 1) else {
            scan = lt + 1;
            continue;
        };
        let mut close_search = open_end;
        let mut matched_end = None;
        while let Some(c_rel) = memchr::memmem::find(&bytes[close_search..], b"</") {
            let c_name = close_search + c_rel + 2;
            if let Some(c_end) = parse_simple_xml_tag_end(bytes, c_name) {
                matched_end = Some(c_end);
                break;
            }
            close_search = c_name;
        }
        let Some(end) = matched_end else {
            scan = open_end;
            continue;
        };
        if copy_from == 0 {
            out.reserve(s.len());
        }
        out.push_str(&s[copy_from..lt]);
        out.push(' ');
        copy_from = end;
        scan = end;
    }
    if copy_from == 0 {
        Cow::Borrowed(s)
    } else {
        out.push_str(&s[copy_from..]);
        Cow::Owned(out)
    }
}

fn collapse_blank_runs_trimmed(s: &str) -> String {
    let trimmed = s.trim();
    if memchr::memmem::find(trimmed.as_bytes(), b"\n\n\n").is_none() {
        return trimmed.to_owned();
    }
    let mut out = String::with_capacity(trimmed.len());
    let mut nl_run = 0usize;
    for ch in trimmed.chars() {
        if ch == '\n' {
            nl_run += 1;
            if nl_run <= 2 {
                out.push('\n');
            }
        } else {
            nl_run = 0;
            out.push(ch);
        }
    }
    out
}

pub(super) fn for_each_win_path(text: &str, mut f: impl FnMut(&str)) {
    let bytes = text.as_bytes();
    let mut scan = 0usize;
    while let Some(rel) = memchr::memchr(b':', &bytes[scan..]) {
        let colon = scan + rel;
        if colon >= 4
            && bytes[colon - 4..colon].eq_ignore_ascii_case(b"file")
            && bytes.get(colon + 1..colon + 4) == Some(b"///")
        {
            scan = colon + 4;
            continue;
        }
        let Some(drv) = colon.checked_sub(1).and_then(|idx| bytes.get(idx)) else {
            scan = colon + 1;
            continue;
        };
        if !drv.is_ascii_alphabetic()
            || !matches!(bytes.get(colon + 1), Some(b'/' | b'\\'))
            || bytes.get(colon + 2) == Some(&b'/')
        {
            scan = colon + 1;
            continue;
        }
        let start = colon - 1;
        let tail_start = colon + 2;
        let tail = &text[tail_start..];
        let mut tail_len = 0usize;
        for (idx, ch) in tail.char_indices() {
            if ch.is_whitespace() || matches!(ch, '"' | '\'' | '<' | '>' | '|' | '`' | ']' | ')') {
                break;
            }
            tail_len = idx + ch.len_utf8();
        }
        if tail_len == 0 {
            scan = tail_start;
            continue;
        }
        let end = tail_start + tail_len;
        f(&text[start..end]);
        scan = end;
    }
}

pub(super) fn for_each_md_heading(text: &str, mut f: impl FnMut(&str)) {
    for line in text.lines() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        let hashes = line.bytes().take_while(|&b| b == b'#').count();
        if !(2..=4).contains(&hashes) {
            continue;
        }
        let rest = &line[hashes..];
        let after_ws = rest.trim_start();
        if after_ws.len() == rest.len() {
            continue;
        }
        let title = after_ws.trim_end();
        if !title.is_empty() {
            f(title);
        }
    }
}

#[inline]
fn is_rel_path_byte(b: u8) -> bool {
    is_word_byte(b) || b == b'.' || b == b'-'
}

fn is_supported_rel_ext(ext: &str) -> bool {
    matches!(
        ext,
        "rs" | "ts"
            | "tsx"
            | "js"
            | "jsx"
            | "py"
            | "ps1"
            | "psm1"
            | "sh"
            | "gd"
            | "json"
            | "toml"
            | "md"
            | "yml"
            | "yaml"
            | "cmd"
            | "vbs"
    )
}

pub(super) fn for_each_rel_file(text: &str, mut f: impl FnMut(&str)) {
    let bytes = text.as_bytes();
    let mut scan = 0usize;
    while let Some(rel) = memchr::memchr(b'/', &bytes[scan..]) {
        let slash = scan + rel;
        let mut start = slash;
        while start > scan && is_rel_path_byte(bytes[start - 1]) {
            start -= 1;
        }
        while start < slash && !is_word_byte(bytes[start]) {
            start += 1;
        }
        if start == slash || (start > 0 && is_word_byte(bytes[start - 1])) {
            scan = slash + 1;
            continue;
        }
        let mut pos = slash;
        while pos < bytes.len() {
            if bytes[pos] == b'/' {
                if pos + 1 >= bytes.len() || !is_rel_path_byte(bytes[pos + 1]) {
                    break;
                }
                pos += 1;
            } else if is_rel_path_byte(bytes[pos]) {
                pos += 1;
            } else {
                break;
            }
        }
        let mut end = pos;
        while end > slash && !is_word_byte(bytes[end - 1]) {
            end -= 1;
        }
        if end > slash + 1 && bytes.get(end).is_none_or(|&b| !is_word_byte(b)) {
            let cand = &text[start..end];
            if let Some((stem, ext)) = cand.rsplit_once('.')
                && stem.contains('/')
                && !stem.ends_with('/')
                && is_supported_rel_ext(ext)
            {
                f(cand);
                scan = end;
                continue;
            }
        }
        scan = slash + 1;
    }
}

fn match_symbol_err_token(tok: &str) -> bool {
    const RULE_PFXS: &[&str] = &["CON-", "GUARD-", "FGT-", "ARCH-", "ADV-"];
    const SUFFIXES: &[&str] = &[
        "Service", "Manager", "Engine", "Bridge", "Gate", "Guard", "Probe", "Adapter", "Store",
        "Cache",
    ];
    let b = tok.as_bytes();
    if (b.len() == 5 && b[0] == b'E' && b[1..].iter().all(u8::is_ascii_digit))
        || (b.len() == 6
            && (b.starts_with(b"CS") || b.starts_with(b"TS"))
            && b[2..].iter().all(u8::is_ascii_digit))
    {
        return true;
    }
    if let Some(rest) = tok
        .strip_prefix("ERR_")
        .or_else(|| tok.strip_prefix("BLOCK_"))
    {
        return !rest.is_empty()
            && rest
                .bytes()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_');
    }
    for pfx in RULE_PFXS {
        if let Some(rest) = tok.strip_prefix(pfx)
            && let Some((mid, tail)) = rest.split_once('-')
        {
            return !mid.is_empty()
                && mid.bytes().all(|c| c.is_ascii_uppercase())
                && !tail.is_empty()
                && tail.bytes().all(|c| c.is_ascii_digit());
        }
    }
    !tok.contains('-')
        && !tok.contains('.')
        && b.first().is_some_and(u8::is_ascii_uppercase)
        && b.iter().all(u8::is_ascii_alphanumeric)
        && SUFFIXES
            .iter()
            .any(|sfx| tok.len() > sfx.len() && tok.ends_with(sfx))
}

pub(super) fn for_each_symbol_err(text: &str, mut f: impl FnMut(&str)) {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if !is_word_byte(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && (is_word_byte(bytes[i]) || bytes[i] == b'-') {
            i += 1;
        }
        let mut end = i;
        while end > start && !is_word_byte(bytes[end - 1]) {
            end -= 1;
        }
        if end < bytes.len() && bytes[end] == b'.' {
            let mut ext_end = end + 1;
            while ext_end < bytes.len() && is_word_byte(bytes[ext_end]) {
                ext_end += 1;
            }
            let cand = &text[start..ext_end];
            if let Some((head, tail)) = cand.split_once('-')
                && let Some((mid, ext_ok)) = tail.rsplit_once('.')
                && matches!(ext_ok, "ps1" | "py" | "sh")
                && !head.is_empty()
                && head.bytes().all(|c| c.is_ascii_alphabetic())
                && !mid.is_empty()
                && mid.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
            {
                f(cand);
                i = ext_end;
                continue;
            }
        }
        let tok = &text[start..end];
        if match_symbol_err_token(tok) {
            f(tok);
            i = end;
            continue;
        }
        let mut sub_s = start;
        while sub_s < end {
            if !is_word_byte(bytes[sub_s]) {
                sub_s += 1;
                continue;
            }
            let mut sub_e = sub_s;
            while sub_e < end && is_word_byte(bytes[sub_e]) {
                sub_e += 1;
            }
            let sub = &text[sub_s..sub_e];
            if match_symbol_err_token(sub) {
                f(sub);
            }
            sub_s = sub_e + 1;
        }
        i = end;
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

#[must_use]
pub fn strip_media_bloat(s: &str) -> String {
    if s.is_empty() {
        return String::new();
    }
    let bytes = s.as_bytes();
    let has_data = find_ascii_ci(bytes, b"data:").is_some();
    let has_lt = memchr::memchr(b'<', bytes).is_some();
    if !has_data && !has_lt {
        return s.to_owned();
    }
    let mut cur = Cow::Borrowed(s);
    if has_lt {
        cur = match strip_media_tags_fast(cur.as_ref()) {
            Cow::Borrowed(_) => cur,
            Cow::Owned(v) => Cow::Owned(v),
        };
    }
    if has_data && find_ascii_ci(cur.as_bytes(), b"data:").is_some() {
        cur = match strip_data_image_md(cur.as_ref()) {
            Cow::Borrowed(_) => cur,
            Cow::Owned(v) => Cow::Owned(v),
        };
        if find_ascii_ci(cur.as_bytes(), b"data:").is_some() {
            cur = match strip_data_base64_uri(cur.as_ref()) {
                Cow::Borrowed(_) => cur,
                Cow::Owned(v) => Cow::Owned(v),
            };
        }
    }
    cur.into_owned()
}

const BOILERPLATE_TAGS: &[&str] = &[
    "ADDITIONAL_METADATA",
    "system-reminder",
    "file_folder_and_symbol_links",
    "multi_agent_role",
    "multi_agent_mode",
    "vscode.agentHost",
    "vscode.clientSkills",
    "environment_context",
    "instructions",
    "EXTREMELY_IMPORTANT",
    "CRITICAL_NOTICE",
    "mode_notice",
    "user_rules",
    "skills",
    "featured_plugins",
    "user_information",
    "mcp_servers",
    "subagents",
    "slash_commands",
    "messaging",
    "artifacts",
    "conversation_transcript",
    "guidelines",
    "work_efficiently",
    "communication_style",
    "SYSTEM_MESSAGE",
    "CONTEXT_SUMMARY",
];

fn find_ascii_ci(haystack: &[u8], needle: &[u8]) -> Option<usize> {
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

fn boilerplate_open_ac() -> &'static maint_core::AcPatternMatcher<usize> {
    static AC: OnceLock<maint_core::AcPatternMatcher<usize>> = OnceLock::new();
    AC.get_or_init(|| {
        let mut needles: Vec<(String, usize)> = Vec::with_capacity(BOILERPLATE_TAGS.len());
        for (idx, tag) in BOILERPLATE_TAGS.iter().enumerate() {
            needles.push((format!("<{tag}"), idx));
        }
        // ALLOW_REASON: static boilerplate HTML/XML tag automaton initialized once in `OnceLock`.
        #[allow(clippy::expect_used)]
        maint_core::AcPatternMatcher::build_ascii_ci(needles.iter().map(|(s, i)| (s.as_str(), *i)))
            .expect("static boilerplate tag AC")
    })
}

fn strip_boilerplate_tags(input: &str) -> String {
    if memchr::memchr(b'<', input.as_bytes()).is_none() {
        return input.to_owned();
    }
    let ac = boilerplate_open_ac();
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut copy_from = 0usize;
    let mut scan_from = 0usize;
    let mut close_buf = [0u8; 48];

    while let Some((start, open_end, tag_idx)) = ac.find_first_from(bytes, scan_from) {
        let rest = &input[open_end..];
        let valid_tag_boundary = rest
            .chars()
            .next()
            .is_none_or(|c| c == '>' || c.is_whitespace());
        if !valid_tag_boundary {
            scan_from = start + 1;
            continue;
        }
        let tb = BOILERPLATE_TAGS[tag_idx].as_bytes();
        if tb.len() + 3 > close_buf.len() {
            scan_from = open_end;
            continue;
        }
        close_buf[0] = b'<';
        close_buf[1] = b'/';
        close_buf[2..2 + tb.len()].copy_from_slice(tb);
        close_buf[2 + tb.len()] = b'>';
        let close_tok = &close_buf[..3 + tb.len()];

        if let Some(end_rel) = find_ascii_ci(&bytes[open_end..], close_tok) {
            out.push_str(&input[copy_from..start]);
            out.push(' ');
            let end = open_end + end_rel + close_tok.len();
            copy_from = end;
            scan_from = end;
        } else {
            scan_from = open_end;
        }
    }
    if copy_from == 0 {
        return input.to_owned();
    }
    out.push_str(&input[copy_from..]);
    out
}

#[must_use]
pub fn strip_boilerplate(s: &str) -> String {
    if s.is_empty() {
        return String::new();
    }
    let media_clean = strip_media_bloat(s);
    let tag_clean = strip_boilerplate_tags(&media_clean);
    if tag_clean
        .trim_start()
        .starts_with("# AGENTS.md instructions for ")
    {
        return String::new();
    }
    let body = strip_user_req_or_xml_blocks(&tag_clean);
    collapse_blank_runs_trimmed(body.as_ref())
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
    let mut seen_hashes: FastHashSet<(u8, [u32; 5])> = FastHashSet::default();
    let mut cleaned: Vec<CompactTurn> = Vec::new();
    for t in raw_turns {
        let role = if t.role.is_empty() {
            "agent".to_owned()
        } else {
            t.role.clone()
        };
        let mut txt = redact_secret_text(&strip_boilerplate(&t.text), 1400, false);
        let tools: Vec<ToolCallSummary> = t.tools.iter().take(6).cloned().collect();
        if txt.is_empty() && tools.is_empty() {
            continue;
        }
        if txt.chars().count() > 120 {
            let pfx_end = txt
                .char_indices()
                .nth(320)
                .map_or(txt.len(), |(idx, _)| idx);
            let role_tag = role.as_bytes().first().copied().unwrap_or(0);
            let words = maint_core::redaction::sha1_words(&txt[..pfx_end]);
            if !seen_hashes.insert((role_tag, words)) {
                let head: String = txt.chars().take(140).collect();
                txt = format!("{head} [dedup-preamble]");
            }
        }
        cleaned.push(CompactTurn {
            i: cleaned.len(),
            role: role.into_boxed_str(),
            ts: if t.ts.is_empty() {
                None
            } else {
                Some(t.ts.chars().take(25).collect::<String>().into_boxed_str())
            },
            model: if t.model.is_empty() {
                None
            } else {
                Some(
                    t.model
                        .chars()
                        .take(48)
                        .collect::<String>()
                        .into_boxed_str(),
                )
            },
            text: if txt.is_empty() {
                None
            } else {
                Some(txt.into_boxed_str())
            },
            tools: tools.into_boxed_slice(),
            has_error: t.has_error,
        });
    }

    let mut kept = if cleaned.len() <= max_turns {
        cleaned
    } else {
        let head_n = 10.min(cleaned.len());
        let tail_n = max_turns.saturating_sub(head_n);
        let mid_end = cleaned.len().saturating_sub(tail_n);
        let mid_errs: Vec<CompactTurn> = cleaned[head_n..mid_end]
            .iter()
            .filter(|c| c.has_error)
            .take(6)
            .cloned()
            .collect();
        let tail_budget = tail_n.saturating_sub(mid_errs.len()).max(8);
        let tail_start = cleaned.len().saturating_sub(tail_budget).max(head_n);
        let mut combined = Vec::with_capacity(max_turns);
        combined.extend_from_slice(&cleaned[..head_n]);
        combined.extend(mid_errs);
        combined.extend_from_slice(&cleaned[tail_start..]);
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
            let mut new_t: String = t.chars().take(157).collect();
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_dialogue_counts_unicode_chars_not_utf8_bytes() {
        // 200 CJK chars = 600 UTF-8 bytes each; 10 distinct turns = 2,000 chars (< max_total_chars = 2500).
        // Under the legacy byte counter, 10 * 600 = 6000 > 2500 would over-prune CJK turns.
        let tail: String = std::iter::repeat_n('测', 199).collect();
        let distinct_prefix = ['一', '二', '三', '四', '五', '六', '七', '八', '九', '十'];
        let raw: Vec<RawTurn> = (0..10)
            .map(|i| RawTurn {
                role: if i % 2 == 0 { "user" } else { "agent" }.to_owned(),
                text: format!("{}{tail}", distinct_prefix[i]),
                ..Default::default()
            })
            .collect();
        let out = compact_dialogue_turns(&raw, 48, 2500);
        assert_eq!(out.len(), 10);
        assert!(
            out.iter()
                .all(|t| t.text.as_deref().map_or(0, |s| s.chars().count()) == 200)
        );
    }

    #[test]
    fn byte_scanners_preserve_redaction_media_and_artifact_extraction() {
        assert_eq!(
            redact_query_secrets("https://x.test/a?TOKEN=abc123&ok=1"),
            "https://x.test/a?TOKEN=[REDACTED]&ok=1"
        );
        assert_eq!(
            redact_secret_text("https://x.test/a?sig=abc123&ok=1   extra", 120, true),
            "https://x.test/a?sig=[REDACTED]&ok=1 extra"
        );
        assert_eq!(
            strip_media_bloat("pre ![shot](DATA:IMAGE/png;base64,AAAA) <IMG src=\"x\"/> post"),
            "pre [image-omitted] [image-omitted] post"
        );
        let b64 = "A".repeat(40);
        let uri = format!("prefix data:application/octet-stream/raw;base64,{b64} suffix");
        assert_eq!(
            strip_media_bloat(&uri),
            "prefix [base64-media-omitted] suffix"
        );
        assert_eq!(
            strip_boilerplate("<foo>skip</foo><USER_REQUEST>\n  hello\n</USER_REQUEST>"),
            "hello"
        );
        assert_eq!(strip_boilerplate("a\n\n\n\nb <tag>mid</tag>"), "a\n\nb");

        let mut wps = Vec::new();
        for_each_win_path("file:///R:/CODE/repo/a.rs and C:\\Temp\\b.txt)", |p| {
            wps.push(p.to_owned())
        });
        assert_eq!(wps, vec!["R:/CODE/repo/a.rs", "C:\\Temp\\b.txt"]);

        let mut hdrs = Vec::new();
        for_each_md_heading("## Architecture  \n#### Details\n# Ignore\n", |h| {
            hdrs.push(h.to_owned())
        });
        assert_eq!(hdrs, vec!["Architecture", "Details"]);

        let mut files = Vec::new();
        for_each_rel_file("crates/maint-core/src/lib.rs and https://x/y.rs", |f| {
            files.push(f.to_owned())
        });
        assert_eq!(files, vec!["crates/maint-core/src/lib.rs", "x/y.rs"]);

        let mut syms = Vec::new();
        for_each_symbol_err("CON-SEC-01 E0308 AuthService run-gate.ps1", |s| {
            syms.push(s.to_owned())
        });
        assert_eq!(
            syms,
            vec!["CON-SEC-01", "E0308", "AuthService", "run-gate.ps1"]
        );
    }
}
