use super::{find_ascii_ci, is_word_byte, starts_with_ascii_ci};
use std::borrow::Cow;
use std::sync::OnceLock;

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

fn boilerplate_open_ac() -> Option<&'static maint_core::AcPatternMatcher<usize>> {
    static AC: OnceLock<Option<maint_core::AcPatternMatcher<usize>>> = OnceLock::new();
    AC.get_or_init(|| {
        let mut needles: Vec<(String, usize)> = Vec::with_capacity(BOILERPLATE_TAGS.len());
        for (idx, tag) in BOILERPLATE_TAGS.iter().enumerate() {
            needles.push((format!("<{tag}"), idx));
        }
        maint_core::AcPatternMatcher::build_ascii_ci(needles.iter().map(|(s, i)| (s.as_str(), *i)))
    })
    .as_ref()
}

fn strip_boilerplate_tags(input: &str) -> String {
    if memchr::memchr(b'<', input.as_bytes()).is_none() {
        return input.to_owned();
    }
    let Some(ac) = boilerplate_open_ac() else {
        return input.to_owned();
    };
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
