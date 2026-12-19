use super::is_word_byte;

pub fn redact_query_secrets(s: &str) -> std::borrow::Cow<'_, str> {
    use super::starts_with_ascii_ci;
    use std::borrow::Cow;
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

pub fn for_each_win_path(text: &str, mut f: impl FnMut(&str)) {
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

pub fn for_each_md_heading(text: &str, mut f: impl FnMut(&str)) {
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

pub fn for_each_rel_file(text: &str, mut f: impl FnMut(&str)) {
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

pub fn for_each_symbol_err(text: &str, mut f: impl FnMut(&str)) {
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
