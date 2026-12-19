use maint_core::logging::parse_utc_datetime as parse_utc_flex;
use std::borrow::Cow;

#[inline]
pub(super) fn next_csv_record<'a>(
    text: &'a str,
    pos: &mut usize,
    row: &mut Vec<Cow<'a, str>>,
    quote_buf: &mut String,
) -> bool {
    let bytes = text.as_bytes();
    if *pos >= bytes.len() {
        return false;
    }
    row.clear();
    loop {
        if *pos >= bytes.len() {
            row.push(Cow::Borrowed(""));
            return true;
        }
        if bytes[*pos] == b'"' {
            *pos += 1;
            let seg_start = *pos;
            if let Some(rel) = memchr::memchr(b'"', &bytes[*pos..]) {
                let first_close = *pos + rel;
                if bytes.get(first_close + 1) == Some(&b'"') {
                    quote_buf.clear();
                    quote_buf.push_str(&text[seg_start..first_close]);
                    quote_buf.push('"');
                    *pos = first_close + 2;
                    while *pos < bytes.len() {
                        if let Some(next_rel) = memchr::memchr(b'"', &bytes[*pos..]) {
                            let q_pos = *pos + next_rel;
                            quote_buf.push_str(&text[*pos..q_pos]);
                            if bytes.get(q_pos + 1) == Some(&b'"') {
                                quote_buf.push('"');
                                *pos = q_pos + 2;
                            } else {
                                *pos = q_pos + 1;
                                break;
                            }
                        } else {
                            quote_buf.push_str(&text[*pos..]);
                            *pos = bytes.len();
                            break;
                        }
                    }
                    while *pos < bytes.len() && !matches!(bytes[*pos], b',' | b'\r' | b'\n') {
                        let ch_start = *pos;
                        if let Some(d_rel) = memchr::memchr3(b',', b'\r', b'\n', &bytes[*pos..]) {
                            quote_buf.push_str(&text[ch_start..*pos + d_rel]);
                            *pos += d_rel;
                        } else {
                            quote_buf.push_str(&text[ch_start..]);
                            *pos = bytes.len();
                        }
                    }
                    row.push(Cow::Owned(quote_buf.clone()));
                } else {
                    let field_slice = &text[seg_start..first_close];
                    *pos = first_close + 1;
                    if *pos < bytes.len() && !matches!(bytes[*pos], b',' | b'\r' | b'\n') {
                        quote_buf.clear();
                        quote_buf.push_str(field_slice);
                        if let Some(d_rel) = memchr::memchr3(b',', b'\r', b'\n', &bytes[*pos..]) {
                            quote_buf.push_str(&text[*pos..*pos + d_rel]);
                            *pos += d_rel;
                        } else {
                            quote_buf.push_str(&text[*pos..]);
                            *pos = bytes.len();
                        }
                        row.push(Cow::Owned(quote_buf.clone()));
                    } else {
                        row.push(Cow::Borrowed(field_slice));
                    }
                }
            } else {
                row.push(Cow::Borrowed(&text[seg_start..]));
                *pos = bytes.len();
                return true;
            }
        } else {
            let start = *pos;
            if let Some(rel) = memchr::memchr3(b',', b'\r', b'\n', &bytes[*pos..]) {
                let end = *pos + rel;
                row.push(Cow::Borrowed(&text[start..end]));
                *pos = end;
            } else {
                row.push(Cow::Borrowed(&text[start..]));
                *pos = bytes.len();
                return true;
            }
        }

        if *pos >= bytes.len() {
            return true;
        }
        match bytes[*pos] {
            b',' => {
                *pos += 1;
            }
            b'\r' => {
                *pos += 1;
                if bytes.get(*pos) == Some(&b'\n') {
                    *pos += 1;
                }
                return true;
            }
            b'\n' => {
                *pos += 1;
                return true;
            }
            _ => return true,
        }
    }
}

#[inline]
fn parse_u32_2(b: &[u8]) -> Option<u32> {
    let [a, c] = b else { return None };
    if a.is_ascii_digit() && c.is_ascii_digit() {
        Some(u32::from(a - b'0') * 10 + u32::from(c - b'0'))
    } else {
        None
    }
}

#[inline]
fn parse_u32_4(b: &[u8]) -> Option<u32> {
    let [a, b1, c, d] = b else { return None };
    if a.is_ascii_digit() && b1.is_ascii_digit() && c.is_ascii_digit() && d.is_ascii_digit() {
        Some(
            u32::from(a - b'0') * 1000
                + u32::from(b1 - b'0') * 100
                + u32::from(c - b'0') * 10
                + u32::from(d - b'0'),
        )
    } else {
        None
    }
}

#[inline]
const fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y_adj = y - if m <= 2 { 1 } else { 0 };
    let era = y_adj.div_euclid(400);
    let yoe = y_adj.rem_euclid(400);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[inline]
fn write_ymd_10(y: i32, m: u32, d: u32, buf: &mut [u8; 10]) -> bool {
    if !(0..=9999).contains(&y) || m > 99 || d > 99 {
        return false;
    }
    let y = y as u32;
    buf[0] = b'0' + (y / 1000) as u8;
    buf[1] = b'0' + ((y / 100) % 10) as u8;
    buf[2] = b'0' + ((y / 10) % 10) as u8;
    buf[3] = b'0' + (y % 10) as u8;
    buf[4] = b'-';
    buf[5] = b'0' + (m / 10) as u8;
    buf[6] = b'0' + (m % 10) as u8;
    buf[7] = b'-';
    buf[8] = b'0' + (d / 10) as u8;
    buf[9] = b'0' + (d % 10) as u8;
    true
}

#[inline]
fn parse_utc_rfc3339_fast(s: &str) -> Option<(f64, &str, &str)> {
    let b = s.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b' ') {
        return None;
    }
    if b[13] != b':' || b[16] != b':' {
        return None;
    }
    let y = parse_u32_4(&b[0..4])?;
    let m = parse_u32_2(&b[5..7])?;
    let d = parse_u32_2(&b[8..10])?;
    let hh = parse_u32_2(&b[11..13])?;
    let mm = parse_u32_2(&b[14..16])?;
    let ss = parse_u32_2(&b[17..19])?;
    if !(1970..=2100).contains(&y)
        || !(1..=12).contains(&m)
        || !(1..=31).contains(&d)
        || hh >= 24
        || mm >= 60
        || ss >= 60
    {
        return None;
    }
    let max_d = match m {
        2 => {
            let leap = (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
            if leap { 29 } else { 28 }
        }
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if d > max_d {
        return None;
    }
    let mut idx = 19usize;
    let mut nanos: u32 = 0;
    if b.get(idx) == Some(&b'.') {
        idx += 1;
        let frac_start = idx;
        let mut mul: u32 = 100_000_000;
        while idx < b.len() && b[idx].is_ascii_digit() {
            if mul > 0 {
                nanos += u32::from(b[idx] - b'0') * mul;
                mul /= 10;
            }
            idx += 1;
        }
        if idx == frac_start {
            return None;
        }
    }
    let tz = &b[idx..];
    let is_utc = matches!(tz, [b'Z'] | [b'z']) || tz == b"+00:00" || tz == b"-00:00";
    if !is_utc {
        return None;
    }
    let days = days_from_civil(i64::from(y), i64::from(m), i64::from(d));
    let secs = days * 86_400 + i64::from(hh) * 3_600 + i64::from(mm) * 60 + i64::from(ss);
    let ep = secs as f64 + (f64::from(nanos) / 1e9);
    Some((ep, &s[..10], &s[..7]))
}

#[derive(Default)]
pub(super) struct UsageCsvCols {
    pub time: Option<usize>,
    pub source: Option<usize>,
    pub agent: Option<usize>,
    pub model: Option<usize>,
    pub served_model: Option<usize>,
    pub requested_model: Option<usize>,
    pub provider: Option<usize>,
    pub session: Option<usize>,
    pub input_tokens: Option<usize>,
    pub output_tokens: Option<usize>,
    pub cache_write_tokens: Option<usize>,
    pub cache_read_tokens: Option<usize>,
    pub reasoning_tokens: Option<usize>,
    pub cost_usd: Option<usize>,
    pub credits: Option<usize>,
    pub duration_ms: Option<usize>,
    pub ttft_ms: Option<usize>,
    pub status: Option<usize>,
    pub error: Option<usize>,
}

impl UsageCsvCols {
    pub(super) fn from_header(header: &[Cow<'_, str>]) -> Self {
        let mut cols = Self::default();
        for (i, h) in header.iter().enumerate() {
            match h.trim() {
                "time" => cols.time = Some(i),
                "source" => cols.source = Some(i),
                "agent" => cols.agent = Some(i),
                "model" => cols.model = Some(i),
                "served_model" => cols.served_model = Some(i),
                "requested_model" => cols.requested_model = Some(i),
                "provider" => cols.provider = Some(i),
                "session" => cols.session = Some(i),
                "input_tokens" => cols.input_tokens = Some(i),
                "output_tokens" => cols.output_tokens = Some(i),
                "cache_write_tokens" => cols.cache_write_tokens = Some(i),
                "cache_read_tokens" => cols.cache_read_tokens = Some(i),
                "reasoning_tokens" => cols.reasoning_tokens = Some(i),
                "cost_usd" => cols.cost_usd = Some(i),
                "credits" => cols.credits = Some(i),
                "duration_ms" => cols.duration_ms = Some(i),
                "ttft_ms" => cols.ttft_ms = Some(i),
                "status" => cols.status = Some(i),
                "error" => cols.error = Some(i),
                _ => {}
            }
        }
        cols
    }
}

#[inline]
pub(super) fn col_slice<'a>(row: &'a [Cow<'a, str>], idx: Option<usize>) -> &'a str {
    idx.and_then(|i| row.get(i)).map_or("", |s| s.trim())
}

pub(super) fn parse_int_flex(raw: &str) -> i64 {
    let s = raw.trim();
    if s.is_empty() {
        return 0;
    }
    s.parse::<i64>()
        .ok()
        .or_else(|| s.parse::<f64>().ok().map(|f| f as i64))
        .unwrap_or(0)
}

pub(super) fn parse_f64_flex(raw: &str) -> f64 {
    let s = raw.trim();
    if s.is_empty() {
        return 0.0;
    }
    s.parse::<f64>().unwrap_or(0.0)
}

pub(super) fn parse_iso_ts_fast<'a>(
    raw: &'a str,
    buf: &'a mut [u8; 10],
) -> (f64, &'a str, &'a str) {
    let s = raw.trim();
    if s.is_empty() {
        return (0.0, "1970-01-01", "1970-01");
    }
    if let Some(hit) = parse_utc_rfc3339_fast(s) {
        return hit;
    }
    if let Some(dt) = parse_utc_flex(s) {
        let ep = dt.timestamp() as f64 + (dt.timestamp_subsec_nanos() as f64 / 1e9);
        if write_ymd_10(dt.year(), dt.month(), dt.day(), buf) {
            let ymd = std::str::from_utf8(buf).unwrap_or("1970-01-01");
            return (ep, ymd, &ymd[..7]);
        }
    }
    let day = s.get(..10).filter(|d| d.is_ascii()).unwrap_or("1970-01-01");
    let month = s.get(..7).filter(|m| m.is_ascii()).unwrap_or("1970-01");
    (0.0, day, month)
}
