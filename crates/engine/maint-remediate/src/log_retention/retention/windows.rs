use maint_core::logging::{
    compress_file_to_gz, for_each_any_log_line, get_line_utc, utc_compact_iso_stamp,
};
use maint_core::sync::write_atomic_utf8;
use maint_core::{CivilDate, TimeDelta, UtcTimestamp};
use serde_json::Value;
use std::collections::HashSet;
use std::path::Path;

#[doc(hidden)]
pub fn trim_stream_older_than_days(path: &Path, days: i64, archive_sub_dir: &Path) -> Option<u64> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() < 4096 {
        return None;
    }
    let fallback_utc = meta
        .modified()
        .map(UtcTimestamp::from)
        .unwrap_or_else(|_| UtcTimestamp::now());
    let cutoff = UtcTimestamp::now() - TimeDelta::days(days);
    let mut old_lines = Vec::new();
    let mut keep_lines = Vec::new();
    let mut total_lines = 0usize;
    for_each_any_log_line(path, |ln| {
        total_lines += 1;
        if get_line_utc(ln, fallback_utc) < cutoff {
            old_lines.push(ln.to_owned());
        } else {
            keep_lines.push(ln.to_owned());
        }
    })
    .ok()?;
    if total_lines <= 40 || old_lines.len() < 20 {
        return None;
    }
    let _ = std::fs::create_dir_all(archive_sub_dir);
    let base = path.file_stem().and_then(|s| s.to_str()).unwrap_or("log");
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("log");
    let stamp = utc_compact_iso_stamp();
    let mut idx = 0usize;
    let arch_txt = loop {
        let cand_name = if idx == 0 {
            format!("{base}-{stamp}.{ext}")
        } else {
            format!("{base}-{stamp}-{idx}.{ext}")
        };
        let cand_txt = archive_sub_dir.join(&cand_name);
        let cand_gz = archive_sub_dir.join(format!("{cand_name}.gz"));
        if !cand_txt.exists() && !cand_gz.exists() {
            break cand_txt;
        }
        idx += 1;
    };
    let old_txt = format!("{}\n", old_lines.join("\n"));
    write_atomic_utf8(&arch_txt, &old_txt).ok()?;
    let saved = compress_file_to_gz(&arch_txt, true)
        .ok()
        .flatten()
        .map(|(_, s)| s)
        .unwrap_or(0);
    let keep_txt = if keep_lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", keep_lines.join("\n"))
    };
    write_atomic_utf8(path, &keep_txt).ok()?;
    Some(saved)
}

#[doc(hidden)]
pub fn collect_anomaly_seal_windows(
    inc_dir: &Path,
    adjacent_days: i64,
) -> Vec<(CivilDate, CivilDate)> {
    let mut days: HashSet<CivilDate> = HashSet::new();
    let idx_path = inc_dir.join(maint_core::config::catalog::FILE_INCIDENTS_INDEX_JSON);
    if let Ok(val) = maint_core::sync::read_json_no_bom::<Value>(&idx_path)
        && let Some(arr) = val.get("incidents").and_then(Value::as_array)
    {
        for item in arr {
            if let Some(d_str) = item.get("day").and_then(Value::as_str)
                && let Some(d) = CivilDate::parse_ymd(d_str)
            {
                days.insert(d);
            }
        }
    }
    if let Ok(rd) = std::fs::read_dir(inc_dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if !p.is_file() {
                continue;
            }
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if name.starts_with("incident-")
                && name.ends_with(".md")
                && let Some(day_slice) = name.get(9..19)
                && let Some(d) = CivilDate::parse_ymd(day_slice)
            {
                days.insert(d);
            }
        }
    }
    let adj = adjacent_days.max(0);
    days.into_iter()
        .map(|d| (d.sub_days(adj), d.add_days(adj)))
        .collect()
}

#[doc(hidden)]
pub fn parse_log_utc_date(path: &Path, mtime_utc: UtcTimestamp) -> CivilDate {
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let bs = name.as_bytes();
    for i in 0..bs.len().saturating_sub(7) {
        if i > 0 && bs[i - 1].is_ascii_digit() {
            continue;
        }
        if bs[i..i + 2] == *b"20" && bs[i + 2..i + 8].iter().all(u8::is_ascii_digit) {
            let after_ok = match bs.get(i + 8) {
                None => true,
                Some(b'-' | b'T') => bs
                    .get(i + 9..i + 15)
                    .is_some_and(|t| t.iter().all(u8::is_ascii_digit)),
                Some(b) => {
                    !b.is_ascii_digit()
                        || bs
                            .get(i + 8..i + 14)
                            .is_some_and(|t| t.iter().all(u8::is_ascii_digit))
                }
            };
            if after_ok
                && let (Ok(y), Ok(m), Ok(d)) = (
                    name[i..i + 4].parse::<i32>(),
                    name[i + 4..i + 6].parse::<u32>(),
                    name[i + 6..i + 8].parse::<u32>(),
                )
                && let Some(nd) = CivilDate::from_ymd_opt(y, m, d)
            {
                return nd;
            }
        }
    }
    mtime_utc.date_utc()
}

#[doc(hidden)]
pub fn is_date_sealed_by_anomaly(day: CivilDate, seal_windows: &[(CivilDate, CivilDate)]) -> bool {
    seal_windows
        .iter()
        .any(|&(start, end)| day >= start && day <= end)
}
