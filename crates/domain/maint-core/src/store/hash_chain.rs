use crate::error::Result;
use crate::sync::{write_atomic_bytes, write_atomic_slices};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use super::cache::{
    cached_row_state, invalidate_row_count, meta_mtime_ns, row_cache_key, store_row_state,
};
use super::compact_tail_slice;

fn last_nonempty_line_bytes(bytes: &[u8]) -> Option<&[u8]> {
    let clean = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    let mut end = clean.len();
    for idx in memchr::memchr_iter(b'\n', clean).rev() {
        let line = clean[idx + 1..end]
            .strip_suffix(b"\r")
            .unwrap_or(&clean[idx + 1..end]);
        if !line.iter().all(|b| b.is_ascii_whitespace()) {
            return Some(line);
        }
        end = idx;
    }
    let head = clean[..end].strip_suffix(b"\r").unwrap_or(&clean[..end]);
    (!head.iter().all(|b| b.is_ascii_whitespace())).then_some(head)
}

/// Non-generic hash-chained single-open / single-write batch append for `governance-decisions.jsonl`.
///
/// Uses raw 32-byte digests with `maint_primitives::HEX_PAIRS` (zero `from_utf8` revalidation),
/// `ROLLING_ROW_COUNT_CACHE` `(len, mtime_ns, tail_hash)`, and `compact_tail_slice` compaction.
pub fn append_hash_chained_batch_inner<P, B>(
    path: &Path,
    max_rows: usize,
    compaction_slack: usize,
    genesis_hash: [u8; 32],
    count: usize,
    mut parse_tail_hash: P,
    mut build_line: B,
) -> Result<(usize, [u8; 32])>
where
    P: FnMut(&[u8]) -> Option<[u8; 32]>,
    B: FnMut(usize, &str, &mut Vec<u8>) -> Result<[u8; 32]>,
{
    if count == 0 {
        return Ok((0, genesis_hash));
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        fs::create_dir_all(parent)?;
    }

    let cache_key = row_cache_key(path);
    let append_cap = if max_rows == 0 {
        0
    } else {
        max_rows.saturating_add(compaction_slack)
    };

    let mut file_opt: Option<File> = None;
    let mut existing_rows = 0usize;
    let mut prev_hash = genesis_hash;
    let mut ends_lf = false;
    let mut raw_bytes: Option<Vec<u8>> = None;

    if path.is_file()
        && let Ok(mut f) = OpenOptions::new().read(true).write(true).open(path)
        && let Ok(meta) = f.metadata()
    {
        let len = meta.len();
        let mtime_ns = meta_mtime_ns(&meta);
        let mut keep_handle = false;
        if len == 0 {
            ends_lf = true;
            keep_handle = true;
        } else if let Some((c_rows, Some(c_hash))) = cached_row_state(cache_key, len, mtime_ns)
            && c_rows > 0
            && (append_cap == 0 || c_rows.saturating_add(count) <= append_cap)
        {
            let mut last_byte = [0u8; 1];
            if f.seek(SeekFrom::End(-1)).is_ok()
                && f.read_exact(&mut last_byte).is_ok()
                && last_byte[0] == b'\n'
            {
                existing_rows = c_rows;
                prev_hash = c_hash;
                ends_lf = true;
                keep_handle = true;
            }
        }
        if !keep_handle && len > 0 {
            if len <= 4 * 1024 * 1024 {
                let mut buf = Vec::with_capacity(len as usize + 1);
                if f.read_to_end(&mut buf).is_ok() {
                    ends_lf = buf.last().copied() == Some(b'\n');
                    existing_rows = memchr::memchr_iter(b'\n', &buf).count();
                    if !ends_lf && !buf.iter().all(|b| b.is_ascii_whitespace()) {
                        existing_rows += 1;
                    }
                    if let Some(last_line) = last_nonempty_line_bytes(&buf)
                        && let Some(parsed) = parse_tail_hash(last_line)
                    {
                        prev_hash = parsed;
                    }
                    if append_cap > 0 && existing_rows.saturating_add(count) > append_cap {
                        raw_bytes = Some(buf);
                    } else if ends_lf {
                        keep_handle = true;
                    } else {
                        raw_bytes = Some(buf);
                    }
                }
            } else {
                let mut last_byte = [0u8; 1];
                let has_lf = f.seek(SeekFrom::End(-1)).is_ok()
                    && f.read_exact(&mut last_byte).is_ok()
                    && last_byte[0] == b'\n';
                let tail_cap = len.min(16_384);
                if f.seek(SeekFrom::End(-(tail_cap as i64))).is_ok() {
                    let mut tail_buf = Vec::with_capacity(tail_cap as usize);
                    if f.read_to_end(&mut tail_buf).is_ok()
                        && let Some(last_line) = last_nonempty_line_bytes(&tail_buf)
                        && let Some(parsed) = parse_tail_hash(last_line)
                    {
                        prev_hash = parsed;
                    }
                }
                if has_lf && f.seek(SeekFrom::Start(0)).is_ok() {
                    let mut lf_count = 0usize;
                    let mut pooled = crate::pool::global_io_buffer_pool().acquire();
                    pooled.resize(64 * 1024, 0);
                    while let Ok(n) = f.read(&mut pooled) {
                        if n == 0 {
                            break;
                        }
                        lf_count += memchr::memchr_iter(b'\n', &pooled[..n]).count();
                        if append_cap > 0 && lf_count.saturating_add(count) > append_cap {
                            break;
                        }
                    }
                    existing_rows = lf_count;
                    if append_cap == 0 || existing_rows.saturating_add(count) <= append_cap {
                        ends_lf = true;
                        keep_handle = true;
                    }
                }
            }
        }
        if keep_handle {
            file_opt = Some(f);
        }
    }

    let mut batch_buf = crate::pool::global_io_buffer_pool().acquire();
    batch_buf.clear();
    let mut prev_hex = String::with_capacity(64);
    let mut cur_hash = prev_hash;
    for i in 0..count {
        prev_hex.clear();
        maint_primitives::push_hex_lower_32(&cur_hash, &mut prev_hex);
        cur_hash = build_line(i, &prev_hex, &mut batch_buf)?;
        if batch_buf.last().copied() != Some(b'\n') {
            batch_buf.push(b'\n');
        }
    }

    if let Some(mut f) = file_opt
        && ends_lf
        && (append_cap == 0 || existing_rows.saturating_add(count) <= append_cap)
    {
        f.seek(SeekFrom::End(0))?;
        f.write_all(&batch_buf)?;
        let out_rows = existing_rows.saturating_add(count);
        if let Ok(after_meta) = f.metadata() {
            store_row_state(
                cache_key,
                after_meta.len(),
                meta_mtime_ns(&after_meta),
                out_rows,
                Some(cur_hash),
            );
        } else {
            invalidate_row_count(cache_key);
        }
        return Ok((out_rows, cur_hash));
    }

    if !path.is_file() || existing_rows == 0 {
        write_atomic_bytes(path, &batch_buf)?;
        let out_rows = count.min(max_rows.max(count));
        if let Ok(meta) = fs::metadata(path) {
            store_row_state(
                cache_key,
                meta.len(),
                meta_mtime_ns(&meta),
                out_rows,
                Some(cur_hash),
            );
        } else {
            invalidate_row_count(cache_key);
        }
        return Ok((out_rows, cur_hash));
    }

    let raw = raw_bytes.unwrap_or_else(|| fs::read(path).unwrap_or_default());
    let keep_prev = max_rows.saturating_sub(count);
    let (tail_slice, kept_prev) = compact_tail_slice(&raw, keep_prev);
    let tail_sep: &[u8] = if !tail_slice.is_empty() && !tail_slice.ends_with(b"\n") {
        b"\n"
    } else {
        b""
    };
    write_atomic_slices(path, &[tail_slice, tail_sep, &batch_buf])?;
    let out_rows = kept_prev.saturating_add(count);
    if let Ok(meta) = fs::metadata(path) {
        store_row_state(
            cache_key,
            meta.len(),
            meta_mtime_ns(&meta),
            out_rows,
            Some(cur_hash),
        );
    } else {
        invalidate_row_count(cache_key);
    }
    Ok((out_rows, cur_hash))
}
