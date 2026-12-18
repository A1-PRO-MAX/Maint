use crate::arena::FastHashMap;
use crate::error::Result;
use crate::sync::{path_mutex_name, write_atomic_bytes, write_atomic_slices, write_atomic_utf8};
use crate::utc_time::UtcTimestamp;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::marker::PhantomData;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::UNIX_EPOCH;

#[derive(Clone, Copy)]
struct RowCountEntry {
    len: u64,
    mtime_ns: u128,
    rows: usize,
    tail_hash: Option<[u8; 64]>,
}

type RowCountMap = Mutex<FastHashMap<u64, RowCountEntry>>;

static ROLLING_ROW_COUNT_CACHE: OnceLock<RowCountMap> = OnceLock::new();

/// Trim the rolling store row-count cache when it exceeds 64 entries during idle cycles.
pub(crate) fn shrink_row_count_cache() -> usize {
    let Some(map) = ROLLING_ROW_COUNT_CACHE.get() else {
        return 0;
    };
    let Ok(mut g) = map.lock() else {
        return 0;
    };
    let before = g.len();
    if before > 64 {
        g.clear();
        g.shrink_to_fit();
        return before;
    }
    0
}

#[inline]
fn row_cache_key(path: &Path) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let raw = path.as_os_str().as_encoded_bytes();
    let trimmed = raw.strip_prefix(br"\\?\").unwrap_or(raw);
    for &b in trimmed {
        let norm = if b == b'/' {
            b'\\'
        } else {
            b.to_ascii_lowercase()
        };
        h ^= u64::from(norm);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn meta_mtime_ns(meta: &fs::Metadata) -> u128 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos())
}

fn cached_row_state(key: u64, len: u64, mtime_ns: u128) -> Option<(usize, Option<[u8; 64]>)> {
    let map = ROLLING_ROW_COUNT_CACHE.get_or_init(|| Mutex::new(FastHashMap::default()));
    let guard = map.lock().ok()?;
    guard.get(&key).and_then(|ent| {
        (ent.len == len && ent.mtime_ns == mtime_ns).then_some((ent.rows, ent.tail_hash))
    })
}

fn cached_row_count(key: u64, len: u64, mtime_ns: u128) -> Option<usize> {
    cached_row_state(key, len, mtime_ns).map(|(rows, _)| rows)
}

fn store_row_state(key: u64, len: u64, mtime_ns: u128, rows: usize, tail_hash: Option<[u8; 64]>) {
    let map = ROLLING_ROW_COUNT_CACHE.get_or_init(|| Mutex::new(FastHashMap::default()));
    if let Ok(mut guard) = map.lock() {
        if !guard.contains_key(&key) && guard.len() >= 128 {
            guard.clear();
        }
        guard.insert(
            key,
            RowCountEntry {
                len,
                mtime_ns,
                rows,
                tail_hash,
            },
        );
    }
}

fn store_row_count(key: u64, len: u64, mtime_ns: u128, rows: usize) {
    store_row_state(key, len, mtime_ns, rows, None);
}

fn invalidate_row_count(key: u64) {
    if let Some(map) = ROLLING_ROW_COUNT_CACHE.get()
        && let Ok(mut guard) = map.lock()
    {
        guard.remove(&key);
    }
}

#[inline]
fn write_line_single_syscall(f: &mut File, line: &str) -> std::io::Result<()> {
    let bytes = line.as_bytes();
    if bytes.len() < 512 {
        let mut stack = [0u8; 512];
        stack[..bytes.len()].copy_from_slice(bytes);
        stack[bytes.len()] = b'\n';
        f.write_all(&stack[..bytes.len() + 1])
    } else {
        let mut buf = crate::pool::global_io_buffer_pool().acquire();
        buf.clear();
        buf.reserve(bytes.len() + 1);
        buf.extend_from_slice(bytes);
        buf.push(b'\n');
        f.write_all(&buf)
    }
}

/// Write at most `max_rows` trailing JSONL lines atomically (0 means uncapped).
pub fn write_capped_lines(path: &Path, lines: &[String], max_rows: usize) -> Result<usize> {
    let slice = if max_rows > 0 && lines.len() > max_rows {
        &lines[lines.len() - max_rows..]
    } else {
        lines
    };
    let total_bytes: usize = slice.iter().map(|s| s.len() + 1).sum();
    let mut body = String::with_capacity(total_bytes);
    for l in slice {
        body.push_str(l);
        body.push('\n');
    }
    write_atomic_utf8(path, &body)?;
    Ok(slice.len())
}

/// Read at most the last `limit` non-empty raw lines from a potentially large UTF-8 text file via reverse `memchr` chunks.
#[must_use]
pub fn read_tail_lines(path: &Path, limit: usize) -> Vec<String> {
    if limit == 0 {
        return Vec::new();
    }
    let Ok(mut f) = File::open(path) else {
        return Vec::new();
    };
    let file_len = f.metadata().map(|m| m.len()).unwrap_or(0);
    if file_len == 0 {
        return Vec::new();
    }
    const CHUNK_SZ: u64 = 16_384;
    let mut target_start = 0u64;
    if file_len > 65_536 {
        let mut pos = file_len;
        let mut seen_lf = 0usize;
        let mut buf = [0u8; 16_384];
        let mut skip_trailing_lf = true;
        'scan: while pos > 0 {
            let read_len = pos.min(CHUNK_SZ) as usize;
            let chunk_start = pos - read_len as u64;
            if f.seek(SeekFrom::Start(chunk_start)).is_err()
                || f.read_exact(&mut buf[..read_len]).is_err()
            {
                break;
            }
            for idx in memchr::memchr_iter(b'\n', &buf[..read_len]).rev() {
                if skip_trailing_lf && chunk_start + (idx as u64) + 1 == file_len {
                    skip_trailing_lf = false;
                    continue;
                }
                skip_trailing_lf = false;
                seen_lf += 1;
                if seen_lf >= limit {
                    target_start = chunk_start + (idx as u64) + 1;
                    break 'scan;
                }
            }
            pos = chunk_start;
        }
    }
    if f.seek(SeekFrom::Start(target_start)).is_err() {
        return Vec::new();
    }
    let mut tail_raw = String::new();
    if f.read_to_string(&mut tail_raw).is_err() {
        return Vec::new();
    }
    let mut lines: Vec<String> = crate::sync::strip_utf8_bom(&tail_raw)
        .lines()
        .map(|l| l.trim_end_matches('\r'))
        .filter(|l| !l.trim().is_empty())
        .map(ToOwned::to_owned)
        .collect();
    if lines.len() > limit {
        lines = lines.split_off(lines.len() - limit);
    }
    lines
}

fn for_each_nonempty_jsonl_line(path: &Path, cb: &mut dyn FnMut(&[u8])) {
    let Ok(file) = File::open(path) else {
        return;
    };
    let mut reader = std::io::BufReader::with_capacity(64 * 1024, file);
    let mut line_buf: Vec<u8> = Vec::with_capacity(512);
    let mut is_first = true;
    loop {
        line_buf.clear();
        let Ok(n) = std::io::BufRead::read_until(&mut reader, b'\n', &mut line_buf) else {
            break;
        };
        if n == 0 {
            break;
        }
        let mut slice = line_buf.as_slice();
        if is_first {
            is_first = false;
            slice = slice.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(slice);
        }
        slice = slice.strip_suffix(b"\n").unwrap_or(slice);
        slice = slice.strip_suffix(b"\r").unwrap_or(slice);
        if !slice.iter().all(|b| b.is_ascii_whitespace()) {
            cb(slice);
        }
    }
}

fn scan_tail_jsonl_bytes_rev(path: &Path, on_line: &mut dyn FnMut(&[u8]) -> bool) {
    let Ok(mut file) = File::open(path) else {
        return;
    };
    let Ok(file_len) = file.metadata().map(|m| m.len()) else {
        return;
    };
    if file_len == 0 {
        return;
    }

    const CHUNK_BYTES: u64 = 64 * 1024;
    let mut pos = file_len;
    let mut carry: Vec<u8> = Vec::new();
    let mut chunk_buf = crate::pool::global_io_buffer_pool().acquire();
    let mut join_buf = Vec::new();

    'chunks: while pos > 0 {
        let start = pos.saturating_sub(CHUNK_BYTES);
        let len = (pos - start) as usize;
        chunk_buf.resize(len, 0);
        if file.seek(SeekFrom::Start(start)).is_err() || file.read_exact(&mut chunk_buf).is_err() {
            break;
        }
        pos = start;

        let use_joined = !carry.is_empty();
        if use_joined {
            join_buf.clear();
            join_buf.reserve(len + carry.len());
            join_buf.extend_from_slice(&chunk_buf);
            join_buf.extend_from_slice(&carry);
            carry.clear();
        }
        let segment: &[u8] = if use_joined { &join_buf } else { &chunk_buf };

        let search_from = if pos > 0 {
            match memchr::memchr(b'\n', segment) {
                Some(nl_idx) => {
                    carry.extend_from_slice(&segment[..nl_idx]);
                    nl_idx + 1
                }
                None => {
                    carry.extend_from_slice(segment);
                    continue;
                }
            }
        } else {
            0
        };

        let slice = &segment[search_from..];
        let mut end = slice.len();
        for nl in memchr::memchr_iter(b'\n', slice).rev() {
            let raw = &slice[nl + 1..end];
            end = nl;
            let mut trimmed = raw.strip_suffix(b"\r").unwrap_or(raw);
            if pos == 0 && nl == 0 {
                trimmed = trimmed.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(trimmed);
            }
            if !trimmed.iter().all(|b| b.is_ascii_whitespace()) && on_line(trimmed) {
                break 'chunks;
            }
        }
        if end > 0 {
            let raw = &slice[..end];
            let mut trimmed = raw.strip_suffix(b"\r").unwrap_or(raw);
            if pos == 0 {
                trimmed = trimmed.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(trimmed);
            }
            if !trimmed.iter().all(|b| b.is_ascii_whitespace()) && on_line(trimmed) {
                break 'chunks;
            }
        }
    }

    if !carry.is_empty() {
        let mut trimmed = carry.as_slice().strip_suffix(b"\r").unwrap_or(&carry);
        trimmed = trimmed.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(trimmed);
        if !trimmed.iter().all(|b| b.is_ascii_whitespace()) {
            let _ = on_line(trimmed);
        }
    }
}

fn write_raw_lines_buf(path: &Path, buf: &[u8], row_count: usize) -> Result<usize> {
    write_atomic_bytes(path, buf)?;
    let key = row_cache_key(path);
    if let Ok(meta) = fs::metadata(path) {
        store_row_count(key, meta.len(), meta_mtime_ns(&meta), row_count);
    } else {
        invalidate_row_count(key);
    }
    Ok(row_count)
}

/// Pure zero-allocation tail-compaction slicer for JSONL buffers.
///
/// Strips an optional leading UTF-8 BOM (`0xEF 0xBB 0xBF`) and optional single trailing `'\n'`,
/// then returns `(tail_slice, kept_row_count)` retaining at most `max_prev_rows` newline-delimited
/// trailing rows without panicking or indexing out of bounds on any byte input.
#[must_use]
pub fn compact_tail_slice(raw: &[u8], max_prev_rows: usize) -> (&[u8], usize) {
    let clean_bytes = raw.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(raw);
    let trimmed_bytes = clean_bytes.strip_suffix(b"\n").unwrap_or(clean_bytes);
    if trimmed_bytes.is_empty() || max_prev_rows == 0 {
        return (&[], 0);
    }
    let mut keep_start = 0usize;
    let mut seen = 0usize;
    if trimmed_bytes.len() < 32 {
        for (idx, &b) in trimmed_bytes.iter().enumerate().rev() {
            if b == b'\n' {
                seen += 1;
                if seen == max_prev_rows {
                    keep_start = idx + 1;
                    break;
                }
            }
        }
    } else {
        for idx in memchr::memchr_iter(b'\n', trimmed_bytes).rev() {
            seen += 1;
            if seen == max_prev_rows {
                keep_start = idx + 1;
                break;
            }
        }
    }
    let tail = &trimmed_bytes[keep_start..];
    let existing_rows = if tail.is_empty() {
        0
    } else {
        seen.min(max_prev_rows) + usize::from(keep_start == 0)
    };
    (tail, existing_rows)
}

/// Non-generic core backing [`RollingStore::append_raw_line_capped`] (avoids monomorphizing file/memchr logic per `T`).
pub fn append_raw_line_capped_inner(
    path: &Path,
    max_rows: usize,
    compaction_slack: usize,
    line: &str,
) -> Result<usize> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        fs::create_dir_all(parent)?;
    }
    if !path.is_file() {
        let mut single = String::with_capacity(line.len() + 1);
        single.push_str(line);
        single.push('\n');
        write_atomic_utf8(path, &single)?;
        return Ok(1);
    }
    let append_cap = if max_rows == 0 {
        0
    } else {
        max_rows.saturating_add(compaction_slack)
    };
    let cache_key = row_cache_key(path);
    let mut raw_bytes: Option<Vec<u8>> = None;
    if let Ok(mut f) = OpenOptions::new().read(true).write(true).open(path)
        && let Ok(meta) = f.metadata()
    {
        let len = meta.len();
        let mtime_ns = meta_mtime_ns(&meta);
        if len > 0 {
            // Zero-scan O(1) append when in-process stat+mtime+row-count cache matches & tail ends with LF.
            if let Some(cached_rows) = cached_row_count(cache_key, len, mtime_ns)
                && cached_rows > 0
                && (append_cap == 0 || cached_rows < append_cap)
            {
                let mut last_byte = [0u8; 1];
                let ends_lf = f.seek(SeekFrom::End(-1)).is_ok()
                    && f.read_exact(&mut last_byte).is_ok()
                    && last_byte[0] == b'\n';
                if ends_lf {
                    f.seek(SeekFrom::End(0))?;
                    write_line_single_syscall(&mut f, line)?;
                    let new_rows = cached_rows + 1;
                    if let Ok(after_meta) = f.metadata() {
                        store_row_count(
                            cache_key,
                            after_meta.len(),
                            meta_mtime_ns(&after_meta),
                            new_rows,
                        );
                    } else {
                        invalidate_row_count(cache_key);
                    }
                    return Ok(new_rows);
                }
            }

            // Cold start or external file modification: single-read count + populate cache.
            if len <= 64 * 1024 {
                let mut pooled = crate::pool::global_io_buffer_pool().acquire();
                pooled.clear();
                if f.read_to_end(&mut pooled).is_ok() {
                    let ends_lf = pooled.last().copied() == Some(b'\n');
                    if ends_lf {
                        let mut lf_count = 0usize;
                        let mut exceeded = false;
                        for _ in memchr::memchr_iter(b'\n', &pooled) {
                            lf_count += 1;
                            if append_cap > 0 && lf_count >= append_cap {
                                exceeded = true;
                                break;
                            }
                        }
                        if lf_count > 0 && !exceeded {
                            f.seek(SeekFrom::End(0))?;
                            write_line_single_syscall(&mut f, line)?;
                            let new_rows = lf_count + 1;
                            if let Ok(after_meta) = f.metadata() {
                                store_row_count(
                                    cache_key,
                                    after_meta.len(),
                                    meta_mtime_ns(&after_meta),
                                    new_rows,
                                );
                            }
                            return Ok(new_rows);
                        }
                    }
                    raw_bytes = Some(pooled.to_vec());
                }
            } else if len <= 4 * 1024 * 1024 {
                let mut content = Vec::with_capacity(len as usize + 1);
                if f.read_to_end(&mut content).is_ok() {
                    let ends_lf = content.last().copied() == Some(b'\n');
                    if ends_lf {
                        let mut lf_count = 0usize;
                        let mut exceeded = false;
                        for _ in memchr::memchr_iter(b'\n', &content) {
                            lf_count += 1;
                            if append_cap > 0 && lf_count >= append_cap {
                                exceeded = true;
                                break;
                            }
                        }
                        if lf_count > 0 && !exceeded {
                            f.seek(SeekFrom::End(0))?;
                            write_line_single_syscall(&mut f, line)?;
                            let new_rows = lf_count + 1;
                            if let Ok(after_meta) = f.metadata() {
                                store_row_count(
                                    cache_key,
                                    after_meta.len(),
                                    meta_mtime_ns(&after_meta),
                                    new_rows,
                                );
                            }
                            return Ok(new_rows);
                        }
                    }
                    raw_bytes = Some(content);
                }
            } else {
                let mut last_byte = [0u8; 1];
                let ends_lf = f.seek(SeekFrom::End(-1)).is_ok()
                    && f.read_exact(&mut last_byte).is_ok()
                    && last_byte[0] == b'\n';
                if ends_lf && f.seek(SeekFrom::Start(0)).is_ok() {
                    let mut lf_count = 0usize;
                    let mut buf = crate::pool::global_io_buffer_pool().acquire();
                    while let Ok(n) = f.read(&mut buf) {
                        if n == 0 {
                            break;
                        }
                        lf_count += memchr::memchr_iter(b'\n', &buf[..n]).count();
                        if append_cap > 0 && lf_count >= append_cap {
                            break;
                        }
                    }
                    if lf_count > 0 && (append_cap == 0 || lf_count < append_cap) {
                        f.seek(SeekFrom::End(0))?;
                        write_line_single_syscall(&mut f, line)?;
                        let new_rows = lf_count + 1;
                        if let Ok(after_meta) = f.metadata() {
                            store_row_count(
                                cache_key,
                                after_meta.len(),
                                meta_mtime_ns(&after_meta),
                                new_rows,
                            );
                        }
                        return Ok(new_rows);
                    }
                }
            }
        }
    }
    // Zero-copy vectored compaction using `memchr` reverse newline scan (no intermediate `Vec<u8>` buffer copy).
    let raw_bytes = raw_bytes.unwrap_or_else(|| fs::read(path).unwrap_or_default());
    let (tail_slice, existing_rows) = compact_tail_slice(&raw_bytes, max_rows.saturating_sub(1));
    let tail_sep: &[u8] = if !tail_slice.is_empty() && !tail_slice.ends_with(b"\n") {
        b"\n"
    } else {
        b""
    };
    write_atomic_slices(path, &[tail_slice, tail_sep, line.as_bytes(), b"\n"])?;
    let out_rows = existing_rows.saturating_add(1).min(max_rows.max(1));
    if let Ok(meta) = fs::metadata(path) {
        store_row_count(cache_key, meta.len(), meta_mtime_ns(&meta), out_rows);
    } else {
        invalidate_row_count(cache_key);
    }
    Ok(out_rows)
}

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
/// Uses `ROLLING_ROW_COUNT_CACHE` `(len, mtime_ns, tail_hash)` to skip tail reads on steady-state
/// hits, supports multi-line coalesced `HybridTiered` flushes in one `write_all` syscall, and
/// delegates compaction to zero-copy `compact_tail_slice` + `write_atomic_slices`.
pub fn append_hash_chained_batch_inner<P, B>(
    path: &Path,
    max_rows: usize,
    compaction_slack: usize,
    genesis_hash: [u8; 64],
    count: usize,
    mut parse_tail_hash: P,
    mut build_line: B,
) -> Result<(usize, [u8; 64])>
where
    P: FnMut(&[u8]) -> Option<[u8; 64]>,
    B: FnMut(usize, &str, &mut Vec<u8>) -> Result<[u8; 64]>,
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
    let mut cur_hash = prev_hash;
    for i in 0..count {
        let prev_str = std::str::from_utf8(&cur_hash).unwrap_or("");
        cur_hash = build_line(i, prev_str, &mut batch_buf)?;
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

/// Thread/process-safe bounded JSONL rolling store supporting O(1) appends and high-watermark slack compaction.
#[derive(Debug, Clone)]
pub struct RollingStore<T> {
    path: PathBuf,
    max_rows: usize,
    compaction_slack: usize,
    _marker: PhantomData<T>,
}

impl<T> RollingStore<T>
where
    T: Serialize + DeserializeOwned,
{
    /// Construct a rolling store backed by `path`, keeping at most `max_rows` items (0 = uncapped).
    #[must_use]
    pub fn new(path: impl Into<PathBuf>, max_rows: usize) -> Self {
        Self {
            path: path.into(),
            max_rows,
            compaction_slack: 0,
            _marker: PhantomData,
        }
    }

    /// Enable high-watermark lazy compaction: allow O(1) appends up to `max_rows + slack` before trimming to `max_rows`.
    #[must_use]
    pub fn with_compaction_slack(mut self, slack: usize) -> Self {
        self.compaction_slack = slack;
        self
    }

    /// Backing JSONL file path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Synchronization key derived cleanly from the backing file path.
    #[must_use]
    pub fn lock_key(&self) -> String {
        path_mutex_name(&self.path.to_string_lossy())
    }

    /// Parse all valid JSONL entries in order, tolerating UTF-8 BOM and blank/corrupt lines.
    #[must_use]
    pub fn read_all(&self) -> Vec<T> {
        let mut out = Vec::new();
        for_each_nonempty_jsonl_line(&self.path, &mut |line| {
            if let Ok(item) = crate::from_json_bytes::<T>(line) {
                out.push(item);
            }
        });
        out
    }

    /// Read up to the most recent `limit` parsed entries, reverse-seeking from EOF on large files.
    #[must_use]
    pub fn read_tail(&self, limit: usize) -> Vec<T> {
        self.read_tail_until(limit, |_| false)
    }

    /// Stream parsed JSONL rows backwards from EOF in bounded 64 KiB chunks without allocating
    /// an intermediate `Vec<T>`. Stops when `on_item` returns `true` or `limit` items are visited.
    pub fn for_each_tail_until<F>(&self, limit: usize, mut on_item: F)
    where
        F: FnMut(T) -> bool,
    {
        if limit == 0 {
            return;
        }
        let mut visited = 0usize;
        scan_tail_jsonl_bytes_rev(&self.path, &mut |trimmed| {
            if let Ok(item) = crate::from_json_bytes::<T>(trimmed) {
                if on_item(item) {
                    return true;
                }
                visited += 1;
                if visited >= limit {
                    return true;
                }
            }
            false
        });
    }

    /// Scan backwards from EOF in bounded 64 KiB chunks, parsing JSONL rows until `should_stop(&item)` returns `true` or `limit` is reached.
    #[must_use]
    pub fn read_tail_until<F>(&self, limit: usize, mut should_stop: F) -> Vec<T>
    where
        F: FnMut(&T) -> bool,
    {
        if limit == 0 {
            return Vec::new();
        }
        let mut rev_items: Vec<T> = Vec::new();
        self.for_each_tail_until(limit, |item| {
            if should_stop(&item) {
                return true;
            }
            rev_items.push(item);
            false
        });
        rev_items.reverse();
        rev_items.truncate(limit);
        rev_items
    }

    /// Atomically replace file contents with `items`, retaining only the newest `max_rows`.
    pub fn write_capped(&self, items: &[T]) -> Result<usize> {
        let slice = if self.max_rows > 0 && items.len() > self.max_rows {
            &items[items.len() - self.max_rows..]
        } else {
            items
        };
        let mut buf = Vec::with_capacity(slice.len().saturating_mul(160));
        for item in slice {
            serde_json::to_writer(&mut buf, item)?;
            buf.push(b'\n');
        }
        write_raw_lines_buf(&self.path, &buf, slice.len())
    }

    /// Append a serializable item directly to the JSONL store without building an intermediate `serde_json::Value`.
    pub fn append_serialized_capped<S: Serialize>(&self, item: &S) -> Result<usize> {
        let mut buf = crate::pool::global_io_buffer_pool().acquire();
        buf.clear();
        serde_json::to_writer(&mut *buf, item)?;
        let line = std::str::from_utf8(&buf)
            .map_err(|e| crate::error::MaintError::InvalidConfig(e.to_string()))?;
        self.append_raw_line_capped(line)
    }

    /// Append a single item using O(1) append when below `max_rows + compaction_slack`, or single-slice atomic rewrite on watermark compaction.
    pub fn append_capped(&self, item: &T) -> Result<usize> {
        let mut buf = crate::pool::global_io_buffer_pool().acquire();
        buf.clear();
        serde_json::to_writer(&mut *buf, item)?;
        let line = std::str::from_utf8(&buf)
            .map_err(|e| crate::error::MaintError::InvalidConfig(e.to_string()))?;
        self.append_raw_line_capped(line)
    }

    /// Append a pre-serialized JSON line using O(1) append below watermark or zero-copy `memchr` tail-slicing on compaction.
    pub fn append_raw_line_capped(&self, line: &str) -> Result<usize> {
        append_raw_line_capped_inner(&self.path, self.max_rows, self.compaction_slack, line)
    }

    /// Update the trailing entry in-place when `should_replace_last(&last)` is true, otherwise append via `append_raw_line_capped`.
    pub fn append_or_replace_last_capped<F>(
        &self,
        item: &T,
        should_replace_last: F,
    ) -> Result<(usize, bool)>
    where
        F: FnOnce(&T) -> bool,
    {
        if self.path.is_file()
            && let Ok(mut f) = OpenOptions::new().read(true).write(true).open(&self.path)
            && let Ok(meta) = f.metadata()
        {
            let len = meta.len();
            let mtime_ns = meta_mtime_ns(&meta);
            if len > 0 {
                // Inspect only the trailing 16 KiB to avoid full-file read when updating or skipping replacement.
                let tail_cap = len.min(16_384);
                let tail_off = len - tail_cap;
                if f.seek(SeekFrom::Start(tail_off)).is_ok() {
                    let mut tail_buf = Vec::with_capacity(tail_cap as usize);
                    if f.read_to_end(&mut tail_buf).is_ok() {
                        let bom_off =
                            usize::from(tail_off == 0 && tail_buf.starts_with(b"\xEF\xBB\xBF"));
                        let clean = &tail_buf[bom_off..];
                        let trimmed = clean.strip_suffix(b"\n").unwrap_or(clean);
                        let last_start_rel = memchr::memchr_iter(b'\n', trimmed)
                            .next_back()
                            .map_or(0, |idx| idx + 1);
                        let last_slice = trimmed[last_start_rel..]
                            .strip_suffix(b"\r")
                            .unwrap_or(&trimmed[last_start_rel..]);
                        if let Ok(last) = crate::from_json_bytes::<T>(last_slice)
                            && should_replace_last(&last)
                        {
                            let line = serde_json::to_string(item)?;
                            let key = row_cache_key(&self.path);
                            if tail_off == 0 || last_start_rel > 0 {
                                let abs_last_start = tail_off + (bom_off + last_start_rel) as u64;
                                let cached = cached_row_count(key, len, mtime_ns);
                                f.seek(SeekFrom::Start(abs_last_start))?;
                                write_line_single_syscall(&mut f, &line)?;
                                let new_len = abs_last_start + line.len() as u64 + 1;
                                f.set_len(new_len)?;
                                let rows = if let Some(c) = cached {
                                    c.max(1)
                                } else if tail_off == 0 {
                                    memchr::memchr_iter(b'\n', &trimmed[..last_start_rel]).count()
                                        + 1
                                } else {
                                    1
                                };
                                if cached.is_some() || tail_off == 0 {
                                    if let Ok(after_meta) = f.metadata() {
                                        store_row_count(
                                            key,
                                            after_meta.len(),
                                            meta_mtime_ns(&after_meta),
                                            rows,
                                        );
                                    } else {
                                        invalidate_row_count(key);
                                    }
                                } else {
                                    invalidate_row_count(key);
                                }
                                return Ok((rows, true));
                            }
                            drop(f);
                            if let Ok(raw) = fs::read(&self.path) {
                                let r_clean = raw.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&raw);
                                let r_trimmed = r_clean.strip_suffix(b"\n").unwrap_or(r_clean);
                                let last_start = memchr::memchr_iter(b'\n', r_trimmed)
                                    .next_back()
                                    .map_or(0, |idx| idx + 1);
                                let prefix = &r_trimmed[..last_start];
                                let mut out = Vec::with_capacity(prefix.len() + line.len() + 2);
                                out.extend_from_slice(prefix);
                                if !out.is_empty() && !out.ends_with(b"\n") {
                                    out.push(b'\n');
                                }
                                out.extend_from_slice(line.as_bytes());
                                out.push(b'\n');
                                let rows = memchr::memchr_iter(b'\n', &out).count();
                                write_atomic_bytes(&self.path, &out)?;
                                if let Ok(meta) = fs::metadata(&self.path) {
                                    store_row_count(key, meta.len(), meta_mtime_ns(&meta), rows);
                                } else {
                                    invalidate_row_count(key);
                                }
                                return Ok((rows, true));
                            }
                        }
                    }
                }
            }
        }
        let rows = self.append_capped(item)?;
        Ok((rows, false))
    }

    /// Drop items older than `cutoff_utc` (returning count removed) and rewrite atomically if changed.
    pub fn prune_by_age<F>(&self, cutoff_utc: UtcTimestamp, extract_ts: F) -> Result<usize>
    where
        F: Fn(&T) -> Option<UtcTimestamp>,
    {
        if !self.path.is_file() {
            return Ok(0);
        }
        let mut items = self.read_all();
        let before = items.len();
        items.retain(|it| extract_ts(it).is_none_or(|ts| ts >= cutoff_utc));
        let removed = before.saturating_sub(items.len());
        if removed > 0 {
            let _ = self.write_capped(&items)?;
        }
        Ok(removed)
    }
}

/// Lossless typed JSON-object wrapper for `RollingStore` history streams (`history-metrics.jsonl`),
/// avoiding `RollingStore<serde_json::Value>` DOM monomorphization bloat.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AuditHistoryRecord(pub serde_json::Map<String, serde_json::Value>);
