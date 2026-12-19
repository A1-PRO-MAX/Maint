use crate::arena::FastHashMap;
use std::fs;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::UNIX_EPOCH;

#[derive(Clone, Copy)]
pub(super) struct RowCountEntry {
    pub len: u64,
    pub mtime_ns: u128,
    pub rows: usize,
    pub tail_hash: Option<[u8; 32]>,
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
pub(super) fn row_cache_key(path: &Path) -> u64 {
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

pub(super) fn meta_mtime_ns(meta: &fs::Metadata) -> u128 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos())
}

pub(super) fn cached_row_state(
    key: u64,
    len: u64,
    mtime_ns: u128,
) -> Option<(usize, Option<[u8; 32]>)> {
    let map = ROLLING_ROW_COUNT_CACHE.get_or_init(|| Mutex::new(FastHashMap::default()));
    let guard = map.lock().ok()?;
    guard.get(&key).and_then(|ent| {
        (ent.len == len && ent.mtime_ns == mtime_ns).then_some((ent.rows, ent.tail_hash))
    })
}

pub(super) fn cached_row_count(key: u64, len: u64, mtime_ns: u128) -> Option<usize> {
    cached_row_state(key, len, mtime_ns).map(|(rows, _)| rows)
}

pub(super) fn store_row_state(
    key: u64,
    len: u64,
    mtime_ns: u128,
    rows: usize,
    tail_hash: Option<[u8; 32]>,
) {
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

pub(super) fn store_row_count(key: u64, len: u64, mtime_ns: u128, rows: usize) {
    store_row_state(key, len, mtime_ns, rows, None);
}

pub(super) fn invalidate_row_count(key: u64) {
    if let Some(map) = ROLLING_ROW_COUNT_CACHE.get()
        && let Ok(mut guard) = map.lock()
    {
        guard.remove(&key);
    }
}
