use maint_core::FastHashSet;
use std::io::SeekFrom;
use std::path::Path;

#[doc(hidden)]
pub const EDGE_CACHE_FILE_BLAKE3: &str =
    maint_core::config::catalog::FILE_DEDUP_EDGE_CACHE_BLAKE3_BIN;
const EDGE_CACHE_MAGIC_V6: &[u8; 6] = b"MDED06";
const EDGE_CACHE_VERSION_V6: u16 = 6;
const EDGE_CACHE_CRC_OFFSET: usize = 16;
#[doc(hidden)]
pub const EDGE_CACHE_HEADER_LEN: usize = 64;
#[doc(hidden)]
pub const EDGE_CACHE_RECORD_LEN: usize = 64;
#[doc(hidden)]
pub const EDGE_CACHE_MAX_ENTRIES: usize = 250_000;

/// Cache-line-aligned (64-byte) fixed-stride POD record for zero-String-allocation `MDED06` lookup.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EdgeCacheRecord {
    pub path_hash128: [u8; 16],
    pub len: u64,
    pub mtime_ft: i64,
    pub edge_blake3: [u8; 32],
}

/// Compact 48-byte cold value payload paired with `hot_keys` in [`EdgeCacheIndex`].
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EdgeCacheVal {
    pub len: u64,
    pub mtime_ft: i64,
    pub edge_blake3: [u8; 32],
}

#[doc(hidden)]
pub fn hash_path_lower128_str(raw: &str) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"mded05.path\0");
    let mut stack = [0u8; 256];
    for chunk in raw.as_bytes().chunks(stack.len()) {
        for (dst, &src) in stack[..chunk.len()].iter_mut().zip(chunk.iter()) {
            *dst = src.to_ascii_lowercase();
        }
        hasher.update(&stack[..chunk.len()]);
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest.as_bytes()[..16]);
    out
}

#[doc(hidden)]
pub fn hash_path_lower128(path: &Path) -> [u8; 16] {
    let raw = path.to_string_lossy();
    hash_path_lower128_str(&raw)
}

#[inline]
const fn key128_to_u128(k: [u8; 16]) -> u128 {
    u128::from_be_bytes(k)
}

#[inline]
const fn key128_to_filter_u64(k: [u8; 16]) -> u64 {
    let hi = u64::from_le_bytes([k[0], k[1], k[2], k[3], k[4], k[5], k[6], k[7]]);
    let lo = u64::from_le_bytes([k[8], k[9], k[10], k[11], k[12], k[13], k[14], k[15]]);
    hi ^ lo.rotate_left(29)
}

/// Hot/cold separated SoA `MDED06` edge-cache index with `BinaryFuse8` O(1) negative short-circuit
/// and 16-byte hot-key stride (4 keys per 64-byte cache line) narrowed by 256-bucket prefix bounds.
#[doc(hidden)]
#[derive(Debug)]
pub struct EdgeCacheIndex {
    hot_keys: Vec<u128>,
    cold_vals: Vec<EdgeCacheVal>,
    filter: Option<maint_core::BinaryFuse8>,
    bucket_bounds: [u32; 257],
}

impl Default for EdgeCacheIndex {
    fn default() -> Self {
        Self {
            hot_keys: Vec::new(),
            cold_vals: Vec::new(),
            filter: None,
            bucket_bounds: [0; 257],
        }
    }
}

pub fn build_edge_bucket_bounds(records: &[EdgeCacheRecord]) -> [u32; 257] {
    let mut bounds = [0u32; 257];
    let mut counts = [0u32; 256];
    for r in records {
        counts[usize::from(r.path_hash128[0])] += 1;
    }
    let mut acc = 0u32;
    for b in 0..256 {
        bounds[b] = acc;
        acc = acc.saturating_add(counts[b]);
    }
    bounds[256] = acc;
    bounds
}

impl EdgeCacheIndex {
    #[must_use]
    pub fn from_records(records: Vec<EdgeCacheRecord>) -> Self {
        let bucket_bounds = build_edge_bucket_bounds(&records);
        let n = records.len();
        let mut hot_keys = Vec::with_capacity(n);
        let mut cold_vals = Vec::with_capacity(n);
        let mut filter_keys = if n >= 32 {
            Vec::with_capacity(n)
        } else {
            Vec::new()
        };
        for r in records {
            if n >= 32 {
                filter_keys.push(key128_to_filter_u64(r.path_hash128));
            }
            hot_keys.push(key128_to_u128(r.path_hash128));
            cold_vals.push(EdgeCacheVal {
                len: r.len,
                mtime_ft: r.mtime_ft,
                edge_blake3: r.edge_blake3,
            });
        }
        let filter = if filter_keys.is_empty() {
            None
        } else {
            maint_core::BinaryFuse8::build(&filter_keys)
        };
        Self {
            hot_keys,
            cold_vals,
            filter,
            bucket_bounds,
        }
    }

    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.hot_keys.len()
    }

    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.hot_keys.is_empty()
    }

    /// Reconstruct sorted [`EdgeCacheRecord`] vector only when flushing dirty updates to disk.
    #[must_use]
    pub fn into_records(self) -> Vec<EdgeCacheRecord> {
        self.hot_keys
            .into_iter()
            .zip(self.cold_vals)
            .map(|(k, v)| EdgeCacheRecord {
                path_hash128: k.to_be_bytes(),
                len: v.len,
                mtime_ft: v.mtime_ft,
                edge_blake3: v.edge_blake3,
            })
            .collect()
    }

    #[inline]
    #[must_use]
    pub fn lookup(&self, key: [u8; 16]) -> Option<(u64, i64, [u8; 32])> {
        if let Some(ref f) = self.filter
            && !f.contains(key128_to_filter_u64(key))
        {
            return None;
        }
        let b = usize::from(key[0]);
        let lo = self.bucket_bounds[b] as usize;
        let hi = self.bucket_bounds[b + 1] as usize;
        let slice = self.hot_keys.get(lo..hi)?;
        let needle = key128_to_u128(key);
        slice.binary_search(&needle).ok().map(|rel| {
            let v = &self.cold_vals[lo + rel];
            (v.len, v.mtime_ft, v.edge_blake3)
        })
    }
}

/// Pure, panic-free `MDED06` binary edge cache parser with Castagnoli CRC32C verification.
///
/// Truncated buffers or single-bit corruptions safely return an empty index so the caller
/// transparently rebuilds a clean `MDED06` cache.
#[must_use]
pub fn parse_mded06_edge_cache(raw: &[u8]) -> EdgeCacheIndex {
    if raw.len() < EDGE_CACHE_HEADER_LEN || &raw[..6] != EDGE_CACHE_MAGIC_V6 {
        return EdgeCacheIndex::default();
    }
    let ver = u16::from_le_bytes([raw[6], raw[7]]);
    if ver != EDGE_CACHE_VERSION_V6 {
        return EdgeCacheIndex::default();
    }
    let count_u64 = u64::from_le_bytes([
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
    ]);
    let Ok(count) = usize::try_from(count_u64) else {
        return EdgeCacheIndex::default();
    };
    if count > EDGE_CACHE_MAX_ENTRIES {
        return EdgeCacheIndex::default();
    }
    let Some(expected_len) = count
        .checked_mul(EDGE_CACHE_RECORD_LEN)
        .and_then(|n| n.checked_add(EDGE_CACHE_HEADER_LEN))
    else {
        return EdgeCacheIndex::default();
    };
    if raw.len() != expected_len {
        return EdgeCacheIndex::default();
    }
    let stored_crc = u32::from_le_bytes([
        raw[EDGE_CACHE_CRC_OFFSET],
        raw[EDGE_CACHE_CRC_OFFSET + 1],
        raw[EDGE_CACHE_CRC_OFFSET + 2],
        raw[EDGE_CACHE_CRC_OFFSET + 3],
    ]);
    let crc_prefix = maint_data::crc32c(&raw[..EDGE_CACHE_CRC_OFFSET]);
    let crc_zero = maint_data::crc32c_update(crc_prefix, &[0u8; 4]);
    let computed_crc = maint_data::crc32c_update(crc_zero, &raw[EDGE_CACHE_CRC_OFFSET + 4..]);
    if stored_crc != computed_crc {
        return EdgeCacheIndex::default();
    }

    let mut records = Vec::with_capacity(count);
    let mut sorted = true;
    let mut prev_key = [0u8; 16];
    let mut off = EDGE_CACHE_HEADER_LEN;
    for idx in 0..count {
        let rec_slice = &raw[off..off + EDGE_CACHE_RECORD_LEN];
        let mut path_hash128 = [0u8; 16];
        path_hash128.copy_from_slice(&rec_slice[..16]);
        if idx > 0 && path_hash128 <= prev_key {
            sorted = false;
        }
        prev_key = path_hash128;
        let len = u64::from_le_bytes([
            rec_slice[16],
            rec_slice[17],
            rec_slice[18],
            rec_slice[19],
            rec_slice[20],
            rec_slice[21],
            rec_slice[22],
            rec_slice[23],
        ]);
        let mtime_ft = i64::from_le_bytes([
            rec_slice[24],
            rec_slice[25],
            rec_slice[26],
            rec_slice[27],
            rec_slice[28],
            rec_slice[29],
            rec_slice[30],
            rec_slice[31],
        ]);
        let mut edge_blake3 = [0u8; 32];
        edge_blake3.copy_from_slice(&rec_slice[32..64]);
        records.push(EdgeCacheRecord {
            path_hash128,
            len,
            mtime_ft,
            edge_blake3,
        });
        off += EDGE_CACHE_RECORD_LEN;
    }
    if !sorted {
        records.sort_unstable_by_key(|r| r.path_hash128);
        records.dedup_by_key(|r| r.path_hash128);
    }
    EdgeCacheIndex::from_records(records)
}

#[doc(hidden)]
pub fn load_edge_cache(dir: Option<&Path>) -> EdgeCacheIndex {
    let Some(d) = dir else {
        return EdgeCacheIndex::default();
    };
    let bin_p = d.join(EDGE_CACHE_FILE_BLAKE3);
    let Ok(raw) = std::fs::read(&bin_p) else {
        return EdgeCacheIndex::default();
    };
    parse_mded06_edge_cache(&raw)
}

/// Two-pointer sorted merge over `existing` (already sorted by `load_edge_cache`) and `updates`
/// (`updates` wins on equal `path_hash128`), streaming zero-copy references to `on_rec`.
pub fn for_each_merged_edge_record<'a>(
    existing: &'a [EdgeCacheRecord],
    updates: &'a [EdgeCacheRecord],
    mut on_rec: impl FnMut(&'a EdgeCacheRecord),
) {
    let (mut i, mut j) = (0usize, 0usize);
    while i < existing.len() && j < updates.len() {
        match u128::from_be_bytes(existing[i].path_hash128)
            .cmp(&u128::from_be_bytes(updates[j].path_hash128))
        {
            std::cmp::Ordering::Less => {
                on_rec(&existing[i]);
                i += 1;
            }
            std::cmp::Ordering::Greater => {
                on_rec(&updates[j]);
                j += 1;
            }
            std::cmp::Ordering::Equal => {
                on_rec(&updates[j]);
                i += 1;
                j += 1;
            }
        }
    }
    while i < existing.len() {
        on_rec(&existing[i]);
        i += 1;
    }
    while j < updates.len() {
        on_rec(&updates[j]);
        j += 1;
    }
}

#[doc(hidden)]
pub fn save_edge_cache(
    dir: Option<&Path>,
    existing: Vec<EdgeCacheRecord>,
    mut updates: Vec<EdgeCacheRecord>,
    live_keys: &FastHashSet<[u8; 16]>,
) {
    let Some(d) = dir else {
        return;
    };
    if std::fs::create_dir_all(d).is_err() {
        return;
    }
    updates.reverse();
    updates.sort_by_key(|r| r.path_hash128);
    updates.dedup_by_key(|r| r.path_hash128);

    let mut total_merged = 0usize;
    let mut total_live = 0usize;
    for_each_merged_edge_record(&existing, &updates, |rec| {
        total_merged += 1;
        if live_keys.contains(&rec.path_hash128) {
            total_live += 1;
        }
    });

    let need_evict = total_merged > EDGE_CACHE_MAX_ENTRIES;
    let out_count = total_merged.min(EDGE_CACHE_MAX_ENTRIES);
    let mut live_budget = total_live.min(EDGE_CACHE_MAX_ENTRIES);
    let mut stale_budget = out_count.saturating_sub(live_budget);

    let target = d.join(EDGE_CACHE_FILE_BLAKE3);
    let tmp = d.join(format!(
        "{EDGE_CACHE_FILE_BLAKE3}.{}.tmp",
        std::process::id()
    ));
    let Ok(file) = std::fs::File::create(&tmp) else {
        return;
    };
    let mut w = std::io::BufWriter::with_capacity(64 * 1024, file);
    let mut header = [0u8; EDGE_CACHE_HEADER_LEN];
    let ver_bytes = EDGE_CACHE_VERSION_V6.to_le_bytes();
    let cnt_bytes = (out_count as u64).to_le_bytes();
    let mut hpos = 0usize;
    header[hpos..hpos + EDGE_CACHE_MAGIC_V6.len()].copy_from_slice(EDGE_CACHE_MAGIC_V6);
    hpos += EDGE_CACHE_MAGIC_V6.len();
    header[hpos..hpos + ver_bytes.len()].copy_from_slice(&ver_bytes);
    hpos += ver_bytes.len();
    header[hpos..hpos + cnt_bytes.len()].copy_from_slice(&cnt_bytes);
    if std::io::Write::write_all(&mut w, &header).is_err() {
        let _ = std::fs::remove_file(&tmp);
        return;
    }

    let mut running_crc = maint_data::crc32c(&header);
    let mut write_ok = true;
    let mut rec_buf = [0u8; EDGE_CACHE_RECORD_LEN];
    for_each_merged_edge_record(&existing, &updates, |r| {
        if !write_ok {
            return;
        }
        if need_evict {
            if live_keys.contains(&r.path_hash128) {
                if live_budget == 0 {
                    return;
                }
                live_budget -= 1;
            } else {
                if stale_budget == 0 {
                    return;
                }
                stale_budget -= 1;
            }
        }
        rec_buf[0..16].copy_from_slice(&r.path_hash128);
        rec_buf[16..24].copy_from_slice(&r.len.to_le_bytes());
        rec_buf[24..32].copy_from_slice(&r.mtime_ft.to_le_bytes());
        rec_buf[32..64].copy_from_slice(&r.edge_blake3);
        running_crc = maint_data::crc32c_update(running_crc, &rec_buf);
        if std::io::Write::write_all(&mut w, &rec_buf).is_err() {
            write_ok = false;
        }
    });

    if !write_ok || std::io::Write::flush(&mut w).is_err() {
        let _ = std::fs::remove_file(&tmp);
        return;
    }
    let Ok(mut inner) = w.into_inner() else {
        let _ = std::fs::remove_file(&tmp);
        return;
    };
    use std::io::Seek;
    if inner
        .seek(SeekFrom::Start(EDGE_CACHE_CRC_OFFSET as u64))
        .is_err()
        || std::io::Write::write_all(&mut inner, &running_crc.to_le_bytes()).is_err()
        || inner.sync_data().is_err()
    {
        let _ = std::fs::remove_file(&tmp);
        return;
    }
    drop(inner);
    if std::fs::rename(&tmp, &target).is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}
