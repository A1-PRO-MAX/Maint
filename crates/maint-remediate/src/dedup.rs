#[cfg(windows)]
use maint_core::FastHashMap;
use maint_core::config::Policy;
use maint_core::error::{MaintError, Result};
use maint_core::math::round_n;
use maint_core::{
    FastHashSet, GuardedTarget, PathNodeId, PathTrieArena, StreamFrameKind, StreamSink, SymId,
    VolumeScanBackend, emit_typed_frame, group_sorted_collisions, partition_duplicates_by,
};
#[cfg(windows)]
use maint_win32::MftEnumOptions;
#[cfg(windows)]
use maint_win32::filesystem_ntfs::{
    DirVisitSink, KernelDirScanOpts, KernelEntryRef, files_share_same_extents, is_file_locked,
    is_refs_volume_path, is_rotational_disk, open_file_sequential_read,
    open_unbuffered_sequential_reader, query_file_allocated_ranges, query_file_first_lcn,
    query_volume_serial, walk_kernel_tree_with,
};
#[cfg(windows)]
use maint_win32::ntfs_dedup::{
    NtfsImmutableLinkOutcome, link_immutable_duplicate_ntfs,
    link_immutable_duplicate_ntfs_preverified,
};
#[cfg(windows)]
use maint_win32::refs_clone::{RefsCloneOutcome, clone_file_extents_refs};
#[cfg(windows)]
use maint_win32::usn_journal::{enum_ntfs_mft_arena_with_opts, stat_mft_parent_dirs_batch};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DedupExecutionMode {
    #[default]
    DryRun,
    RefsClone,
    NtfsImmutableHardlink,
    AutoByVolume,
}

impl DedupExecutionMode {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DryRun => "dry_run",
            Self::RefsClone => "refs_clone",
            Self::NtfsImmutableHardlink => "ntfs_immutable_hardlink",
            Self::AutoByVolume => "auto_by_volume",
        }
    }

    #[must_use]
    pub fn from_str_opt(raw: Option<&str>) -> Self {
        match raw
            .unwrap_or("dry_run")
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "refs_clone" | "refs" => Self::RefsClone,
            "ntfs_immutable_hardlink" | "ntfs_hardlink" | "hardlink" => Self::NtfsImmutableHardlink,
            "auto_by_volume" | "auto" => Self::AutoByVolume,
            _ => Self::DryRun,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct DedupOpts {
    pub root: PathBuf,
    pub min_kb: u64,
    pub refs_clone: bool,
    pub execution_mode: DedupExecutionMode,
    pub dry_run: bool,
    pub ignore_hw_guard: bool,
    pub cache_dir: Option<PathBuf>,
    pub scan_backend: VolumeScanBackend,
    pub max_groups_reported: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DedupGroup {
    #[serde(rename = "digest", default)]
    pub digest: String,
    #[serde(rename = "digestAlgo", default)]
    pub digest_algo: String,
    #[serde(rename = "fileBytes")]
    pub file_bytes: u64,
    #[serde(rename = "reclaimableBytes")]
    pub reclaimable_bytes: u64,
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DedupReport {
    pub ok: bool,
    pub root: String,
    #[serde(rename = "digestAlgo", default)]
    pub digest_algo: String,
    #[serde(rename = "scanBackendUsed", default)]
    pub scan_backend_used: String,
    #[serde(rename = "lbaOrdered", default)]
    pub lba_ordered: bool,
    #[serde(rename = "isRefsVolume")]
    pub is_refs_volume: bool,
    #[serde(rename = "dryRun")]
    pub dry_run: bool,
    #[serde(rename = "refsCloneRequested")]
    pub refs_clone_requested: bool,
    #[serde(rename = "minBytes")]
    pub min_bytes: u64,
    #[serde(rename = "scannedFiles")]
    pub scanned_files: usize,
    #[serde(rename = "hardlinksSkipped", default)]
    pub hardlinks_skipped: usize,
    #[serde(rename = "alreadySharedFiles", default)]
    pub already_shared_files: usize,
    #[serde(rename = "cloudPlaceholdersSkipped", default)]
    pub cloud_placeholders_skipped: usize,
    #[serde(rename = "sizeBuckets")]
    pub size_buckets: usize,
    #[serde(rename = "partialBuckets")]
    pub partial_buckets: usize,
    #[serde(rename = "duplicateGroups")]
    pub duplicate_groups: usize,
    #[serde(rename = "duplicateFiles")]
    pub duplicate_files: usize,
    #[serde(rename = "reclaimableBytes")]
    pub reclaimable_bytes: u64,
    #[serde(rename = "reclaimableMb")]
    pub reclaimable_mb: f64,
    #[serde(rename = "clonedFiles")]
    pub cloned_files: usize,
    #[serde(rename = "clonedBytes")]
    pub cloned_bytes: u64,
    #[serde(rename = "clonedMb")]
    pub cloned_mb: f64,
    #[serde(rename = "linkedFiles", default)]
    pub linked_files: usize,
    #[serde(rename = "linkedBytes", default)]
    pub linked_bytes: u64,
    #[serde(rename = "linkedMb", default)]
    pub linked_mb: f64,
    #[serde(rename = "executionMode", default)]
    pub execution_mode: String,
    #[serde(rename = "skippedReasons")]
    pub skipped_reasons: BTreeMap<String, usize>,
    pub groups: Vec<DedupGroup>,
}

const EDGE_WINDOW: usize = 4096;
const TRIPLE_EDGE_LIMIT: u64 = (EDGE_WINDOW * 3) as u64;
const EDGE_CACHE_FILE_BLAKE3: &str = maint_core::config::catalog::FILE_DEDUP_EDGE_CACHE_BLAKE3_BIN;
const EDGE_CACHE_MAGIC_V6: &[u8; 6] = b"MDED06";
const EDGE_CACHE_VERSION_V6: u16 = 6;
const EDGE_CACHE_CRC_OFFSET: usize = 16;
const EDGE_CACHE_HEADER_LEN: usize = 64;
const EDGE_CACHE_RECORD_LEN: usize = 64;
const EDGE_CACHE_MAX_ENTRIES: usize = 250_000;

#[derive(Debug, Clone, Copy)]
struct FileCandidate {
    len: u64,
    alloc_bytes: u64,
    write_ft: u64,
    attributes: u32,
    node: PathNodeId,
}

/// Cache-line-aligned (64-byte) fixed-stride POD record for zero-String-allocation `MDED05` lookup.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EdgeCacheRecord {
    pub path_hash128: [u8; 16],
    pub len: u64,
    pub mtime_ft: i64,
    pub edge_blake3: [u8; 32],
}

fn hash_path_lower128(path: &Path) -> [u8; 16] {
    let raw = path.to_string_lossy();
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

fn hash32_to_hex(h: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = vec![0u8; 64];
    for (i, &b) in h.iter().enumerate() {
        out[i * 2] = HEX[(b >> 4) as usize];
        out[i * 2 + 1] = HEX[(b & 0xF) as usize];
    }
    String::from_utf8(out).unwrap_or_default()
}

/// Sorted fixed-stride `MDED05` index with 256-bucket prefix directory supporting narrowed $O(\log N)$ lookup.
#[doc(hidden)]
#[derive(Debug)]
pub struct EdgeCacheIndex {
    records: Vec<EdgeCacheRecord>,
    bucket_bounds: [u32; 257],
}

impl Default for EdgeCacheIndex {
    fn default() -> Self {
        Self {
            records: Vec::new(),
            bucket_bounds: [0; 257],
        }
    }
}

fn build_edge_bucket_bounds(records: &[EdgeCacheRecord]) -> [u32; 257] {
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
        Self {
            records,
            bucket_bounds,
        }
    }

    #[inline]
    #[must_use]
    pub fn lookup(&self, key: [u8; 16]) -> Option<(u64, i64, [u8; 32])> {
        let b = usize::from(key[0]);
        let lo = self.bucket_bounds[b] as usize;
        let hi = self.bucket_bounds[b + 1] as usize;
        let slice = self.records.get(lo..hi)?;
        slice
            .binary_search_by_key(&key, |r| r.path_hash128)
            .ok()
            .map(|rel| {
                let r = &slice[rel];
                (r.len, r.mtime_ft, r.edge_blake3)
            })
    }
}

/// Pure, panic-free `MDED06` binary edge cache parser with Castagnoli CRC32C verification.
///
/// Legacy `MDED05` files, truncated buffers, or single-bit corruptions safely return an empty index
/// so the caller transparently rebuilds a clean `MDED06` cache.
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

fn load_edge_cache(dir: Option<&Path>) -> EdgeCacheIndex {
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

fn save_edge_cache(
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
    // Sort and deduplicate only the delta `updates` (keeping the latest update if duplicated).
    updates.reverse();
    updates.sort_by_key(|r| r.path_hash128);
    updates.dedup_by_key(|r| r.path_hash128);

    // Pass 1: count merged total & live records without allocating any merged/tagged Vec.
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

    // Pass 2: stream MDED06 header + selected records through 64 KiB BufWriter while computing streaming CRC32C.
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

#[cfg(not(windows))]
#[inline]
fn open_file_sequential_read(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::File::open(path)
}

#[cfg(not(windows))]
#[inline]
fn query_file_first_lcn(_path: &Path) -> Option<u64> {
    None
}

#[cfg(not(windows))]
#[inline]
fn files_share_same_extents(_a: &Path, _b: &Path) -> bool {
    false
}

#[cfg(not(windows))]
#[inline]
fn is_file_locked(_path: &Path) -> bool {
    false
}

fn hash_file_stream_blake3(path: &Path, len: u64, attributes: u32) -> std::io::Result<[u8; 32]> {
    #[cfg(windows)]
    {
        const UNBUFFERED_DEDUP_MIN_BYTES: u64 = 1_048_576;
        let special_attrs = maint_win32::constants::FILE_ATTR_SPARSE_U32
            | maint_win32::constants::FILE_ATTR_COMPRESSED_U32
            | maint_win32::constants::FILE_ATTR_REPARSE_POINT_U32;
        if len >= UNBUFFERED_DEDUP_MIN_BYTES
            && (attributes & special_attrs) == 0
            && let Ok(unbuf) = open_unbuffered_sequential_reader(path)
            && let Ok(digest) = hash_reader_blake3(unbuf)
        {
            return Ok(digest);
        }
        let f = open_file_sequential_read(path)?;
        if (attributes & maint_win32::constants::FILE_ATTR_SPARSE_U32) != 0
            && len > 0
            && let Some(ranges) = query_file_allocated_ranges(path, len)
        {
            return hash_reader_blake3(SparseAllocatedReader::new(f, len, ranges));
        }
        hash_reader_blake3(f)
    }
    #[cfg(not(windows))]
    {
        let _ = (len, attributes);
        hash_reader_blake3(open_file_sequential_read(path)?)
    }
}

fn hash_reader_blake3<R: Read>(mut reader: R) -> std::io::Result<[u8; 32]> {
    let mut hasher = blake3::Hasher::new();
    let mut buf = maint_core::global_io_buffer_pool().acquire();
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(*hasher.finalize().as_bytes())
}

#[cfg(windows)]
struct SparseAllocatedReader<R> {
    reader: R,
    total_len: u64,
    ranges: Vec<(u64, u64)>,
    range_idx: usize,
    cursor: u64,
    seeked_to: Option<u64>,
}

#[cfg(windows)]
impl<R> SparseAllocatedReader<R> {
    fn new(reader: R, total_len: u64, ranges: Vec<(u64, u64)>) -> Self {
        Self {
            reader,
            total_len,
            ranges,
            range_idx: 0,
            cursor: 0,
            seeked_to: None,
        }
    }
}

#[cfg(windows)]
impl<R: Read + Seek> Read for SparseAllocatedReader<R> {
    fn read(&mut self, dst: &mut [u8]) -> std::io::Result<usize> {
        if dst.is_empty() || self.cursor >= self.total_len {
            return Ok(0);
        }
        while self.range_idx < self.ranges.len() {
            let (off, rlen) = self.ranges[self.range_idx];
            let end = off.saturating_add(rlen).min(self.total_len);
            if end <= self.cursor {
                self.range_idx += 1;
                continue;
            }
            if self.cursor < off {
                let gap = (off - self.cursor).min(dst.len() as u64) as usize;
                dst[..gap].fill(0);
                self.cursor += gap as u64;
                return Ok(gap);
            }
            if self.seeked_to != Some(self.cursor) {
                self.reader.seek(SeekFrom::Start(self.cursor))?;
            }
            let want = (end - self.cursor).min(dst.len() as u64) as usize;
            let n = self.reader.read(&mut dst[..want])?;
            if n == 0 {
                // Short read at allocated range end -> advance cursor cleanly via zero pad if needed.
                let pad = want;
                dst[..pad].fill(0);
                self.cursor += pad as u64;
                self.seeked_to = None;
                return Ok(pad);
            }
            self.cursor += n as u64;
            self.seeked_to = Some(self.cursor);
            return Ok(n);
        }
        let rem = (self.total_len - self.cursor).min(dst.len() as u64) as usize;
        dst[..rem].fill(0);
        self.cursor += rem as u64;
        Ok(rem)
    }
}

fn read_chunk_full<R: Read>(reader: &mut R, dst: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0usize;
    while filled < dst.len() {
        let n = reader.read(&mut dst[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

fn partial_hash_blake3(path: &Path, len: u64) -> std::io::Result<[u8; 32]> {
    let mut f = open_file_sequential_read(path)?;
    if len <= TRIPLE_EDGE_LIMIT {
        let mut buf = [0u8; EDGE_WINDOW * 3];
        let want = (len as usize).min(buf.len());
        let read = read_chunk_full(&mut f, &mut buf[..want])?;
        return Ok(*blake3::hash(&buf[..read]).as_bytes());
    }
    let mut buf = [0u8; 8 + EDGE_WINDOW * 3];
    buf[..8].copy_from_slice(&len.to_le_bytes());
    let n_head = read_chunk_full(&mut f, &mut buf[8..8 + EDGE_WINDOW])?;
    let mid_start = (len / 2).saturating_sub((EDGE_WINDOW / 2) as u64);
    f.seek(SeekFrom::Start(mid_start))?;
    let n_mid = read_chunk_full(&mut f, &mut buf[8 + n_head..8 + n_head + EDGE_WINDOW])?;
    let tail_start = len.saturating_sub(EDGE_WINDOW as u64);
    f.seek(SeekFrom::Start(tail_start))?;
    let n_tail = read_chunk_full(
        &mut f,
        &mut buf[8 + n_head + n_mid..8 + n_head + n_mid + EDGE_WINDOW],
    )?;
    Ok(*blake3::hash(&buf[..8 + n_head + n_mid + n_tail]).as_bytes())
}

fn is_excluded_dedup_dir(name: &str) -> bool {
    name.eq_ignore_ascii_case(".git")
        || name.eq_ignore_ascii_case("$recycle.bin")
        || name.eq_ignore_ascii_case("system volume information")
}

/// 3-stage duplicate detection (`Size -> 4 KiB Head+Mid+Tail Partial Hash -> Full BLAKE3`)
/// backed by work-stealing `FileIdBothDirectoryInfo` traversal, `PathTrieArena` prefix compression,
/// sorted fixed-stride `MDED05` binary search index, optional HDD LBA ordering, and typestate ReFS/NTFS linking.
pub fn run_dedup(policy: &Policy, opts: &DedupOpts) -> Result<DedupReport> {
    run_dedup_with_sink(policy, opts, None)
}

/// Execute 3-stage deduplication while streaming live `DedupGroup` items and progress to `sink`.
pub fn run_dedup_with_sink(
    policy: &Policy,
    opts: &DedupOpts,
    mut sink: Option<&mut dyn StreamSink>,
) -> Result<DedupReport> {
    if let Some(s) = sink.as_deref_mut() {
        let _ = s.emit_frame_value(
            StreamFrameKind::Meta,
            &serde_json::json!({
                "command": "dedup",
                "root": opts.root.display().to_string(),
                "minKb": opts.min_kb,
                "dryRun": opts.dry_run,
            }),
        );
        if s.should_cancel() {
            return Err(MaintError::Cancelled {
                op_id: s.op_id().to_owned(),
                reason: "dedup cancelled before scan".to_owned(),
            });
        }
    }
    if !opts.dry_run && (opts.refs_clone || opts.execution_mode != DedupExecutionMode::DryRun) {
        let op_id = maint_core::new_op_id("dedup");
        let target_paths = [opts.root.clone()];
        let _receipt = maint_governance::GovernanceKernel::authorize_standalone_and_consume(
            policy,
            opts.cache_dir.as_deref(),
            &maint_governance::GovernanceRequest {
                op_id: &op_id,
                action_name: "dedup.apply",
                required_tier: maint_core::ExposureTier::T1Reversible,
                dry_run: false,
                approve: true,
                target_paths: &target_paths,
                requires_safelist: true,
                requires_delete_tree_guard: false,
            },
        )?;
    }
    #[cfg(windows)]
    let (hw_effective_threads, hw_bg_io) = {
        let hw = maint_observe::compute_guard::evaluate_hardware_guard(
            &policy.hardware_guard,
            opts.ignore_hw_guard,
            false,
        );
        (hw.effective_threads, hw.background_io_priority)
    };
    #[cfg(not(windows))]
    let (hw_effective_threads, hw_bg_io) = {
        let _ = (&policy.hardware_guard, opts.ignore_hw_guard);
        (
            std::thread::available_parallelism()
                .map_or(2, usize::from)
                .clamp(1, 8),
            false,
        )
    };
    let min_bytes = opts.min_kb.max(1).saturating_mul(1024);
    #[cfg(windows)]
    let is_refs = is_refs_volume_path(&opts.root);
    #[cfg(not(windows))]
    let is_refs = false;
    #[cfg(windows)]
    let is_hdd = is_rotational_disk(&opts.root).unwrap_or(false);
    #[cfg(not(windows))]
    let is_hdd = false;

    let mut arena = PathTrieArena::with_capacity(1024);
    let mut candidates: Vec<FileCandidate> = Vec::new();
    let mut seen_file_ids: FastHashSet<(u32, u128)> =
        FastHashSet::with_capacity_and_hasher(4096, Default::default());
    let mut scanned_files = 0usize;
    let mut hardlinks_skipped = 0usize;
    #[cfg(windows)]
    let mut cloud_placeholders_skipped = 0usize;
    #[cfg(not(windows))]
    let cloud_placeholders_skipped = 0usize;

    let protected_trie = policy.compiled_protected_trie();
    #[cfg(windows)]
    let scan_backend_used = {
        // Stage 0: Elevated NTFS fast path via MFT FRN (`FSCTL_ENUM_USN_DATA`) for drive-root scans
        // (or explicit `VolumeScanBackend::MftUsnEnum`), else parallel work-stealing directory walk.
        let is_drive_root = {
            let raw = opts.root.to_string_lossy();
            let clean = raw
                .strip_prefix(r"\\?\")
                .unwrap_or(&raw)
                .trim_end_matches(['\\', '/']);
            clean.len() == 2
                && clean.as_bytes()[0].is_ascii_alphabetic()
                && clean.as_bytes()[1] == b':'
        };
        let try_mft = opts.root.is_dir()
            && !is_refs
            && match opts.scan_backend {
                VolumeScanBackend::MftUsnEnum => true,
                VolumeScanBackend::Auto => {
                    is_drive_root && maint_core::privilege_port().is_elevated()
                }
                VolumeScanBackend::WorkstealDirWalk => false,
            };
        let mut backend_label = "worksteal_dir_walk";
        let mut run_dir_walk = || {
            #[derive(Default)]
            struct WalkLocal {
                cloud_skipped: usize,
                files: Vec<(String, u64, u64, u32, u32, u128)>,
            }
            struct DedupWalkSink<'a> {
                protected_trie: &'a maint_core::config::PathPrefixTrie,
                min_bytes: u64,
                out: std::sync::Mutex<WalkLocal>,
            }
            impl DirVisitSink for DedupWalkSink<'_> {
                type Local = WalkLocal;

                fn should_enter_dir(
                    &self,
                    _local: &mut Self::Local,
                    entry: &KernelEntryRef<'_>,
                ) -> bool {
                    let cname = maint_win32::simd_utf16::utf16_decode_compact(entry.name_u16);
                    let name_str = cname.as_str();
                    if is_excluded_dedup_dir(name_str) {
                        return false;
                    }
                    let p = entry.parent_dir.join(name_str);
                    !self.protected_trie.contains_or_is_descendant(&p)
                }

                fn on_file(&self, local: &mut Self::Local, entry: &KernelEntryRef<'_>) {
                    if (entry.attributes & maint_win32::constants::FILE_ATTR_CLOUD_PLACEHOLDER_MASK)
                        != 0
                    {
                        local.cloud_skipped += 1;
                        return;
                    }
                    if entry.logical_eof < self.min_bytes {
                        return;
                    }
                    let cname = maint_win32::simd_utf16::utf16_decode_compact(entry.name_u16);
                    let p = entry.parent_dir.join(cname.as_str());
                    if self.protected_trie.contains_or_is_descendant(&p) {
                        return;
                    }
                    local.files.push((
                        p.to_string_lossy().into_owned(),
                        entry.logical_eof,
                        entry.last_write_ft,
                        entry.attributes,
                        entry.volume_serial,
                        entry.file_id_128,
                    ));
                }

                fn merge(&self, locals: Vec<Self::Local>) {
                    if let Ok(mut g) = self.out.lock() {
                        for l in locals {
                            g.cloud_skipped += l.cloud_skipped;
                            g.files.extend(l.files);
                        }
                    }
                }
            }
            let sink = DedupWalkSink {
                protected_trie: &protected_trie,
                min_bytes,
                out: std::sync::Mutex::new(WalkLocal::default()),
            };
            walk_kernel_tree_with(
                &opts.root,
                KernelDirScanOpts {
                    compute_physical: false,
                    probe_wof_physical: false,
                    dedup_hardlinks: false,
                    max_tracked_file_ids: 0,
                    max_depth: None,
                },
                hw_effective_threads,
                hw_bg_io,
                &sink,
            );
            let collected = sink.out.into_inner().unwrap_or_default();
            cloud_placeholders_skipped += collected.cloud_skipped;
            candidates.reserve(collected.files.len());
            seen_file_ids.reserve(collected.files.len());
            for (p_str, len, write_ft, attributes, vol_ser, fid_128) in collected.files {
                if fid_128 != 0 && !seen_file_ids.insert((vol_ser, fid_128)) {
                    hardlinks_skipped += 1;
                    continue;
                }
                scanned_files += 1;
                let node = arena.push_path_str(None, &p_str);
                candidates.push(FileCandidate {
                    len,
                    alloc_bytes: len,
                    write_ft,
                    attributes,
                    node,
                });
            }
        };

        if try_mft {
            if let Some(arena_idx) = enum_ntfs_mft_arena_with_opts(
                &opts.root,
                MftEnumOptions {
                    max_records: 5_000_000,
                    skip_system_noise: true,
                },
                60.0,
            ) {
                backend_label = "mft_usn_enum";
                let vol_ser = query_volume_serial(&opts.root);
                let allowed_dirs = arena_idx.matching_dir_nodes(&opts.root);
                let mut dir_cache: FastHashMap<PathNodeId, bool> = FastHashMap::default();
                let mut matching_indices: Vec<usize> =
                    Vec::with_capacity(arena_idx.entries.len().min(65_536));
                let mut unique_dir_nodes: Vec<PathNodeId> = Vec::new();
                let mut seen_dir_nodes: FastHashSet<PathNodeId> = FastHashSet::default();
                let mut path_buf = String::with_capacity(160);
                let mut sym_scratch: Vec<SymId> = Vec::with_capacity(16);

                for (idx, e) in arena_idx.entries.iter().enumerate() {
                    if (e.attributes & maint_win32::constants::FILE_ATTR_CLOUD_PLACEHOLDER_MASK)
                        != 0
                    {
                        cloud_placeholders_skipped += 1;
                        continue;
                    }
                    if let Some(ref allowed) = allowed_dirs
                        && !allowed.contains(&e.dir_node)
                    {
                        continue;
                    }
                    let dir_ok = if let Some(&cached) = dir_cache.get(&e.dir_node) {
                        cached
                    } else {
                        let excluded =
                            arena_idx.dir_has_component(e.dir_node, is_excluded_dedup_dir);
                        let ok = if excluded {
                            false
                        } else {
                            arena_idx.arena.materialize_into(
                                e.dir_node,
                                &mut path_buf,
                                &mut sym_scratch,
                            );
                            !protected_trie.contains_or_is_descendant(Path::new(&path_buf))
                        };
                        dir_cache.insert(e.dir_node, ok);
                        ok
                    };
                    if !dir_ok {
                        continue;
                    }
                    matching_indices.push(idx);
                    if seen_dir_nodes.insert(e.dir_node) {
                        unique_dir_nodes.push(e.dir_node);
                    }
                }

                let dir_meta_map = stat_mft_parent_dirs_batch(&arena_idx, &unique_dir_nodes);
                candidates.reserve(matching_indices.len());
                seen_file_ids.reserve(matching_indices.len());
                for idx in matching_indices {
                    let e = &arena_idx.entries[idx];
                    let Some(children) = dir_meta_map.get(&e.dir_node) else {
                        continue;
                    };
                    let Some(&meta) = children.get(&e.name) else {
                        continue;
                    };
                    if meta.is_dir {
                        continue;
                    }
                    if (meta.attributes & maint_win32::constants::FILE_ATTR_CLOUD_PLACEHOLDER_MASK)
                        != 0
                    {
                        cloud_placeholders_skipped += 1;
                        continue;
                    }
                    if meta.logical_eof < min_bytes {
                        continue;
                    }
                    let fid_128 = if meta.file_id_128 != 0 {
                        meta.file_id_128
                    } else {
                        u128::from(e.frn)
                    };
                    if fid_128 != 0 && !seen_file_ids.insert((vol_ser, fid_128)) {
                        hardlinks_skipped += 1;
                        continue;
                    }
                    arena_idx.materialize_entry_into(e, &mut path_buf, &mut sym_scratch);
                    if protected_trie.contains_or_is_descendant(Path::new(&path_buf)) {
                        continue;
                    }
                    scanned_files += 1;
                    let node = arena.push_path_str(None, &path_buf);
                    candidates.push(FileCandidate {
                        len: meta.logical_eof,
                        alloc_bytes: meta.logical_eof,
                        write_ft: meta.write_ft,
                        attributes: meta.attributes,
                        node,
                    });
                }
            } else if opts.root.is_dir() {
                run_dir_walk();
            }
        } else if opts.root.is_dir() {
            run_dir_walk();
        }
        backend_label
    };
    #[cfg(not(windows))]
    let scan_backend_used = {
        let _ = opts.scan_backend;
        if opts.root.is_dir() {
            let mut stack = vec![opts.root.clone()];
            while let Some(dir) = stack.pop() {
                let Ok(rd) = std::fs::read_dir(&dir) else {
                    continue;
                };
                for entry in rd.flatten() {
                    let p = entry.path();
                    let Ok(meta) = std::fs::symlink_metadata(&p) else {
                        continue;
                    };
                    let ft = meta.file_type();
                    if ft.is_symlink() {
                        continue;
                    }
                    if ft.is_dir() {
                        if let Some(name) = p.file_name().and_then(|s| s.to_str())
                            && is_excluded_dedup_dir(name)
                        {
                            continue;
                        }
                        if !protected_trie.contains_or_is_descendant(&p) {
                            stack.push(p);
                        }
                        continue;
                    }
                    if !ft.is_file() || meta.len() < min_bytes {
                        continue;
                    }
                    if protected_trie.contains_or_is_descendant(&p) {
                        continue;
                    }
                    #[cfg(unix)]
                    let (vol_ser, fid_128) = {
                        use std::os::unix::fs::MetadataExt;
                        (meta.dev() as u32, u128::from(meta.ino()))
                    };
                    #[cfg(not(unix))]
                    let (vol_ser, fid_128) = (0u32, 0u128);
                    if fid_128 != 0 && !seen_file_ids.insert((vol_ser, fid_128)) {
                        hardlinks_skipped += 1;
                        continue;
                    }
                    let write_ft = meta
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map_or(0, |d| d.as_secs().saturating_mul(10_000_000));
                    scanned_files += 1;
                    let node = arena.push_path_str(None, &p.to_string_lossy());
                    candidates.push(FileCandidate {
                        len: meta.len(),
                        alloc_bytes: meta.len(),
                        write_ft,
                        attributes: 0,
                        node,
                    });
                }
            }
        }
        "portable_dir_walk"
    };

    // Stage 1: Flat-sort duplicate size buckets (`partition_duplicates_by`).
    let size_groups = partition_duplicates_by(candidates, |c| Some(c.len));
    let size_buckets = size_groups.len();
    let mut size_candidates: Vec<(FileCandidate, PathBuf, [u8; 16])> = Vec::new();
    let mut path_scratch = String::with_capacity(128);
    let mut sym_scratch: Vec<SymId> = Vec::with_capacity(16);
    for (_, grp) in size_groups {
        for cand in grp {
            #[cfg(windows)]
            let mut cand = cand;
            arena.materialize_into(cand.node, &mut path_scratch, &mut sym_scratch);
            let pb = PathBuf::from(&path_scratch);
            #[cfg(windows)]
            if (cand.attributes & maint_win32::constants::FILE_ATTR_SPARSE_U32) != 0
                && let Some(ranges) = query_file_allocated_ranges(&pb, cand.len)
            {
                cand.alloc_bytes = ranges
                    .into_iter()
                    .map(|(_, l)| l)
                    .sum::<u64>()
                    .min(cand.len);
            }
            let key_hash = hash_path_lower128(&pb);
            size_candidates.push((cand, pb, key_hash));
        }
    }

    const LCN_UNQUERIED: u64 = u64::MAX - 1;
    #[derive(Clone)]
    struct Stage2Entry {
        len: u64,
        alloc_bytes: u64,
        write_ft: u64,
        attributes: u32,
        ph: [u8; 32],
        path: PathBuf,
        lcn: u64,
    }
    struct Stage2Job {
        len: u64,
        alloc_bytes: u64,
        write_ft: u64,
        attributes: u32,
        path: PathBuf,
        mtime_ft: i64,
        key_hash: [u8; 16],
        lcn: u64,
    }
    struct Stage2Hashed {
        len: u64,
        alloc_bytes: u64,
        write_ft: u64,
        attributes: u32,
        ph: [u8; 32],
        path: PathBuf,
        mtime_ft: i64,
        key_hash: [u8; 16],
        lcn: u64,
    }
    struct PartialCandidate {
        len: u64,
        path: PathBuf,
        lcn: u64,
        alloc_bytes: u64,
        write_ft: u64,
        attributes: u32,
        known_full: Option<[u8; 32]>,
    }
    // Stage 2: Parallel 4 KiB head+mid+tail partial hash + sorted fixed-stride `MDED05` binary search index.
    let edge_cache = load_edge_cache(opts.cache_dir.as_deref());
    let mut cached_hits: Vec<Stage2Entry> = Vec::with_capacity(size_candidates.len());
    let mut to_hash: Vec<Stage2Job> = Vec::new();
    let mut live_keys: FastHashSet<[u8; 16]> = FastHashSet::with_capacity_and_hasher(
        size_candidates.len().min(65_536),
        Default::default(),
    );
    for (cand, pb, key_hash) in size_candidates {
        if opts.cache_dir.is_some() {
            live_keys.insert(key_hash);
        }
        let mtime_ft = cand.write_ft.min(i64::MAX as u64) as i64;
        if let Some((c_len, c_mt, c_hash)) = edge_cache.lookup(key_hash)
            && c_len == cand.len
            && c_mt == mtime_ft
        {
            cached_hits.push(Stage2Entry {
                len: cand.len,
                alloc_bytes: cand.alloc_bytes,
                write_ft: cand.write_ft,
                attributes: cand.attributes,
                ph: c_hash,
                path: pb,
                lcn: LCN_UNQUERIED,
            });
            continue;
        }
        let lcn = if is_hdd {
            query_file_first_lcn(&pb).unwrap_or(u64::MAX)
        } else {
            0
        };
        to_hash.push(Stage2Job {
            len: cand.len,
            alloc_bytes: cand.alloc_bytes,
            write_ft: cand.write_ft,
            attributes: cand.attributes,
            path: pb,
            mtime_ft,
            key_hash,
            lcn,
        });
    }
    if is_hdd && to_hash.len() > 1 {
        to_hash.sort_unstable_by(|a, b| a.lcn.cmp(&b.lcn).then_with(|| a.path.cmp(&b.path)));
    } else if to_hash.len() > 1 {
        // Group SSD I/O by physical path/prefix order for page-cache locality.
        to_hash.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    }

    let io_threads = if is_hdd {
        hw_effective_threads.min(2)
    } else {
        hw_effective_threads
    };
    let fresh_hits: Vec<Stage2Hashed> =
        maint_observe::pool::run_in_bounded_pool(io_threads, hw_bg_io, || {
            to_hash
                .into_par_iter()
                .filter_map(|job| {
                    let ph = partial_hash_blake3(&job.path, job.len).ok()?;
                    Some(Stage2Hashed {
                        len: job.len,
                        alloc_bytes: job.alloc_bytes,
                        write_ft: job.write_ft,
                        attributes: job.attributes,
                        ph,
                        path: job.path,
                        mtime_ft: job.mtime_ft,
                        key_hash: job.key_hash,
                        lcn: job.lcn,
                    })
                })
                .collect()
        });
    let cache_dirty = !fresh_hits.is_empty() && opts.cache_dir.is_some();
    let mut cache_updates = Vec::with_capacity(fresh_hits.len());
    for h in fresh_hits {
        if opts.cache_dir.is_some() {
            cache_updates.push(EdgeCacheRecord {
                path_hash128: h.key_hash,
                len: h.len,
                mtime_ft: h.mtime_ft,
                edge_blake3: h.ph,
            });
        }
        cached_hits.push(Stage2Entry {
            len: h.len,
            alloc_bytes: h.alloc_bytes,
            write_ft: h.write_ft,
            attributes: h.attributes,
            ph: h.ph,
            path: h.path,
            lcn: h.lcn,
        });
    }
    if cache_dirty {
        save_edge_cache(
            opts.cache_dir.as_deref(),
            edge_cache.records,
            cache_updates,
            &live_keys,
        );
    }

    type PartialVal = (PathBuf, u64, u64, u64, u32);
    type PartialBucketEntry = ((u64, [u8; 32]), PartialVal);
    let partial_keyed: Vec<PartialBucketEntry> = cached_hits
        .into_iter()
        .map(|s| {
            (
                (s.len, s.ph),
                (s.path, s.lcn, s.alloc_bytes, s.write_ft, s.attributes),
            )
        })
        .collect();
    let partial_groups = group_sorted_collisions(partial_keyed);
    let partial_buckets = partial_groups.len();
    let mut partial_candidates: Vec<PartialCandidate> = Vec::new();
    for ((sz, ph), grp) in partial_groups {
        let known_full = (sz <= TRIPLE_EDGE_LIMIT).then_some(ph);
        for (p, known_lcn, alloc_b, wft, attrs) in grp {
            let lcn = if is_hdd && known_full.is_none() {
                if known_lcn == LCN_UNQUERIED {
                    query_file_first_lcn(&p).unwrap_or(u64::MAX)
                } else {
                    known_lcn
                }
            } else {
                0
            };
            partial_candidates.push(PartialCandidate {
                len: sz,
                path: p,
                lcn,
                alloc_bytes: alloc_b,
                write_ft: wft,
                attributes: attrs,
                known_full,
            });
        }
    }
    if is_hdd && partial_candidates.len() > 1 {
        partial_candidates.sort_unstable_by_key(|x| x.lcn);
    } else if partial_candidates.len() > 1 {
        partial_candidates.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    }

    // Stage 3: Parallel full-file verification (`BLAKE3` / `SHA-256`) + flat collision grouping.
    // Files `<= TRIPLE_EDGE_LIMIT` (`12 KiB`) were completely read and hashed in Stage 2, skipping redundant open/read.
    type FullGroupVal = (PathBuf, u64, u64);
    let full_keyed: Vec<((u64, [u8; 32]), FullGroupVal)> =
        maint_observe::pool::run_in_bounded_pool(io_threads, hw_bg_io, || {
            partial_candidates
                .into_par_iter()
                .filter_map(|c| {
                    let digest = match c.known_full {
                        Some(d) => d,
                        None => hash_file_stream_blake3(&c.path, c.len, c.attributes).ok()?,
                    };
                    Some(((c.len, digest), (c.path, c.alloc_bytes, c.write_ft)))
                })
                .collect()
        });
    let full_groups = group_sorted_collisions(full_keyed);

    let mut groups: Vec<DedupGroup> = Vec::with_capacity(full_groups.len());
    let mut duplicate_files = 0usize;
    let mut already_shared_files = 0usize;
    let mut reclaimable_bytes = 0u64;
    let mut cloned_files = 0usize;
    let mut cloned_bytes = 0u64;
    let mut linked_files = 0usize;
    let mut linked_bytes = 0u64;
    let mut skipped_reasons: BTreeMap<String, usize> = BTreeMap::new();
    let effective_mode = if opts.dry_run {
        DedupExecutionMode::DryRun
    } else if opts.execution_mode != DedupExecutionMode::DryRun {
        opts.execution_mode
    } else if opts.refs_clone {
        DedupExecutionMode::RefsClone
    } else {
        DedupExecutionMode::DryRun
    };
    let immutable_root_strs: Vec<String> = policy
        .autogc
        .immutable_dedup_roots
        .iter()
        .map(|raw| maint_core::config::expand_env_vars(raw.trim()))
        .filter(|s| !s.is_empty())
        .collect();
    let immutable_trie = maint_core::PathPrefixTrie::compile(&immutable_root_strs);

    for ((file_bytes, digest_raw), mut entries) in full_groups {
        if let Some(s) = sink.as_deref()
            && s.should_cancel()
        {
            return Err(MaintError::Cancelled {
                op_id: s.op_id().to_owned(),
                reason: "dedup cancelled during group resolution".to_owned(),
            });
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let (canonical_p, _, canonical_wft) = entries[0].clone();
        let mut unshared_dups: Vec<(PathBuf, u64, u64)> = Vec::with_capacity(entries.len() - 1);
        for (dup_p, dup_alloc, dup_wft) in entries.into_iter().skip(1) {
            if is_refs && files_share_same_extents(&canonical_p, &dup_p) {
                already_shared_files += 1;
                *skipped_reasons
                    .entry("already_shared_extents".to_owned())
                    .or_insert(0) += 1;
                continue;
            }
            unshared_dups.push((dup_p, dup_alloc, dup_wft));
        }
        if unshared_dups.is_empty() {
            continue;
        }
        let dup_cnt = unshared_dups.len();
        duplicate_files += dup_cnt;
        let grp_recl: u64 = unshared_dups.iter().map(|(_, alloc_b, _)| *alloc_b).sum();
        reclaimable_bytes = reclaimable_bytes.saturating_add(grp_recl);

        if !opts.dry_run && effective_mode != DedupExecutionMode::DryRun {
            let use_refs_action = match effective_mode {
                DedupExecutionMode::RefsClone | DedupExecutionMode::AutoByVolume => is_refs,
                DedupExecutionMode::NtfsImmutableHardlink | DedupExecutionMode::DryRun => false,
            };
            if effective_mode == DedupExecutionMode::RefsClone && !is_refs {
                *skipped_reasons
                    .entry("non_refs_volume".to_owned())
                    .or_insert(0) += dup_cnt;
            } else if effective_mode == DedupExecutionMode::NtfsImmutableHardlink && is_refs {
                *skipped_reasons
                    .entry("use_refs_clone_on_refs".to_owned())
                    .or_insert(0) += dup_cnt;
            } else {
                for (dup_p, _, dup_wft) in &unshared_dups {
                    let validated = GuardedTarget::new((canonical_p.as_path(), dup_p.as_path()))
                        .validate_with(|(s, d)| {
                            if protected_trie.contains_or_is_descendant(s)
                                || protected_trie.contains_or_is_descendant(d)
                            {
                                return Err("protected_path");
                            }
                            if is_file_locked(s) || is_file_locked(d) {
                                return Err("file_locked");
                            }
                            if !use_refs_action
                                && effective_mode == DedupExecutionMode::AutoByVolume
                                && (immutable_root_strs.is_empty()
                                    || !immutable_trie.contains_or_is_descendant(s)
                                    || !immutable_trie.contains_or_is_descendant(d))
                            {
                                return Err("outside_immutable_dedup_roots");
                            }
                            Ok(())
                        });
                    match validated {
                        Err(reason) => {
                            *skipped_reasons.entry(reason.to_owned()).or_insert(0) += 1;
                        }
                        Ok(guarded) => {
                            let (s, d) = guarded.into_inner();
                            #[cfg(windows)]
                            if use_refs_action {
                                match clone_file_extents_refs(s, d) {
                                    Ok(RefsCloneOutcome::Cloned { logical_bytes, .. }) => {
                                        cloned_files += 1;
                                        cloned_bytes = cloned_bytes.saturating_add(logical_bytes);
                                    }
                                    Ok(RefsCloneOutcome::SkippedUnsupported(reason)) => {
                                        *skipped_reasons.entry(reason.to_owned()).or_insert(0) += 1;
                                    }
                                    Err(_) => {
                                        *skipped_reasons
                                            .entry("clone_ioctl_failed".to_owned())
                                            .or_insert(0) += 1;
                                    }
                                }
                            } else {
                                let res = if canonical_wft > 0 && *dup_wft > 0 {
                                    link_immutable_duplicate_ntfs_preverified(
                                        s,
                                        d,
                                        file_bytes,
                                        canonical_wft,
                                        *dup_wft,
                                    )
                                } else {
                                    link_immutable_duplicate_ntfs(s, d)
                                };
                                match res {
                                    Ok(NtfsImmutableLinkOutcome::Linked { saved_bytes }) => {
                                        linked_files += 1;
                                        linked_bytes = linked_bytes.saturating_add(saved_bytes);
                                    }
                                    Ok(NtfsImmutableLinkOutcome::Skipped(reason)) => {
                                        *skipped_reasons.entry(reason.to_owned()).or_insert(0) += 1;
                                    }
                                    Err(_) => {
                                        *skipped_reasons
                                            .entry("ntfs_hardlink_failed".to_owned())
                                            .or_insert(0) += 1;
                                    }
                                }
                            }
                            #[cfg(not(windows))]
                            {
                                let _ = (s, d, use_refs_action, canonical_wft, dup_wft);
                                cloned_files = 0;
                                cloned_bytes = 0;
                                linked_files = 0;
                                linked_bytes = 0;
                                *skipped_reasons
                                    .entry("platform_unsupported".to_owned())
                                    .or_insert(0) += 1;
                            }
                        }
                    }
                }
            }
        }

        let mut group_paths = Vec::with_capacity(1 + unshared_dups.len());
        group_paths.push(canonical_p.display().to_string());
        for (dp, _, _) in unshared_dups {
            group_paths.push(dp.display().to_string());
        }
        let hex_buf = hash32_to_hex(&digest_raw);
        let grp = DedupGroup {
            digest: hex_buf,
            digest_algo: "blake3".to_owned(),
            file_bytes,
            reclaimable_bytes: grp_recl,
            paths: group_paths,
        };
        if let Some(s) = sink.as_deref_mut() {
            let _ = emit_typed_frame(s, StreamFrameKind::Item, &grp);
        }
        groups.push(grp);
    }

    let duplicate_groups = groups.len();
    let max_ret = if opts.max_groups_reported == 0 {
        50
    } else {
        opts.max_groups_reported.min(500)
    };
    let groups = maint_core::select_top_k_unstable_by(groups, max_ret, |a, b| {
        b.reclaimable_bytes.cmp(&a.reclaimable_bytes)
    });

    let rep = DedupReport {
        ok: true,
        root: opts.root.display().to_string(),
        digest_algo: "blake3".to_owned(),
        scan_backend_used: scan_backend_used.to_owned(),
        lba_ordered: is_hdd,
        is_refs_volume: is_refs,
        dry_run: opts.dry_run,
        refs_clone_requested: opts.refs_clone || effective_mode == DedupExecutionMode::RefsClone,
        min_bytes,
        scanned_files,
        hardlinks_skipped,
        already_shared_files,
        cloud_placeholders_skipped,
        size_buckets,
        partial_buckets,
        duplicate_groups,
        duplicate_files,
        reclaimable_bytes,
        reclaimable_mb: round_n(reclaimable_bytes as f64 / 1_048_576.0, 2),
        cloned_files,
        cloned_bytes,
        cloned_mb: round_n(cloned_bytes as f64 / 1_048_576.0, 2),
        linked_files,
        linked_bytes,
        linked_mb: round_n(linked_bytes as f64 / 1_048_576.0, 2),
        execution_mode: effective_mode.as_str().to_owned(),
        skipped_reasons,
        groups,
    };
    if let Some(s) = sink {
        let _ = s.emit_frame_value(
            StreamFrameKind::Summary,
            &serde_json::json!({
                "ok": true,
                "scannedFiles": rep.scanned_files,
                "duplicateGroups": rep.duplicate_groups,
                "duplicateFiles": rep.duplicate_files,
                "reclaimableMb": rep.reclaimable_mb,
            }),
        );
    }
    Ok(rep)
}

#[cfg(kani)]
mod kani_proofs {
    use super::{EdgeCacheRecord, build_edge_bucket_bounds, for_each_merged_edge_record};

    #[kani::proof]
    #[kani::unwind(260)]
    fn kani_edge_bucket_bounds_monotonic_and_complete() {
        let mut recs = [EdgeCacheRecord {
            path_hash128: [0u8; 16],
            len: 0,
            mtime_ft: 0,
            edge_blake3: [0u8; 32],
        }; 2];
        let b0: u8 = kani::any();
        let b1: u8 = kani::any();
        // Counting is permutation-invariant, so WLOG b0 <= b1 halves SAT search space without loss of generality.
        kani::assume(b0 <= b1);
        recs[0].path_hash128[0] = b0;
        recs[1].path_hash128[0] = b1;

        let bounds = build_edge_bucket_bounds(&recs);
        assert!(bounds[0] == 0);
        assert!(bounds[256] == 2);
        let idx: usize = kani::any();
        kani::assume(idx < 256);
        assert!(bounds[idx] <= bounds[idx + 1]);
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_merged_edge_record_sorted_unique_updates_precedence() {
        let k_e0: u8 = kani::any();
        let k_e1: u8 = kani::any();
        let k_u0: u8 = kani::any();
        let k_u1: u8 = kani::any();
        kani::assume(k_e0 < k_e1 && k_u0 < k_u1);

        let make = |k: u8, tag: u64| EdgeCacheRecord {
            path_hash128: [k, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            len: tag,
            mtime_ft: 0,
            edge_blake3: [0u8; 32],
        };
        let existing = [make(k_e0, 1), make(k_e1, 1)];
        let updates = [make(k_u0, 2), make(k_u1, 2)];

        let mut out_keys = [0u8; 4];
        let mut out_tags = [0u64; 4];
        let mut count = 0usize;
        for_each_merged_edge_record(&existing, &updates, |r| {
            out_keys[count] = r.path_hash128[0];
            out_tags[count] = r.len;
            count += 1;
        });

        assert!((2..=4).contains(&count));
        for i in 1..count {
            assert!(out_keys[i - 1] < out_keys[i]);
        }
        for i in 0..count {
            if out_keys[i] == k_u0 || out_keys[i] == k_u1 {
                assert!(out_tags[i] == 2);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn dedup_finds_exact_duplicates_ignores_unique_and_git_and_respects_dry_run() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let root = td.path();
        let sub = root.join("sub");
        let git_dir = root.join(".git");
        assert!(fs::create_dir_all(&sub).is_ok());
        assert!(fs::create_dir_all(&git_dir).is_ok());

        let mut payload_a = vec![b'A'; 70 * 1024];
        payload_a[70 * 1024 - 7] = b'Z';
        let mut payload_b = payload_a.clone();
        payload_b[35_000] = b'X'; // Same size & same 4KB head+tail, differs only in middle!

        let f1 = root.join("a1.bin");
        let f2 = sub.join("a2.bin");
        let f_mid_diff = sub.join("mid_diff.bin");
        let f_small = root.join("small.bin");
        let f_git = git_dir.join("pack.bin");

        assert!(fs::write(&f1, &payload_a).is_ok());
        assert!(fs::write(&f2, &payload_a).is_ok());
        // Hardlink of f1 must NOT be double-counted as reclaimable duplicate bytes on NTFS/ReFS.
        let f_hl = sub.join("a1_hardlink.bin");
        let hl_created = fs::hard_link(&f1, &f_hl).is_ok();
        assert!(fs::write(&f_mid_diff, &payload_b).is_ok());
        assert!(fs::write(&f_small, b"tiny").is_ok());
        assert!(fs::write(&f_git, &payload_a).is_ok());

        let pol = Policy {
            protected_prefixes: vec![r"C:\Windows".to_owned()],
            ..Default::default()
        };
        let cache_dir = root.join("cache_state");
        let rep = run_dedup(
            &pol,
            &DedupOpts {
                root: root.to_path_buf(),
                min_kb: 64,
                refs_clone: true,
                dry_run: true,
                cache_dir: Some(cache_dir.clone()),
                ..Default::default()
            },
        );
        assert!(rep.is_ok(), "dedup failed: {rep:?}");
        if let Ok(r) = rep {
            assert_eq!(r.scanned_files, 3);
            if hl_created {
                assert_eq!(r.hardlinks_skipped, 1);
            }
            assert_eq!(r.duplicate_groups, 1);
            assert_eq!(r.duplicate_files, 1);
            assert_eq!(r.reclaimable_bytes, 70 * 1024);
            assert_eq!(r.cloned_files, 0);
            assert!(r.dry_run);
            assert_eq!(r.groups[0].digest_algo, "blake3");
            assert_eq!(r.groups[0].digest.len(), 64);
        }
        assert!(cache_dir.join(EDGE_CACHE_FILE_BLAKE3).is_file());
        let rep2 = run_dedup(
            &pol,
            &DedupOpts {
                root: root.to_path_buf(),
                min_kb: 64,
                refs_clone: false,
                dry_run: true,
                cache_dir: Some(cache_dir.clone()),
                ..Default::default()
            },
        );
        assert!(rep2.is_ok());
        if let Ok(r2) = rep2 {
            assert_eq!(r2.duplicate_files, 1);
            assert_eq!(r2.digest_algo, "blake3");
        }
        assert!(cache_dir.join(EDGE_CACHE_FILE_BLAKE3).is_file());

        // Verify MDED06 header magic, CRC32C integrity, and single-bit flip rejection.
        let raw_cache = fs::read(cache_dir.join(EDGE_CACHE_FILE_BLAKE3)).unwrap_or_default();
        assert!(raw_cache.len() >= EDGE_CACHE_HEADER_LEN + EDGE_CACHE_RECORD_LEN);
        assert_eq!(&raw_cache[..6], b"MDED06");
        assert_eq!(
            (raw_cache.len() - EDGE_CACHE_HEADER_LEN) % EDGE_CACHE_RECORD_LEN,
            0
        );
        let parsed_ok = parse_mded06_edge_cache(&raw_cache);
        assert!(!parsed_ok.records.is_empty());
        let mut flipped = raw_cache.clone();
        flipped[EDGE_CACHE_HEADER_LEN + 5] ^= 0x01;
        assert!(parse_mded06_edge_cache(&flipped).records.is_empty());
        // Legacy MDED05 header returns empty cleanly to trigger gentle rebuild.
        let mut legacy = raw_cache;
        legacy[..6].copy_from_slice(b"MDED05");
        assert!(parse_mded06_edge_cache(&legacy).records.is_empty());

        #[cfg(windows)]
        if !maint_win32::is_refs_volume_path(root) {
            let link_rep = run_dedup(
                &pol,
                &DedupOpts {
                    root: root.to_path_buf(),
                    min_kb: 64,
                    execution_mode: DedupExecutionMode::NtfsImmutableHardlink,
                    dry_run: false,
                    ..Default::default()
                },
            );
            assert!(link_rep.is_ok(), "ntfs hardlink dedup failed: {link_rep:?}");
            if let Ok(lr) = link_rep {
                assert_eq!(lr.linked_files, 1);
                assert_eq!(lr.linked_bytes, 70 * 1024);
                assert_eq!(lr.execution_mode, "ntfs_immutable_hardlink");
            }
        }
    }

    #[test]
    fn dedup_3point_partial_hash_catches_middle_diff_above_12kb() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let p_a = td.path().join("a.bin");
        let p_b = td.path().join("b.bin");
        let p_small = td.path().join("small.bin");
        let len = 24 * 1024usize;
        let a = vec![0x55u8; len];
        let mut b = a.clone();
        b[len / 2] = 0xAA;
        assert!(fs::write(&p_a, &a).is_ok());
        assert!(fs::write(&p_b, &b).is_ok());
        assert!(fs::write(&p_small, vec![0x33u8; 10 * 1024]).is_ok());

        let h_a = partial_hash_blake3(&p_a, len as u64);
        let h_b = partial_hash_blake3(&p_b, len as u64);
        assert!(h_a.is_ok() && h_b.is_ok());
        assert_ne!(
            h_a.ok(),
            h_b.ok(),
            "3-point edge sample must differentiate mid block"
        );

        let ph_small = partial_hash_blake3(&p_small, 10 * 1024);
        let full_small = hash_file_stream_blake3(&p_small, 10 * 1024, 0);
        assert_eq!(
            ph_small.ok(),
            full_small.ok(),
            "<=12KiB must match full stream hash"
        );
    }

    #[test]
    fn mded05_binary_search_roundtrip_overwrites_and_bounds_entries() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let k1 = hash_path_lower128(Path::new(r"C:\Alpha\One.bin"));
        let k2 = hash_path_lower128(Path::new(r"c:\alpha\one.bin"));
        assert_eq!(k1, k2, "path key hash must normalize ASCII case");
        let k3 = hash_path_lower128(Path::new(r"C:\Alpha\Two.bin"));
        let mut live = FastHashSet::default();
        live.insert(k1);
        save_edge_cache(
            Some(td.path()),
            vec![EdgeCacheRecord {
                path_hash128: k1,
                len: 100,
                mtime_ft: 10,
                edge_blake3: [1u8; 32],
            }],
            vec![
                EdgeCacheRecord {
                    path_hash128: k1,
                    len: 200,
                    mtime_ft: 20,
                    edge_blake3: [2u8; 32],
                },
                EdgeCacheRecord {
                    path_hash128: k3,
                    len: 300,
                    mtime_ft: 30,
                    edge_blake3: [3u8; 32],
                },
            ],
            &live,
        );
        let idx = load_edge_cache(Some(td.path()));
        assert_eq!(idx.lookup(k1), Some((200, 20, [2u8; 32])));
        assert_eq!(idx.lookup(k3), Some((300, 30, [3u8; 32])));
    }

    #[test]
    fn dedup_with_sink_streams_items_and_honors_cancel() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let payload = vec![b'X'; 4096];
        assert!(std::fs::write(td.path().join("dup_a.bin"), &payload).is_ok());
        assert!(std::fs::write(td.path().join("dup_b.bin"), &payload).is_ok());
        let pol = Policy {
            protected_prefixes: Vec::new(),
            ..Default::default()
        };
        let opts = DedupOpts {
            root: td.path().to_path_buf(),
            min_kb: 1,
            scan_backend: VolumeScanBackend::WorkstealDirWalk,
            ..Default::default()
        };
        let mut sink = maint_core::VecStreamSink::new("dedup-test");
        assert_eq!(
            run_dedup_with_sink(&pol, &opts, Some(&mut sink))
                .map(|r| r.duplicate_groups)
                .ok(),
            Some(1)
        );
        assert!(sink.frames.iter().any(|f| f.frame == StreamFrameKind::Meta));
        assert!(sink.frames.iter().any(|f| f.frame == StreamFrameKind::Item));
        assert!(
            sink.frames
                .iter()
                .any(|f| f.frame == StreamFrameKind::Summary)
        );

        let cancel_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let mut cancelled_sink =
            maint_core::VecStreamSink::new("dedup-cancel").with_cancel_flag(cancel_flag);
        assert!(run_dedup_with_sink(&pol, &opts, Some(&mut cancelled_sink)).is_err());
    }

    #[test]
    fn fuzz_seed_regression_smoke() {
        let seeds: &[&[u8]] = &[
            b"",
            b"MDED05",
            b"MDED06\x06\x00\xff\xff\xff\xff\xff\xff\xff\xff",
            &[0u8; 64],
            &[0xFFu8; 128],
        ];
        for seed in seeds {
            let idx = parse_mded06_edge_cache(seed);
            assert!(idx.records.len() <= EDGE_CACHE_MAX_ENTRIES);
        }
    }
}
