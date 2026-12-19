use super::super::*;
use super::dir_walker::walk_kernel_tree_with;

/// Read logical/physical size, compression status, and UNIX epoch seconds for `path` without leaking Win32 traits.
#[must_use]
pub fn stat_file_physical(path: &Path) -> PhysicalFileStat {
    use crate::constants::FILE_ATTR_COMPRESSED_U32;
    use std::os::windows::fs::MetadataExt;
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return PhysicalFileStat::default();
    };
    let logical = meta.len();
    let attrs = meta.file_attributes();
    let is_cloud = (attrs & FILE_ATTR_CLOUD_PLACEHOLDER_MASK) != 0;
    let physical = if is_cloud {
        get_physical_file_size(path).map_or(0, |p| p.min(logical))
    } else if (attrs & (FILE_ATTR_COMPRESSED_U32 | FILE_ATTR_SPARSE_U32)) != 0
        || logical >= WOF_PROBE_MIN_BYTES
    {
        get_physical_file_size(path).unwrap_or(logical)
    } else {
        logical
    };
    let is_compressed = !is_cloud
        && (((attrs & FILE_ATTR_COMPRESSED_U32) != 0)
            || (logical >= WOF_PROBE_MIN_BYTES
                && physical.saturating_add(WOF_SIGNIFICANT_SAVINGS_DELTA_BYTES) < logical));
    let mtime_secs = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0.0, |d| d.as_secs_f64());
    PhysicalFileStat {
        logical,
        physical,
        is_compressed,
        mtime_secs,
    }
}

#[must_use]
pub fn list_top_level_entries_win32(dir: &Path) -> Vec<Win32TopLevelEntry> {
    let mut out = Vec::new();
    let pat = to_win32_search_pattern(dir);
    let mut fd = WIN32_FIND_DATAW::default();
    // SAFETY: `pat` is NUL-terminated UTF-16 and `fd` is a stack struct; handle is closed before return.
    let h = unsafe {
        FindFirstFileExW(
            pat.as_ptr(),
            FindExInfoBasic,
            (&mut fd as *mut WIN32_FIND_DATAW).cast(),
            FindExSearchNameMatch,
            std::ptr::null(),
            FIND_FIRST_EX_LARGE_FETCH,
        )
    };
    if h == INVALID_HANDLE_VALUE || h.is_null() {
        return out;
    }
    loop {
        let name_len = fd
            .cFileName
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(MAX_PATH as usize);
        let nm_slice = &fd.cFileName[..name_len];
        let is_dot = (name_len == 1 && nm_slice[0] == 0x2e)
            || (name_len == 2 && nm_slice[0] == 0x2e && nm_slice[1] == 0x2e);
        if !is_dot && !is_link_or_cloud_dehydrated(fd.dwFileAttributes, fd.dwReserved0) {
            let is_dir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
            let logical_bytes = if is_dir {
                0
            } else {
                ((fd.nFileSizeHigh as u64) << 32) | (fd.nFileSizeLow as u64)
            };
            out.push(Win32TopLevelEntry {
                name: String::from_utf16_lossy(nm_slice),
                is_dir,
                logical_bytes,
                write_ft: ft_to_u64(fd.ftLastWriteTime),
            });
        }
        // SAFETY: continues enumeration on valid `FindFirstFileExW` handle.
        if unsafe { FindNextFileW(h, &mut fd) } == 0 {
            break;
        }
    }
    crate::handles::close_find_handle(h);
    out
}

/// Single-pass `NtQueryDirectoryFileEx` directory stats with standard hardlink deduplication (`250_000` FileIds).
#[must_use]
pub fn get_dir_stats_kernel_simple(root: &Path, compute_physical: bool) -> DirStats {
    get_dir_stats_kernel(
        root,
        KernelDirScanOpts {
            compute_physical,
            probe_wof_physical: compute_physical,
            dedup_hardlinks: true,
            max_tracked_file_ids: MAX_HARDLINK_TRACK_IDS,
            max_depth: None,
        },
    )
}

/// Kernel directory scanner using `NtQueryDirectoryFileEx` via [`walk_kernel_tree_with`] with optional hardlink `FileId` deduplication and automatic fallback to `FindFirstFileExW`.
#[must_use]
pub fn get_dir_stats_kernel(root: &Path, opts: KernelDirScanOpts) -> DirStats {
    let sink = ParallelStatsSink {
        compute_physical: opts.compute_physical,
        dedup_hardlinks: opts.dedup_hardlinks,
        track_seen_ids: false,
        max_tracked_file_ids: opts.max_tracked_file_ids,
        out: std::sync::Mutex::new(DirStats::default()),
    };
    walk_kernel_tree_with(root, opts, 1, false, &sink);
    sink.out.into_inner().unwrap_or_default()
}

#[derive(Default)]
struct FileCollectLocal {
    files: Vec<WalkFileMeta>,
}

struct FileCollectSink<'a> {
    dir_filter: Option<DirFilterPredicate<'a>>,
    out: std::sync::Mutex<Vec<WalkFileMeta>>,
}

impl DirVisitSink for FileCollectSink<'_> {
    type Local = FileCollectLocal;

    #[inline]
    fn should_enter_dir(&self, _local: &mut Self::Local, entry: &KernelEntryRef<'_>) -> bool {
        let Some(f) = self.dir_filter else {
            return true;
        };
        let nm = crate::simd_utf16::utf16_decode_orig_lossy(entry.name_u16);
        let child_p = entry.parent_dir.join(&nm);
        f(&nm, &child_p)
    }

    #[inline]
    fn on_file(&self, local: &mut Self::Local, entry: &KernelEntryRef<'_>) {
        let nm = crate::simd_utf16::utf16_decode_orig_lossy(entry.name_u16);
        local.files.push(WalkFileMeta {
            path: entry.parent_dir.join(nm),
            len: entry.logical_eof,
            write_ft: entry.last_write_ft,
            file_id: entry.file_id_128 as u64,
            attributes: entry.attributes,
        });
    }

    fn merge(&self, locals: Vec<Self::Local>) {
        let total: usize = locals.iter().map(|l| l.files.len()).sum();
        if let Ok(mut guard) = self.out.lock() {
            guard.reserve(total);
            for l in locals {
                guard.extend(l.files);
            }
        }
    }
}

#[derive(Default)]
struct ParallelStatsLocal {
    stats: DirStats,
    seen_set: maint_core::FastHashSet<u128>,
    seen_ids: Vec<(u128, u64, u64)>,
}

struct ParallelStatsSink {
    compute_physical: bool,
    dedup_hardlinks: bool,
    track_seen_ids: bool,
    max_tracked_file_ids: usize,
    out: std::sync::Mutex<DirStats>,
}

impl DirVisitSink for ParallelStatsSink {
    type Local = ParallelStatsLocal;

    const NEEDS_PARENT_DIR: bool = false;

    #[inline]
    fn on_file(&self, local: &mut Self::Local, entry: &KernelEntryRef<'_>) {
        local.stats.file_count = local.stats.file_count.saturating_add(1);
        if entry.last_write_ft > local.stats.max_write_ft {
            local.stats.max_write_ft = entry.last_write_ft;
        }
        if self.dedup_hardlinks
            && entry.file_id_128 != 0
            && entry.file_id_128 != u128::from(u64::MAX)
            && local.seen_set.len() < self.max_tracked_file_ids
        {
            if !local.seen_set.insert(entry.file_id_128) {
                local.stats.hardlink_dedup_skipped += 1;
                local.stats.hardlink_saved_bytes = local
                    .stats
                    .hardlink_saved_bytes
                    .saturating_add(entry.logical_eof);
                return;
            }
            if self.track_seen_ids {
                local
                    .seen_ids
                    .push((entry.file_id_128, entry.logical_eof, entry.physical_bytes));
            }
        }
        local.stats.logical_bytes = local.stats.logical_bytes.saturating_add(entry.logical_eof);
        if self.compute_physical {
            local.stats.physical_bytes = local
                .stats
                .physical_bytes
                .saturating_add(entry.physical_bytes);
        } else {
            local.stats.physical_bytes = local.stats.logical_bytes;
        }
    }

    fn merge(&self, mut locals: Vec<Self::Local>) {
        let mut total = DirStats::default();
        if locals.len() == 1 {
            if let Some(only) = locals.first() {
                total = only.stats;
                if !self.compute_physical {
                    total.physical_bytes = total.logical_bytes;
                }
            }
            if let Ok(mut guard) = self.out.lock() {
                *guard = total;
            }
            return;
        }
        if self.dedup_hardlinks {
            // Reuse the largest worker's hash set instead of rebuilding from scratch.
            let max_idx = locals
                .iter()
                .enumerate()
                .max_by_key(|(_, l)| l.seen_set.len())
                .map_or(0, |(idx, _)| idx);
            let mut seen_set = if max_idx < locals.len() {
                std::mem::take(&mut locals[max_idx].seen_set)
            } else {
                maint_core::FastHashSet::default()
            };
            for (idx, l) in locals.iter().enumerate() {
                total.logical_bytes = total.logical_bytes.saturating_add(l.stats.logical_bytes);
                total.physical_bytes = total.physical_bytes.saturating_add(l.stats.physical_bytes);
                total.max_write_ft = total.max_write_ft.max(l.stats.max_write_ft);
                total.file_count = total.file_count.saturating_add(l.stats.file_count);
                total.hardlink_dedup_skipped = total
                    .hardlink_dedup_skipped
                    .saturating_add(l.stats.hardlink_dedup_skipped);
                total.hardlink_saved_bytes = total
                    .hardlink_saved_bytes
                    .saturating_add(l.stats.hardlink_saved_bytes);
                if idx == max_idx {
                    continue;
                }
                for &(fid, sz, phys) in &l.seen_ids {
                    if seen_set.len() >= self.max_tracked_file_ids {
                        break;
                    }
                    if !seen_set.insert(fid) {
                        total.hardlink_dedup_skipped += 1;
                        total.hardlink_saved_bytes = total.hardlink_saved_bytes.saturating_add(sz);
                        total.logical_bytes = total.logical_bytes.saturating_sub(sz);
                        if self.compute_physical {
                            total.physical_bytes = total.physical_bytes.saturating_sub(phys);
                        }
                    }
                }
            }
        } else {
            for l in &locals {
                total.logical_bytes = total.logical_bytes.saturating_add(l.stats.logical_bytes);
                total.physical_bytes = total.physical_bytes.saturating_add(l.stats.physical_bytes);
                total.max_write_ft = total.max_write_ft.max(l.stats.max_write_ft);
                total.file_count = total.file_count.saturating_add(l.stats.file_count);
            }
        }
        if !self.compute_physical {
            total.physical_bytes = total.logical_bytes;
        }
        if let Ok(mut guard) = self.out.lock() {
            *guard = total;
        }
    }
}

/// Parallel work-stealing file walker backed by `NtQueryDirectoryFileEx` (`FileIdExtdDirectoryInformation`) + `crossbeam-deque`.
pub fn walk_files_worksteal(
    root: &Path,
    workers: usize,
    dir_filter: DirFilterPredicate<'_>,
) -> Vec<WalkFileMeta> {
    let (hint_workers, bg_priority) = crate::hw_guard::win32_scan_hints();
    let eff_workers = workers.min(hint_workers.max(1)).clamp(1, 8);
    let sink = FileCollectSink {
        dir_filter: Some(dir_filter),
        out: std::sync::Mutex::new(Vec::new()),
    };
    walk_kernel_tree_with(
        root,
        KernelDirScanOpts {
            compute_physical: false,
            probe_wof_physical: false,
            dedup_hardlinks: false,
            max_tracked_file_ids: 0,
            max_depth: None,
        },
        eff_workers,
        bg_priority,
        &sink,
    );
    sink.out.into_inner().unwrap_or_default()
}

/// Multi-threaded directory stats scanner backed by `NtQueryDirectoryFileEx(FileIdExtdDirectoryInformation)`
/// with 128-bit `FileId` hardlink deduplication across worker shards.
#[must_use]
pub fn get_dir_stats_parallel(root: &Path, compute_physical: bool) -> DirStats {
    let (hint_workers, bg_priority) = crate::hw_guard::win32_scan_hints();
    let workers = std::thread::available_parallelism()
        .map_or(4, |n| n.get().clamp(1, 8))
        .min(hint_workers.max(1))
        .clamp(1, 8);
    let sink = ParallelStatsSink {
        compute_physical,
        dedup_hardlinks: true,
        track_seen_ids: workers > 1,
        max_tracked_file_ids: MAX_HARDLINK_TRACK_IDS,
        out: std::sync::Mutex::new(DirStats::default()),
    };
    walk_kernel_tree_with(
        root,
        KernelDirScanOpts {
            compute_physical,
            probe_wof_physical: compute_physical,
            dedup_hardlinks: true,
            max_tracked_file_ids: MAX_HARDLINK_TRACK_IDS,
            max_depth: None,
        },
        workers,
        bg_priority,
        &sink,
    );
    sink.out.into_inner().unwrap_or_default()
}
