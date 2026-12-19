use super::MftArenaIndex;
use maint_core::{FastHashMap, FastHashSet};

/// Bulk child metadata returned from `NtQueryDirectoryFileEx` (`FileIdExtdDirectoryInformation` -> `Full` fallback).
#[derive(Debug, Clone, Copy, Default)]
pub struct DirChildMeta {
    pub logical_eof: u64,
    pub write_ft: u64,
    pub file_id_128: u128,
    pub attributes: u32,
    pub is_dir: bool,
}

fn collect_dir_children_meta_into(
    dir_wide_nul: &[u16],
    raw_buf: &mut [u64],
) -> FastHashMap<maint_core::CompactName, DirChildMeta> {
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_DIRECTORY;
    let mut out = FastHashMap::default();
    crate::filesystem_ntfs::for_each_nt_dir_entry_with_scratch(dir_wide_nul, raw_buf, |entry| {
        let name = crate::simd_utf16::utf16_decode_compact(entry.name_u16);
        let is_dir = (entry.attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        out.insert(
            name,
            DirChildMeta {
                logical_eof: entry.end_of_file,
                write_ft: entry.write_ft,
                file_id_128: entry.file_id_128,
                attributes: entry.attributes,
                is_dir,
            },
        );
    });
    out
}

/// Open `parent_dir` once and collect `(logical_eof, write_ft, file_id_128, attributes)` for all direct children
/// via `NtQueryDirectoryFileEx` (`FileIdExtdDirectoryInformation` -> `Full` fallback).
#[must_use]
pub fn query_dir_children_meta_batch(
    parent_dir: &std::path::Path,
) -> FastHashMap<maint_core::CompactName, DirChildMeta> {
    const SCAN_U64S: usize = crate::constants::KERNEL_DIR_INFO_SLAB_U64;
    let mut raw_buf = maint_core::global_aligned_u64_pool().acquire();
    if raw_buf.len() < SCAN_U64S {
        raw_buf.resize(SCAN_U64S, 0);
    }
    let mut dir_wide = maint_core::global_u16_scratch_pool().acquire();
    crate::filesystem_ntfs::to_extended_wide_into(parent_dir, &mut dir_wide);
    collect_dir_children_meta_into(&dir_wide, &mut raw_buf[..SCAN_U64S])
}

/// Bulk-stat unique `dir_nodes` from [`MftArenaIndex`], opening each parent directory handle ONCE
/// and querying `NtQueryDirectoryFileEx(FileIdExtdDirectoryInformation)` in parallel across worker threads.
#[must_use]
pub fn stat_mft_parent_dirs_batch(
    index: &MftArenaIndex,
    dir_nodes: &[maint_core::PathNodeId],
) -> FastHashMap<maint_core::PathNodeId, FastHashMap<maint_core::CompactName, DirChildMeta>> {
    let mut seen = FastHashSet::with_capacity_and_hasher(dir_nodes.len(), Default::default());
    let mut unique: Vec<maint_core::PathNodeId> = Vec::with_capacity(dir_nodes.len());
    for &id in dir_nodes {
        if seen.insert(id) {
            unique.push(id);
        }
    }
    if unique.is_empty() {
        return FastHashMap::default();
    }

    let worker_cnt = std::thread::available_parallelism()
        .map_or(4, |n| n.get().clamp(1, 8))
        .min(unique.len().div_ceil(16).max(1))
        .max(1);
    let chunk_sz = unique.len().div_ceil(worker_cnt).max(1);

    let shards: Vec<
        FastHashMap<maint_core::PathNodeId, FastHashMap<maint_core::CompactName, DirChildMeta>>,
    > = std::thread::scope(|scope| {
        let handles: Vec<_> = unique
            .chunks(chunk_sz)
            .map(|chunk| {
                scope.spawn(move || {
                    const SCAN_U64S: usize = crate::constants::KERNEL_DIR_INFO_SLAB_U64;
                    let mut raw_buf = maint_core::global_aligned_u64_pool().acquire();
                    if raw_buf.len() < SCAN_U64S {
                        raw_buf.resize(SCAN_U64S, 0);
                    }
                    let mut dir_wide = maint_core::global_u16_scratch_pool().acquire();
                    let mut path_str = String::with_capacity(160);
                    let mut sym_scratch = Vec::with_capacity(16);
                    let mut shard =
                        FastHashMap::with_capacity_and_hasher(chunk.len(), Default::default());
                    for &node_id in chunk {
                        index
                            .arena
                            .materialize_into(node_id, &mut path_str, &mut sym_scratch);
                        crate::filesystem_ntfs::to_extended_wide_into(
                            std::path::Path::new(&path_str),
                            &mut dir_wide,
                        );
                        let children =
                            collect_dir_children_meta_into(&dir_wide, &mut raw_buf[..SCAN_U64S]);
                        shard.insert(node_id, children);
                    }
                    shard
                })
            })
            .collect();
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    });

    let mut out = FastHashMap::with_capacity_and_hasher(unique.len(), Default::default());
    for shard in shards {
        out.extend(shard);
    }
    out
}
