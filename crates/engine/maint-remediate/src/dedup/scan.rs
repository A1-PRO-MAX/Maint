#[cfg(windows)]
use maint_core::FastHashMap;
use maint_core::config::PathPrefixTrie;
use maint_core::{FastHashSet, PathNodeId, PathTrieArena};
#[cfg(windows)]
use maint_core::{SymId, VolumeScanBackend};
#[cfg(windows)]
use maint_win32::MftEnumOptions;
#[cfg(windows)]
use maint_win32::filesystem_ntfs::{
    DirVisitSink, KernelDirScanOpts, KernelEntryRef, query_volume_serial, walk_kernel_tree_with,
};
#[cfg(windows)]
use maint_win32::usn_journal::{enum_ntfs_mft_arena_with_opts, stat_mft_parent_dirs_batch};
#[cfg(windows)]
use std::path::Path;

use super::DedupOpts;

#[derive(Debug, Clone, Copy)]
pub(super) struct FileCandidate {
    pub len: u64,
    pub alloc_bytes: u64,
    pub write_ft: u64,
    pub attributes: u32,
    pub node: PathNodeId,
}

#[doc(hidden)]
pub const FILE_CANDIDATE_SIZE_BYTES: usize = std::mem::size_of::<FileCandidate>();
#[doc(hidden)]
pub const FILE_CANDIDATE_ALIGN_BYTES: usize = std::mem::align_of::<FileCandidate>();

pub(super) struct DedupScanState {
    pub arena: PathTrieArena,
    pub candidates: Vec<FileCandidate>,
    pub scanned_files: usize,
    pub hardlinks_skipped: usize,
    pub cloud_placeholders_skipped: usize,
    pub scan_backend_used: &'static str,
}

fn is_excluded_dedup_dir(name: &str) -> bool {
    name.eq_ignore_ascii_case(".git")
        || name.eq_ignore_ascii_case("$recycle.bin")
        || name.eq_ignore_ascii_case("system volume information")
}

#[cfg(windows)]
pub(super) fn scan_dedup_candidates(
    opts: &DedupOpts,
    protected_trie: &PathPrefixTrie,
    min_bytes: u64,
    is_refs: bool,
    hw_effective_threads: usize,
    hw_bg_io: bool,
) -> DedupScanState {
    let mut arena = PathTrieArena::with_capacity(1024);
    let mut candidates: Vec<FileCandidate> = Vec::new();
    let mut seen_file_ids: FastHashSet<(u32, u128)> =
        FastHashSet::with_capacity_and_hasher(4096, Default::default());
    let mut scanned_files = 0usize;
    let mut hardlinks_skipped = 0usize;
    let mut cloud_placeholders_skipped = 0usize;

    let is_drive_root = {
        let raw = opts.root.to_string_lossy();
        let clean = raw
            .strip_prefix(r"\\?\")
            .unwrap_or(&raw)
            .trim_end_matches(['\\', '/']);
        clean.len() == 2 && clean.as_bytes()[0].is_ascii_alphabetic() && clean.as_bytes()[1] == b':'
    };
    let try_mft = opts.root.is_dir()
        && !is_refs
        && match opts.scan_backend {
            VolumeScanBackend::MftUsnEnum => true,
            VolumeScanBackend::Auto => is_drive_root && maint_core::privilege_port().is_elevated(),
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
            protected_trie: &'a PathPrefixTrie,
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
            protected_trie,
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
                if (e.attributes & maint_win32::constants::FILE_ATTR_CLOUD_PLACEHOLDER_MASK) != 0 {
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
                    let excluded = arena_idx.dir_has_component(e.dir_node, is_excluded_dedup_dir);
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
                if (meta.attributes & maint_win32::constants::FILE_ATTR_CLOUD_PLACEHOLDER_MASK) != 0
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

    DedupScanState {
        arena,
        candidates,
        scanned_files,
        hardlinks_skipped,
        cloud_placeholders_skipped,
        scan_backend_used: backend_label,
    }
}

#[cfg(not(windows))]
pub(super) fn scan_dedup_candidates(
    opts: &DedupOpts,
    protected_trie: &PathPrefixTrie,
    min_bytes: u64,
    _is_refs: bool,
    _hw_effective_threads: usize,
    _hw_bg_io: bool,
) -> DedupScanState {
    let _ = opts.scan_backend;
    let mut arena = PathTrieArena::with_capacity(1024);
    let mut candidates: Vec<FileCandidate> = Vec::new();
    let mut seen_file_ids: FastHashSet<(u32, u128)> =
        FastHashSet::with_capacity_and_hasher(4096, Default::default());
    let mut scanned_files = 0usize;
    let mut hardlinks_skipped = 0usize;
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
    DedupScanState {
        arena,
        candidates,
        scanned_files,
        hardlinks_skipped,
        cloud_placeholders_skipped: 0,
        scan_backend_used: "portable_dir_walk",
    }
}
