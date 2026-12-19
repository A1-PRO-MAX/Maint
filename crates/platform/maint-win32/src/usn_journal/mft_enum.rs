use super::mft_arena::parse_drive_and_root_norm;
use super::{MftArenaEntry, MftArenaIndex, open_volume_handle};
use maint_core::FastHashMap;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, Instant};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Ioctl::{FSCTL_ENUM_USN_DATA, MFT_ENUM_DATA_V0, USN_RECORD_V2};

/// Options for NTFS `$MFT` streaming enumeration (`FSCTL_ENUM_USN_DATA`).
#[derive(Debug, Clone, Copy)]
pub struct MftEnumOptions {
    pub max_records: usize,
    pub skip_system_noise: bool,
}

impl Default for MftEnumOptions {
    fn default() -> Self {
        Self {
            max_records: 5_000_000,
            skip_system_noise: true,
        }
    }
}

fn is_mft_noise_dir_name(name: &str) -> bool {
    name.eq_ignore_ascii_case("$Extend")
        || name.eq_ignore_ascii_case("$Recycle.Bin")
        || name.eq_ignore_ascii_case("System Volume Information")
}

/// Reconstruct prefix-compressed NTFS drive arena on `drv_letter` via single-pass `FSCTL_ENUM_USN_DATA` (`MFT_ENUM_DATA_V0`).
fn enum_ntfs_mft_drive_arena(drv_letter: char, opts: MftEnumOptions) -> Option<MftArenaIndex> {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    };

    let drv_upper = drv_letter.to_ascii_uppercase();
    let drv_colon = format!("{drv_upper}:");
    let drv_root = format!("{drv_upper}:\\");
    if crate::filesystem_ntfs::is_refs_volume_path(std::path::Path::new(&drv_root)) {
        return None;
    }

    let h = open_volume_handle(&drv_colon)?;
    let mut med = MFT_ENUM_DATA_V0 {
        StartFileReferenceNumber: 0,
        LowUsn: 0,
        HighUsn: i64::MAX,
    };
    const MFT_SLAB_U64S: usize = 65_536; // 512 KiB batch buffer to minimize MFT IOCTL transitions
    thread_local! {
        // ALLOW_REASON: clippy false-positive on `thread_local!` `const { ... }` initializer.
        #[allow(clippy::missing_const_for_thread_local)]
        static MFT_ENUM_SLAB: std::cell::RefCell<Vec<u64>> = const { std::cell::RefCell::new(Vec::new()) };
    }
    let raw_buf = MFT_ENUM_SLAB.with(|cell| {
        let mut v = cell.borrow_mut().split_off(0);
        if v.len() < MFT_SLAB_U64S {
            v.resize(MFT_SLAB_U64S, 0);
        }
        v
    });
    struct SlabGuard(Vec<u64>);
    impl Drop for SlabGuard {
        fn drop(&mut self) {
            let mut v = std::mem::take(&mut self.0);
            MFT_ENUM_SLAB.with(|cell| {
                let mut slot = cell.borrow_mut();
                if slot.is_empty() {
                    *slot = std::mem::take(&mut v);
                }
            });
        }
    }
    let mut slab_guard = SlabGuard(raw_buf);
    let raw_buf = &mut slab_guard.0;
    let buf_bytes = raw_buf.len() * std::mem::size_of::<u64>();

    let mut dir_nodes: FastHashMap<u64, (u64, maint_core::CompactName)> =
        FastHashMap::with_capacity_and_hasher(16_384, Default::default());
    let mut raw_files: Vec<(u64, maint_core::CompactName, u64, u32)> = Vec::with_capacity(32_768);
    let rec_cap = if opts.max_records == 0 {
        usize::MAX
    } else {
        opts.max_records.clamp(1024, 20_000_000)
    };
    let mut seen_records = 0usize;
    let mut hit_rec_cap = false;

    loop {
        let mut ret = 0u32;
        // SAFETY: `h` open volume handle; `med` and 8-byte aligned `raw_buf` valid.
        let ok = unsafe {
            DeviceIoControl(
                h,
                FSCTL_ENUM_USN_DATA,
                (&raw const med).cast(),
                std::mem::size_of::<MFT_ENUM_DATA_V0>() as u32,
                raw_buf.as_mut_ptr().cast(),
                buf_bytes as u32,
                &mut ret,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || (ret as usize) <= 8 {
            if seen_records == 0 && ok == 0 {
                crate::handles::close_raw_handle(h);
                return None;
            }
            break;
        }
        let valid_bytes = (ret as usize).min(buf_bytes);
        // SAFETY: `raw_buf` initialized for `valid_bytes`.
        let byte_view =
            unsafe { std::slice::from_raw_parts(raw_buf.as_ptr().cast::<u8>(), valid_bytes) };
        let next_start = u64::from_le_bytes([
            byte_view[0],
            byte_view[1],
            byte_view[2],
            byte_view[3],
            byte_view[4],
            byte_view[5],
            byte_view[6],
            byte_view[7],
        ]);

        let mut off = 8usize;
        while off + std::mem::size_of::<USN_RECORD_V2>() <= valid_bytes {
            // SAFETY: offset bounds checked above; `read_unaligned` handles arbitrary record offsets cleanly.
            let rec = unsafe {
                std::ptr::read_unaligned(byte_view.as_ptr().add(off).cast::<USN_RECORD_V2>())
            };
            let rlen = rec.RecordLength as usize;
            if rlen < 60 || off + rlen > valid_bytes {
                break;
            }
            if rec.MajorVersion == 2 {
                let is_dir = (rec.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
                let skip_cloud =
                    (rec.FileAttributes & crate::constants::FILE_ATTR_CLOUD_PLACEHOLDER_MASK) != 0;
                let skip_reparse =
                    is_dir && (rec.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
                if skip_cloud || skip_reparse {
                    seen_records += 1;
                    if seen_records >= rec_cap {
                        hit_rec_cap = true;
                        break;
                    }
                    off += rlen;
                    continue;
                }
                let fn_off = rec.FileNameOffset as usize;
                let fn_bytes = rec.FileNameLength as usize;
                if fn_off >= 60 && off + fn_off + fn_bytes <= valid_bytes && fn_bytes >= 2 {
                    let wchar_cnt = fn_bytes / 2;
                    let name_ptr = byte_view.as_ptr().wrapping_add(off + fn_off);
                    let cname = if (name_ptr as usize).is_multiple_of(2) {
                        // SAFETY: even UTF-16 slice bounded inside `byte_view` and 2-byte aligned.
                        let wslice = unsafe {
                            std::slice::from_raw_parts(name_ptr.cast::<u16>(), wchar_cnt)
                        };
                        crate::simd_utf16::utf16_decode_compact(wslice)
                    } else {
                        let mut scratch = [0u16; 260];
                        let take = wchar_cnt.min(scratch.len());
                        for (i, slot) in scratch[..take].iter_mut().enumerate() {
                            // SAFETY: `off + fn_off + i*2 + 2 <= valid_bytes`.
                            *slot = u16::from_le_bytes(unsafe {
                                [*name_ptr.add(i * 2), *name_ptr.add(i * 2 + 1)]
                            });
                        }
                        crate::simd_utf16::utf16_decode_compact(&scratch[..take])
                    };
                    let frn = rec.FileReferenceNumber;
                    let pfrn = rec.ParentFileReferenceNumber;
                    if is_dir {
                        if !opts.skip_system_noise || !is_mft_noise_dir_name(cname.as_str()) {
                            dir_nodes.insert(frn, (pfrn, cname));
                        }
                    } else {
                        raw_files.push((pfrn, cname, frn, rec.FileAttributes));
                    }
                }
            }
            seen_records += 1;
            if seen_records >= rec_cap {
                hit_rec_cap = true;
                break;
            }
            off += rlen;
        }
        if hit_rec_cap || next_start <= med.StartFileReferenceNumber {
            break;
        }
        med.StartFileReferenceNumber = next_start;
    }

    crate::handles::close_raw_handle(h);

    if hit_rec_cap {
        return None;
    }

    let mut arena = maint_core::PathTrieArena::with_capacity(dir_nodes.len().saturating_add(1));
    let root_node = arena.push_child(None, &drv_colon);
    let mut dir_node_memo: FastHashMap<u64, Option<maint_core::PathNodeId>> =
        FastHashMap::with_capacity_and_hasher(dir_nodes.len(), Default::default());
    let mut seg_stack: Vec<(u64, &str)> = Vec::with_capacity(24);
    let mut entries = Vec::with_capacity(raw_files.len());

    for (pfrn, fname, frn, attrs) in raw_files {
        let dir_node = if (pfrn & 0x0000_FFFF_FFFF_FFFF) == 5 {
            root_node
        } else if let Some(&cached) = dir_node_memo.get(&pfrn) {
            let Some(node) = cached else { continue };
            node
        } else {
            seg_stack.clear();
            let mut cur_frn = pfrn;
            let mut base_node: Option<maint_core::PathNodeId> = None;
            for _ in 0..64 {
                if (cur_frn & 0x0000_FFFF_FFFF_FFFF) == 5 {
                    base_node = Some(root_node);
                    break;
                }
                if let Some(&hit) = dir_node_memo.get(&cur_frn) {
                    base_node = hit;
                    break;
                }
                let Some((next_p, dir_nm)) = dir_nodes.get(&cur_frn) else {
                    break;
                };
                seg_stack.push((cur_frn, dir_nm.as_str()));
                if *next_p == cur_frn {
                    break;
                }
                cur_frn = *next_p;
            }
            let computed = base_node.map(|mut cur_node| {
                for &(d_frn, seg) in seg_stack.iter().rev() {
                    cur_node = arena.push_child(Some(cur_node), seg);
                    dir_node_memo.insert(d_frn, Some(cur_node));
                }
                cur_node
            });
            dir_node_memo.insert(pfrn, computed);
            let Some(node) = computed else {
                continue;
            };
            node
        };
        entries.push(MftArenaEntry {
            parent_frn: pfrn,
            dir_node,
            name: fname,
            frn,
            attributes: attrs,
        });
    }

    Some(MftArenaIndex {
        drive_root: drv_root,
        arena,
        entries,
    })
}

type MftSnapshotCache = RwLock<FastHashMap<char, (Instant, usize, Arc<MftArenaIndex>)>>;
static MFT_SNAPSHOT_CACHE: OnceLock<MftSnapshotCache> = OnceLock::new();

/// Read an already-cached drive-level [`MftArenaIndex`] snapshot for `root`'s volume without issuing new kernel IOCTLs.
#[must_use]
pub fn peek_cached_ntfs_mft_arena(
    root: &std::path::Path,
    max_records: usize,
    ttl_sec: f64,
) -> Option<Arc<MftArenaIndex>> {
    let (drv, _) = parse_drive_and_root_norm(root)?;
    let ttl = Duration::from_secs_f64(ttl_sec.clamp(0.0, 300.0));
    let cache = MFT_SNAPSHOT_CACHE.get()?;
    let guard = cache.read().ok()?;
    let (ts, cap, arc) = guard.get(&drv)?;
    (*cap >= max_records && ts.elapsed() <= ttl).then(|| Arc::clone(arc))
}

/// TTL-cached NTFS `$MFT` enumeration (`FSCTL_ENUM_USN_DATA`) returning a prefix-compressed [`MftArenaIndex`]
/// without million-`PathBuf` heap allocations. Gracefully returns `None` on ReFS or unprivileged Medium-IL handles.
#[must_use]
pub fn enum_ntfs_mft_arena_with_opts(
    root: &std::path::Path,
    opts: MftEnumOptions,
    ttl_sec: f64,
) -> Option<Arc<MftArenaIndex>> {
    static MFT_REFRESH_LOCK: OnceLock<std::sync::Mutex<()>> = OnceLock::new();
    let req_cap = if opts.max_records == 0 {
        usize::MAX
    } else {
        opts.max_records
    };
    if ttl_sec > 0.0
        && let Some(hit) = peek_cached_ntfs_mft_arena(root, req_cap, ttl_sec)
    {
        return Some(hit);
    }
    let refresh_mtx = MFT_REFRESH_LOCK.get_or_init(|| std::sync::Mutex::new(()));
    let _refresh_guard = refresh_mtx.lock().ok();
    if ttl_sec > 0.0
        && let Some(hit) = peek_cached_ntfs_mft_arena(root, req_cap, ttl_sec)
    {
        return Some(hit);
    }
    let (drv, _) = parse_drive_and_root_norm(root)?;
    let arena_idx = enum_ntfs_mft_drive_arena(drv, opts)?;
    let arc = Arc::new(arena_idx);
    if ttl_sec > 0.0 {
        let cache = MFT_SNAPSHOT_CACHE.get_or_init(|| RwLock::new(FastHashMap::default()));
        if let Ok(mut guard) = cache.write() {
            if guard.len() >= 2 && !guard.contains_key(&drv) {
                guard.clear();
            }
            guard.insert(drv, (Instant::now(), req_cap, Arc::clone(&arc)));
        }
    }
    Some(arc)
}
