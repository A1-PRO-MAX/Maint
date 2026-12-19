use super::super::*;
use super::query_batch::{KernelSizeQuery, resolve_kernel_entry_sizes, scan_dir_handle_nt};

pub(super) struct WalkDirShared<'a, S: DirVisitSink> {
    pub(super) keep_ext_prefix: bool,
    pub(super) opts: KernelDirScanOpts,
    pub(super) is_refs: bool,
    pub(super) vol_serial: u32,
    pub(super) bg_priority: bool,
    pub(super) active_parent_handles: &'a std::sync::atomic::AtomicUsize,
    pub(super) sink: &'a S,
}

fn fallback_findfirst_into_sink<S: DirVisitSink>(
    cur: &Path,
    dir_wide: &[u16],
    depth: usize,
    shared: &WalkDirShared<'_, S>,
    local_state: &mut S::Local,
    push_child: &mut impl FnMut(&[u16], usize),
) {
    let mut fd = WIN32_FIND_DATAW::default();
    let mut pat = maint_core::global_u16_scratch_pool().acquire();
    append_search_wildcard_from_wide(dir_wide, &mut pat);
    let mut child_wide = maint_core::global_u16_scratch_pool().acquire();
    let can_descend = shared.opts.max_depth.is_none_or(|max_d| depth < max_d);
    // SAFETY: `pat` NUL-terminated UTF-16; `fd` stack struct. Handle closed below.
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
        return;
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
            let sz = if is_dir {
                0
            } else {
                ((fd.nFileSizeHigh as u64) << 32) | (fd.nFileSizeLow as u64)
            };
            let (eff_logical, eff_phys) = if is_dir {
                (0, 0)
            } else {
                resolve_kernel_entry_sizes(
                    &KernelSizeQuery {
                        attrs: fd.dwFileAttributes,
                        reparse_tag: fd.dwReserved0,
                        logical_eof: sz,
                        alloc_size: sz,
                        compute_physical: shared.opts.compute_physical,
                        probe_wof: shared.opts.probe_wof_physical,
                        is_refs: shared.is_refs,
                        dir_wide,
                        name_u16: nm_slice,
                    },
                    &mut child_wide,
                )
            };
            let kentry = KernelEntryRef {
                parent_dir: cur,
                parent_wide: dir_wide,
                name_u16: nm_slice,
                depth,
                is_dir,
                attributes: fd.dwFileAttributes,
                reparse_tag: fd.dwReserved0,
                logical_eof: eff_logical,
                allocation_size: sz,
                physical_bytes: eff_phys,
                last_write_ft: ft_to_u64(fd.ftLastWriteTime),
                file_id_128: 0,
                volume_serial: shared.vol_serial,
            };
            if is_dir {
                if can_descend && shared.sink.should_enter_dir(local_state, &kentry) {
                    append_child_extended_wide(dir_wide, nm_slice, &mut child_wide);
                    push_child(child_wide.as_slice(), depth + 1);
                }
            } else {
                shared.sink.on_file(local_state, &kentry);
            }
        }
        // SAFETY: continues enumeration on valid `FindFirstFileExW` handle.
        if unsafe { FindNextFileW(h, &mut fd) } == 0 {
            break;
        }
    }
    crate::handles::close_find_handle(h);
}

const MAX_OPEN_PARENT_HANDLES: usize = 512;

pub(super) struct SharedDirHandle {
    pub(super) handle: windows_sys::Win32::Foundation::HANDLE,
    pub(super) active_counter: *const std::sync::atomic::AtomicUsize,
}

// SAFETY: read-only NT directory handles (`FILE_LIST_DIRECTORY | SYNCHRONIZE`) are kernel-thread-safe
// for relative `NtOpenFile` opens and closed once via `Arc` on last drop.
unsafe impl Send for SharedDirHandle {}
// SAFETY: handle ops are kernel-thread-safe and closed on last `Arc` drop.
unsafe impl Sync for SharedDirHandle {}

impl Drop for SharedDirHandle {
    fn drop(&mut self) {
        crate::handles::close_raw_handle(self.handle);
        if !self.active_counter.is_null() {
            // SAFETY: `active_counter` points to stack-scoped `AtomicUsize` outliving all worker threads.
            unsafe {
                (*self.active_counter).fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
    }
}

pub(super) struct ArenaWalkFrame {
    pub(super) off: u32,
    pub(super) end: u32,
    pub(super) depth: u16,
    pub(super) rel_len: u16,
    pub(super) rel_handle: Option<std::sync::Arc<SharedDirHandle>>,
}

pub(super) struct DfsScratchBufs {
    pub(super) arena_u16: Vec<u16>,
    pub(super) cur_dir_wide: Vec<u16>,
    pub(super) stack: Vec<ArenaWalkFrame>,
}

thread_local! {
    // ALLOW_REASON: clippy false-positive on `thread_local!` `const { ... }` initializer.
    #[allow(clippy::missing_const_for_thread_local)]
    static DFS_SCRATCH: std::cell::RefCell<Option<DfsScratchBufs>> =
        const { std::cell::RefCell::new(None) };
}

pub(super) struct DfsScratchGuard {
    pub(super) bufs: Option<DfsScratchBufs>,
}

impl DfsScratchGuard {
    pub(super) fn acquire() -> Self {
        let bufs = DFS_SCRATCH
            .with(|cell| cell.try_borrow_mut().ok().and_then(|mut s| s.take()))
            .unwrap_or_else(|| DfsScratchBufs {
                arena_u16: Vec::with_capacity(4096),
                cur_dir_wide: Vec::with_capacity(512),
                stack: Vec::with_capacity(64),
            });
        Self { bufs: Some(bufs) }
    }
}

impl Drop for DfsScratchGuard {
    fn drop(&mut self) {
        if let Some(mut b) = self.bufs.take() {
            b.stack.clear();
            b.arena_u16.clear();
            b.cur_dir_wide.clear();
            if b.arena_u16.capacity() > crate::constants::MAX_SCRATCH_U64_CAPACITY {
                b.arena_u16.shrink_to(16_384);
            }
            if b.cur_dir_wide.capacity() > 32_768 {
                b.cur_dir_wide.shrink_to(2_048);
            }
            if b.stack.capacity() > 4_096 {
                b.stack.shrink_to(256);
            }
            DFS_SCRATCH.with(|cell| {
                if let Ok(mut slot) = cell.try_borrow_mut()
                    && slot.is_none()
                {
                    *slot = Some(b);
                }
            });
        }
    }
}

/// Drop the calling thread's cached `DfsScratchBufs` during daemon idle periods,
/// returning up to 512 KiB/thread back to the allocator.
pub fn drop_idle_dfs_scratch() -> bool {
    DFS_SCRATCH.with(|cell| {
        cell.try_borrow_mut()
            .ok()
            .and_then(|mut s| s.take())
            .is_some()
    })
}

/// Open a direct child directory relative to an already-open parent directory handle
/// using `NtOpenFile` + `OBJECT_ATTRIBUTES.RootDirectory`, bypassing Object Manager root traversal
/// and path-concatenation TOCTOU windows.
fn open_dir_relative_nt(
    parent_handle: windows_sys::Win32::Foundation::HANDLE,
    child_name_u16: &[u16],
) -> Option<windows_sys::Win32::Foundation::HANDLE> {
    use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
    use windows_sys::Wdk::Storage::FileSystem::{
        FILE_DIRECTORY_FILE, FILE_OPEN_FOR_BACKUP_INTENT, FILE_OPEN_REPARSE_POINT,
        FILE_SYNCHRONOUS_IO_NONALERT, NtOpenFile,
    };
    use windows_sys::Win32::Foundation::UNICODE_STRING;

    if child_name_u16.is_empty() {
        return None;
    }
    let byte_len = u16::try_from(child_name_u16.len().saturating_mul(2)).ok()?;
    let mut uname = UNICODE_STRING {
        Length: byte_len,
        MaximumLength: byte_len,
        Buffer: child_name_u16.as_ptr().cast_mut(),
    };
    let oa = OBJECT_ATTRIBUTES {
        Length: std::mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: parent_handle,
        ObjectName: &raw mut uname,
        Attributes: crate::constants::OBJ_CASE_INSENSITIVE_U32,
        SecurityDescriptor: std::ptr::null(),
        SecurityQualityOfService: std::ptr::null(),
    };
    let mut handle: windows_sys::Win32::Foundation::HANDLE = std::ptr::null_mut();
    let mut iosb = IO_STATUS_BLOCK::default();
    let open_opts = FILE_DIRECTORY_FILE
        | FILE_SYNCHRONOUS_IO_NONALERT
        | FILE_OPEN_FOR_BACKUP_INTENT
        | FILE_OPEN_REPARSE_POINT;
    // SAFETY: `parent_handle` is a valid open directory handle, `uname` points to live UTF-16 slice
    // of `byte_len` bytes, and `handle`/`iosb` are valid writable stack outputs.
    let status = unsafe {
        NtOpenFile(
            &mut handle,
            FILE_LIST_DIRECTORY | SYNCHRONIZE,
            &oa,
            &mut iosb,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            open_opts,
        )
    };
    if status == NT_STATUS_SUCCESS && !handle.is_null() && handle != INVALID_HANDLE_VALUE {
        Some(handle)
    } else {
        None
    }
}

pub(super) struct WalkDirScratch<'a, L> {
    pub(super) local_state: &'a mut L,
    pub(super) raw_buf: &'a mut [u64],
    pub(super) child_wide: &'a mut Vec<u16>,
}

pub(super) fn visit_dir_into_sink<S: DirVisitSink>(
    dir_wide: &[u16],
    rel_open: Option<&(std::sync::Arc<SharedDirHandle>, u16)>,
    depth: usize,
    shared: &WalkDirShared<'_, S>,
    scratch: &mut WalkDirScratch<'_, S::Local>,
    push_child: &mut impl FnMut(&[u16], usize, Option<(std::sync::Arc<SharedDirHandle>, u16)>),
) {
    let cur = if S::NEEDS_PARENT_DIR {
        wide_to_display_path(dir_wide, shared.keep_ext_prefix)
    } else {
        PathBuf::new()
    };
    let can_descend = shared.opts.max_depth.is_none_or(|max_d| depth < max_d);
    let handle = rel_open
        .and_then(|(parent, name_len)| {
            let end = dir_wide.len().saturating_sub(1);
            let start = end.saturating_sub(usize::from(*name_len));
            open_dir_relative_nt(parent.handle, dir_wide.get(start..end)?)
        })
        .unwrap_or_else(|| {
            // SAFETY: `dir_wide` is NUL-terminated UTF-16 path; fallback open for root or stolen paths.
            unsafe {
                CreateFileW(
                    dir_wide.as_ptr(),
                    FILE_LIST_DIRECTORY | SYNCHRONIZE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS
                        | FILE_FLAG_SEQUENTIAL_SCAN
                        | FILE_FLAG_OPEN_REPARSE_POINT,
                    std::ptr::null_mut(),
                )
            }
        });
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        fallback_findfirst_into_sink(
            &cur,
            dir_wide,
            depth,
            shared,
            scratch.local_state,
            &mut |next_wide, next_depth| push_child(next_wide, next_depth, None),
        );
        return;
    }
    if shared.bg_priority {
        let _ = crate::hw_guard::apply_handle_very_low_io_priority(handle);
    }

    let mut shared_self: Option<std::sync::Arc<SharedDirHandle>> = None;
    let ok_nt = scan_dir_handle_nt(handle, scratch.raw_buf, |parsed| {
        let is_dir = (parsed.attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        let (eff_logical, eff_phys) = if is_dir {
            (0, 0)
        } else {
            resolve_kernel_entry_sizes(
                &KernelSizeQuery {
                    attrs: parsed.attributes,
                    reparse_tag: parsed.reparse_tag,
                    logical_eof: parsed.end_of_file,
                    alloc_size: parsed.allocation_size,
                    compute_physical: shared.opts.compute_physical,
                    probe_wof: shared.opts.probe_wof_physical,
                    is_refs: shared.is_refs,
                    dir_wide,
                    name_u16: parsed.name_u16,
                },
                scratch.child_wide,
            )
        };
        let kentry = KernelEntryRef {
            parent_dir: &cur,
            parent_wide: dir_wide,
            name_u16: parsed.name_u16,
            depth,
            is_dir,
            attributes: parsed.attributes,
            reparse_tag: parsed.reparse_tag,
            logical_eof: eff_logical,
            allocation_size: parsed.allocation_size,
            physical_bytes: eff_phys,
            last_write_ft: parsed.write_ft,
            file_id_128: parsed.file_id_128,
            volume_serial: shared.vol_serial,
        };
        if is_dir {
            if can_descend && shared.sink.should_enter_dir(scratch.local_state, &kentry) {
                append_child_extended_wide(dir_wide, parsed.name_u16, scratch.child_wide);
                if shared_self.is_none()
                    && shared
                        .active_parent_handles
                        .load(std::sync::atomic::Ordering::Relaxed)
                        < MAX_OPEN_PARENT_HANDLES
                {
                    shared
                        .active_parent_handles
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    shared_self = Some(std::sync::Arc::new(SharedDirHandle {
                        handle,
                        active_counter: shared.active_parent_handles,
                    }));
                }
                let rel = u16::try_from(parsed.name_u16.len()).ok().and_then(|nlen| {
                    shared_self
                        .as_ref()
                        .map(|arc| (std::sync::Arc::clone(arc), nlen))
                });
                push_child(scratch.child_wide, depth + 1, rel);
            }
        } else {
            shared.sink.on_file(scratch.local_state, &kentry);
        }
    });
    if shared_self.is_none() {
        crate::handles::close_raw_handle(handle);
    }
    if !ok_nt {
        fallback_findfirst_into_sink(
            &cur,
            dir_wide,
            depth,
            shared,
            scratch.local_state,
            &mut |next_wide, next_depth| push_child(next_wide, next_depth, None),
        );
    }
}
