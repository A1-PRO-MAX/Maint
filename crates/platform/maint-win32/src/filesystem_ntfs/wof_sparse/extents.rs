use super::super::*;

/// Query first physical disk LCN via `FSCTL_GET_RETRIEVAL_POINTERS` for HDD LBA-order batching.
#[must_use]
pub fn query_file_first_lcn(path: &Path) -> Option<u64> {
    let w = to_extended_wide(path);
    // SAFETY: NUL-terminated path opened metadata-only for retrieval-pointer IOCTL.
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            windows_sys::Win32::Storage::FileSystem::FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE || h.is_null() {
        return None;
    }

    #[repr(C)]
    struct RetrievalOutRaw {
        extent_count: u32,
        _pad: u32,
        starting_vcn: i64,
        next_vcn: i64,
        lcn: i64,
        _extra: [u64; 4],
    }

    let start_vcn = 0i64;
    let mut out = RetrievalOutRaw {
        extent_count: 0,
        _pad: 0,
        starting_vcn: 0,
        next_vcn: 0,
        lcn: -1,
        _extra: [0; 4],
    };
    let mut ret = 0u32;
    // SAFETY: input `STARTING_VCN_INPUT_BUFFER` is 8-byte `i64`; output holds header + first extent (`lcn`).
    let ok = unsafe {
        DeviceIoControl(
            h,
            FSCTL_GET_RETRIEVAL_POINTERS,
            (&raw const start_vcn).cast(),
            size_of::<i64>() as u32,
            (&raw mut out).cast(),
            size_of::<RetrievalOutRaw>() as u32,
            &mut ret,
            std::ptr::null_mut(),
        )
    };
    crate::handles::close_raw_handle(h);
    if ok == 0 && out.extent_count == 0 {
        return None;
    }
    (out.extent_count > 0 && out.lcn >= 0).then_some(out.lcn as u64)
}

/// Physical cluster allocation slice `(vcn, lcn, cluster_count)` from `FSCTL_GET_RETRIEVAL_POINTERS`.
/// Query physical cluster runs for `path` up to `max_extents`, returning `None` if unavailable/unsupported.
#[must_use]
pub fn query_file_extents_lcns(path: &Path, max_extents: usize) -> Option<Vec<FileExtentSlice>> {
    let w = to_extended_wide(path);
    // SAFETY: NUL-terminated extended path opened attributes-only.
    let h_raw = unsafe {
        CreateFileW(
            w.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        )
    };
    if h_raw == INVALID_HANDLE_VALUE || h_raw.is_null() {
        return None;
    }
    let h = OwnedWinHandle(h_raw);
    query_handle_extents_lcns(h.0, max_extents)
}

/// Query physical cluster runs on an open Win32 file `HANDLE` via `FSCTL_GET_RETRIEVAL_POINTERS`.
#[must_use]
pub(crate) fn query_handle_extents_lcns(
    h: windows_sys::Win32::Foundation::HANDLE,
    max_extents: usize,
) -> Option<Vec<FileExtentSlice>> {
    if h.is_null() || h == INVALID_HANDLE_VALUE || max_extents == 0 {
        return None;
    }
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct ExtentPairRaw {
        next_vcn: i64,
        lcn: i64,
    }
    #[repr(C)]
    struct RetrievalBuf {
        extent_count: u32,
        _pad: u32,
        starting_vcn: i64,
        extents: [ExtentPairRaw; 64],
    }

    let mut out = Vec::new();
    let mut start_vcn = 0i64;
    let cap = max_extents.min(4096);
    loop {
        let mut buf = RetrievalBuf {
            extent_count: 0,
            _pad: 0,
            starting_vcn: 0,
            extents: [ExtentPairRaw::default(); 64],
        };
        let mut ret = 0u32;
        // SAFETY: `h` valid open handle; `start_vcn` is `i64` `STARTING_VCN_INPUT_BUFFER`; `buf` matches `RETRIEVAL_POINTERS_BUFFER`.
        let ok = unsafe {
            DeviceIoControl(
                h,
                FSCTL_GET_RETRIEVAL_POINTERS,
                (&raw const start_vcn).cast(),
                size_of::<i64>() as u32,
                (&raw mut buf).cast(),
                size_of::<RetrievalBuf>() as u32,
                &mut ret,
                std::ptr::null_mut(),
            ) != 0
        };
        let err = if ok {
            0
        } else {
            // SAFETY: immediate error check after IOCTL failure.
            unsafe { GetLastError() }
        };
        if !ok && err != ERROR_MORE_DATA && buf.extent_count == 0 {
            return (!out.is_empty()).then_some(out);
        }
        let n = (buf.extent_count as usize).min(buf.extents.len());
        if n == 0 {
            break;
        }
        let mut prev_vcn = buf.starting_vcn;
        for ext in &buf.extents[..n] {
            let clusters = ext.next_vcn.saturating_sub(prev_vcn);
            if clusters > 0 {
                out.push(FileExtentSlice {
                    vcn: prev_vcn,
                    lcn: ext.lcn,
                    cluster_count: clusters,
                });
                if out.len() >= cap {
                    return Some(out);
                }
            }
            prev_vcn = ext.next_vcn;
        }
        if ok || prev_vcn <= start_vcn {
            break;
        }
        start_vcn = prev_vcn;
    }
    Some(out)
}

/// True when two open Win32 file handles map all physical clusters to identical allocated LCNs (already ReFS CoW cloned).
#[must_use]
pub(crate) fn handles_share_same_extents(
    a: windows_sys::Win32::Foundation::HANDLE,
    b: windows_sys::Win32::Foundation::HANDLE,
) -> bool {
    const EXTENT_COMPARE_CAP: usize = 1024;
    let Some(ext_a) = query_handle_extents_lcns(a, EXTENT_COMPARE_CAP) else {
        return false;
    };
    if ext_a.is_empty() || ext_a.len() >= EXTENT_COMPARE_CAP {
        return false;
    }
    let Some(ext_b) = query_handle_extents_lcns(b, EXTENT_COMPARE_CAP) else {
        return false;
    };
    if ext_a != ext_b {
        return false;
    }
    ext_a.iter().any(|e| e.lcn >= 0)
}

/// True when two files (`a`, `b`) map all physical clusters to identical allocated LCNs (already ReFS CoW cloned).
#[must_use]
pub fn files_share_same_extents(a: &Path, b: &Path) -> bool {
    const EXTENT_COMPARE_CAP: usize = 1024;
    let Some(ext_a) = query_file_extents_lcns(a, EXTENT_COMPARE_CAP) else {
        return false;
    };
    if ext_a.is_empty() || ext_a.len() >= EXTENT_COMPARE_CAP {
        return false;
    }
    let Some(ext_b) = query_file_extents_lcns(b, EXTENT_COMPARE_CAP) else {
        return false;
    };
    if ext_a != ext_b {
        return false;
    }
    ext_a.iter().any(|e| e.lcn >= 0)
}

/// Query allocated non-zero byte ranges on `path` via `FSCTL_QUERY_ALLOCATED_RANGES` for sparse-aware hashing/reporting.
#[must_use]
pub fn query_file_allocated_ranges(path: &Path, total_len: u64) -> Option<Vec<(u64, u64)>> {
    let total_i64 = i64::try_from(total_len).ok()?;
    if total_i64 <= 0 {
        return Some(Vec::new());
    }
    let w = to_extended_wide(path);
    // SAFETY: NUL-terminated path opened attributes-only with low background I/O priority.
    let h_raw = unsafe {
        CreateFileW(
            w.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        )
    };
    if h_raw == INVALID_HANDLE_VALUE || h_raw.is_null() {
        return None;
    }
    let h = OwnedWinHandle(h_raw);
    let _ = crate::hw_guard::apply_handle_very_low_io_priority(h.0);

    let mut out = Vec::new();
    let mut alloc_ranges = [FILE_ALLOCATED_RANGE_BUFFER::default(); 64];
    let mut q_off = 0i64;
    while q_off < total_i64 {
        let query_range = FILE_ALLOCATED_RANGE_BUFFER {
            FileOffset: q_off,
            Length: total_i64 - q_off,
        };
        let mut bytes_out = 0u32;
        // SAFETY: `h.0` valid handle; initialized query and output buffers.
        let ok = unsafe {
            DeviceIoControl(
                h.0,
                FSCTL_QUERY_ALLOCATED_RANGES,
                (&raw const query_range).cast(),
                size_of::<FILE_ALLOCATED_RANGE_BUFFER>() as u32,
                alloc_ranges.as_mut_ptr().cast(),
                std::mem::size_of_val(&alloc_ranges) as u32,
                &mut bytes_out,
                std::ptr::null_mut(),
            ) != 0
        };
        let err = if ok {
            0
        } else {
            // SAFETY: captures Win32 error after IOCTL failure.
            unsafe { GetLastError() }
        };
        if !ok && err != ERROR_MORE_DATA {
            return None;
        }
        let n_ranges = ((bytes_out as usize) / size_of::<FILE_ALLOCATED_RANGE_BUFFER>())
            .min(alloc_ranges.len());
        for r in &alloc_ranges[..n_ranges] {
            if r.FileOffset >= 0 && r.Length > 0 {
                out.push((r.FileOffset as u64, r.Length as u64));
            }
        }
        if ok || n_ranges == 0 {
            break;
        }
        let last = alloc_ranges[n_ranges - 1];
        let next_q = last.FileOffset.saturating_add(last.Length);
        if next_q <= q_off {
            break;
        }
        q_off = next_q;
    }
    Some(out)
}

/// Query volume cluster size (bytes per allocation unit) via `GetDiskFreeSpaceW`, defaulting to `4096`.
#[must_use]
pub fn query_volume_cluster_bytes(path: &Path) -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static CLUSTER_CACHE: [AtomicU64; 26] = [const { AtomicU64::new(0) }; 26];
    let abs = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let s = abs.to_string_lossy();
    let clean = s.strip_prefix(r"\\?\").unwrap_or(&s);
    let b = clean.as_bytes();
    if b.len() < 2 || !b[0].is_ascii_alphabetic() || b[1] != b':' {
        return 4096;
    }
    let drv_upper = (b[0] as char).to_ascii_uppercase();
    let slot = (drv_upper as u8 - b'A') as usize;
    let cached = CLUSTER_CACHE[slot].load(Ordering::Relaxed);
    if cached > 0 {
        return cached;
    }
    let drv_root = format!("{drv_upper}:\\");
    let wide = to_wide_nul(&drv_root);
    let mut spc = 0u32;
    let mut bps = 0u32;
    let mut free_c = 0u32;
    let mut tot_c = 0u32;
    // SAFETY: NUL-terminated UTF-16 drive root and initialized integer pointers.
    let ok =
        unsafe { GetDiskFreeSpaceW(wide.as_ptr(), &mut spc, &mut bps, &mut free_c, &mut tot_c) };
    if ok != 0 && spc > 0 && bps > 0 {
        let val = u64::from(spc) * u64::from(bps);
        CLUSTER_CACHE[slot].store(val, Ordering::Relaxed);
        val
    } else {
        4096
    }
}

/// Round `bytes` up to the nearest `cluster_bytes` allocation unit cleanly.
#[inline]
#[must_use]
pub const fn align_up_cluster(bytes: u64, cluster_bytes: u64) -> u64 {
    if bytes == 0 || cluster_bytes <= 1 {
        return bytes;
    }
    let rem = bytes % cluster_bytes;
    if rem == 0 {
        bytes
    } else {
        bytes.saturating_add(cluster_bytes - rem)
    }
}
