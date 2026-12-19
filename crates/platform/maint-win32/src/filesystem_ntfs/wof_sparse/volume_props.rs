use super::super::*;

static REFS_DRIVE_CACHE: [std::sync::atomic::AtomicU8; 26] =
    [const { std::sync::atomic::AtomicU8::new(0) }; 26];

/// Query whether the volume hosting `path` formats as Windows ReFS (Copy-on-Write Block Cloning capable),
/// resolving mounted folder Dev Drives (`GetVolumePathNameW`) cleanly as well as drive letters.
#[must_use]
pub fn is_refs_volume_path(path: &Path) -> bool {
    if let Some(s) = path.as_os_str().to_str() {
        let clean = s.strip_prefix(NT_EXTENDED_PREFIX).unwrap_or(s);
        let b = clean.as_bytes();
        let is_plain_root = (b.len() == 2 || (b.len() == 3 && matches!(b[2], b'\\' | b'/')))
            && b[0].is_ascii_alphabetic()
            && b[1] == b':';
        if is_plain_root {
            return cached_drive_is_refs(&REFS_DRIVE_CACHE, b[0]);
        }
    }

    let abs = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut path_w = maint_core::global_u16_scratch_pool().acquire();
    to_wide_nul_into(&abs.to_string_lossy(), &mut path_w);
    let mut vol_buf = [0u16; MAX_PATH as usize + 16];
    // SAFETY: `path_w` is NUL-terminated UTF-16 path; `vol_buf` receives volume mount root (including `C:\Mount\`).
    let vol_ok = unsafe {
        GetVolumePathNameW(path_w.as_ptr(), vol_buf.as_mut_ptr(), vol_buf.len() as u32) != 0
    };
    drop(path_w);
    let vol_end = if vol_ok {
        vol_buf.iter().position(|&c| c == 0).unwrap_or(0)
    } else {
        0
    };
    if vol_ok && vol_end >= 3 {
        let is_plain_drive = vol_end == 3
            && vol_buf[0] < 128
            && (vol_buf[0] as u8).is_ascii_alphabetic()
            && vol_buf[1] == b':' as u16
            && vol_buf[2] == b'\\' as u16;
        if is_plain_drive {
            return cached_drive_is_refs(&REFS_DRIVE_CACHE, vol_buf[0] as u8);
        }
        return query_vol_fs_is_refs(&vol_buf[..=vol_end]);
    }

    let s = abs.to_string_lossy();
    let clean = s.strip_prefix(NT_EXTENDED_PREFIX).unwrap_or(&s);
    let b = clean.as_bytes();
    if b.len() < 2 || !b[0].is_ascii_alphabetic() || b[1] != b':' {
        return false;
    }
    cached_drive_is_refs(&REFS_DRIVE_CACHE, b[0])
}

#[inline]
fn cached_drive_is_refs(cache: &[std::sync::atomic::AtomicU8; 26], drv_ascii: u8) -> bool {
    use std::sync::atomic::Ordering;
    let drv_upper = drv_ascii.to_ascii_uppercase();
    let slot_idx = (drv_upper - b'A') as usize;
    match cache[slot_idx].load(Ordering::Relaxed) {
        1 => return false,
        2 => return true,
        _ => {}
    }
    let root_w = [u16::from(drv_upper), u16::from(b':'), u16::from(b'\\'), 0];
    let is_refs = query_vol_fs_is_refs(&root_w);
    cache[slot_idx].store(if is_refs { 2 } else { 1 }, Ordering::Relaxed);
    is_refs
}

#[inline]
fn query_vol_fs_is_refs(mount_wide_nul: &[u16]) -> bool {
    let mut fs_buf = [0u16; 32];
    // SAFETY: `mount_wide_nul` is NUL-terminated UTF-16 volume root/mount path; `fs_buf` receives filesystem name.
    let ok = unsafe {
        GetVolumeInformationW(
            mount_wide_nul.as_ptr(),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            fs_buf.as_mut_ptr(),
            fs_buf.len() as u32,
        )
    };
    if ok == 0 {
        return false;
    }
    let len = fs_buf.iter().position(|&c| c == 0).unwrap_or(fs_buf.len());
    crate::simd_utf16::utf16_eq_ignore_ascii_case(&fs_buf[..len], b"refs")
}

/// Probe whether the underlying physical drive for `path` reports a seek penalty (rotational HDD = `true`, SSD/NVMe = `false`).
#[must_use]
pub fn is_rotational_disk(path: &Path) -> Option<bool> {
    use std::sync::atomic::{AtomicU8, Ordering};
    // 0 = uncached, 1 = Some(false), 2 = Some(true), 3 = None
    static ROTATIONAL_CACHE: [AtomicU8; 26] = [const { AtomicU8::new(0) }; 26];
    let abs = std::path::absolute(path).ok()?;
    let s = abs.to_string_lossy();
    let clean = s
        .strip_prefix(crate::constants::NT_EXTENDED_PREFIX)
        .unwrap_or(&s);
    let bytes = clean.as_bytes();
    if bytes.len() < 2 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
        return None;
    }
    let drv_upper = (bytes[0] as char).to_ascii_uppercase();
    let slot = (drv_upper as u8 - b'A') as usize;
    match ROTATIONAL_CACHE[slot].load(Ordering::Relaxed) {
        1 => return Some(false),
        2 => return Some(true),
        3 => return None,
        _ => {}
    }
    let wide = [
        b'\\' as u16,
        b'\\' as u16,
        b'.' as u16,
        b'\\' as u16,
        u16::from(drv_upper as u8),
        b':' as u16,
        0,
    ];
    // SAFETY: NUL-terminated volume device path opened with 0 access for read-only storage property IOCTL.
    let h = unsafe {
        CreateFileW(
            wide.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE || h.is_null() {
        return None;
    }

    #[repr(C)]
    struct StoragePropertyQueryRaw {
        property_id: u32,
        query_type: u32,
        additional: [u8; 4],
    }
    #[repr(C)]
    struct DeviceSeekPenaltyRaw {
        version: u32,
        size: u32,
        incurs_seek_penalty: u8,
        _pad: [u8; 3],
    }

    // StorageDeviceSeekPenaltyProperty = 7, PropertyStandardQuery = 0
    let query = StoragePropertyQueryRaw {
        property_id: 7,
        query_type: 0,
        additional: [0; 4],
    };
    let mut desc = DeviceSeekPenaltyRaw {
        version: 0,
        size: 0,
        incurs_seek_penalty: 0,
        _pad: [0; 3],
    };
    let mut ret = 0u32;
    // SAFETY: `query` and `desc` match Windows `STORAGE_PROPERTY_QUERY` and `DEVICE_SEEK_PENALTY_DESCRIPTOR`.
    let ok = unsafe {
        DeviceIoControl(
            h,
            IOCTL_STORAGE_QUERY_PROPERTY,
            (&raw const query).cast(),
            size_of::<StoragePropertyQueryRaw>() as u32,
            (&raw mut desc).cast(),
            size_of::<DeviceSeekPenaltyRaw>() as u32,
            &mut ret,
            std::ptr::null_mut(),
        )
    };
    crate::handles::close_raw_handle(h);
    let res = (ok != 0 && ret >= 9).then_some(desc.incurs_seek_penalty != 0);
    let encoded = match res {
        Some(false) => 1,
        Some(true) => 2,
        None => 3,
    };
    ROTATIONAL_CACHE[slot].store(encoded, Ordering::Relaxed);
    res
}

/// Query NTFS `FILE_ATTRIBUTE_SPARSE_FILE` flag on `path` without spawning `fsutil.exe`.
#[must_use]
pub fn query_file_sparse_flag(path: &Path) -> Option<bool> {
    use std::os::windows::fs::MetadataExt;
    std::fs::symlink_metadata(path)
        .ok()
        .map(|m| (m.file_attributes() & FILE_ATTR_SPARSE_U32) != 0)
}

/// Sampled hardlink sharing indicator (`BY_HANDLE_FILE_INFORMATION::nNumberOfLinks > 1`) for CAS-linked trees (`pnpm`/`uv`).
/// Fast bounded probe checking whether files inside `root` have `nNumberOfLinks > 1` (external CAS hardlinks).
#[must_use]
pub fn sample_dir_hardlink_sharing(root: &Path, max_samples: usize) -> CasLinkSample {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };

    let mut out = CasLinkSample {
        has_pnpm_store_layout: root.join(".pnpm").is_dir(),
        ..Default::default()
    };
    const MAX_SAMPLE_DEPTH: usize = 256;
    let cap = max_samples.clamp(4, 128);
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if out.sampled_files >= cap {
            break;
        }
        let dir_fs = extended_path_if_long(&dir);
        let Ok(rd) = std::fs::read_dir(dir_fs.as_ref()) else {
            continue;
        };
        for ent in rd.flatten() {
            if out.sampled_files >= cap {
                break;
            }
            let p = ent.path();
            let Ok(meta) = symlink_metadata_long_safe(&p) else {
                continue;
            };
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                continue;
            }
            if meta.is_dir() {
                if depth < MAX_SAMPLE_DEPTH {
                    stack.push((p, depth + 1));
                }
                continue;
            }
            if !meta.is_file() || meta.len() == 0 {
                continue;
            }
            let wide = to_extended_wide(&p);
            // SAFETY: read-attributes handle open to inspect `nNumberOfLinks` cleanly.
            let h = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    FILE_READ_ATTRIBUTES,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    0,
                    std::ptr::null_mut(),
                )
            };
            if h == INVALID_HANDLE_VALUE || h.is_null() {
                continue;
            }
            let _guard = OwnedWinHandle(h);
            let mut info = BY_HANDLE_FILE_INFORMATION::default();
            // SAFETY: valid handle & output struct.
            let ok = unsafe { GetFileInformationByHandle(h, &mut info) != 0 };
            if ok {
                let len = meta.len();
                out.sampled_files += 1;
                out.sampled_logical_bytes = out.sampled_logical_bytes.saturating_add(len);
                if info.nNumberOfLinks > 1 {
                    out.external_hardlinked_files += 1;
                    out.external_hardlinked_bytes =
                        out.external_hardlinked_bytes.saturating_add(len);
                }
            }
        }
    }
    out
}
