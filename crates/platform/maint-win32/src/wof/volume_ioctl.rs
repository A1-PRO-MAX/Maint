use super::{WOF_PROVIDER_FILE, WofAlgorithm, WofBackingState};
use crate::filesystem_ntfs::to_extended_wide;
use crate::os_env::{OwnedWinHandle, cached_system_root, to_wide_nul};
use std::path::{Path, PathBuf};
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_GENERIC_READ, FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetVolumeInformationByHandleW,
    OPEN_EXISTING,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Ioctl::{
    FILE_PROVIDER_EXTERNAL_INFO_V1, FSCTL_GET_EXTERNAL_BACKING, WOF_EXTERNAL_INFO,
};

/// Read-only probe checking whether Windows CompactOS (`HKLM\SYSTEM\Setup\Compact == 1` or `notepad.exe` WOF backing) is active.
#[must_use]
pub fn query_compact_os_status() -> Option<bool> {
    if let Ok(hklm) = winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE)
        .open_subkey(crate::constants::REG_SETUP_COMPACT_SUBKEY)
        && let Ok(v) = hklm.get_value::<u32, _>("Compact")
    {
        return Some(v != 0);
    }
    let probe_bin = cached_system_root().join(crate::constants::EXE_SYSTEM32_NOTEPAD);
    probe_bin
        .exists()
        .then(|| crate::filesystem_ntfs::is_ntfs_or_wof_compressed(&probe_bin))
}

#[doc(hidden)]
pub fn compressed_file_size(path: &Path) -> u64 {
    crate::filesystem_ntfs::get_physical_file_size(path)
        .unwrap_or_else(|| std::fs::metadata(path).map_or(0, |m| m.len()))
}

/// Query `FSCTL_QUERY_PERSISTENT_VOLUME_STATE` to detect Windows Dev Drive (`DEV_VOLUME = 0x2000`).
/// Returns `None` when volume device/IOCTL access is restricted or unsupported under current privileges.
#[must_use]
pub fn query_is_persistent_dev_volume(path: &Path) -> Option<bool> {
    const FSCTL_QUERY_PERSISTENT_VOLUME_STATE_IOCTL: u32 = 0x0009_023C;
    const PERSISTENT_VOLUME_STATE_DEV_VOLUME: u32 = 0x0000_2000;
    #[repr(C)]
    #[derive(Default)]
    struct FileFsPersistentVolumeInfo {
        volume_flags: u32,
        flag_mask: u32,
        version: u32,
        reserved: u32,
    }
    let s = path.to_string_lossy();
    let b = s.as_bytes();
    let target: PathBuf = if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        PathBuf::from(format!(r"\\.\{}:", (b[0] as char).to_ascii_uppercase()))
    } else {
        path.to_path_buf()
    };
    let wide = to_wide_nul(&target);
    // SAFETY: attribute-only volume open + fallback directory open avoids requesting raw data read privileges.
    let mut h = unsafe {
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
    if h == INVALID_HANDLE_VALUE {
        let wide_dir = to_extended_wide(path);
        // SAFETY: fallback read-attributes handle on mount directory if volume device path was refused.
        h = unsafe {
            CreateFileW(
                wide_dir.as_ptr(),
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                std::ptr::null_mut(),
            )
        };
    }
    if h == INVALID_HANDLE_VALUE {
        return None;
    }
    let _guard = OwnedWinHandle(h);
    let mut in_buf = FileFsPersistentVolumeInfo {
        version: 1,
        ..Default::default()
    };
    let mut out_buf = FileFsPersistentVolumeInfo::default();
    let mut bytes_ret = 0u32;
    // SAFETY: initialized input/output structs passed by valid size to `DeviceIoControl`.
    let ok = unsafe {
        DeviceIoControl(
            h,
            FSCTL_QUERY_PERSISTENT_VOLUME_STATE_IOCTL,
            (&mut in_buf as *mut FileFsPersistentVolumeInfo).cast(),
            std::mem::size_of::<FileFsPersistentVolumeInfo>() as u32,
            (&mut out_buf as *mut FileFsPersistentVolumeInfo).cast(),
            std::mem::size_of::<FileFsPersistentVolumeInfo>() as u32,
            &mut bytes_ret,
            std::ptr::null_mut(),
        ) != 0
    };
    ok.then_some((out_buf.volume_flags & PERSISTENT_VOLUME_STATE_DEV_VOLUME) != 0)
}

/// Query filesystem name and volume flags directly via an open handle (`GetVolumeInformationByHandleW`).
pub fn query_volume_fs_flags_by_handle(path: &Path) -> Option<(String, u32)> {
    let wide = to_extended_wide(path);
    // SAFETY: read-only handle open with `FILE_FLAG_BACKUP_SEMANTICS` for files or directories.
    let h = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return None;
    }
    let _guard = OwnedWinHandle(h);
    let mut fs_buf = [0u16; 64];
    let mut flags = 0u32;
    // SAFETY: valid open handle and initialized output buffers.
    let ok = unsafe {
        GetVolumeInformationByHandleW(
            h,
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut flags,
            fs_buf.as_mut_ptr(),
            fs_buf.len() as u32,
        ) != 0
    };
    if !ok {
        return None;
    }
    let end = fs_buf.iter().position(|&c| c == 0).unwrap_or(0);
    Some((String::from_utf16_lossy(&fs_buf[..end]), flags))
}

/// Full 20-byte `FSCTL_{GET,SET}_EXTERNAL_BACKING` payload (`WOF_EXTERNAL_INFO` + `FILE_PROVIDER_EXTERNAL_INFO_V1`).
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct WofBackingQueryOut {
    wof: WOF_EXTERNAL_INFO,
    provider: FILE_PROVIDER_EXTERNAL_INFO_V1,
}

pub(crate) fn query_handle_wof_algo(
    h: windows_sys::Win32::Foundation::HANDLE,
) -> Option<WofAlgorithm> {
    let mut out = WofBackingQueryOut::default();
    let mut ret = 0u32;
    // SAFETY: valid handle & 20-byte `WOF_EXTERNAL_INFO + FILE_PROVIDER_EXTERNAL_INFO_V1` output buffer.
    let ok = unsafe {
        DeviceIoControl(
            h,
            FSCTL_GET_EXTERNAL_BACKING,
            std::ptr::null(),
            0,
            (&raw mut out).cast(),
            std::mem::size_of::<WofBackingQueryOut>() as u32,
            &mut ret,
            std::ptr::null_mut(),
        ) != 0
    };
    if ok
        && ret >= std::mem::size_of::<WofBackingQueryOut>() as u32
        && out.wof.Provider == WOF_PROVIDER_FILE
    {
        WofAlgorithm::from_raw(out.provider.Algorithm)
    } else {
        None
    }
}

pub(super) fn is_handle_wof_backed(h: windows_sys::Win32::Foundation::HANDLE) -> bool {
    query_handle_wof_algo(h).is_some()
}

/// Query exact WOF/NTFS backing state of `path` using `FSCTL_GET_EXTERNAL_BACKING`.
#[must_use]
pub fn query_wof_backing_state(path: &Path) -> WofBackingState {
    use std::os::windows::fs::MetadataExt;
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return WofBackingState::Uncompressed;
    };
    let attrs = meta.file_attributes();
    if (attrs
        & (crate::constants::FILE_ATTR_COMPRESSED_U32 | crate::constants::FILE_ATTR_SPARSE_U32))
        != 0
    {
        return WofBackingState::OtherCompressedOrSparse;
    }
    let mut wide = maint_core::global_u16_scratch_pool().acquire();
    crate::filesystem_ntfs::to_extended_wide_into(path, &mut wide);
    // SAFETY: read-attributes handle query without modifying file contents or triggering decompression.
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
    if h == INVALID_HANDLE_VALUE {
        return WofBackingState::Uncompressed;
    }
    let _guard = OwnedWinHandle(h);
    query_handle_wof_algo(h).map_or(WofBackingState::Uncompressed, WofBackingState::WofBacked)
}
