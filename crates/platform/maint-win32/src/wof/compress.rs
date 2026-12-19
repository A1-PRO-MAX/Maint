use super::prefilter::{
    sample_shannon_entropy_handle, should_skip_lzx_file_with_extra, sqlite_has_active_sidecar,
};
use super::volume_ioctl::{compressed_file_size, is_handle_wof_backed};
use super::{
    LzxCompressSummary, WOF_PROVIDER_FILE, WofAlgorithm, WofCompressOpts, WofCompressOutcome,
};
use crate::filesystem_ntfs::{
    DirVisitSink, KernelDirScanOpts, KernelEntryRef, is_file_locked, is_refs_volume_path,
    to_extended_wide, walk_kernel_tree_with,
};
use crate::os_env::OwnedWinHandle;
use maint_core::error::{MaintError, Result};
use std::path::Path;
use windows_sys::Win32::Foundation::{
    ERROR_COMPRESSION_NOT_BENEFICIAL, ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED, GetLastError,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_SEQUENTIAL_SCAN,
    FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_READ, OPEN_EXISTING,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Ioctl::{
    FILE_PROVIDER_CURRENT_VERSION, FILE_PROVIDER_EXTERNAL_INFO_V1, FSCTL_DELETE_EXTERNAL_BACKING,
    FSCTL_SET_EXTERNAL_BACKING, WOF_CURRENT_VERSION, WOF_EXTERNAL_INFO,
};

#[repr(C)]
struct WofFileProviderInput {
    wof: WOF_EXTERNAL_INFO,
    provider: FILE_PROVIDER_EXTERNAL_INFO_V1,
}

/// Apply native NTFS/WOF file backing compression via `DeviceIoControl(FSCTL_SET_EXTERNAL_BACKING)` using [`WofAlgorithm`].
///
/// When `min_savings_pct` is set and achieved savings percentage falls below it, external backing is reverted
/// cleanly via `FSCTL_DELETE_EXTERNAL_BACKING` (`WofCompressOutcome::reverted_low_gain = true`).
pub fn compress_file_wof(
    path: &Path,
    algo: WofAlgorithm,
    min_savings_pct: Option<f64>,
) -> Result<WofCompressOutcome> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        use std::os::windows::fs::MetadataExt;
        let attrs = meta.file_attributes();
        let blocked = FILE_ATTRIBUTE_REPARSE_POINT
            | crate::constants::FILE_ATTR_CLOUD_PLACEHOLDER_MASK
            | crate::constants::FILE_ATTR_SPARSE_U32
            | crate::constants::FILE_ATTR_ENCRYPTED_U32
            | crate::constants::FILE_ATTR_COMPRESSED_U32;
        if !meta.is_file() || meta.permissions().readonly() || (attrs & blocked) != 0 {
            return Ok(WofCompressOutcome::default());
        }
    }
    if sqlite_has_active_sidecar(path) || is_file_locked(path) {
        return Ok(WofCompressOutcome::default());
    }
    let before_phys = compressed_file_size(path);
    let wide = to_extended_wide(path);
    // SAFETY: `wide` is NUL-terminated extended path; read+write access required for `FSCTL_SET_EXTERNAL_BACKING`.
    let h = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            FILE_SHARE_READ,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_SEQUENTIAL_SCAN,
            std::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        // SAFETY: captures Win32 open error for diagnostics.
        let code = unsafe { GetLastError() };
        return Err(MaintError::Win32 {
            api: "CreateFileW(WOF)",
            code,
            detail: path.display().to_string(),
        });
    }
    let _guard = OwnedWinHandle(h);
    let _ = crate::hw_guard::apply_handle_very_low_io_priority(h);
    if is_handle_wof_backed(h) {
        return Ok(WofCompressOutcome {
            before_phys,
            after_phys: before_phys,
            ..Default::default()
        });
    }

    let input = WofFileProviderInput {
        wof: WOF_EXTERNAL_INFO {
            Version: WOF_CURRENT_VERSION,
            Provider: WOF_PROVIDER_FILE,
        },
        provider: FILE_PROVIDER_EXTERNAL_INFO_V1 {
            Version: FILE_PROVIDER_CURRENT_VERSION,
            Algorithm: algo.as_raw(),
            Flags: 0,
        },
    };
    let mut bytes_returned = 0u32;
    // SAFETY: `input` is `#[repr(C)]` matching `WOF_EXTERNAL_INFO` + `FILE_PROVIDER_EXTERNAL_INFO_V1`.
    let ok = unsafe {
        DeviceIoControl(
            h,
            FSCTL_SET_EXTERNAL_BACKING,
            (&raw const input).cast(),
            std::mem::size_of::<WofFileProviderInput>() as u32,
            std::ptr::null_mut(),
            0,
            &mut bytes_returned,
            std::ptr::null_mut(),
        )
    };
    if ok != 0 {
        let after_phys = compressed_file_size(path);
        let saved_bytes = before_phys.saturating_sub(after_phys);
        let savings_pct = if before_phys > 0 {
            (saved_bytes as f64 / before_phys as f64) * 100.0
        } else {
            0.0
        };
        if let Some(min_pct) = min_savings_pct
            && before_phys > 0
            && savings_pct < min_pct
        {
            let mut del_ret = 0u32;
            // SAFETY: `h` has RW access; removes newly attached low-gain external backing cleanly.
            let _ = unsafe {
                DeviceIoControl(
                    h,
                    FSCTL_DELETE_EXTERNAL_BACKING,
                    std::ptr::null(),
                    0,
                    std::ptr::null_mut(),
                    0,
                    &mut del_ret,
                    std::ptr::null_mut(),
                )
            };
            return Ok(WofCompressOutcome {
                compressed: false,
                reverted_low_gain: true,
                before_phys,
                after_phys,
                saved_bytes: 0,
                savings_pct,
            });
        }
        return Ok(WofCompressOutcome {
            compressed: true,
            reverted_low_gain: false,
            before_phys,
            after_phys,
            saved_bytes,
            savings_pct,
        });
    }
    // SAFETY: immediately captures IOCTL failure status.
    let code = unsafe { GetLastError() };
    if matches!(
        code,
        ERROR_COMPRESSION_NOT_BENEFICIAL | ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED
    ) {
        return Ok(WofCompressOutcome {
            before_phys,
            after_phys: before_phys,
            ..Default::default()
        });
    }
    Err(MaintError::Win32 {
        api: "DeviceIoControl(FSCTL_SET_EXTERNAL_BACKING)",
        code,
        detail: path.display().to_string(),
    })
}

fn compress_tree_file_wof(
    path: &Path,
    logical_eof: u64,
    algo: WofAlgorithm,
    prefilter_incompressible: bool,
    entropy_threshold: Option<f64>,
    min_savings_pct: Option<f64>,
) -> Option<WofCompressOutcome> {
    let mut wide = maint_core::global_u16_scratch_pool().acquire();
    crate::filesystem_ntfs::to_extended_wide_into(path, &mut wide);
    // SAFETY: single open with `FILE_GENERIC_READ | FILE_GENERIC_WRITE` + `FILE_SHARE_READ` rejects concurrent writers
    // while performing WOF check, optional 3-window entropy sample, and `FSCTL_SET_EXTERNAL_BACKING` on one handle.
    let h = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            FILE_SHARE_READ,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_SEQUENTIAL_SCAN,
            std::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE || h.is_null() {
        return None;
    }
    let _guard = OwnedWinHandle(h);
    let _ = crate::hw_guard::apply_handle_very_low_io_priority(h);
    if is_handle_wof_backed(h) {
        return Some(WofCompressOutcome::default());
    }
    if prefilter_incompressible
        && logical_eof >= 65_536
        && let Some(th) = entropy_threshold
        && let Some((combined, max_win)) = sample_shannon_entropy_handle(h, logical_eof)
    {
        let strict_tail = (th + 0.2).min(7.92);
        if combined >= th || (max_win >= strict_tail && combined >= th - 0.8) {
            return Some(WofCompressOutcome::default());
        }
    }

    let before_phys = crate::filesystem_ntfs::get_physical_file_size(path).unwrap_or(logical_eof);
    let input = WofFileProviderInput {
        wof: WOF_EXTERNAL_INFO {
            Version: WOF_CURRENT_VERSION,
            Provider: WOF_PROVIDER_FILE,
        },
        provider: FILE_PROVIDER_EXTERNAL_INFO_V1 {
            Version: FILE_PROVIDER_CURRENT_VERSION,
            Algorithm: algo.as_raw(),
            Flags: 0,
        },
    };
    let mut bytes_returned = 0u32;
    // SAFETY: `input` is `#[repr(C)]` matching `WOF_EXTERNAL_INFO` + `FILE_PROVIDER_EXTERNAL_INFO_V1`.
    let ok = unsafe {
        DeviceIoControl(
            h,
            FSCTL_SET_EXTERNAL_BACKING,
            (&raw const input).cast(),
            std::mem::size_of::<WofFileProviderInput>() as u32,
            std::ptr::null_mut(),
            0,
            &mut bytes_returned,
            std::ptr::null_mut(),
        )
    };
    if ok != 0 {
        let after_phys = compressed_file_size(path);
        let saved_bytes = before_phys.saturating_sub(after_phys);
        let savings_pct = if before_phys > 0 {
            (saved_bytes as f64 / before_phys as f64) * 100.0
        } else {
            0.0
        };
        if let Some(min_pct) = min_savings_pct
            && before_phys > 0
            && savings_pct < min_pct
        {
            let mut del_ret = 0u32;
            // SAFETY: `h` has RW access; removes newly attached low-gain external backing cleanly.
            let _ = unsafe {
                DeviceIoControl(
                    h,
                    FSCTL_DELETE_EXTERNAL_BACKING,
                    std::ptr::null(),
                    0,
                    std::ptr::null_mut(),
                    0,
                    &mut del_ret,
                    std::ptr::null_mut(),
                )
            };
            return Some(WofCompressOutcome {
                compressed: false,
                reverted_low_gain: true,
                before_phys,
                after_phys,
                saved_bytes: 0,
                savings_pct,
            });
        }
        return Some(WofCompressOutcome {
            compressed: true,
            reverted_low_gain: false,
            before_phys,
            after_phys,
            saved_bytes,
            savings_pct,
        });
    }
    Some(WofCompressOutcome {
        before_phys,
        after_phys: before_phys,
        ..Default::default()
    })
}

struct WofTreeSink {
    min_bytes: u64,
    max_write_ft_cutoff: Option<u64>,
    algo: WofAlgorithm,
    prefilter_incompressible: bool,
    entropy_threshold: Option<f64>,
    min_savings_pct: Option<f64>,
    extra_skip_extensions: Vec<String>,
    out: std::sync::Mutex<LzxCompressSummary>,
}

impl DirVisitSink for WofTreeSink {
    type Local = LzxCompressSummary;

    #[inline]
    fn on_file(&self, local: &mut Self::Local, entry: &KernelEntryRef<'_>) {
        if (entry.attributes & FILE_ATTRIBUTE_READONLY) != 0 {
            return;
        }
        if let Some(cutoff) = self.max_write_ft_cutoff
            && entry.last_write_ft > cutoff
        {
            local.files_skipped += 1;
            return;
        }
        let nm = crate::simd_utf16::utf16_decode_compact(entry.name_u16);
        let p = entry.parent_dir.join(nm.as_str());
        if should_skip_lzx_file_with_extra(
            &p,
            entry.logical_eof,
            entry.attributes,
            self.min_bytes,
            &self.extra_skip_extensions,
        ) || sqlite_has_active_sidecar(&p)
        {
            local.files_skipped += 1;
            return;
        }
        match compress_tree_file_wof(
            &p,
            entry.logical_eof,
            self.algo,
            self.prefilter_incompressible,
            self.entropy_threshold,
            self.min_savings_pct,
        ) {
            Some(out) if out.compressed => {
                local.files_scanned += 1;
                local.files_compressed += 1;
                local.bytes_before = local.bytes_before.saturating_add(out.before_phys);
                local.bytes_after = local.bytes_after.saturating_add(out.after_phys);
            }
            Some(out) if out.before_phys > 0 => {
                local.files_scanned += 1;
                local.files_skipped += 1;
                local.bytes_before = local.bytes_before.saturating_add(out.before_phys);
                local.bytes_after = local.bytes_after.saturating_add(out.before_phys);
            }
            _ => {
                local.files_skipped += 1;
            }
        }
    }

    fn merge(&self, locals: Vec<Self::Local>) {
        let mut agg = LzxCompressSummary::default();
        for l in locals {
            agg.files_scanned += l.files_scanned;
            agg.files_compressed += l.files_compressed;
            agg.files_skipped += l.files_skipped;
            agg.bytes_before = agg.bytes_before.saturating_add(l.bytes_before);
            agg.bytes_after = agg.bytes_after.saturating_add(l.bytes_after);
        }
        if let Ok(mut guard) = self.out.lock() {
            *guard = agg;
        }
    }
}

/// Parallel work-stealing [`WofAlgorithm`] tree compressor configured via [`WofCompressOpts`].
#[must_use]
pub fn compress_tree_wof(root: &Path, opts: &WofCompressOpts) -> LzxCompressSummary {
    compress_tree_wof_with_skip_extensions(root, opts, &[])
}

/// Parallel work-stealing [`WofAlgorithm`] tree compressor honoring `AutoGcCfg.wof_skip_extensions_extra`.
#[must_use]
pub fn compress_tree_wof_with_skip_extensions(
    root: &Path,
    opts: &WofCompressOpts,
    extra_skip_extensions: &[String],
) -> LzxCompressSummary {
    if !root.exists() || is_refs_volume_path(root) {
        return LzxCompressSummary::default();
    }
    let max_write_ft_cutoff = if opts.min_age_days > 0.0 {
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let age_secs = (opts.min_age_days * 86_400.0).round() as u64;
        let cutoff_unix = now_unix.saturating_sub(age_secs);
        Some(
            cutoff_unix
                .saturating_add(11_644_473_600)
                .saturating_mul(10_000_000),
        )
    } else {
        None
    };
    let (hint_workers, bg_priority) = crate::hw_guard::win32_scan_hints();
    let workers = (hint_workers / 2).clamp(1, 4);
    let sink = WofTreeSink {
        min_bytes: opts.min_bytes,
        max_write_ft_cutoff,
        algo: opts.algo,
        prefilter_incompressible: opts.prefilter_incompressible,
        entropy_threshold: opts.entropy_threshold,
        min_savings_pct: opts.min_savings_pct,
        extra_skip_extensions: extra_skip_extensions.to_vec(),
        out: std::sync::Mutex::new(LzxCompressSummary::default()),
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
        workers,
        bg_priority,
        &sink,
    );
    sink.out.into_inner().unwrap_or_default()
}
