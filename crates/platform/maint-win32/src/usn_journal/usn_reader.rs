use super::UsnJournalHead;
use maint_core::{FastHashMap, FastHashSet};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_BACKUP_SEMANTICS, FILE_ID_DESCRIPTOR, FILE_ID_DESCRIPTOR_0, FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFinalPathNameByHandleW, OpenFileById,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Ioctl::{
    FSCTL_READ_USN_JOURNAL, READ_USN_JOURNAL_DATA_V0, USN_RECORD_V2,
};

/// Incremental dirty parent summary returned by `UsnDirtyTracker`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UsnDirtySummary {
    pub journal_id: u64,
    pub next_usn: i64,
    #[serde(default)]
    pub lowest_valid_usn: i64,
    pub records_read: usize,
    #[serde(default)]
    pub incomplete: bool,
    #[serde(default)]
    pub wrapped: bool,
    pub unique_parent_frns: Vec<u64>,
    pub dirty_paths: Vec<String>,
}

fn resolve_dir_frn_path(
    vol_handle: HANDLE,
    parent_frn: u64,
    wide_buf: &mut Vec<u16>,
) -> Option<String> {
    if wide_buf.len() < 512 {
        wide_buf.resize(512, 0);
    }
    let desc = FILE_ID_DESCRIPTOR {
        dwSize: std::mem::size_of::<FILE_ID_DESCRIPTOR>() as u32,
        Type: 0, // FileIdType (8-byte i64)
        Anonymous: FILE_ID_DESCRIPTOR_0 {
            FileId: parent_frn as i64,
        },
    };
    // SAFETY: `vol_handle` is open volume handle, `desc` initialized to 8-byte FileId.
    let fh = unsafe {
        OpenFileById(
            vol_handle,
            &desc,
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            FILE_FLAG_BACKUP_SEMANTICS,
        )
    };
    if fh == INVALID_HANDLE_VALUE || fh.is_null() {
        return None;
    }
    // SAFETY: `fh` is valid file handle; `wide_buf` writable buffer.
    let n =
        unsafe { GetFinalPathNameByHandleW(fh, wide_buf.as_mut_ptr(), wide_buf.len() as u32, 0) }
            as usize;
    crate::handles::close_raw_handle(fh);
    if n == 0 || n >= wide_buf.len() {
        return None;
    }
    const EXT_PREFIX_U16: [u16; 4] = [b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16];
    let slice = if wide_buf.get(..4) == Some(&EXT_PREFIX_U16) {
        &wide_buf[4..n]
    } else {
        &wide_buf[..n]
    };
    Some(crate::simd_utf16::utf16_decode_orig_lossy(slice))
}

/// High-IL incremental USN journal consumer (`FSCTL_READ_USN_JOURNAL`).
/// Collects changed parent directory FRNs & resolved DOS paths since `since_usn`; gracefully returns
/// `None` on unprivileged Medium-IL handles, ReFS, or wrapped journals.
#[must_use]
pub(super) fn read_usn_dirty_parents_on_handle(
    h: HANDLE,
    drive_slot: u8,
    head: UsnJournalHead,
    since_usn: i64,
    journal_id: u64,
    max_records: usize,
    mut frn_cache: Option<&mut FastHashMap<(u8, u64), String>>,
) -> Option<UsnDirtySummary> {
    if head.journal_id != journal_id || since_usn < head.lowest_valid_usn {
        return Some(UsnDirtySummary {
            journal_id: head.journal_id,
            next_usn: head.next_usn,
            lowest_valid_usn: head.lowest_valid_usn,
            records_read: 0,
            incomplete: true,
            wrapped: true,
            unique_parent_frns: Vec::new(),
            dirty_paths: Vec::new(),
        });
    }
    let mut query = READ_USN_JOURNAL_DATA_V0 {
        StartUsn: since_usn,
        ReasonMask: crate::constants::USN_REASON_DISK_MUTATION_MASK,
        ReturnOnlyOnClose: 0,
        Timeout: 0,
        BytesToWaitFor: 0,
        UsnJournalID: journal_id,
    };
    let mut raw_buf = maint_core::global_aligned_u64_pool().acquire();
    const SLAB_U64S: usize = crate::constants::KERNEL_DIR_INFO_SLAB_U64; // 64 KiB aligned buffer
    if raw_buf.len() < SLAB_U64S {
        raw_buf.resize(SLAB_U64S, 0);
    }
    let buf_bytes = raw_buf.len() * std::mem::size_of::<u64>();

    let mut cur_usn = since_usn;
    let mut records_read = 0usize;
    let mut frns: FastHashSet<u64> = FastHashSet::default();
    let rec_cap = max_records.clamp(16, 16_384);

    loop {
        query.StartUsn = cur_usn;
        let mut ret = 0u32;
        // SAFETY: `h` open volume handle; `query` and `raw_buf` valid 8-byte aligned buffers.
        let ok = unsafe {
            DeviceIoControl(
                h,
                FSCTL_READ_USN_JOURNAL,
                (&raw const query).cast(),
                std::mem::size_of::<READ_USN_JOURNAL_DATA_V0>() as u32,
                raw_buf.as_mut_ptr().cast(),
                buf_bytes as u32,
                &mut ret,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || (ret as usize) <= 8 {
            if records_read == 0 && ok == 0 {
                return None;
            }
            break;
        }
        let valid_bytes = (ret as usize).min(buf_bytes);
        // SAFETY: `raw_buf` initialized for `valid_bytes`.
        let byte_view =
            unsafe { std::slice::from_raw_parts(raw_buf.as_ptr().cast::<u8>(), valid_bytes) };
        let next_usn = i64::from_le_bytes([
            byte_view[0],
            byte_view[1],
            byte_view[2],
            byte_view[3],
            byte_view[4],
            byte_view[5],
            byte_view[6],
            byte_view[7],
        ]);
        if next_usn <= cur_usn {
            break;
        }
        cur_usn = next_usn;

        let mut off = 8usize;
        while off + std::mem::size_of::<USN_RECORD_V2>() <= valid_bytes {
            // SAFETY: bounds verified above; `read_unaligned` prevents unaligned ref UB on variable-stride records.
            let rec = unsafe {
                std::ptr::read_unaligned(byte_view.as_ptr().add(off).cast::<USN_RECORD_V2>())
            };
            let rlen = rec.RecordLength as usize;
            if rlen < 60 || off + rlen > valid_bytes {
                break;
            }
            if rec.MajorVersion == 2 {
                frns.insert(rec.ParentFileReferenceNumber);
            }
            records_read += 1;
            if records_read >= rec_cap || frns.len() >= 1024 {
                break;
            }
            off += rlen;
        }
        if records_read >= rec_cap || frns.len() >= 1024 || valid_bytes < buf_bytes / 2 {
            break;
        }
    }

    let mut wide_buf = maint_core::global_u16_scratch_pool().acquire();
    let mut dirty_set: BTreeSet<String> = BTreeSet::new();
    for &frn in frns.iter().take(256) {
        let cached = frn_cache
            .as_deref()
            .and_then(|c| c.get(&(drive_slot, frn)).cloned());
        let resolved = cached.or_else(|| {
            let p = resolve_dir_frn_path(h, frn, &mut wide_buf)?;
            if let Some(cache) = frn_cache.as_deref_mut() {
                if cache.len() >= 2048 {
                    cache.clear();
                }
                cache.insert((drive_slot, frn), p.clone());
            }
            Some(p)
        });
        if let Some(p) = resolved {
            dirty_set.insert(p);
            if dirty_set.len() >= 128 {
                break;
            }
        }
    }

    let incomplete = records_read >= rec_cap || frns.len() >= 1024;
    let mut unique_parent_frns: Vec<u64> = frns.into_iter().collect();
    unique_parent_frns.sort_unstable();
    Some(UsnDirtySummary {
        journal_id,
        next_usn: cur_usn,
        lowest_valid_usn: head.lowest_valid_usn,
        records_read,
        incomplete,
        wrapped: false,
        unique_parent_frns,
        dirty_paths: dirty_set.into_iter().collect(),
    })
}
