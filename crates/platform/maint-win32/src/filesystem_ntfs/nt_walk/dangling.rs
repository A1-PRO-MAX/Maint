use super::super::*;
use super::dir_walker::root_has_extended_prefix;
use super::query_batch::for_each_nt_dir_entry_with_scratch;

fn lexically_normalize_win_path(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut stack: Vec<std::ffi::OsString> = Vec::new();
    let mut prefix: Option<std::ffi::OsString> = None;
    let mut has_root = false;
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => prefix = Some(p.as_os_str().to_os_string()),
            Component::RootDir => has_root = true,
            Component::CurDir => {}
            Component::ParentDir => {
                if !stack.is_empty() {
                    stack.pop();
                }
            }
            Component::Normal(seg) => stack.push(seg.to_os_string()),
        }
    }
    let mut out = PathBuf::new();
    if let Some(p) = prefix {
        out.push(p);
    }
    if has_root {
        out.push(r"\");
    }
    for seg in stack {
        out.push(seg);
    }
    out
}

/// Bounded read-only scan for dangling NTFS symlinks/junctions (`FILE_ATTRIBUTE_REPARSE_POINT`) whose target does not exist (`czkawka` parity).
#[must_use]
pub fn find_dangling_reparse_points(
    root: &Path,
    max_depth: usize,
    max_hits: usize,
) -> Vec<PathBuf> {
    const HARD_MAX_DEPTH: usize = 512;

    let mut hits = Vec::new();
    if max_hits == 0 || symlink_metadata_long_safe(root).is_err_and(|_| !root.is_dir()) {
        return hits;
    }
    let eff_max_depth = max_depth.min(HARD_MAX_DEPTH);
    let keep_ext_prefix = root_has_extended_prefix(root);
    let mut arena_u16 = maint_core::global_u16_scratch_pool().acquire();
    to_extended_wide_into(root, &mut arena_u16);
    let mut stack: Vec<(usize, usize, usize)> = Vec::with_capacity(64);
    stack.push((0, arena_u16.len(), 0));
    let mut dir_wide = maint_core::global_u16_scratch_pool().acquire();
    let mut raw_buf = maint_core::global_aligned_u64_pool().acquire();
    if raw_buf.len() < KERNEL_DIR_INFO_SLAB_U64 {
        raw_buf.resize(KERNEL_DIR_INFO_SLAB_U64, 0);
    }
    let mut child_wide = maint_core::global_u16_scratch_pool().acquire();
    let mut pat_w = maint_core::global_u16_scratch_pool().acquire();

    let check_reparse = |dir_disp: &Path, child_w: &[u16], out: &mut Vec<PathBuf>| {
        if out.len() >= max_hits {
            return;
        }
        let child_fs = wide_to_display_path(child_w, true);
        if let Ok(target) = std::fs::read_link(&child_fs) {
            let resolved = if target.is_absolute() {
                target
            } else {
                let raw_joined = dir_disp.join(&target);
                lexically_normalize_win_path(&raw_joined)
            };
            let exists = symlink_metadata_long_safe(&resolved).is_ok()
                || extended_path_if_long(&resolved).exists();
            if !exists {
                out.push(wide_to_display_path(child_w, keep_ext_prefix));
            }
        }
    };

    while let Some((off, end, depth)) = stack.pop() {
        if hits.len() >= max_hits {
            break;
        }
        dir_wide.clear();
        dir_wide.extend_from_slice(&arena_u16[off..end]);
        arena_u16.truncate(off);
        let dir_disp = wide_to_display_path(&dir_wide, keep_ext_prefix);
        let ok_nt = for_each_nt_dir_entry_with_scratch(
            &dir_wide,
            &mut raw_buf[..KERNEL_DIR_INFO_SLAB_U64],
            |parsed| {
                if hits.len() >= max_hits {
                    return;
                }
                let is_reparse = (parsed.attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
                let is_dir = (parsed.attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
                let want_reparse = is_reparse
                    && matches!(
                        parsed.reparse_tag,
                        crate::constants::IO_REPARSE_TAG_SYMLINK_U32
                            | crate::constants::IO_REPARSE_TAG_MOUNT_POINT_U32
                    );
                let want_dir = is_dir && !is_reparse && depth < eff_max_depth;
                if want_reparse || want_dir {
                    append_child_extended_wide(&dir_wide, parsed.name_u16, &mut child_wide);
                    if want_reparse {
                        check_reparse(&dir_disp, &child_wide, &mut hits);
                    } else {
                        let c_off = arena_u16.len();
                        arena_u16.extend_from_slice(&child_wide);
                        stack.push((c_off, arena_u16.len(), depth + 1));
                    }
                }
            },
        );
        if ok_nt {
            continue;
        }

        append_search_wildcard_from_wide(&dir_wide, &mut pat_w);
        let mut fd = WIN32_FIND_DATAW::default();
        // SAFETY: `pat_w` is NUL-terminated UTF-16 pattern, `fd` is zero-initialized `WIN32_FIND_DATAW`.
        let h = unsafe {
            FindFirstFileExW(
                pat_w.as_ptr(),
                FindExInfoBasic,
                (&raw mut fd).cast(),
                FindExSearchNameMatch,
                std::ptr::null(),
                FIND_FIRST_EX_LARGE_FETCH,
            )
        };
        if h == INVALID_HANDLE_VALUE || h.is_null() {
            continue;
        }
        loop {
            let is_reparse = (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
            let is_dir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
            let want_reparse = is_reparse
                && matches!(
                    fd.dwReserved0,
                    crate::constants::IO_REPARSE_TAG_SYMLINK_U32
                        | crate::constants::IO_REPARSE_TAG_MOUNT_POINT_U32
                );
            let want_dir = is_dir && !is_reparse && depth < eff_max_depth;
            if (want_reparse || want_dir)
                && !((fd.cFileName[0] == b'.' as u16 && fd.cFileName[1] == 0)
                    || (fd.cFileName[0] == b'.' as u16
                        && fd.cFileName[1] == b'.' as u16
                        && fd.cFileName[2] == 0))
            {
                let len = fd
                    .cFileName
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(MAX_PATH as usize);
                append_child_extended_wide(&dir_wide, &fd.cFileName[..len], &mut child_wide);
                if want_reparse {
                    check_reparse(&dir_disp, &child_wide, &mut hits);
                    if hits.len() >= max_hits {
                        break;
                    }
                } else {
                    let c_off = arena_u16.len();
                    arena_u16.extend_from_slice(&child_wide);
                    stack.push((c_off, arena_u16.len(), depth + 1));
                }
            }
            // SAFETY: valid FindFirst handle and initialized `fd`.
            if unsafe { FindNextFileW(h, &raw mut fd) } == 0 {
                break;
            }
        }
        crate::handles::close_find_handle(h);
    }
    hits
}
