use crate::filesystem_ntfs::is_file_locked;
use std::path::Path;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_BEGIN, ReadFile, SetFilePointerEx,
};

/// True when `path` is a `.db` / `.sqlite` / `.sqlite3` database that has active `-wal`/`-shm`/`-journal`
/// sidecars or an active OS handle lock (making in-place WOF compression unsafe or prone to thrashing).
#[must_use]
pub fn sqlite_has_active_sidecar(path: &Path) -> bool {
    let is_db = path
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|ext| {
            ext.eq_ignore_ascii_case("db")
                || ext.eq_ignore_ascii_case("sqlite")
                || ext.eq_ignore_ascii_case("sqlite3")
        });
    if !is_db {
        return false;
    }
    if is_file_locked(path) {
        return true;
    }
    let raw = path.as_os_str().to_string_lossy();
    let mut sidecar = String::with_capacity(raw.len() + 8);
    for sfx in maint_core::config::catalog::SQLITE_SIDECAR_SUFFIXES {
        sidecar.clear();
        sidecar.push_str(&raw);
        sidecar.push_str(sfx);
        let sp = Path::new(&sidecar);
        if *sfx == "-shm" {
            if sp.exists() && is_file_locked(sp) {
                return true;
            }
        } else if let Ok(meta) = std::fs::metadata(sp)
            && (meta.len() > 0 || is_file_locked(sp))
        {
            return true;
        }
    }
    false
}

const LZX_SKIP_EXTENSIONS: &[&str] = &[
    "png",
    "jpg",
    "jpeg",
    "webp",
    "gif",
    "avif",
    "mp4",
    "mkv",
    "webm",
    "avi",
    "mov",
    "mp3",
    "aac",
    "flac",
    "ogg",
    "opus",
    "zip",
    "7z",
    "rar",
    "gz",
    "zst",
    "xz",
    "bz2",
    "br",
    "woff2",
    "pdf",
    "zstd",
    "lz4",
    "whl",
    "jar",
    "nupkg",
    "apk",
    "tgz",
    "txz",
    "parquet",
    "gguf",
    "safetensors",
    "heic",
    "jxl",
    "pack",
    "sqlite-wal",
    "db-wal",
    "sqlite-shm",
    "db-shm",
];

/// CompactGUI-aligned prefilter with caller-supplied extra skip extensions (`AutoGcCfg.wof_skip_extensions_extra`).
#[must_use]
pub fn should_skip_lzx_file_with_extra(
    path: &Path,
    len: u64,
    file_attrs: u32,
    min_bytes: u64,
    extra_skip_extensions: &[String],
) -> bool {
    if should_skip_lzx_file(path, len, file_attrs, min_bytes) {
        return true;
    }
    if let Some(ext) = path.extension().and_then(|s| s.to_str())
        && extra_skip_extensions.iter().any(|s| {
            let trimmed = s.trim().trim_start_matches('.');
            !trimmed.is_empty() && ext.eq_ignore_ascii_case(trimmed)
        })
    {
        return true;
    }
    false
}

/// CompactGUI-aligned prefilter: skip `< min_bytes`, compressed/sparse/reparse/encrypted/cloud files, and high-entropy extensions.
#[must_use]
pub fn should_skip_lzx_file(path: &Path, len: u64, file_attrs: u32, min_bytes: u64) -> bool {
    if len < min_bytes
        || (file_attrs
            & (FILE_ATTRIBUTE_REPARSE_POINT
                | crate::constants::FILE_ATTR_COMPRESSED_U32
                | crate::constants::FILE_ATTR_SPARSE_U32
                | crate::constants::FILE_ATTR_ENCRYPTED_U32
                | crate::constants::FILE_ATTR_CLOUD_PLACEHOLDER_MASK))
            != 0
    {
        return true;
    }
    if let Some(ext) = path.extension().and_then(|s| s.to_str())
        && LZX_SKIP_EXTENSIONS
            .iter()
            .chain(maint_core::config::catalog::SQLITE_JOURNAL_EXT_SUFFIXES.iter())
            .any(|skip| ext.eq_ignore_ascii_case(skip))
    {
        return true;
    }
    if let Some(fname) = path.file_name().and_then(|s| s.to_str())
        && maint_core::config::catalog::SQLITE_SIDECAR_SUFFIXES
            .iter()
            .any(|sfx| fname.ends_with(sfx))
    {
        return true;
    }
    false
}

fn window_shannon_entropy(slice: &[u8]) -> f64 {
    if slice.is_empty() {
        return 0.0;
    }
    let mut hist = [0u32; 256];
    for &b in slice {
        hist[usize::from(b)] += 1;
    }
    let inv = 1.0 / (slice.len() as f64);
    let mut entropy = 0.0f64;
    for &cnt in &hist {
        if cnt > 0 {
            let p = (cnt as f64) * inv;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Compute bounded zero-heap-allocation Shannon entropy (`0.0..=8.0` bits/byte) by sampling
/// up to 3 windows (`4 KiB` head + `4 KiB` mid + `4 KiB` tail) of `path`.
/// Returns `(combined_entropy, max_window_entropy)`.
#[must_use]
pub fn sample_shannon_entropy_windows(path: &Path, len: u64) -> Option<(f64, f64)> {
    use std::io::{Read, Seek, SeekFrom};
    if len == 0 {
        return Some((0.0, 0.0));
    }
    let mut f = crate::filesystem_ntfs::open_file_sequential_read(path).ok()?;
    let mut hist = [0u32; 256];
    let mut buf = [0u8; 4096];
    let mut total = 0usize;

    let n1 = f.read(&mut buf).ok()?;
    for &b in &buf[..n1] {
        hist[usize::from(b)] += 1;
    }
    total += n1;
    let mut max_win = window_shannon_entropy(&buf[..n1]);

    if len >= 16_384 {
        let mid = (len / 2).saturating_sub(2048);
        if f.seek(SeekFrom::Start(mid)).is_ok()
            && let Ok(n2) = f.read(&mut buf)
        {
            for &b in &buf[..n2] {
                hist[usize::from(b)] += 1;
            }
            total += n2;
            max_win = max_win.max(window_shannon_entropy(&buf[..n2]));
        }
    }
    if len >= 32_768 {
        let tail = len.saturating_sub(4096);
        if f.seek(SeekFrom::Start(tail)).is_ok()
            && let Ok(n3) = f.read(&mut buf)
        {
            for &b in &buf[..n3] {
                hist[usize::from(b)] += 1;
            }
            total += n3;
            max_win = max_win.max(window_shannon_entropy(&buf[..n3]));
        }
    }
    if total == 0 {
        return None;
    }
    let inv = 1.0 / (total as f64);
    let mut entropy = 0.0f64;
    for &cnt in &hist {
        if cnt > 0 {
            let p = (cnt as f64) * inv;
            entropy -= p * p.log2();
        }
    }
    Some((entropy, max_win))
}

pub(super) fn sample_shannon_entropy_handle(
    h: windows_sys::Win32::Foundation::HANDLE,
    len: u64,
) -> Option<(f64, f64)> {
    if len == 0 {
        return Some((0.0, 0.0));
    }
    let read_at = |offset: u64, buf: &mut [u8; 4096]| -> Option<usize> {
        let off_i64 = i64::try_from(offset).ok()?;
        // SAFETY: valid synchronous handle `h`; seeks cleanly before `ReadFile`.
        let seek_ok =
            unsafe { SetFilePointerEx(h, off_i64, std::ptr::null_mut(), FILE_BEGIN) != 0 };
        if !seek_ok {
            return None;
        }
        let mut nr = 0u32;
        // SAFETY: `h` opened for read; stack `buf` valid for 4096 bytes.
        let ok = unsafe {
            ReadFile(
                h,
                buf.as_mut_ptr().cast(),
                buf.len() as u32,
                &mut nr,
                std::ptr::null_mut(),
            ) != 0
        };
        ok.then_some(nr as usize)
    };

    let mut hist = [0u32; 256];
    let mut buf = [0u8; 4096];
    let mut total = 0usize;

    let n1 = read_at(0, &mut buf)?;
    for &b in &buf[..n1] {
        hist[usize::from(b)] += 1;
    }
    total += n1;
    let mut max_win = window_shannon_entropy(&buf[..n1]);

    if len >= 16_384 {
        let mid = (len / 2).saturating_sub(2048);
        if let Some(n2) = read_at(mid, &mut buf) {
            for &b in &buf[..n2] {
                hist[usize::from(b)] += 1;
            }
            total += n2;
            max_win = max_win.max(window_shannon_entropy(&buf[..n2]));
        }
    }
    if len >= 32_768 {
        let tail = len.saturating_sub(4096);
        if let Some(n3) = read_at(tail, &mut buf) {
            for &b in &buf[..n3] {
                hist[usize::from(b)] += 1;
            }
            total += n3;
            max_win = max_win.max(window_shannon_entropy(&buf[..n3]));
        }
    }
    if total == 0 {
        return None;
    }
    let inv = 1.0 / (total as f64);
    let mut entropy = 0.0f64;
    for &cnt in &hist {
        if cnt > 0 {
            let p = (cnt as f64) * inv;
            entropy -= p * p.log2();
        }
    }
    Some((entropy, max_win))
}

/// CompactGUI-aligned prefilter augmented with bounded 3-window Shannon entropy + SQLite WAL/lock safety checks.
#[must_use]
pub fn should_skip_wof_file_with_entropy(
    path: &Path,
    len: u64,
    file_attrs: u32,
    min_bytes: u64,
    entropy_threshold: Option<f64>,
) -> bool {
    if should_skip_lzx_file(path, len, file_attrs, min_bytes) || sqlite_has_active_sidecar(path) {
        return true;
    }
    if len >= 65_536
        && let Some(th) = entropy_threshold
        && let Some((combined, max_win)) = sample_shannon_entropy_windows(path, len)
    {
        let strict_tail = (th + 0.2).min(7.92);
        if combined >= th || (max_win >= strict_tail && combined >= th - 0.8) {
            return true;
        }
    }
    false
}
