use super::super::*;

/// Open a read-only `File` with `FILE_FLAG_SEQUENTIAL_SCAN` so the Windows cache manager performs sequential read-ahead.
pub fn open_file_sequential_read(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_SEQUENTIAL_SCAN)
        .open(path)?;
    let _ = crate::hw_guard::apply_file_very_low_io_priority(&f);
    Ok(f)
}

const UNBUFFERED_CHUNK_BYTES: usize = 256 * 1024;
const UNBUFFERED_ALIGN_BYTES: usize = 4096;

struct PageAlignedChunk {
    ptr: std::ptr::NonNull<u8>,
    layout: std::alloc::Layout,
}

// SAFETY: `PageAlignedChunk` uniquely owns its 4 KiB-aligned 256 KiB heap buffer and has no thread affinity.
unsafe impl Send for PageAlignedChunk {}

static ALIGNED_CHUNK_POOL: std::sync::OnceLock<std::sync::Mutex<Vec<PageAlignedChunk>>> =
    std::sync::OnceLock::new();

impl PageAlignedChunk {
    fn acquire() -> std::io::Result<Self> {
        if let Ok(mut guard) = ALIGNED_CHUNK_POOL
            .get_or_init(|| std::sync::Mutex::new(Vec::with_capacity(8)))
            .lock()
            && let Some(chunk) = guard.pop()
        {
            return Ok(chunk);
        }
        Self::new()
    }

    fn release(chunk: Self) {
        if let Ok(mut guard) = ALIGNED_CHUNK_POOL
            .get_or_init(|| std::sync::Mutex::new(Vec::with_capacity(8)))
            .lock()
            && guard.len() < 8
        {
            guard.push(chunk);
        }
    }

    fn new() -> std::io::Result<Self> {
        let layout =
            std::alloc::Layout::from_size_align(UNBUFFERED_CHUNK_BYTES, UNBUFFERED_ALIGN_BYTES)
                .map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, "bad align layout")
                })?;
        // SAFETY: `layout` has non-zero size (256 KiB) and power-of-two alignment (4096).
        let raw = unsafe { std::alloc::alloc_zeroed(layout) };
        let Some(ptr) = std::ptr::NonNull::new(raw) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::OutOfMemory,
                "failed to allocate 4 KiB-aligned unbuffered read buffer",
            ));
        };
        Ok(Self { ptr, layout })
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        // SAFETY: `self.ptr` points to `UNBUFFERED_CHUNK_BYTES` initialized bytes.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), UNBUFFERED_CHUNK_BYTES) }
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: `self.ptr` points to uniquely owned `UNBUFFERED_CHUNK_BYTES` bytes.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), UNBUFFERED_CHUNK_BYTES) }
    }
}

impl Drop for PageAlignedChunk {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` was allocated with `self.layout` in `PageAlignedChunk::new`.
        unsafe { std::alloc::dealloc(self.ptr.as_ptr(), self.layout) };
    }
}

/// Cache-bypassing sequential Win32 reader (`FILE_FLAG_NO_BUFFERING | FILE_FLAG_SEQUENTIAL_SCAN`)
/// backed by a pooled 4 KiB-aligned 256 KiB heap slab so bulk dedup hashing never evicts hot Standby pages.
pub struct UnbufferedSequentialReader {
    handle: OwnedWinHandle,
    buf: Option<PageAlignedChunk>,
    valid: usize,
    pos: usize,
    eof: bool,
}

impl Drop for UnbufferedSequentialReader {
    fn drop(&mut self) {
        if let Some(chunk) = self.buf.take() {
            PageAlignedChunk::release(chunk);
        }
    }
}

impl std::fmt::Debug for UnbufferedSequentialReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnbufferedSequentialReader")
            .field("valid", &self.valid)
            .field("pos", &self.pos)
            .field("eof", &self.eof)
            .finish()
    }
}

impl std::io::Read for UnbufferedSequentialReader {
    fn read(&mut self, dst: &mut [u8]) -> std::io::Result<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        if self.pos >= self.valid {
            if self.eof {
                return Ok(0);
            }
            let Some(chunk) = self.buf.as_mut() else {
                return Ok(0);
            };
            let mut got = 0u32;
            let raw_buf = chunk.as_mut_slice();
            // SAFETY: `raw_buf` is 4 KiB aligned and `UNBUFFERED_CHUNK_BYTES` (256 KiB, multiple of 4 KiB),
            // satisfying `FILE_FLAG_NO_BUFFERING` sector alignment requirements.
            let ok = unsafe {
                ReadFile(
                    self.handle.0,
                    raw_buf.as_mut_ptr(),
                    raw_buf.len() as u32,
                    &mut got,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(std::io::Error::last_os_error());
            }
            if got == 0 {
                self.eof = true;
                return Ok(0);
            }
            self.valid = (got as usize).min(raw_buf.len());
            self.pos = 0;
        }
        let Some(chunk) = self.buf.as_ref() else {
            return Ok(0);
        };
        let avail = self.valid - self.pos;
        let n = avail.min(dst.len());
        dst[..n].copy_from_slice(&chunk.as_slice()[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// Open a read-only stream with `FILE_FLAG_NO_BUFFERING | FILE_FLAG_SEQUENTIAL_SCAN` and
/// `IoPriorityHintVeryLow` to prevent polluting the OS Standby File Cache during cold bulk scans.
pub fn open_unbuffered_sequential_reader(
    path: &Path,
) -> std::io::Result<UnbufferedSequentialReader> {
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_NO_BUFFERING;
    let buf = PageAlignedChunk::acquire()?;
    let wide = to_extended_wide(path);
    // SAFETY: `wide` is NUL-terminated extended UTF-16 path; opens read-only unbuffered stream.
    let h = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_NO_BUFFERING | FILE_FLAG_SEQUENTIAL_SCAN,
            std::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE || h.is_null() {
        PageAlignedChunk::release(buf);
        return Err(std::io::Error::last_os_error());
    }
    let handle = OwnedWinHandle(h);
    let _ = crate::hw_guard::apply_handle_very_low_io_priority(handle.0);
    Ok(UnbufferedSequentialReader {
        handle,
        buf: Some(buf),
        valid: 0,
        pos: 0,
        eof: false,
    })
}

#[inline]
pub(in crate::filesystem_ntfs) fn get_physical_file_size_wide(wide_nul: &[u16]) -> Option<u64> {
    let mut high = 0u32;
    // SAFETY: `wide_nul` is NUL-terminated UTF-16 path; `high` receives upper 32 bits.
    let low = unsafe { GetCompressedFileSizeW(wide_nul.as_ptr(), &mut high) };
    if low == u32::MAX {
        // SAFETY: immediate error check disambiguates 0xFFFFFFFF size vs INVALID_FILE_SIZE error.
        if unsafe { GetLastError() } != 0 {
            return None;
        }
    }
    Some(((high as u64) << 32) | (low as u64))
}

/// Query compressed on-disk NTFS size via `GetCompressedFileSizeW` using a stack fast path for `<= 250` char paths.
#[must_use]
pub fn get_physical_file_size(path: &Path) -> Option<u64> {
    if let Some(s) = path.as_os_str().to_str()
        && !s.contains('/')
        && s.len() <= 250
    {
        let mut buf = [0u16; 260];
        let mut n = 0usize;
        let (prefix, tail) = if let Some(unc_tail) = s.strip_prefix(r"\\") {
            if s.starts_with(NT_EXTENDED_PREFIX) {
                ("", s)
            } else {
                (NT_EXTENDED_UNC_PREFIX, unc_tail)
            }
        } else if !s.starts_with(NT_EXTENDED_PREFIX) && s.len() >= 2 && s.as_bytes()[1] == b':' {
            (NT_EXTENDED_PREFIX, s)
        } else {
            ("", s)
        };
        let mut fit = true;
        for u in prefix.encode_utf16().chain(tail.encode_utf16()) {
            if n >= 259 {
                fit = false;
                break;
            }
            buf[n] = u;
            n += 1;
        }
        if fit {
            buf[n] = 0;
            return get_physical_file_size_wide(&buf[..=n]);
        }
    }
    let mut w = maint_core::global_u16_scratch_pool().acquire();
    to_extended_wide_into(path, &mut w);
    get_physical_file_size_wide(&w)
}

/// Detect whether file uses NTFS compression or WOF using caller-provided `dwFileAttributes` to avoid extra `stat`.
#[must_use]
pub fn is_ntfs_or_wof_compressed_with_attrs(path: &Path, known_attrs: Option<u32>) -> bool {
    if known_attrs.is_some_and(|a| (a & FILE_ATTRIBUTE_COMPRESSED) != 0) {
        return true;
    }
    let mut w = maint_core::global_u16_scratch_pool().acquire();
    to_extended_wide_into(path, &mut w);
    // SAFETY: opens file metadata handle with zero data-lock share conflict.
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE || h.is_null() {
        return false;
    }
    let _guard = OwnedWinHandle(h);
    if crate::wof::query_handle_wof_algo(h).is_some() {
        return true;
    }
    if known_attrs.is_some() {
        return false;
    }
    std::fs::metadata(path)
        .map(|m| {
            use std::os::windows::fs::MetadataExt;
            (m.file_attributes() & FILE_ATTRIBUTE_COMPRESSED) != 0
        })
        .unwrap_or(false)
}

/// Detect whether file uses NTFS compression or WOF (`LZX` / compact.exe `/exe:*`) backing.
#[must_use]
pub fn is_ntfs_or_wof_compressed(path: &Path) -> bool {
    is_ntfs_or_wof_compressed_with_attrs(path, None)
}
