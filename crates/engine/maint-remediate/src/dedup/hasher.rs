#[cfg(windows)]
use maint_win32::filesystem_ntfs::{
    open_file_sequential_read, open_unbuffered_sequential_reader, query_file_allocated_ranges,
};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

pub(super) const EDGE_WINDOW: usize = 4096;
pub(super) const TRIPLE_EDGE_LIMIT: u64 = (EDGE_WINDOW * 3) as u64;

#[cfg(not(windows))]
#[inline]
fn open_file_sequential_read(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::File::open(path)
}

#[doc(hidden)]
pub fn hash_file_stream_blake3(
    path: &Path,
    len: u64,
    attributes: u32,
) -> std::io::Result<[u8; 32]> {
    #[cfg(windows)]
    {
        const UNBUFFERED_DEDUP_MIN_BYTES: u64 = 1_048_576;
        let special_attrs = maint_win32::constants::FILE_ATTR_SPARSE_U32
            | maint_win32::constants::FILE_ATTR_COMPRESSED_U32
            | maint_win32::constants::FILE_ATTR_REPARSE_POINT_U32;
        if len >= UNBUFFERED_DEDUP_MIN_BYTES
            && (attributes & special_attrs) == 0
            && let Ok(unbuf) = open_unbuffered_sequential_reader(path)
            && let Ok(digest) = hash_reader_blake3(unbuf)
        {
            return Ok(digest);
        }
        let f = open_file_sequential_read(path)?;
        if (attributes & maint_win32::constants::FILE_ATTR_SPARSE_U32) != 0
            && len > 0
            && let Some(ranges) = query_file_allocated_ranges(path, len)
        {
            return hash_reader_blake3(SparseAllocatedReader::new(f, len, ranges));
        }
        hash_reader_blake3(f)
    }
    #[cfg(not(windows))]
    {
        let _ = (len, attributes);
        hash_reader_blake3(open_file_sequential_read(path)?)
    }
}

fn hash_reader_blake3<R: Read>(mut reader: R) -> std::io::Result<[u8; 32]> {
    let mut hasher = blake3::Hasher::new();
    let mut buf = maint_core::global_io_buffer_pool().acquire();
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(*hasher.finalize().as_bytes())
}

#[cfg(windows)]
struct SparseAllocatedReader<R> {
    reader: R,
    total_len: u64,
    ranges: Vec<(u64, u64)>,
    range_idx: usize,
    cursor: u64,
    seeked_to: Option<u64>,
}

#[cfg(windows)]
impl<R> SparseAllocatedReader<R> {
    fn new(reader: R, total_len: u64, ranges: Vec<(u64, u64)>) -> Self {
        Self {
            reader,
            total_len,
            ranges,
            range_idx: 0,
            cursor: 0,
            seeked_to: None,
        }
    }
}

#[cfg(windows)]
impl<R: Read + Seek> Read for SparseAllocatedReader<R> {
    fn read(&mut self, dst: &mut [u8]) -> std::io::Result<usize> {
        if dst.is_empty() || self.cursor >= self.total_len {
            return Ok(0);
        }
        while self.range_idx < self.ranges.len() {
            let (off, rlen) = self.ranges[self.range_idx];
            let end = off.saturating_add(rlen).min(self.total_len);
            if end <= self.cursor {
                self.range_idx += 1;
                continue;
            }
            if self.cursor < off {
                let gap = (off - self.cursor).min(dst.len() as u64) as usize;
                dst[..gap].fill(0);
                self.cursor += gap as u64;
                return Ok(gap);
            }
            if self.seeked_to != Some(self.cursor) {
                self.reader.seek(SeekFrom::Start(self.cursor))?;
            }
            let want = (end - self.cursor).min(dst.len() as u64) as usize;
            let n = self.reader.read(&mut dst[..want])?;
            if n == 0 {
                let pad = want;
                dst[..pad].fill(0);
                self.cursor += pad as u64;
                self.seeked_to = None;
                return Ok(pad);
            }
            self.cursor += n as u64;
            self.seeked_to = Some(self.cursor);
            return Ok(n);
        }
        let rem = (self.total_len - self.cursor).min(dst.len() as u64) as usize;
        dst[..rem].fill(0);
        self.cursor += rem as u64;
        Ok(rem)
    }
}

fn read_chunk_full<R: Read>(reader: &mut R, dst: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0usize;
    while filled < dst.len() {
        let n = reader.read(&mut dst[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

#[doc(hidden)]
pub fn partial_hash_blake3(path: &Path, len: u64) -> std::io::Result<[u8; 32]> {
    let mut f = open_file_sequential_read(path)?;
    if len <= TRIPLE_EDGE_LIMIT {
        let mut buf = [0u8; EDGE_WINDOW * 3];
        let want = (len as usize).min(buf.len());
        let read = read_chunk_full(&mut f, &mut buf[..want])?;
        return Ok(*blake3::hash(&buf[..read]).as_bytes());
    }
    let mut buf = [0u8; 8 + EDGE_WINDOW * 3];
    buf[..8].copy_from_slice(&len.to_le_bytes());
    let n_head = read_chunk_full(&mut f, &mut buf[8..8 + EDGE_WINDOW])?;
    let mid_start = (len / 2).saturating_sub((EDGE_WINDOW / 2) as u64);
    f.seek(SeekFrom::Start(mid_start))?;
    let n_mid = read_chunk_full(&mut f, &mut buf[8 + n_head..8 + n_head + EDGE_WINDOW])?;
    let tail_start = len.saturating_sub(EDGE_WINDOW as u64);
    f.seek(SeekFrom::Start(tail_start))?;
    let n_tail = read_chunk_full(
        &mut f,
        &mut buf[8 + n_head + n_mid..8 + n_head + n_mid + EDGE_WINDOW],
    )?;
    Ok(*blake3::hash(&buf[..8 + n_head + n_mid + n_tail]).as_bytes())
}
