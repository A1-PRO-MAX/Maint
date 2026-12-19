use crate::error::{MaintError, Result};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy)]
pub struct ZipExtractLimits {
    pub max_entries: usize,
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
}

impl Default for ZipExtractLimits {
    fn default() -> Self {
        Self {
            max_entries: 256,
            max_file_bytes: 64 * 1024 * 1024,
            max_total_bytes: 192 * 1024 * 1024,
        }
    }
}

const CRC32_IEEE_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut bit = 0;
        while bit < 8 {
            c = if (c & 1) != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            bit += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
};

#[doc(hidden)]
pub fn crc32_update(mut crc: u32, data: &[u8]) -> u32 {
    crc = !crc;
    for &b in data {
        let idx = ((crc ^ u32::from(b)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32_IEEE_TABLE[idx];
    }
    !crc
}

fn read_le_u16(slice: &[u8], off: usize) -> Result<u16> {
    let sub = slice
        .get(off..off + 2)
        .ok_or_else(|| MaintError::InvalidConfig("truncated ZIP u16 header".to_owned()))?;
    Ok(u16::from_le_bytes([sub[0], sub[1]]))
}

fn read_le_u32(slice: &[u8], off: usize) -> Result<u32> {
    let sub = slice
        .get(off..off + 4)
        .ok_or_else(|| MaintError::InvalidConfig("truncated ZIP u32 header".to_owned()))?;
    Ok(u32::from_le_bytes([sub[0], sub[1], sub[2], sub[3]]))
}

fn sanitize_zip_entry_rel_path(raw: &str) -> Result<Option<PathBuf>> {
    if raw.contains('\0') {
        return Err(MaintError::InvalidConfig(
            "ZIP entry name contains NUL byte".to_owned(),
        ));
    }
    let normalized = raw.replace('\\', "/");
    if normalized.ends_with('/') {
        return Ok(None);
    }
    if normalized.starts_with('/')
        || normalized.as_bytes().get(1) == Some(&b':')
        || normalized.contains(':')
    {
        return Err(MaintError::InvalidConfig(format!(
            "disallowed absolute/drive ZIP entry path: {raw}"
        )));
    }
    let mut rel = PathBuf::new();
    for seg in normalized.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(MaintError::InvalidConfig(format!(
                "ZIP path traversal rejected: {raw}"
            )));
        }
        rel.push(seg);
    }
    if rel.as_os_str().is_empty() {
        return Ok(None);
    }
    Ok(Some(rel))
}

struct ZipCdEntry {
    rel_path: PathBuf,
    method: u16,
    expected_crc32: u32,
    comp_size: u64,
    uncomp_size: u64,
    local_header_off: u64,
}

fn parse_zip_central_directory(f: &mut File, limits: ZipExtractLimits) -> Result<Vec<ZipCdEntry>> {
    const EOCD_SIG: [u8; 4] = [0x50, 0x4b, 0x05, 0x06];
    const CD_SIG: u32 = 0x0201_4b50;

    let file_len = f.metadata()?.len();
    if file_len < 22 {
        return Err(MaintError::InvalidConfig(
            "file too small to be a ZIP archive".to_owned(),
        ));
    }
    let tail_len = file_len.min(65_557) as usize;
    f.seek(SeekFrom::Start(file_len - tail_len as u64))?;
    let mut tail = vec![0u8; tail_len];
    f.read_exact(&mut tail)?;

    let eocd_off = tail
        .windows(4)
        .rposition(|w| w == EOCD_SIG)
        .filter(|&pos| {
            let comment_len = tail
                .get(pos + 20..pos + 22)
                .map_or(usize::MAX, |b| u16::from_le_bytes([b[0], b[1]]) as usize);
            pos + 22 + comment_len == tail.len()
        })
        .ok_or_else(|| {
            MaintError::InvalidConfig("missing ZIP End-of-Central-Directory record".to_owned())
        })?;

    let entry_count = read_le_u16(&tail, eocd_off + 10)? as usize;
    let cd_size = u64::from(read_le_u32(&tail, eocd_off + 12)?);
    let cd_offset = u64::from(read_le_u32(&tail, eocd_off + 16)?);
    if entry_count == usize::from(u16::MAX)
        || cd_size == u64::from(u32::MAX)
        || cd_offset == u64::from(u32::MAX)
    {
        return Err(MaintError::InvalidConfig(
            "ZIP64 archives are not supported by built-in unpacker".to_owned(),
        ));
    }
    if entry_count > limits.max_entries {
        return Err(MaintError::InvalidConfig(format!(
            "ZIP entry count {entry_count} exceeds limit {}",
            limits.max_entries
        )));
    }
    if cd_offset.saturating_add(cd_size) > file_len {
        return Err(MaintError::InvalidConfig(
            "corrupted ZIP central directory bounds".to_owned(),
        ));
    }

    let mut cd_buf = vec![0u8; cd_size as usize];
    f.seek(SeekFrom::Start(cd_offset))?;
    f.read_exact(&mut cd_buf)?;

    let mut out = Vec::with_capacity(entry_count);
    let mut pos = 0usize;
    let mut total_uncomp = 0u64;
    for _ in 0..entry_count {
        if pos + 46 > cd_buf.len() || read_le_u32(&cd_buf, pos)? != CD_SIG {
            return Err(MaintError::InvalidConfig(
                "invalid ZIP central directory entry signature".to_owned(),
            ));
        }
        let flags = read_le_u16(&cd_buf, pos + 8)?;
        if (flags & 0x0001) != 0 {
            return Err(MaintError::InvalidConfig(
                "encrypted ZIP archives are not supported".to_owned(),
            ));
        }
        let method = read_le_u16(&cd_buf, pos + 10)?;
        let expected_crc32 = read_le_u32(&cd_buf, pos + 16)?;
        let comp_size = u64::from(read_le_u32(&cd_buf, pos + 20)?);
        let uncomp_size = u64::from(read_le_u32(&cd_buf, pos + 24)?);
        let fname_len = read_le_u16(&cd_buf, pos + 28)? as usize;
        let extra_len = read_le_u16(&cd_buf, pos + 30)? as usize;
        let comment_len = read_le_u16(&cd_buf, pos + 32)? as usize;
        let ext_attr = read_le_u32(&cd_buf, pos + 38)?;
        let local_header_off = u64::from(read_le_u32(&cd_buf, pos + 42)?);

        let name_end = pos + 46 + fname_len;
        let rec_end = name_end + extra_len + comment_len;
        if rec_end > cd_buf.len() {
            return Err(MaintError::InvalidConfig(
                "truncated ZIP central directory variable section".to_owned(),
            ));
        }
        let raw_name = std::str::from_utf8(&cd_buf[pos + 46..name_end]).map_err(|_| {
            MaintError::InvalidConfig("non-UTF-8 filename in ZIP archive".to_owned())
        })?;
        pos = rec_end;

        let unix_mode = (ext_attr >> 16) & 0o170_000;
        if unix_mode == 0o120_000 {
            return Err(MaintError::InvalidConfig(format!(
                "symlink ZIP entry rejected: {raw_name}"
            )));
        }
        let Some(rel_path) = sanitize_zip_entry_rel_path(raw_name)? else {
            continue;
        };
        if method != 0 && method != 8 {
            return Err(MaintError::InvalidConfig(format!(
                "unsupported ZIP compression method {method} on `{raw_name}`"
            )));
        }
        if uncomp_size > limits.max_file_bytes {
            return Err(MaintError::InvalidConfig(format!(
                "ZIP entry `{raw_name}` size {uncomp_size} exceeds per-file cap {}",
                limits.max_file_bytes
            )));
        }
        total_uncomp = total_uncomp.saturating_add(uncomp_size);
        if total_uncomp > limits.max_total_bytes {
            return Err(MaintError::InvalidConfig(format!(
                "ZIP total uncompressed size exceeds cap {}",
                limits.max_total_bytes
            )));
        }
        out.push(ZipCdEntry {
            rel_path,
            method,
            expected_crc32,
            comp_size,
            uncomp_size,
            local_header_off,
        });
    }
    Ok(out)
}

/// Safely extract a Store(0)/Deflate(8) ZIP archive using pure-Rust `flate2`,
/// enforcing Zip-Slip traversal checks, symlink rejection, CRC-32 validation, and size caps.
pub fn extract_zip_archive_safe(
    zip_path: &Path,
    dest_dir: &Path,
    limits: ZipExtractLimits,
) -> Result<Vec<PathBuf>> {
    const LOCAL_SIG: u32 = 0x0403_4b50;

    let mut f = File::open(zip_path).map_err(|source| MaintError::IoPath {
        path: zip_path.to_path_buf(),
        source,
    })?;
    let entries = parse_zip_central_directory(&mut f, limits)?;
    std::fs::create_dir_all(dest_dir)?;

    let mut extracted = Vec::with_capacity(entries.len());
    let mut io_buf = crate::pool::global_io_buffer_pool().acquire();
    for ent in entries {
        f.seek(SeekFrom::Start(ent.local_header_off))?;
        let mut lfh = [0u8; 30];
        f.read_exact(&mut lfh)?;
        if read_le_u32(&lfh, 0)? != LOCAL_SIG {
            return Err(MaintError::InvalidConfig(format!(
                "invalid local ZIP header signature for {}",
                ent.rel_path.display()
            )));
        }
        let lfh_fname_len = u64::from(read_le_u16(&lfh, 26)?);
        let lfh_extra_len = u64::from(read_le_u16(&lfh, 28)?);
        f.seek(SeekFrom::Current((lfh_fname_len + lfh_extra_len) as i64))?;

        let out_path = dest_dir.join(&ent.rel_path);
        if let Some(parent) = out_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp_path = out_path.with_extension("zip-tmp");
        let mut out_file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp_path)
            .map_err(|source| MaintError::IoPath {
                path: tmp_path.clone(),
                source,
            })?;

        let mut crc = 0u32;
        let mut written = 0u64;
        let comp_reader = (&mut f).take(ent.comp_size);
        let copy_res: std::io::Result<()> = (|| {
            if ent.method == 0 {
                let mut r = comp_reader;
                loop {
                    let n = r.read(&mut io_buf)?;
                    if n == 0 {
                        break;
                    }
                    written = written.saturating_add(n as u64);
                    if written > ent.uncomp_size.max(limits.max_file_bytes) {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "ZIP stored payload exceeded declared size",
                        ));
                    }
                    crc = crc32_update(crc, &io_buf[..n]);
                    out_file.write_all(&io_buf[..n])?;
                }
            } else {
                #[cfg(feature = "gzip-logs")]
                {
                    let mut dec = flate2::read::DeflateDecoder::new(comp_reader);
                    loop {
                        let n = dec.read(&mut io_buf)?;
                        if n == 0 {
                            break;
                        }
                        written = written.saturating_add(n as u64);
                        if written > limits.max_file_bytes {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "ZIP deflate stream exceeded per-file limit",
                            ));
                        }
                        crc = crc32_update(crc, &io_buf[..n]);
                        out_file.write_all(&io_buf[..n])?;
                    }
                }
                #[cfg(not(feature = "gzip-logs"))]
                {
                    let _ = (comp_reader, &mut out_file, limits.max_file_bytes, &mut crc);
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Unsupported,
                        "ZIP deflate stream requires gzip-logs feature",
                    ));
                }
            }
            out_file.sync_all()
        })();
        drop(out_file);
        if let Err(err) = copy_res {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(MaintError::IoPath {
                path: out_path,
                source: err,
            });
        }
        if written != ent.uncomp_size || crc != ent.expected_crc32 {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(MaintError::InvalidConfig(format!(
                "ZIP integrity mismatch on `{}` (size {written}/{} crc {crc:#010x}/{:#010x})",
                ent.rel_path.display(),
                ent.uncomp_size,
                ent.expected_crc32
            )));
        }
        std::fs::rename(&tmp_path, &out_path).map_err(|source| MaintError::IoPath {
            path: out_path.clone(),
            source,
        })?;
        extracted.push(out_path);
    }
    Ok(extracted)
}
