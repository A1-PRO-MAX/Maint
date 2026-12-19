//! Streaming `MAINTPK3` container format, chunk codecs, manifest IO, and verification.

use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use maint_core::error::{MaintError, Result};
use maint_core::sync::StreamingSha256;
use maint_data_core::crc32c;
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub(super) const PACK_MAGIC_V3_STREAM: &[u8; 8] = b"MAINTPK3";
pub(super) const PACK_FOOTER_MAGIC_V3: &[u8; 4] = b"MPK3";
pub(super) const PACK_FOOTER_LEN_V3: usize = 20;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ChunkDiskSpan {
    pub offset: u64,
    pub comp_len: u32,
    pub raw_len: u32,
    pub crc32c: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PackedChunkRef {
    pub chunk_idx: usize,
    pub len: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PackedFileEntry {
    pub original_path: String,
    pub rel_path: String,
    pub size_bytes: u64,
    pub sha256_hex: String,
    pub readonly: bool,
    pub chunks: Vec<PackedChunkRef>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ColdPackManifest {
    pub schema_version: u32,
    pub archive_id: String,
    pub agent: String,
    pub session_id: String,
    pub created_utc: String,
    pub zlib_level: i32,
    pub raw_bytes: u64,
    pub dedup_saved_bytes: u64,
    pub chunk_sizes: Vec<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chunk_spans: Vec<ChunkDiskSpan>,
    pub files: Vec<PackedFileEntry>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SealedArchiveReceipt {
    pub archive_id: String,
    pub agent: String,
    pub session_id: String,
    pub pack_path: String,
    pub file_count: usize,
    pub raw_bytes: u64,
    pub packed_bytes: u64,
    pub dedup_saved_bytes: u64,
    pub verified_after_seal: bool,
    pub removed_originals: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoredArchiveReceipt {
    pub archive_id: String,
    pub agent: String,
    pub session_id: String,
    pub files_restored: usize,
    pub bytes_restored: u64,
    pub verified_sha256: bool,
    pub restored_paths: Vec<String>,
}

pub(super) fn collect_source_files(sources: &[PathBuf]) -> Result<Vec<(PathBuf, String)>> {
    let mut out = Vec::new();
    for src in sources {
        if !src.exists() {
            continue;
        }
        if src.is_file() {
            let rel = src
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "session.dat".to_owned());
            out.push((src.clone(), rel));
        } else if src.is_dir() {
            let base_name = src
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "dir".to_owned());
            maint_core::kernel_probe_port().walk_tree(src, true, None, &mut |entry| {
                if entry.is_dir {
                    return;
                }
                let p = entry.path.to_path_buf();
                let rel_sub = p
                    .strip_prefix(src)
                    .map(|r| r.to_string_lossy().replace('\\', "/"))
                    .unwrap_or_default();
                out.push((p, format!("{base_name}/{rel_sub}")));
            });
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out.dedup_by(|a, b| a.0 == b.0);
    Ok(out)
}

pub(super) fn compress_chunk_into(payload: &[u8], level: u32, out: &mut Vec<u8>) -> Result<()> {
    out.clear();
    let mut enc = ZlibEncoder::new(out, Compression::new(level));
    enc.write_all(payload).map_err(MaintError::Io)?;
    let _ = enc.finish().map_err(MaintError::Io)?;
    Ok(())
}

pub(super) fn decompress_chunk_into(
    compressed: &[u8],
    expected_raw_len: usize,
    out: &mut Vec<u8>,
) -> Result<()> {
    out.clear();
    if out.capacity() < expected_raw_len {
        out.reserve(expected_raw_len - out.capacity());
    }
    let mut dec = ZlibDecoder::new(compressed);
    dec.read_to_end(out).map_err(MaintError::Io)?;
    if out.len() != expected_raw_len {
        return Err(MaintError::InvalidConfig(format!(
            "MAINTPK3 chunk decompressed length mismatch: expected {expected_raw_len}, got {}",
            out.len()
        )));
    }
    Ok(())
}

/// Read and verify the 20-byte trailer + compressed manifest of a streaming `MAINTPK3` archive.
pub fn read_v3_pack_manifest(file: &mut File) -> Result<ColdPackManifest> {
    let file_len = file.metadata().map_err(MaintError::Io)?.len();
    if file_len < (PACK_MAGIC_V3_STREAM.len() + PACK_FOOTER_LEN_V3) as u64 {
        return Err(MaintError::InvalidConfig(
            "truncated MAINTPK3 archive".to_owned(),
        ));
    }
    let mut magic = [0u8; 8];
    file.seek(SeekFrom::Start(0)).map_err(MaintError::Io)?;
    file.read_exact(&mut magic).map_err(MaintError::Io)?;
    if &magic != PACK_MAGIC_V3_STREAM {
        return Err(MaintError::InvalidConfig(
            "invalid MAINTPK3 magic header".to_owned(),
        ));
    }
    let footer_pos = file_len - PACK_FOOTER_LEN_V3 as u64;
    let mut footer = [0u8; PACK_FOOTER_LEN_V3];
    file.seek(SeekFrom::Start(footer_pos))
        .map_err(MaintError::Io)?;
    file.read_exact(&mut footer).map_err(MaintError::Io)?;
    if &footer[16..20] != PACK_FOOTER_MAGIC_V3 {
        return Err(MaintError::InvalidConfig(
            "invalid MAINTPK3 footer magic".to_owned(),
        ));
    }
    let stored_crc = u32::from_le_bytes([footer[12], footer[13], footer[14], footer[15]]);
    let computed_crc = crc32c(&footer[0..12]);
    if stored_crc != computed_crc {
        return Err(MaintError::InvalidConfig(
            "MAINTPK3 footer CRC32C mismatch".to_owned(),
        ));
    }
    let manifest_offset = u64::from_le_bytes([
        footer[0], footer[1], footer[2], footer[3], footer[4], footer[5], footer[6], footer[7],
    ]);
    let manifest_comp_len =
        u32::from_le_bytes([footer[8], footer[9], footer[10], footer[11]]) as usize;
    let _manifest_end = manifest_offset
        .checked_add(manifest_comp_len as u64)
        .filter(|&end| end <= footer_pos)
        .ok_or_else(|| {
            MaintError::InvalidConfig("corrupted MAINTPK3 manifest bounds".to_owned())
        })?;
    file.seek(SeekFrom::Start(manifest_offset))
        .map_err(MaintError::Io)?;
    let mut comp_buf = vec![0u8; manifest_comp_len];
    file.read_exact(&mut comp_buf).map_err(MaintError::Io)?;
    let mut raw_man = Vec::new();
    let mut dec = ZlibDecoder::new(comp_buf.as_slice());
    dec.read_to_end(&mut raw_man).map_err(MaintError::Io)?;
    Ok(maint_core::from_json_bytes(&raw_man)?)
}

pub(super) struct PackChunkInternState<'a, W: Write> {
    pub zlib_lvl: u32,
    pub writer: &'a mut W,
    pub cursor_offset: u64,
    pub unique_bytes: u64,
    pub chunk_index_by_hash: &'a mut maint_core::FastHashMap<[u8; 32], usize>,
    pub chunk_sizes: Vec<usize>,
    pub chunk_spans: Vec<ChunkDiskSpan>,
    pub comp_scratch: &'a mut Vec<u8>,
}

pub(super) fn intern_and_write_chunk<W: Write>(
    slice: &[u8],
    st: &mut PackChunkInternState<'_, W>,
    refs: &mut Vec<PackedChunkRef>,
    file_hasher: &mut StreamingSha256,
) -> Result<()> {
    let mut ch_hasher = StreamingSha256::new();
    ch_hasher.update(slice);
    let ch = ch_hasher.finalize_raw();
    file_hasher.update(slice);
    let idx = match st.chunk_index_by_hash.get(&ch) {
        Some(&existing) => existing,
        None => {
            compress_chunk_into(slice, st.zlib_lvl, st.comp_scratch)?;
            let comp_len = u32::try_from(st.comp_scratch.len())
                .map_err(|_| MaintError::InvalidConfig("chunk exceeds u32".to_owned()))?;
            let raw_len = u32::try_from(slice.len())
                .map_err(|_| MaintError::InvalidConfig("chunk exceeds u32".to_owned()))?;
            let crc = crc32c(st.comp_scratch);
            st.writer
                .write_all(st.comp_scratch)
                .map_err(MaintError::Io)?;
            let ni = st.chunk_sizes.len();
            st.chunk_sizes.push(slice.len());
            st.chunk_spans.push(ChunkDiskSpan {
                offset: st.cursor_offset,
                comp_len,
                raw_len,
                crc32c: crc,
            });
            st.cursor_offset = st.cursor_offset.saturating_add(u64::from(comp_len));
            st.unique_bytes = st.unique_bytes.saturating_add(slice.len() as u64);
            st.chunk_index_by_hash.insert(ch, ni);
            ni
        }
    };
    refs.push(PackedChunkRef {
        chunk_idx: idx,
        len: slice.len(),
    });
    Ok(())
}

/// Streaming round-trip verification of a `MAINTPK3` archive using bounded single-chunk scratch buffers.
pub fn verify_v3_pack_file_streaming(pack_path: &Path) -> Result<ColdPackManifest> {
    let mut file = File::open(pack_path).map_err(|source| MaintError::IoPath {
        path: pack_path.to_path_buf(),
        source,
    })?;
    let manifest = read_v3_pack_manifest(&mut file)?;
    let mut comp_scratch: Vec<u8> = Vec::with_capacity(64 * 1024);
    let mut raw_scratch: Vec<u8> = Vec::with_capacity(256 * 1024);
    let mut hex_buf = String::with_capacity(64);
    for entry in &manifest.files {
        let mut hasher = StreamingSha256::new();
        for cr in &entry.chunks {
            let span = manifest.chunk_spans.get(cr.chunk_idx).ok_or_else(|| {
                MaintError::InvalidConfig("invalid MAINTPK3 chunk_idx".to_owned())
            })?;
            comp_scratch.resize(span.comp_len as usize, 0);
            file.seek(SeekFrom::Start(span.offset))
                .map_err(MaintError::Io)?;
            file.read_exact(&mut comp_scratch).map_err(MaintError::Io)?;
            if crc32c(&comp_scratch) != span.crc32c {
                return Err(MaintError::InvalidConfig(format!(
                    "MAINTPK3 chunk {} CRC32C mismatch",
                    cr.chunk_idx
                )));
            }
            decompress_chunk_into(&comp_scratch, span.raw_len as usize, &mut raw_scratch)?;
            hasher.update(&raw_scratch);
        }
        if hasher.finalize_hex_into(&mut hex_buf) != entry.sha256_hex {
            return Err(MaintError::InvalidConfig(format!(
                "round-trip SHA-256 mismatch on MAINTPK3 archive entry `{}`",
                entry.rel_path
            )));
        }
    }
    Ok(manifest)
}
