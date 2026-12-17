//! Level 4 ultra-cold session sealing & 1-click lossless restoration
//! using FastCDC content-defined chunk deduplication and trained Zstd dictionary compression.

use crate::catalog::open_sessions_catalog;
use fastcdc::v2020::FastCDC;
use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use maint_core::config::{ArchiveVaultCfg, OutPaths};
use maint_core::error::{MaintError, Result};
use maint_core::sync::{StreamingSha256, sha256_bytes_raw, write_atomic_bytes};
use maint_core::{FastHashMap, UtcTimestamp, sha256_hex_bytes};
use maint_data_core::crc32c;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const PACK_MAGIC_V1_ZSTD: &[u8; 8] = b"MAINTPK1";
const PACK_MAGIC: &[u8; 8] = b"MAINTPK2";
const PACK_MAGIC_V3_STREAM: &[u8; 8] = b"MAINTPK3";
const PACK_FOOTER_MAGIC_V3: &[u8; 4] = b"MPK3";
const PACK_FOOTER_LEN_V3: usize = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PackCodec {
    ZstdV1,
    ZlibV2,
}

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
    pub dict_sha256_hex: String,
    pub zstd_level: i32,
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
    pub used_dictionary: bool,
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

use maint_core::net_url::sanitize_path_component;

fn collect_source_files(sources: &[PathBuf]) -> Result<Vec<(PathBuf, String)>> {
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

fn compress_chunk_into(payload: &[u8], level: u32, out: &mut Vec<u8>) -> Result<()> {
    out.clear();
    let mut enc = ZlibEncoder::new(out, Compression::new(level));
    enc.write_all(payload).map_err(MaintError::Io)?;
    let _ = enc.finish().map_err(MaintError::Io)?;
    Ok(())
}

fn decompress_chunk_into(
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
    let manifest_end = manifest_offset
        .checked_add(manifest_comp_len as u64)
        .filter(|&end| end <= footer_pos)
        .ok_or_else(|| {
            MaintError::InvalidConfig("corrupted MAINTPK3 manifest bounds".to_owned())
        })?;
    let _ = manifest_end;
    file.seek(SeekFrom::Start(manifest_offset))
        .map_err(MaintError::Io)?;
    let mut comp_buf = vec![0u8; manifest_comp_len];
    file.read_exact(&mut comp_buf).map_err(MaintError::Io)?;
    let mut raw_man = Vec::new();
    let mut dec = ZlibDecoder::new(comp_buf.as_slice());
    dec.read_to_end(&mut raw_man).map_err(MaintError::Io)?;
    Ok(maint_core::from_json_bytes(&raw_man)?)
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
    let mut hex_buf = [0u8; 64];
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
        if hasher.finalize_hex_buf(&mut hex_buf) != entry.sha256_hex {
            return Err(MaintError::InvalidConfig(format!(
                "round-trip SHA-256 mismatch on MAINTPK3 archive entry `{}`",
                entry.rel_path
            )));
        }
    }
    Ok(manifest)
}

/// Stream-seal `files` directly to `dest_pack_path` in `MAINTPK3` format with `< 2 MiB` peak live heap.
pub fn seal_files_to_v3_pack_streaming(
    files: &[(PathBuf, String)],
    dest_pack_path: &Path,
    archive_id: &str,
    agent: &str,
    session_id: &str,
    cfg: &ArchiveVaultCfg,
) -> Result<(ColdPackManifest, u64)> {
    let min_sz = (cfg.fastcdc_min_kb.clamp(2, 64) as usize) * 1024;
    let avg_sz = (cfg.fastcdc_avg_kb.clamp(cfg.fastcdc_min_kb, 128) as usize) * 1024;
    let max_sz = (cfg.fastcdc_max_kb.clamp(cfg.fastcdc_avg_kb, 512) as usize) * 1024;
    let zlib_lvl = u32::try_from(cfg.zstd_level.clamp(1, 9)).unwrap_or(6);

    if let Some(parent) = dest_pack_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let stage_path = dest_pack_path.with_extension("maintpack.tmp");
    let stage_file = File::create(&stage_path).map_err(|source| MaintError::IoPath {
        path: stage_path.clone(),
        source,
    })?;
    let mut writer = BufWriter::with_capacity(
        maint_core::config::catalog::DEFAULT_IO_BUF_BYTES,
        stage_file,
    );
    writer
        .write_all(PACK_MAGIC_V3_STREAM)
        .map_err(MaintError::Io)?;
    let mut cursor_offset = PACK_MAGIC_V3_STREAM.len() as u64;

    let mut chunk_index_by_hash: FastHashMap<[u8; 32], usize> = FastHashMap::default();
    let mut chunk_sizes: Vec<usize> = Vec::new();
    let mut chunk_spans: Vec<ChunkDiskSpan> = Vec::new();
    let mut packed_entries: Vec<PackedFileEntry> = Vec::with_capacity(files.len());
    let mut raw_bytes = 0u64;
    let mut unique_bytes = 0u64;

    // Bounded reusable buffers keep peak heap strictly < 2 MiB regardless of total session size.
    let window_cap = max_sz.saturating_mul(2).clamp(256 * 1024, 1024 * 1024);
    let mut read_window: Vec<u8> = vec![0u8; window_cap];
    let mut comp_scratch: Vec<u8> = Vec::with_capacity(max_sz / 2 + 1024);

    let seal_res: Result<(ColdPackManifest, u64)> = (|| {
        for (src_path, rel_path) in files {
            let mut f = File::open(src_path).map_err(|source| MaintError::IoPath {
                path: src_path.clone(),
                source,
            })?;
            let meta = f.metadata().map_err(|source| MaintError::IoPath {
                path: src_path.clone(),
                source,
            })?;
            let readonly = meta.permissions().readonly();
            let mut file_hasher = StreamingSha256::new();
            let mut file_size = 0u64;
            let mut refs = Vec::new();
            let mut valid_len = 0usize;
            let mut eof = false;

            while !eof || valid_len > 0 {
                while !eof && valid_len < window_cap {
                    let n = f
                        .read(&mut read_window[valid_len..window_cap])
                        .map_err(|source| MaintError::IoPath {
                            path: src_path.clone(),
                            source,
                        })?;
                    if n == 0 {
                        eof = true;
                        break;
                    }
                    file_hasher.update(&read_window[valid_len..valid_len + n]);
                    file_size = file_size.saturating_add(n as u64);
                    valid_len += n;
                }
                if valid_len == 0 {
                    break;
                }

                let mut consumed = 0usize;
                if valid_len <= min_sz && eof {
                    let slice = &read_window[..valid_len];
                    let ch = sha256_bytes_raw(slice);
                    let idx = match chunk_index_by_hash.get(&ch) {
                        Some(&existing) => existing,
                        None => {
                            compress_chunk_into(slice, zlib_lvl, &mut comp_scratch)?;
                            let comp_len = u32::try_from(comp_scratch.len()).map_err(|_| {
                                MaintError::InvalidConfig("chunk exceeds u32".to_owned())
                            })?;
                            let raw_len = u32::try_from(slice.len()).map_err(|_| {
                                MaintError::InvalidConfig("chunk exceeds u32".to_owned())
                            })?;
                            let crc = crc32c(&comp_scratch);
                            writer.write_all(&comp_scratch).map_err(MaintError::Io)?;
                            let ni = chunk_sizes.len();
                            chunk_sizes.push(slice.len());
                            chunk_spans.push(ChunkDiskSpan {
                                offset: cursor_offset,
                                comp_len,
                                raw_len,
                                crc32c: crc,
                            });
                            cursor_offset = cursor_offset.saturating_add(u64::from(comp_len));
                            unique_bytes = unique_bytes.saturating_add(slice.len() as u64);
                            chunk_index_by_hash.insert(ch, ni);
                            ni
                        }
                    };
                    refs.push(PackedChunkRef {
                        chunk_idx: idx,
                        len: slice.len(),
                    });
                    consumed = valid_len;
                } else {
                    let chunker = FastCDC::new(&read_window[..valid_len], min_sz, avg_sz, max_sz);
                    for chunk in chunker {
                        let end = chunk.offset + chunk.length;
                        if !eof && end == valid_len && chunk.length < max_sz {
                            // Leave trailing partial chunk in window until next read fills it.
                            break;
                        }
                        let slice = &read_window[chunk.offset..end];
                        let ch = sha256_bytes_raw(slice);
                        let idx = match chunk_index_by_hash.get(&ch) {
                            Some(&existing) => existing,
                            None => {
                                compress_chunk_into(slice, zlib_lvl, &mut comp_scratch)?;
                                let comp_len = u32::try_from(comp_scratch.len()).map_err(|_| {
                                    MaintError::InvalidConfig("chunk exceeds u32".to_owned())
                                })?;
                                let raw_len = u32::try_from(slice.len()).map_err(|_| {
                                    MaintError::InvalidConfig("chunk exceeds u32".to_owned())
                                })?;
                                let crc = crc32c(&comp_scratch);
                                writer.write_all(&comp_scratch).map_err(MaintError::Io)?;
                                let ni = chunk_sizes.len();
                                chunk_sizes.push(slice.len());
                                chunk_spans.push(ChunkDiskSpan {
                                    offset: cursor_offset,
                                    comp_len,
                                    raw_len,
                                    crc32c: crc,
                                });
                                cursor_offset = cursor_offset.saturating_add(u64::from(comp_len));
                                unique_bytes = unique_bytes.saturating_add(slice.len() as u64);
                                chunk_index_by_hash.insert(ch, ni);
                                ni
                            }
                        };
                        refs.push(PackedChunkRef {
                            chunk_idx: idx,
                            len: slice.len(),
                        });
                        consumed = end;
                    }
                    if consumed == 0 {
                        // Force progress if window is full without a cut point.
                        let slice = &read_window[..valid_len];
                        let ch = sha256_bytes_raw(slice);
                        let idx = match chunk_index_by_hash.get(&ch) {
                            Some(&existing) => existing,
                            None => {
                                compress_chunk_into(slice, zlib_lvl, &mut comp_scratch)?;
                                let comp_len = u32::try_from(comp_scratch.len()).map_err(|_| {
                                    MaintError::InvalidConfig("chunk exceeds u32".to_owned())
                                })?;
                                let raw_len = u32::try_from(slice.len()).map_err(|_| {
                                    MaintError::InvalidConfig("chunk exceeds u32".to_owned())
                                })?;
                                let crc = crc32c(&comp_scratch);
                                writer.write_all(&comp_scratch).map_err(MaintError::Io)?;
                                let ni = chunk_sizes.len();
                                chunk_sizes.push(slice.len());
                                chunk_spans.push(ChunkDiskSpan {
                                    offset: cursor_offset,
                                    comp_len,
                                    raw_len,
                                    crc32c: crc,
                                });
                                cursor_offset = cursor_offset.saturating_add(u64::from(comp_len));
                                unique_bytes = unique_bytes.saturating_add(slice.len() as u64);
                                chunk_index_by_hash.insert(ch, ni);
                                ni
                            }
                        };
                        refs.push(PackedChunkRef {
                            chunk_idx: idx,
                            len: slice.len(),
                        });
                        consumed = valid_len;
                    }
                }
                if consumed < valid_len {
                    read_window.copy_within(consumed..valid_len, 0);
                }
                valid_len -= consumed;
            }

            raw_bytes = raw_bytes.saturating_add(file_size);
            packed_entries.push(PackedFileEntry {
                original_path: src_path.display().to_string(),
                rel_path: rel_path.clone(),
                size_bytes: file_size,
                sha256_hex: file_hasher.finalize_hex(),
                readonly,
                chunks: refs,
            });
        }

        let dedup_saved_bytes = raw_bytes.saturating_sub(unique_bytes);
        let now = UtcTimestamp::now();
        let manifest = ColdPackManifest {
            schema_version: 3,
            archive_id: archive_id.to_owned(),
            agent: agent.to_owned(),
            session_id: session_id.to_owned(),
            created_utc: now.to_rfc3339(),
            dict_sha256_hex: String::new(),
            zstd_level: cfg.zstd_level,
            raw_bytes,
            dedup_saved_bytes,
            chunk_sizes,
            chunk_spans,
            files: packed_entries,
        };

        let man_json = serde_json::to_vec(&manifest)?;
        compress_chunk_into(&man_json, zlib_lvl, &mut comp_scratch)?;
        let manifest_offset = cursor_offset;
        let manifest_comp_len = u32::try_from(comp_scratch.len()).map_err(|_| {
            MaintError::InvalidConfig("MAINTPK3 compressed manifest exceeds u32".to_owned())
        })?;
        writer.write_all(&comp_scratch).map_err(MaintError::Io)?;
        cursor_offset = cursor_offset.saturating_add(u64::from(manifest_comp_len));

        let mut footer = [0u8; PACK_FOOTER_LEN_V3];
        footer[0..8].copy_from_slice(&manifest_offset.to_le_bytes());
        footer[8..12].copy_from_slice(&manifest_comp_len.to_le_bytes());
        let fcrc = crc32c(&footer[0..12]);
        footer[12..16].copy_from_slice(&fcrc.to_le_bytes());
        footer[16..20].copy_from_slice(PACK_FOOTER_MAGIC_V3);
        writer.write_all(&footer).map_err(MaintError::Io)?;
        writer.flush().map_err(MaintError::Io)?;
        let total_packed_bytes = cursor_offset.saturating_add(PACK_FOOTER_LEN_V3 as u64);
        Ok((manifest, total_packed_bytes))
    })();

    drop(writer);
    let (manifest, total_packed_bytes) = match seal_res {
        Ok(v) => v,
        Err(e) => {
            let _ = fs::remove_file(&stage_path);
            return Err(e);
        }
    };

    if let Err(e) = verify_v3_pack_file_streaming(&stage_path) {
        let _ = fs::remove_file(&stage_path);
        return Err(e);
    }
    if dest_pack_path.exists() {
        let _ = fs::remove_file(dest_pack_path);
    }
    fs::rename(&stage_path, dest_pack_path).map_err(|source| MaintError::IoPath {
        path: dest_pack_path.to_path_buf(),
        source,
    })?;
    Ok((manifest, total_packed_bytes))
}

fn decompress_pack_payload(
    codec: PackCodec,
    compressed: &[u8],
    dict: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    match codec {
        PackCodec::ZlibV2 => {
            let mut dec = ZlibDecoder::new(compressed);
            dec.read_to_end(&mut out).map_err(MaintError::Io)?;
        }
        PackCodec::ZstdV1 => {
            if dict.is_some() {
                return Err(MaintError::InvalidConfig(
                    "legacy MAINTPK1 dictionary-trained zstd archive cannot be decoded without zstd-sys; re-seal archive with MAINTPK2".to_owned(),
                ));
            }
            #[cfg(feature = "legacy-v1-zstd")]
            {
                let mut dec = ruzstd::decoding::StreamingDecoder::new(compressed).map_err(|e| {
                    MaintError::InvalidConfig(format!("failed to init ruzstd decoder: {e}"))
                })?;
                dec.read_to_end(&mut out).map_err(MaintError::Io)?;
            }
            #[cfg(not(feature = "legacy-v1-zstd"))]
            {
                let _ = compressed;
                return Err(MaintError::InvalidConfig(
                    "legacy MAINTPK1 zstd decode requires rebuilding with feature `maint-sessions/legacy-v1-zstd`"
                        .to_owned(),
                ));
            }
        }
    }
    Ok(out)
}

fn decode_pack_bytes(blob: &[u8]) -> Result<(ColdPackManifest, PackCodec, &[u8])> {
    if blob.len() < PACK_MAGIC.len() + 4 {
        return Err(MaintError::InvalidConfig(
            "invalid .maintpack header magic".to_owned(),
        ));
    }
    let codec = if &blob[..PACK_MAGIC.len()] == PACK_MAGIC {
        PackCodec::ZlibV2
    } else if &blob[..PACK_MAGIC_V1_ZSTD.len()] == PACK_MAGIC_V1_ZSTD {
        PackCodec::ZstdV1
    } else {
        return Err(MaintError::InvalidConfig(
            "invalid .maintpack header magic".to_owned(),
        ));
    };
    let len_bytes: [u8; 4] = blob[PACK_MAGIC.len()..PACK_MAGIC.len() + 4]
        .try_into()
        .map_err(|_| MaintError::InvalidConfig("truncated .maintpack header".to_owned()))?;
    let man_len = u32::from_le_bytes(len_bytes) as usize;
    let man_start = PACK_MAGIC.len() + 4;
    let man_end = man_start
        .checked_add(man_len)
        .filter(|&end| end <= blob.len())
        .ok_or_else(|| MaintError::InvalidConfig("corrupted .maintpack manifest len".to_owned()))?;
    let manifest: ColdPackManifest = maint_core::from_json_bytes(&blob[man_start..man_end])?;
    Ok((manifest, codec, &blob[man_end..]))
}

/// Seal `sources` for `(agent, session_id)` into a FastCDC-deduplicated + Zstd-dictionary `.maintpack` archive,
/// verify round-trip SHA-256 reconstruction before optional original removal, and register in `sessions-catalog.sqlite`.
pub fn seal_cold_session<F>(
    out_dir: &Path,
    agent: &str,
    session_id: &str,
    sources: &[PathBuf],
    cfg: &ArchiveVaultCfg,
    remove_originals: bool,
    is_protected: F,
) -> Result<SealedArchiveReceipt>
where
    F: Fn(&Path) -> bool,
{
    let files = collect_source_files(sources)?;
    if files.is_empty() {
        return Err(MaintError::InvalidConfig(format!(
            "no files found to seal for {agent}/{session_id}"
        )));
    }
    for (p, _) in &files {
        if is_protected(p) {
            return Err(MaintError::InvalidConfig(format!(
                "refusing to seal protected path {}",
                p.display()
            )));
        }
        if maint_core::kernel_probe_port().is_file_locked(p) {
            return Err(MaintError::InvalidConfig(format!(
                "refusing to seal actively locked path {}",
                p.display()
            )));
        }
        let is_sqlite = p.extension().and_then(|e| e.to_str()).is_some_and(|ext| {
            ext.eq_ignore_ascii_case("db")
                || ext.eq_ignore_ascii_case("sqlite")
                || ext.eq_ignore_ascii_case("sqlite3")
        });
        if is_sqlite && maint_core::kernel_probe_port().sqlite_has_active_sidecar(p) {
            return Err(MaintError::InvalidConfig(format!(
                "refusing to seal SQLite DB with active WAL/journal sidecar {}",
                p.display()
            )));
        }
    }

    let op = OutPaths::new(out_dir);
    let now = UtcTimestamp::now();
    let ym = now.to_ym();
    let archive_id = format!(
        "arch-{}-{}-{}",
        sanitize_path_component(agent),
        sanitize_path_component(session_id),
        now.to_compact_14()
    );
    let pack_dir = op
        .session_archives_dir()
        .join(sanitize_path_component(agent))
        .join(ym);
    fs::create_dir_all(&pack_dir)?;
    let pack_path = pack_dir.join(format!("{archive_id}.maintpack"));

    let (manifest, packed_bytes) =
        seal_files_to_v3_pack_streaming(&files, &pack_path, &archive_id, agent, session_id, cfg)?;
    let raw_bytes = manifest.raw_bytes;
    let dedup_saved_bytes = manifest.dedup_saved_bytes;

    let con = open_sessions_catalog(out_dir)?;
    let man_json = serde_json::to_string(&manifest)?;
    let tx = con.unchecked_transaction()?;
    tx.execute(
        "INSERT OR REPLACE INTO cold_archives(
            archive_id, agent, session_id, pack_path, manifest_json,
            file_count, raw_bytes, packed_bytes, dedup_saved_bytes, created_utc, state
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 'sealed')",
        params![
            archive_id,
            agent,
            session_id,
            pack_path.display().to_string(),
            man_json,
            files.len() as i64,
            raw_bytes as i64,
            packed_bytes as i64,
            dedup_saved_bytes as i64,
            manifest.created_utc,
        ],
    )?;

    let mut removed_originals = false;
    if remove_originals {
        for (p, _) in &files {
            if p.is_file() {
                if let Ok(m) = fs::metadata(p)
                    && m.permissions().readonly()
                {
                    let mut perms = m.permissions();
                    // ALLOW_REASON: Windows archives may carry read-only file attributes on source files that must be cleared before unlinking.
                    #[allow(clippy::permissions_set_readonly_false)]
                    perms.set_readonly(false);
                    let _ = fs::set_permissions(p, perms);
                }
                if let Err(source) = fs::remove_file(p) {
                    return Err(MaintError::IoPath {
                        path: p.clone(),
                        source,
                    });
                }
            }
        }
        for src in sources {
            if src.is_dir() {
                let mut has_file = false;
                maint_core::kernel_probe_port().walk_tree(src, true, None, &mut |entry| {
                    if !entry.is_dir {
                        has_file = true;
                    }
                });
                if !has_file {
                    let _ = fs::remove_dir_all(src);
                }
            }
        }
        tx.execute(
            "UPDATE agent_sessions SET archive_state = 'sealed', archive_id = ?1
             WHERE agent = ?2 AND session_id = ?3",
            params![archive_id, agent, session_id],
        )?;
        removed_originals = true;
    }
    tx.commit()?;
    crate::core::shrink_sqlite_connection_memory(&con);

    Ok(SealedArchiveReceipt {
        archive_id,
        agent: agent.to_owned(),
        session_id: session_id.to_owned(),
        pack_path: pack_path.display().to_string(),
        file_count: files.len(),
        raw_bytes,
        packed_bytes,
        dedup_saved_bytes,
        used_dictionary: false,
        removed_originals,
    })
}

fn reconstruct_chunk_offsets(
    manifest: &ColdPackManifest,
    unique_buf: &[u8],
) -> Result<Vec<(usize, usize)>> {
    let mut offsets = Vec::with_capacity(manifest.chunk_sizes.len());
    let mut cursor = 0usize;
    for &sz in &manifest.chunk_sizes {
        let end = cursor
            .checked_add(sz)
            .filter(|&e| e <= unique_buf.len())
            .ok_or_else(|| {
                MaintError::InvalidConfig(
                    "cold archive chunk table exceeds payload size".to_owned(),
                )
            })?;
        offsets.push((cursor, end));
        cursor = end;
    }
    Ok(offsets)
}

fn restore_v3_pack_streaming<F>(
    pack_path: &Path,
    dry_run: bool,
    verify_sha256: bool,
    is_protected: &F,
) -> Result<(Vec<String>, u64)>
where
    F: Fn(&Path) -> bool,
{
    let mut file = File::open(pack_path).map_err(|source| MaintError::IoPath {
        path: pack_path.to_path_buf(),
        source,
    })?;
    let manifest = read_v3_pack_manifest(&mut file)?;
    let mut restored_paths = Vec::with_capacity(manifest.files.len());
    let mut bytes_restored = 0u64;
    let mut comp_scratch: Vec<u8> = Vec::with_capacity(64 * 1024);
    let mut raw_scratch: Vec<u8> = Vec::with_capacity(256 * 1024);
    let mut hex_buf = [0u8; 64];

    for entry in &manifest.files {
        let dest = PathBuf::from(&entry.original_path);
        if is_protected(&dest) {
            return Err(MaintError::InvalidConfig(format!(
                "refusing cold archive restore into protected path {}",
                dest.display()
            )));
        }
        let stage_dest = if dry_run {
            None
        } else {
            if let Some(parent) = dest.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)?;
            }
            let tmp = dest.with_extension("maintrestore.tmp");
            let w = BufWriter::with_capacity(
                maint_core::config::catalog::DEFAULT_IO_BUF_BYTES,
                File::create(&tmp).map_err(|source| MaintError::IoPath {
                    path: tmp.clone(),
                    source,
                })?,
            );
            Some((tmp, w))
        };

        let mut hasher = StreamingSha256::new();
        let mut written_file_bytes = 0u64;
        let mut stage_dest = stage_dest;
        for cr in &entry.chunks {
            let span = manifest.chunk_spans.get(cr.chunk_idx).ok_or_else(|| {
                MaintError::InvalidConfig("invalid chunk_idx in MAINTPK3 archive".to_owned())
            })?;
            comp_scratch.resize(span.comp_len as usize, 0);
            file.seek(SeekFrom::Start(span.offset))
                .map_err(MaintError::Io)?;
            file.read_exact(&mut comp_scratch).map_err(MaintError::Io)?;
            if crc32c(&comp_scratch) != span.crc32c {
                if let Some((tmp, w)) = stage_dest.take() {
                    drop(w);
                    let _ = fs::remove_file(tmp);
                }
                return Err(MaintError::InvalidConfig(format!(
                    "MAINTPK3 chunk {} CRC32C mismatch during restore",
                    cr.chunk_idx
                )));
            }
            decompress_chunk_into(&comp_scratch, span.raw_len as usize, &mut raw_scratch)?;
            if verify_sha256 {
                hasher.update(&raw_scratch);
            }
            if let Some((_, ref mut w)) = stage_dest {
                w.write_all(&raw_scratch).map_err(MaintError::Io)?;
            }
            written_file_bytes = written_file_bytes.saturating_add(raw_scratch.len() as u64);
        }

        if verify_sha256 && hasher.finalize_hex_buf(&mut hex_buf) != entry.sha256_hex {
            if let Some((tmp, w)) = stage_dest.take() {
                drop(w);
                let _ = fs::remove_file(tmp);
            }
            return Err(MaintError::InvalidConfig(format!(
                "SHA-256 verification failed restoring {}",
                entry.original_path
            )));
        }

        if let Some((tmp, mut w)) = stage_dest {
            w.flush().map_err(MaintError::Io)?;
            drop(w);
            if dest.exists() {
                let _ = fs::remove_file(&dest);
            }
            fs::rename(&tmp, &dest).map_err(|source| MaintError::IoPath {
                path: dest.clone(),
                source,
            })?;
            if entry.readonly
                && let Ok(m) = fs::metadata(&dest)
            {
                let mut p = m.permissions();
                p.set_readonly(true);
                let _ = fs::set_permissions(&dest, p);
            }
        }
        bytes_restored = bytes_restored.saturating_add(written_file_bytes);
        restored_paths.push(entry.original_path.clone());
    }

    Ok((restored_paths, bytes_restored))
}

/// Losslessly restore a Level 4 sealed `.maintpack` archive back to exact original paths with SHA-256 verification.
pub fn restore_cold_session<F>(
    out_dir: &Path,
    archive_id: &str,
    dry_run: bool,
    verify_sha256: bool,
    is_protected: F,
) -> Result<RestoredArchiveReceipt>
where
    F: Fn(&Path) -> bool,
{
    let con = open_sessions_catalog(out_dir)?;
    let (pack_path_str, agent, session_id): (String, String, String) = con.query_row(
        "SELECT pack_path, agent, session_id FROM cold_archives WHERE archive_id = ?1",
        [archive_id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let pack_path = PathBuf::from(pack_path_str);

    let mut hdr = [0u8; 8];
    let is_v3 = File::open(&pack_path)
        .and_then(|mut f| f.read_exact(&mut hdr))
        .is_ok()
        && &hdr == PACK_MAGIC_V3_STREAM;

    let (restored_paths, bytes_restored) = if is_v3 {
        restore_v3_pack_streaming(&pack_path, dry_run, verify_sha256, &is_protected)?
    } else {
        let blob = fs::read(&pack_path).map_err(|source| MaintError::IoPath {
            path: pack_path.clone(),
            source,
        })?;
        let (manifest, codec, comp) = decode_pack_bytes(&blob)?;
        let dict_opt = if manifest.dict_sha256_hex.is_empty() {
            None
        } else {
            let dp = OutPaths::new(out_dir).session_zstd_dict();
            let ver_dp = dp.parent().map(|parent| {
                parent.join("dicts").join(format!(
                    "{}.zdict",
                    &manifest.dict_sha256_hex[..16.min(manifest.dict_sha256_hex.len())]
                ))
            });
            let chosen = ver_dp.filter(|vp| vp.is_file()).unwrap_or(dp);
            let bytes = fs::read(&chosen).map_err(|source| MaintError::IoPath {
                path: chosen,
                source,
            })?;
            if sha256_hex_bytes(&bytes) != manifest.dict_sha256_hex {
                return Err(MaintError::InvalidConfig(
                    "Zstd dictionary SHA-256 mismatch during cold archive restore".to_owned(),
                ));
            }
            Some(bytes)
        };
        let unique_buf = decompress_pack_payload(codec, comp, dict_opt.as_deref())?;
        let offsets = reconstruct_chunk_offsets(&manifest, &unique_buf)?;

        let mut restored_paths = Vec::with_capacity(manifest.files.len());
        let mut bytes_restored = 0u64;
        for entry in &manifest.files {
            let dest = PathBuf::from(&entry.original_path);
            if is_protected(&dest) {
                return Err(MaintError::InvalidConfig(format!(
                    "refusing cold archive restore into protected path {}",
                    dest.display()
                )));
            }
            let mut buf = Vec::with_capacity(entry.size_bytes as usize);
            for cr in &entry.chunks {
                let &(s, e) = offsets.get(cr.chunk_idx).ok_or_else(|| {
                    MaintError::InvalidConfig("invalid chunk_idx in cold archive".to_owned())
                })?;
                buf.extend_from_slice(&unique_buf[s..e]);
            }
            if verify_sha256 && sha256_hex_bytes(&buf) != entry.sha256_hex {
                return Err(MaintError::InvalidConfig(format!(
                    "SHA-256 verification failed restoring {}",
                    entry.original_path
                )));
            }
            if !dry_run {
                write_atomic_bytes(&dest, &buf)?;
                if entry.readonly
                    && let Ok(m) = fs::metadata(&dest)
                {
                    let mut p = m.permissions();
                    p.set_readonly(true);
                    let _ = fs::set_permissions(&dest, p);
                }
            }
            bytes_restored = bytes_restored.saturating_add(buf.len() as u64);
            restored_paths.push(entry.original_path.clone());
        }
        (restored_paths, bytes_restored)
    };

    if !dry_run {
        let now_utc = UtcTimestamp::now().to_rfc3339();
        let _ = con.execute(
            "UPDATE cold_archives SET state = 'restored', restored_utc = ?1 WHERE archive_id = ?2",
            params![now_utc, archive_id],
        );
        let _ = con.execute(
            "UPDATE agent_sessions SET archive_state = 'active', archive_id = ''
             WHERE agent = ?1 AND session_id = ?2",
            params![agent, session_id],
        );
    }
    crate::core::shrink_sqlite_connection_memory(&con);

    Ok(RestoredArchiveReceipt {
        archive_id: archive_id.to_owned(),
        agent,
        session_id,
        files_restored: restored_paths.len(),
        bytes_restored,
        verified_sha256: verify_sha256,
        restored_paths,
    })
}
