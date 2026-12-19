//! Streaming `MAINTPK3` archive restoration with bounded single-chunk buffers and CRC32C/SHA-256 checks.

use super::format::{decompress_chunk_into, read_v3_pack_manifest};
use crate::catalog::open_sessions_catalog;
use maint_core::UtcTimestamp;
use maint_core::error::{MaintError, Result};
use maint_core::sync::StreamingSha256;
use maint_data_core::crc32c;
use rusqlite::params;
use std::fs::{self, File};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub use super::format::RestoredArchiveReceipt;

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
    let mut hex_buf = String::with_capacity(64);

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

        if verify_sha256 && hasher.finalize_hex_into(&mut hex_buf) != entry.sha256_hex {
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

/// Losslessly restore a Level 4 sealed `MAINTPK3` `.maintpack` archive back to exact original paths.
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

    let (restored_paths, bytes_restored) =
        restore_v3_pack_streaming(&pack_path, dry_run, verify_sha256, &is_protected)?;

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
