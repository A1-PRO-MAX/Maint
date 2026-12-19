//! Level 4 ultra-cold session sealing & 1-click lossless restoration
//! using FastCDC content-defined chunk deduplication and streaming `zlib` compression (`MAINTPK3`).

mod format;
mod restore;

pub use format::{
    ChunkDiskSpan, ColdPackManifest, PackedChunkRef, PackedFileEntry, RestoredArchiveReceipt,
    SealedArchiveReceipt, read_v3_pack_manifest, verify_v3_pack_file_streaming,
};
pub use restore::restore_cold_session;

use crate::catalog::open_sessions_catalog;
use fastcdc::v2020::FastCDC;
use format::{
    PACK_FOOTER_LEN_V3, PACK_FOOTER_MAGIC_V3, PACK_MAGIC_V3_STREAM, PackChunkInternState,
    collect_source_files, compress_chunk_into, intern_and_write_chunk,
};
use maint_core::config::{ArchiveVaultCfg, OutPaths};
use maint_core::error::{MaintError, Result};
use maint_core::net_url::sanitize_path_component;
use maint_core::sync::StreamingSha256;
use maint_core::{FastHashMap, UtcTimestamp};
use maint_data_core::crc32c;
use rusqlite::params;
use std::fs::{self, File};
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};

/// Options for [`seal_files_to_v3_pack_streaming`].
#[derive(Debug, Clone, Copy)]
pub struct SealPackStreamOpts<'a> {
    pub files: &'a [(PathBuf, String)],
    pub dest_pack_path: &'a Path,
    pub archive_id: &'a str,
    pub agent: &'a str,
    pub session_id: &'a str,
    pub cfg: &'a ArchiveVaultCfg,
    pub verify_after_seal: bool,
}

/// Stream-seal `files` directly to `dest_pack_path` in `MAINTPK3` format with `< 2 MiB` peak live heap.
/// Returns `(manifest, total_packed_bytes, serialized_manifest_json_bytes)`.
pub fn seal_files_to_v3_pack_streaming(
    opts: &SealPackStreamOpts<'_>,
) -> Result<(ColdPackManifest, u64, Vec<u8>)> {
    let &SealPackStreamOpts {
        files,
        dest_pack_path,
        archive_id,
        agent,
        session_id,
        cfg,
        verify_after_seal,
    } = opts;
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
    let mut chunk_index_by_hash: FastHashMap<[u8; 32], usize> = FastHashMap::default();
    let mut packed_entries: Vec<PackedFileEntry> = Vec::with_capacity(files.len());
    let mut raw_bytes = 0u64;

    // Bounded reusable buffers keep peak heap strictly < 2 MiB regardless of total session size.
    let window_cap = max_sz.saturating_mul(2).clamp(256 * 1024, 1024 * 1024);
    let mut read_window: Vec<u8> = vec![0u8; window_cap];
    let mut comp_scratch: Vec<u8> = Vec::with_capacity(max_sz / 2 + 1024);
    let mut intern_st = PackChunkInternState {
        zlib_lvl,
        writer: &mut writer,
        cursor_offset: PACK_MAGIC_V3_STREAM.len() as u64,
        unique_bytes: 0,
        chunk_index_by_hash: &mut chunk_index_by_hash,
        chunk_sizes: Vec::new(),
        chunk_spans: Vec::new(),
        comp_scratch: &mut comp_scratch,
    };

    let seal_res: Result<(ColdPackManifest, u64, Vec<u8>)> = (|| {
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
                    file_size = file_size.saturating_add(n as u64);
                    valid_len += n;
                }
                if valid_len == 0 {
                    break;
                }

                let mut consumed = 0usize;
                if valid_len <= min_sz && eof {
                    let slice = &read_window[..valid_len];
                    intern_and_write_chunk(slice, &mut intern_st, &mut refs, &mut file_hasher)?;
                    consumed = valid_len;
                } else {
                    let chunker = FastCDC::new(&read_window[..valid_len], min_sz, avg_sz, max_sz);
                    for chunk in chunker {
                        let end = chunk.offset + chunk.length;
                        if !eof && end == valid_len && chunk.length < max_sz {
                            break;
                        }
                        let slice = &read_window[chunk.offset..end];
                        intern_and_write_chunk(slice, &mut intern_st, &mut refs, &mut file_hasher)?;
                        consumed = end;
                    }
                    if consumed == 0 {
                        let slice = &read_window[..valid_len];
                        intern_and_write_chunk(slice, &mut intern_st, &mut refs, &mut file_hasher)?;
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

        let dedup_saved_bytes = raw_bytes.saturating_sub(intern_st.unique_bytes);
        let now = UtcTimestamp::now();
        let manifest = ColdPackManifest {
            schema_version: 3,
            archive_id: archive_id.to_owned(),
            agent: agent.to_owned(),
            session_id: session_id.to_owned(),
            created_utc: now.to_rfc3339(),
            zlib_level: zlib_lvl as i32,
            raw_bytes,
            dedup_saved_bytes,
            chunk_sizes: intern_st.chunk_sizes,
            chunk_spans: intern_st.chunk_spans,
            files: packed_entries,
        };

        let man_json = serde_json::to_vec(&manifest)?;
        compress_chunk_into(&man_json, zlib_lvl, intern_st.comp_scratch)?;
        let manifest_offset = intern_st.cursor_offset;
        let manifest_comp_len = u32::try_from(intern_st.comp_scratch.len()).map_err(|_| {
            MaintError::InvalidConfig("MAINTPK3 compressed manifest exceeds u32".to_owned())
        })?;
        intern_st
            .writer
            .write_all(intern_st.comp_scratch)
            .map_err(MaintError::Io)?;
        intern_st.cursor_offset = intern_st
            .cursor_offset
            .saturating_add(u64::from(manifest_comp_len));

        let mut footer = [0u8; PACK_FOOTER_LEN_V3];
        footer[0..8].copy_from_slice(&manifest_offset.to_le_bytes());
        footer[8..12].copy_from_slice(&manifest_comp_len.to_le_bytes());
        let fcrc = crc32c(&footer[0..12]);
        footer[12..16].copy_from_slice(&fcrc.to_le_bytes());
        footer[16..20].copy_from_slice(PACK_FOOTER_MAGIC_V3);
        intern_st
            .writer
            .write_all(&footer)
            .map_err(MaintError::Io)?;
        intern_st.writer.flush().map_err(MaintError::Io)?;
        let total_packed_bytes = intern_st
            .cursor_offset
            .saturating_add(PACK_FOOTER_LEN_V3 as u64);
        Ok((manifest, total_packed_bytes, man_json))
    })();

    drop(writer);
    let (manifest, total_packed_bytes, man_json) = match seal_res {
        Ok(v) => v,
        Err(e) => {
            let _ = fs::remove_file(&stage_path);
            return Err(e);
        }
    };

    if verify_after_seal && let Err(e) = verify_v3_pack_file_streaming(&stage_path) {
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
    Ok((manifest, total_packed_bytes, man_json))
}

/// Options controlling a Level 4 cold archive seal operation.
#[derive(Debug, Clone, Copy)]
pub struct SealColdSessionOpts<'a> {
    pub out_dir: &'a Path,
    pub agent: &'a str,
    pub session_id: &'a str,
    pub sources: &'a [PathBuf],
    pub cfg: &'a ArchiveVaultCfg,
    pub remove_originals: bool,
    pub verify_after_seal: bool,
}

/// Seal `sources` for `(agent, session_id)` into a FastCDC-deduplicated + zlib streaming `MAINTPK3`
/// `.maintpack` archive and register it in `sessions-catalog.sqlite`.
/// Set `verify_after_seal = true` (automatically enforced when `remove_originals = true`) to run
/// streaming SHA-256 round-trip verification before committing and optionally removing originals.
pub fn seal_cold_session<F>(
    opts: &SealColdSessionOpts<'_>,
    is_protected: F,
) -> Result<SealedArchiveReceipt>
where
    F: Fn(&Path) -> bool,
{
    let &SealColdSessionOpts {
        out_dir,
        agent,
        session_id,
        sources,
        cfg,
        remove_originals,
        verify_after_seal,
    } = opts;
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

    let do_verify = verify_after_seal || remove_originals;
    let (manifest, packed_bytes, man_json_bytes) =
        seal_files_to_v3_pack_streaming(&SealPackStreamOpts {
            files: &files,
            dest_pack_path: &pack_path,
            archive_id: &archive_id,
            agent,
            session_id,
            cfg,
            verify_after_seal: do_verify,
        })?;
    let raw_bytes = manifest.raw_bytes;
    let dedup_saved_bytes = manifest.dedup_saved_bytes;
    let man_json = std::str::from_utf8(&man_json_bytes)
        .map_err(|e| MaintError::InvalidConfig(format!("invalid UTF-8 in manifest JSON: {e}")))?;

    let con = open_sessions_catalog(out_dir)?;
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
        verified_after_seal: do_verify,
        removed_originals,
    })
}
