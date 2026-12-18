use crate::error::{MaintError, Result};
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// Return `true` when `text` embeds a concrete local `file:///` URI target (`file:///C:/...`,
/// `file:///Users/...`, or Markdown link `](file:///...)`), ignoring bare prose references to the `file:///` scheme.
#[must_use]
pub fn contains_local_file_uri(text: &str) -> bool {
    const ROOT_PREFIXES: &[&[u8]] = &[b"users/", b"home/", b"root/", b"mnt/", b"wsl/"];
    let bytes = text.as_bytes();
    for idx in memchr::memmem::find_iter(bytes, b"file:///") {
        if idx >= 2 && &bytes[idx - 2..idx] == b"](" {
            return true;
        }
        let rest = &bytes[idx + 8..];
        if rest.first().is_some_and(u8::is_ascii_alphabetic) {
            let tail = &rest[1..];
            if tail.starts_with(b":/")
                || tail.starts_with(b":\\")
                || tail
                    .get(..3)
                    .is_some_and(|s| s.eq_ignore_ascii_case(b"%3a"))
            {
                return true;
            }
        }
        if ROOT_PREFIXES.iter().any(|p| {
            rest.get(..p.len())
                .is_some_and(|s| s.eq_ignore_ascii_case(p))
        }) {
            return true;
        }
    }
    false
}

/// Strip optional UTF-8 BOM (`U+FEFF`) cleanly from text loaded across Windows tools/PowerShell.
#[inline]
#[must_use]
pub fn strip_utf8_bom(s: &str) -> &str {
    s.strip_prefix('\u{FEFF}').unwrap_or(s)
}

/// Read UTF-8 file text while stripping an optional leading BOM without cloning on the common no-BOM path.
pub fn read_utf8_no_bom(path: &Path) -> Result<String> {
    let raw = std::fs::read_to_string(path).map_err(|source| MaintError::IoPath {
        path: path.to_path_buf(),
        source,
    })?;
    if raw.starts_with('\u{FEFF}') {
        Ok(raw['\u{FEFF}'.len_utf8()..].to_owned())
    } else {
        Ok(raw)
    }
}

/// Streaming SHA-256 hasher avoiding full-file allocations on large files or chunked archives.
pub struct StreamingSha256(Sha256);

impl Default for StreamingSha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl StreamingSha256 {
    #[must_use]
    pub fn new() -> Self {
        Self(Sha256::new())
    }

    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    #[must_use]
    pub fn finalize_raw(self) -> [u8; 32] {
        self.0.finalize().into()
    }

    #[must_use]
    pub fn finalize_hex(self) -> String {
        hex::encode(self.finalize_raw())
    }

    #[must_use]
    pub fn finalize_hex_buf(self, hex_out: &mut [u8; 64]) -> &str {
        const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
        let raw = self.finalize_raw();
        for (idx, byte) in raw.iter().enumerate() {
            let hi = usize::from(byte >> 4);
            let lo = usize::from(byte & 0x0f);
            if let (Some(&h), Some(&l), Some([dh, dl])) = (
                HEX_DIGITS.get(hi),
                HEX_DIGITS.get(lo),
                hex_out.get_mut(idx * 2..idx * 2 + 2),
            ) {
                *dh = h;
                *dl = l;
            }
        }
        std::str::from_utf8(hex_out).unwrap_or("")
    }
}

/// Compute policy fingerprint directly via streaming SHA-256 without intermediate heap buffers.
#[must_use]
pub fn sha256_policy_fingerprint(version: &str, protected_prefixes: &[String]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(version.as_bytes());
    hasher.update(b"|");
    for p in protected_prefixes {
        hasher.update(p.as_bytes());
        hasher.update(b";");
    }
    let digest: [u8; 32] = hasher.finalize().into();
    maint_primitives::format_hex_lower_32(&digest)
}

/// Compute raw 32-byte SHA-256 digest of an in-memory byte slice.
#[must_use]
pub fn sha256_bytes_raw(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Compute lowercase hex SHA-256 digest of an in-memory byte slice.
#[must_use]
pub fn sha256_hex_bytes(bytes: &[u8]) -> String {
    hex::encode(sha256_bytes_raw(bytes))
}

/// Compute lowercase hex SHA-256 digest across ordered byte slices into a caller-owned `[u8; 64]` stack buffer.
#[must_use]
pub fn sha256_parts_hex_buf<'a>(parts: &[&[u8]], hex_out: &'a mut [u8; 64]) -> &'a str {
    const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    let raw: [u8; 32] = hasher.finalize().into();
    for (idx, byte) in raw.iter().enumerate() {
        let hi = usize::from(byte >> 4);
        let lo = usize::from(byte & 0x0f);
        if let (Some(&h), Some(&l), Some([dh, dl])) = (
            HEX_DIGITS.get(hi),
            HEX_DIGITS.get(lo),
            hex_out.get_mut(idx * 2..idx * 2 + 2),
        ) {
            *dh = h;
            *dl = l;
        }
    }
    std::str::from_utf8(hex_out).unwrap_or("")
}

/// Stream-hash an arbitrary reader directly into the pooled I/O buffer, returning `(raw_32B_sha256, byte_len)`.
#[inline]
pub fn sha256_reader_raw<R: Read>(mut reader: R) -> std::io::Result<([u8; 32], u64)> {
    sha256_reader_raw_dyn(&mut reader)
}

#[inline(never)]
fn sha256_reader_raw_dyn(reader: &mut dyn Read) -> std::io::Result<([u8; 32], u64)> {
    let mut hasher = Sha256::new();
    let mut buf = crate::pool::global_io_buffer_pool().acquire();
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    Ok((hasher.finalize().into(), total))
}

/// Stream-hash a file directly into the pooled I/O buffer (avoiding extra `BufReader` copy), returning `(raw_32B_sha256, byte_len)`.
pub fn sha256_file_raw(path: &Path) -> Result<([u8; 32], u64)> {
    let f = File::open(path).map_err(|source| MaintError::IoPath {
        path: path.to_path_buf(),
        source,
    })?;
    sha256_reader_raw(f).map_err(|source| MaintError::IoPath {
        path: path.to_path_buf(),
        source,
    })
}

/// Stream-hash a file using the shared `ByteBufferPool`, returning `(lowercase_hex_sha256, byte_len)`.
pub fn sha256_hex_file(path: &Path) -> Result<(String, u64)> {
    let (raw, total) = sha256_file_raw(path)?;
    Ok((hex::encode(raw), total))
}

/// Locate the workspace repository root (`Cargo.toml` + `crates/`) near `cwd` or an ancestor of `hint`.
#[must_use]
pub fn find_repo_root_near(hint: &Path) -> Option<PathBuf> {
    if let Ok(cwd) = std::env::current_dir()
        && cwd.join(crate::config::catalog::FILE_CARGO_TOML).is_file()
        && cwd.join("crates").is_dir()
    {
        return Some(cwd);
    }
    hint.ancestors()
        .find(|p| {
            p.join(crate::config::catalog::FILE_CARGO_TOML).is_file() && p.join("crates").is_dir()
        })
        .map(Path::to_path_buf)
}

/// Self-cleaning staging directory using deterministic unique op-ID suffix.
pub struct TempStageDir {
    path: PathBuf,
}

impl TempStageDir {
    pub fn create(prefix: &str) -> Result<Self> {
        let p = std::env::temp_dir().join(format!("{prefix}_{}", crate::logging::new_op_id("tmp")));
        std::fs::create_dir_all(&p).map_err(|source| MaintError::IoPath {
            path: p.clone(),
            source,
        })?;
        Ok(Self { path: p })
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempStageDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Read and deserialize a JSON file while stripping an optional leading UTF-8 BOM.
pub fn read_json_no_bom<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let text = read_utf8_no_bom(path)?;
    Ok(serde_json::from_str(&text)?)
}

/// Derive canonical `Local\Maint_<hash16>` mutex name for file keys (`Save-MaintRuntimeTrendEntry`).
#[must_use]
pub fn path_mutex_name(key: &str) -> String {
    let mut hasher = Sha256::new();
    let mut lower_buf = [0u8; 128];
    for chunk in key.as_bytes().chunks(lower_buf.len()) {
        for (dst, &b) in lower_buf.iter_mut().zip(chunk.iter()) {
            *dst = b.to_ascii_lowercase();
        }
        hasher.update(&lower_buf[..chunk.len()]);
    }
    let digest = hasher.finalize();
    let hex_full = hex::encode_upper(digest);
    format!(
        "{}{}",
        crate::config::catalog::IPC_MUTEX_PREFIX,
        &hex_full[..16]
    )
}

/// Derive canonical `Local\Maint_<safeKey>` mutex name.
#[must_use]
pub fn named_mutex_key(key: &str) -> String {
    let mut out = String::with_capacity(crate::config::catalog::IPC_MUTEX_PREFIX.len() + key.len());
    out.push_str(crate::config::catalog::IPC_MUTEX_PREFIX);
    for ch in key.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '-') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    out
}

static ATOMIC_WRITE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Atomic binary file write via same-directory unique staging file (`pid + seq`) + flush + `sync_data` + rename.
pub fn write_atomic_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    write_atomic_slices_impl(path, &[bytes], true)
}

/// Atomic vectored binary file write from multiple slices without allocating an intermediate copy buffer.
pub fn write_atomic_slices(path: &Path, slices: &[&[u8]]) -> Result<()> {
    write_atomic_slices_impl(path, slices, true)
}

/// Atomic binary file write via temp-file + flush + rename without `sync_data` (`fsync`).
///
/// Use ONLY for derived/regenerable view artifacts whose source of truth is already persisted
/// durably (e.g., SQLite-backed markdown/JSON summaries); crash-critical state must use [`write_atomic_bytes`].
pub fn write_atomic_bytes_no_sync(path: &Path, bytes: &[u8]) -> Result<()> {
    write_atomic_slices_impl(path, &[bytes], false)
}

fn write_atomic_slices_impl(path: &Path, slices: &[&[u8]], durable_sync: bool) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        std::fs::create_dir_all(parent).map_err(|source| MaintError::IoPath {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    let pid = std::process::id();
    let seq = ATOMIC_WRITE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let file_name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "maint".to_owned());
    let tmp_path = path.with_file_name(format!(".{file_name}.{pid}.{seq}.tmp"));

    let write_res: std::io::Result<()> = (|| {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)?;
        for slice in slices {
            if !slice.is_empty() {
                f.write_all(slice)?;
            }
        }
        f.flush()?;
        if durable_sync {
            f.sync_data()?;
        }
        Ok(())
    })();
    if let Err(source) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(MaintError::IoPath {
            path: tmp_path,
            source,
        });
    }

    if let Err(err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(MaintError::IoPath {
            path: path.to_path_buf(),
            source: err,
        });
    }
    Ok(())
}

/// Atomic UTF-8 (no BOM, LF) durable file write via [`write_atomic_bytes`].
pub fn write_atomic_utf8(path: &Path, content: &str) -> Result<()> {
    write_atomic_bytes(path, content.as_bytes())
}

/// Atomic UTF-8 (no BOM, LF) file write for derived/regenerable views without `fsync`.
pub fn write_atomic_utf8_no_sync(path: &Path, content: &str) -> Result<()> {
    write_atomic_bytes_no_sync(path, content.as_bytes())
}

/// Atomic pretty-printed JSON write (trailing LF) without `serde_json::PrettyFormatter` monomorphization bloat.
pub fn write_json_atomic<T: serde::Serialize + ?Sized>(path: &Path, val: &T) -> Result<()> {
    let compact = serde_json::to_string(val)?;
    write_pretty_json_str_atomic(path, &compact)
}

#[inline(never)]
fn write_pretty_json_str_atomic(path: &Path, compact: &str) -> Result<()> {
    let mut pretty = crate::json_val::pretty_indent_json(compact);
    if !pretty.ends_with('\n') {
        pretty.push('\n');
    }
    write_atomic_bytes(path, pretty.as_bytes())
}

/// Best-effort cleanup of stale sync staging artifacts in `dir`:
/// - unlocked `*.old-sync` files are removed immediately regardless of age
/// - `*.tmp-sync` files are removed only when `age >= max_age` (preserving concurrent copies)
#[must_use]
pub fn sweep_stale_sync_artifacts_in(dir: &Path, max_age: Duration) -> usize {
    if !dir.is_dir() {
        return 0;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return 0;
    };
    let now = SystemTime::now();
    let mut removed = 0usize;
    for ent in rd.flatten() {
        let name_lower = ent.file_name().to_string_lossy().to_ascii_lowercase();
        let is_old_sync = name_lower.ends_with(".old-sync");
        let is_tmp_sync = name_lower.ends_with(".tmp-sync");
        if !is_old_sync && !is_tmp_sync {
            continue;
        }
        let path = ent.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_file()
            || crate::pal::platform_ports()
                .fs_volume
                .is_reparse_or_symlink(&path)
        {
            continue;
        }
        if is_old_sync {
            if std::fs::remove_file(&path).is_ok() {
                removed += 1;
            }
            continue;
        }
        let Ok(mtime) = meta.modified() else {
            continue;
        };
        if now.duration_since(mtime).is_ok_and(|age| age >= max_age)
            && std::fs::remove_file(&path).is_ok()
        {
            removed += 1;
        }
    }
    removed
}

/// Best-effort cleanup of stale `*.old-sync` (immediate) and `*.tmp-sync` (>= 60s) in `<exe_dir>`
/// and `<main_dir>\.deploy-backup\purgatory` (when `<exe_dir>` lives under `<main_dir>\bin`).
#[must_use]
pub fn sweep_stale_sync_artifacts() -> usize {
    let Ok(exe) = std::env::current_exe() else {
        return 0;
    };
    let Some(dir) = exe.parent() else {
        return 0;
    };
    let mut removed = sweep_stale_sync_artifacts_in(dir, Duration::from_secs(60));
    if let Some(home) = dir.parent() {
        removed += sweep_deploy_backup_purgatory(home);
    }
    removed
}

/// Best-effort cleanup of unlocked `*.old-sync` and stale `*.tmp-sync` files inside `<main_dir>\.deploy-backup\purgatory`.
#[must_use]
pub fn sweep_deploy_backup_purgatory(main_dir: &Path) -> usize {
    let purgatory = main_dir.join(crate::config::catalog::REL_PURGATORY_BACKUP);
    if !purgatory.is_dir() {
        return 0;
    }
    sweep_stale_sync_artifacts_in(&purgatory, Duration::from_secs(60))
}

/// Convert an ASCII camelCase key into canonical `snake_case`.
#[must_use]
pub fn camel_to_snake_key(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 4);
    for (idx, ch) in raw.chars().enumerate() {
        if ch.is_ascii_uppercase() {
            if idx > 0 && !out.ends_with('_') {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}

/// Validate a filesystem-safe operation / plan identifier (`1..=96` ASCII alphanumeric, `-`, `_`).
#[must_use]
pub fn is_safe_op_id(id: &str) -> bool {
    let trimmed = id.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 96
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Truncate string at `max_chars` Unicode scalar boundaries, appending `"..."` when shortened.
#[must_use]
pub fn truncate_chars_ellipsis(s: &str, max_chars: usize) -> String {
    if max_chars <= 3 {
        return s.chars().take(max_chars).collect();
    }
    let mut chars = s.chars();
    let head: String = chars.by_ref().take(max_chars - 3).collect();
    let tail_preview: String = chars.by_ref().take(4).collect();
    if tail_preview.chars().count() <= 3 && chars.next().is_none() {
        let mut full = head;
        full.push_str(&tail_preview);
        full
    } else {
        let mut out = head;
        out.push_str("...");
        out
    }
}

/// Lexically resolve `path` to an absolute normalized `PathBuf` without resolving symlinks on disk.
pub fn lexically_normalize_abs(path: &Path) -> std::io::Result<PathBuf> {
    let abs = std::path::absolute(path)?;
    let mut out = PathBuf::new();
    for comp in abs.components() {
        match comp {
            std::path::Component::Prefix(_) | std::path::Component::RootDir => out.push(comp),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                let _ = out.pop();
            }
            std::path::Component::Normal(seg) => out.push(seg),
        }
    }
    Ok(out)
}

/// Zero-allocation ASCII case-insensitive prefix match.
#[inline]
#[must_use]
pub fn starts_with_ignore_ascii_case(haystack: &str, prefix: &str) -> bool {
    haystack
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

/// Zero-allocation ASCII case-insensitive substring match without lowering the whole string.
#[inline]
#[must_use]
pub fn contains_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    hb.windows(nb.len()).any(|w| w.eq_ignore_ascii_case(nb))
}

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
            "unsafe absolute/drive ZIP entry path: {raw}"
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
