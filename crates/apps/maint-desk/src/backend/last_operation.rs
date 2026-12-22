//! Dedicated, disposable cache of the last successful discovery and full tool-contract snapshot.
//!
//! This file is intentionally separate from the future settings store: it only keeps a
//! reconstructible snapshot of the last `server/discover` + `tools/list` result, and is ignored
//! whenever it is missing, corrupt, or incompatible.

use super::compatibility::CompatibilityReport;
use super::contract_diff::contract_fingerprint;
use super::settings::desk_data_dir;
use super::types::{Discovery, ToolContract};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// File name of the dedicated last-operation cache.
pub const LAST_OPERATION_FILE_NAME: &str = "last-operation.json";
/// Current on-disk schema version of [`LastOperationCache`].
pub const LAST_OPERATION_SCHEMA_VERSION: u32 = 2;
/// Operation label stored alongside the cached discovery snapshot.
pub const OPERATION_DISCOVERY: &str = "server/discover+tools/list";
/// Upper bound for accepting a cache file from disk.
pub const MAX_LAST_OPERATION_BYTES: u64 = 1024 * 1024;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Snapshot of the last successful read-only discovery operation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LastOperationCache {
    pub schema_version: u32,
    pub operation: String,
    pub recorded_at_unix_secs: u64,
    pub discovery: Discovery,
    /// Complete `tools/list` definitions, not only names and descriptions.
    pub tools: Vec<ToolContract>,
    pub contract_fingerprint: String,
}

impl LastOperationCache {
    /// Capture the current discovery and full tool-contract snapshot.
    #[must_use]
    pub fn record_now(discovery: &Discovery, tools: &[ToolContract]) -> Self {
        Self::record_at(discovery, tools, unix_now_secs())
    }

    /// Capture a snapshot with an explicit timestamp, primarily for tests.
    #[must_use]
    pub fn record_at(
        discovery: &Discovery,
        tools: &[ToolContract],
        recorded_at_unix_secs: u64,
    ) -> Self {
        Self {
            schema_version: LAST_OPERATION_SCHEMA_VERSION,
            operation: OPERATION_DISCOVERY.to_owned(),
            recorded_at_unix_secs,
            discovery: discovery.clone(),
            tools: tools.to_vec(),
            contract_fingerprint: contract_fingerprint(discovery, tools),
        }
    }

    /// Check that this cached snapshot still matches the supported compatibility baseline and
    /// that its stored contract fingerprint matches the embedded discovery and tools.
    ///
    /// # Errors
    ///
    /// Returns a user-readable reason when the schema, operation, discovery, tools, or fingerprint
    /// are not compatible with this build.
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != LAST_OPERATION_SCHEMA_VERSION {
            return Err(format!(
                "unsupported last-operation cache schema version {} (expected {})",
                self.schema_version, LAST_OPERATION_SCHEMA_VERSION
            ));
        }
        if self.operation != OPERATION_DISCOVERY {
            return Err(format!(
                "unexpected last-operation cache operation `{}`",
                self.operation
            ));
        }
        let report = CompatibilityReport::assess(&self.discovery);
        if !report.is_compatible() {
            return Err(format!(
                "cached discovery is no longer compatible: {report}"
            ));
        }
        if self.tools.iter().any(|tool| tool.name.trim().is_empty()) {
            return Err("last-operation cache contains a tool without a name".to_owned());
        }
        if contract_fingerprint(&self.discovery, &self.tools) != self.contract_fingerprint {
            return Err("last-operation cache contract fingerprint mismatch".to_owned());
        }
        Ok(())
    }
}

/// Resolve the dedicated cache path in the Maint Desk user data directory.
///
/// Uses `%LOCALAPPDATA%\MaintDesk\last-operation.json` on Windows and falls back to the
/// platform temp directory when `LOCALAPPDATA` is not available.
#[must_use]
pub fn default_last_operation_path() -> PathBuf {
    desk_data_dir().join(LAST_OPERATION_FILE_NAME)
}

/// Load the last-operation cache, treating missing, corrupt, oversized, old-schema, or
/// incompatible files as a cache miss.
#[must_use]
pub fn load_last_operation(path: &Path) -> Option<LastOperationCache> {
    let metadata = fs::metadata(path).ok()?;
    if !metadata.is_file() || metadata.len() > MAX_LAST_OPERATION_BYTES {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    let cache: LastOperationCache = serde_json::from_str(std::str::from_utf8(&bytes).ok()?).ok()?;
    cache.validate().ok()?;
    Some(cache)
}

/// Write the last-operation cache atomically via a same-directory temporary file and rename.
///
/// # Errors
///
/// Returns an I/O error when the directory cannot be created, the snapshot cannot be encoded, or
/// the temporary file cannot be written or renamed into place.
pub fn save_last_operation(path: &Path, cache: &LastOperationCache) -> std::io::Result<()> {
    let parent = path
        .parent()
        .filter(|value| !value.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let bytes = serde_json::to_vec(cache).map_err(std::io::Error::other)?;
    let file_name = path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or(LAST_OPERATION_FILE_NAME);
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    let sequence = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temp_path = parent.join(format!(
        ".{file_name}.{}.{nonce}.{sequence}.tmp",
        std::process::id()
    ));

    let write_result = (|| -> std::io::Result<()> {
        let mut file = File::create(&temp_path)?;
        file.write_all(&bytes)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(error) = write_result {
        let _ = fs::remove_file(&temp_path);
        return Err(error);
    }
    if let Err(error) = fs::rename(&temp_path, path) {
        let _ = fs::remove_file(&temp_path);
        return Err(error);
    }
    Ok(())
}

/// Save only when the contract-bearing cache content changed.
///
/// Returns `true` when the file was rewritten. A missing file always triggers a write; the
/// caller's `previous` snapshot is used to avoid rewriting a large, unchanged cache.
///
/// # Errors
///
/// Returns an I/O error when the cache file cannot be written or renamed into place.
pub fn save_last_operation_if_changed(
    path: &Path,
    previous: Option<&LastOperationCache>,
    cache: &LastOperationCache,
) -> std::io::Result<bool> {
    if path.is_file()
        && previous.is_some_and(|saved| {
            saved.discovery == cache.discovery
                && saved.tools == cache.tools
                && saved.contract_fingerprint == cache.contract_fingerprint
        })
    {
        return Ok(false);
    }
    save_last_operation(path, cache)?;
    Ok(true)
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}
