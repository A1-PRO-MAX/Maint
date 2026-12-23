//! Self-managed Maint Desk user preferences in `settings.json`.
//!
//! This file holds only UI/desktop preferences and launch paths. Maint business configuration
//! remains owned by Maint and is never edited here.

use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// File name of the Maint Desk user settings document.
pub const SETTINGS_FILE_NAME: &str = "settings.json";
/// Current on-disk schema version of [`DeskSettings`].
pub const SETTINGS_SCHEMA_VERSION: u32 = 1;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Self-managed desktop preferences. Business policy is deliberately not part of this struct.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeskSettings {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    /// Optional explicit `maint.exe` path used after the bundled `bin/maint.exe` candidate.
    #[serde(default)]
    pub engine_path: Option<PathBuf>,
    /// Optional Maint home passed to the worker as `--home`.
    #[serde(default)]
    pub home: Option<PathBuf>,
    /// Optional Maint output directory passed as `--out-dir`.
    #[serde(default)]
    pub out_dir: Option<PathBuf>,
    /// UI theme preference (`light`/`dark`; unknown values fall back to light).
    #[serde(default)]
    pub theme: Option<String>,
    /// UI language preference (`en`/`zh-CN`; unknown values fall back to English).
    #[serde(default)]
    pub language: Option<String>,
    /// Last selected page (`m0`; unknown pages fall back to the only M0 page).
    #[serde(default)]
    pub last_page: Option<String>,
}

impl Default for DeskSettings {
    fn default() -> Self {
        Self {
            schema_version: SETTINGS_SCHEMA_VERSION,
            engine_path: None,
            home: None,
            out_dir: None,
            theme: None,
            language: None,
            last_page: None,
        }
    }
}

impl DeskSettings {
    /// Load settings from an explicit path, returning `None` when the file is missing, malformed,
    /// or written by an unsupported schema version.
    #[must_use]
    pub fn load(path: &Path) -> Option<Self> {
        let bytes = fs::read(path).ok()?;
        let settings: Self = serde_json::from_str(std::str::from_utf8(&bytes).ok()?).ok()?;
        (settings.schema_version == SETTINGS_SCHEMA_VERSION).then_some(settings)
    }

    /// Load settings from an explicit path, falling back to defaults.
    #[must_use]
    pub fn load_or_default(path: &Path) -> Self {
        Self::load(path).unwrap_or_default()
    }

    /// Load the desktop settings from the default MaintDesk data directory.
    #[must_use]
    pub fn load_default() -> Self {
        Self::load_or_default(&default_settings_path())
    }

    /// Write settings atomically via a same-directory temporary file and rename.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the directory cannot be created or the file cannot be written.
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        let parent = path
            .parent()
            .filter(|value| !value.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        let mut bytes = serde_json::to_vec_pretty(self).map_err(std::io::Error::other)?;
        bytes.push(b'\n');
        let file_name = path
            .file_name()
            .and_then(|value| value.to_str())
            .unwrap_or(SETTINGS_FILE_NAME);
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
}

/// MaintDesk's own data directory (`%LOCALAPPDATA%\MaintDesk` on Windows, temp fallback).
#[must_use]
pub fn desk_data_dir() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    base.join("MaintDesk")
}

/// Default location of `settings.json`.
#[must_use]
pub fn default_settings_path() -> PathBuf {
    desk_data_dir().join(SETTINGS_FILE_NAME)
}

/// Create a default `settings.json` when none exists yet; existing files are left untouched.
///
/// # Errors
///
/// Returns an I/O error when the default settings path exists but cannot be written.
pub fn ensure_default_settings_file(path: &Path) -> std::io::Result<()> {
    if path.exists() {
        return Ok(());
    }
    DeskSettings::default().save(path)
}

fn default_schema_version() -> u32 {
    SETTINGS_SCHEMA_VERSION
}
