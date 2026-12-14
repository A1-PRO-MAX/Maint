//! Typed atomic JSON file store with UTF-8 BOM tolerance and SHA-256 verification.

use crate::fs_port::{DataFsPort, StdDataFs};
use maint_core::error::{MaintError, Result};
use maint_core::sync::sha256_hex_file;
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::marker::PhantomData;
use std::path::{Path, PathBuf};

/// Typed atomic JSON document store backed by crash-safe temp+rename replacement.
#[derive(Debug, Clone)]
pub struct AtomicJsonStore<T> {
    path: PathBuf,
    pretty: bool,
    _marker: PhantomData<T>,
}

impl<T> AtomicJsonStore<T>
where
    T: Serialize + DeserializeOwned,
{
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            pretty: true,
            _marker: PhantomData,
        }
    }

    #[must_use]
    pub const fn compact(mut self) -> Self {
        self.pretty = false;
        self
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn load(&self) -> Result<T> {
        self.load_with_fs(&StdDataFs)
    }

    /// Load and parse the JSON document via an explicit [`DataFsPort`] (supports DST `FaultInjectFs`).
    pub fn load_with_fs(&self, fs: &dyn DataFsPort) -> Result<T> {
        let raw = fs.read_bytes(&self.path)?;
        let text = std::str::from_utf8(&raw).map_err(|e| {
            MaintError::InvalidConfig(format!("invalid UTF-8 in `{}`: {e}", self.path.display()))
        })?;
        Ok(serde_json::from_str(maint_core::strip_utf8_bom(text))?)
    }

    #[must_use]
    pub fn load_optional(&self) -> Option<T> {
        self.load_optional_with_fs(&StdDataFs)
    }

    /// Load the JSON document via `fs`, returning `None` if absent or unreadable/corrupt.
    #[must_use]
    pub fn load_optional_with_fs(&self, fs: &dyn DataFsPort) -> Option<T> {
        if !fs.exists(&self.path) {
            return None;
        }
        self.load_with_fs(fs).ok()
    }

    pub fn save(&self, value: &T) -> Result<()> {
        self.save_with_fs(&StdDataFs, value)
    }

    /// Atomically persist `value` through `fs` (`sync_data` + rename on production hosts).
    pub fn save_with_fs(&self, fs: &dyn DataFsPort, value: &T) -> Result<()> {
        let mut text = if self.pretty {
            maint_core::to_pretty_json(value)?
        } else {
            serde_json::to_string(value)?
        };
        text.push('\n');
        fs.write_atomic_bytes(&self.path, text.as_bytes())
    }

    pub fn sha256_hex(&self) -> Result<String> {
        sha256_hex_file(&self.path).map(|(h, _)| h)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct SampleDoc {
        version: u32,
        label: String,
    }

    #[test]
    fn atomic_json_store_roundtrips_and_hashes() {
        let Ok(td) = tempfile::tempdir() else { return };
        let store = AtomicJsonStore::<SampleDoc>::new(td.path().join("doc.json"));
        assert!(store.load_optional().is_none());
        let doc = SampleDoc {
            version: 3,
            label: "v3-clean".to_owned(),
        };
        assert!(store.save(&doc).is_ok());
        assert_eq!(store.load().ok(), Some(doc));
        let h = store.sha256_hex();
        assert!(h.is_ok_and(|s| s.len() == 64));
    }
}
