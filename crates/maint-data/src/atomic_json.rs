//! Typed atomic JSON file store with UTF-8 BOM tolerance and SHA-256 verification.

use maint_core::error::Result;
use maint_core::sync::{read_json_no_bom, sha256_hex_file, write_atomic_utf8};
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
        read_json_no_bom(&self.path)
    }

    #[must_use]
    pub fn load_optional(&self) -> Option<T> {
        if !self.path.is_file() {
            return None;
        }
        read_json_no_bom(&self.path).ok()
    }

    pub fn save(&self, value: &T) -> Result<()> {
        let mut text = if self.pretty {
            maint_core::to_pretty_json(value)?
        } else {
            serde_json::to_string(value)?
        };
        text.push('\n');
        write_atomic_utf8(&self.path, &text)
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
