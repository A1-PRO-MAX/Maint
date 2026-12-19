//! Unified Last-Known-Good (LKG) snapshot ring store under `<out_dir>/state/config-lkg/`
//! and arbitrary caller-provided ring directories (`governance-profile-lkg`, etc.).

use crate::fs_port::{DataFsPort, StdDataFs};
use maint_core::OutPaths;
use maint_core::error::Result;
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::marker::PhantomData;
use std::path::{Path, PathBuf};

/// Unified crash-safe ring-buffered Last-Known-Good snapshot store keeping a primary `.lkg.json`
/// plus bounded `.lkg.prev<N>.json` generations (replacing separate config single-file LKG helpers).
#[derive(Debug, Clone)]
pub struct SnapshotRingStore<T> {
    dir: PathBuf,
    target_id: String,
    max_generations: usize,
    _marker: PhantomData<T>,
}

fn sanitize_target_id(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

impl<T> SnapshotRingStore<T>
where
    T: Serialize + DeserializeOwned,
{
    #[must_use]
    pub fn for_out_dir(out_dir: &Path, target_id: &str, max_generations: usize) -> Self {
        let dir = OutPaths::new(out_dir).config_lkg_dir();
        Self::in_dir(dir, target_id, max_generations)
    }

    /// Construct a single-generation (`max_generations = 1`) config snapshot store under `<out_dir>/state/config-lkg/`.
    #[must_use]
    pub fn single_for_out_dir(out_dir: &Path, target_id: &str) -> Self {
        Self::for_out_dir(out_dir, target_id, 1)
    }

    /// Construct a domain-agnostic snapshot ring rooted at any directory.
    #[must_use]
    pub fn in_dir(dir: PathBuf, target_id: &str, max_generations: usize) -> Self {
        Self {
            dir,
            target_id: sanitize_target_id(target_id),
            max_generations: maint_core::config::catalog::LIMIT_LKG_GENERATIONS
                .clamp(max_generations),
            _marker: PhantomData,
        }
    }

    #[must_use]
    pub fn latest_path(&self) -> PathBuf {
        self.dir.join(format!("{}.lkg.json", self.target_id))
    }

    #[must_use]
    pub fn generation_path(&self, idx: usize) -> PathBuf {
        if idx == 0 {
            self.latest_path()
        } else {
            self.dir
                .join(format!("{}.lkg.prev{idx}.json", self.target_id))
        }
    }

    /// Rotate previous LKG generations atomically and write the new latest snapshot.
    pub fn commit(&self, value: &T) -> Result<PathBuf> {
        self.commit_with_fs(&StdDataFs, value)
    }

    /// Crash-safe rotation & commit over an explicit [`DataFsPort`] (zero non-atomic `fs::copy`).
    pub fn commit_with_fs(&self, fs: &dyn DataFsPort, value: &T) -> Result<PathBuf> {
        if self.max_generations > 1 {
            for idx in (1..self.max_generations).rev() {
                let src = self.generation_path(idx - 1);
                let dst = self.generation_path(idx);
                if fs.exists(&src)
                    && let Ok(bytes) = fs.read_bytes(&src)
                {
                    let _ = fs.write_atomic_bytes(&dst, &bytes);
                }
            }
        }
        let latest = self.latest_path();
        let mut text = maint_core::to_pretty_json(value)?;
        text.push('\n');
        fs.write_atomic_bytes(&latest, text.as_bytes())?;
        Ok(latest)
    }

    /// Load the newest valid snapshot (falling back to older ring generations if primary is corrupt).
    #[must_use]
    pub fn load_latest_valid(&self) -> Option<T> {
        self.load_latest_valid_with_fs(&StdDataFs)
    }

    /// Load the newest valid snapshot via `fs` using direct `serde_json::from_slice`, falling back on corruption.
    #[must_use]
    pub fn load_latest_valid_with_fs(&self, fs: &dyn DataFsPort) -> Option<T> {
        for idx in 0..self.max_generations {
            let p = self.generation_path(idx);
            if fs.exists(&p)
                && let Ok(raw) = fs.read_bytes(&p)
                && let Ok(val) = maint_core::from_json_bytes::<T>(&raw)
            {
                return Some(val);
            }
        }
        None
    }
}
