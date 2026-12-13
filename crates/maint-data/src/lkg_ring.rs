//! Bounded Last-Known-Good (LKG) snapshot ring store under `<out_dir>/state/config-lkg/`.

use maint_core::OutPaths;
use maint_core::error::Result;
use maint_core::sync::{read_json_no_bom, write_atomic_utf8};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::marker::PhantomData;
use std::path::{Path, PathBuf};

/// Ring-buffered Last-Known-Good snapshot store keeping a primary `.lkg.json` plus bounded `.prev.<N>.json` generations.
#[derive(Debug, Clone)]
pub struct LkgRingStore<T> {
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

impl<T> LkgRingStore<T>
where
    T: Serialize + DeserializeOwned,
{
    #[must_use]
    pub fn for_out_dir(out_dir: &Path, target_id: &str, max_generations: usize) -> Self {
        let dir = OutPaths::new(out_dir).config_lkg_dir();
        Self::in_dir(dir, target_id, max_generations)
    }

    /// Construct a domain-agnostic LKG ring rooted at any directory.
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

    /// Rotate previous LKG generations and atomically write the new latest snapshot.
    pub fn commit(&self, value: &T) -> Result<PathBuf> {
        if !self.dir.exists() {
            std::fs::create_dir_all(&self.dir)?;
        }
        if self.max_generations > 1 {
            for idx in (1..self.max_generations).rev() {
                let src = self.generation_path(idx - 1);
                let dst = self.generation_path(idx);
                if src.is_file() {
                    let _ = std::fs::copy(&src, &dst);
                }
            }
        }
        let latest = self.latest_path();
        let mut text = maint_core::to_pretty_json(value)?;
        text.push('\n');
        write_atomic_utf8(&latest, &text)?;
        Ok(latest)
    }

    /// Load the newest valid LKG snapshot (falling back to older ring generations if primary is corrupt).
    #[must_use]
    pub fn load_latest_valid(&self) -> Option<T> {
        for idx in 0..self.max_generations {
            let p = self.generation_path(idx);
            if p.is_file()
                && let Ok(val) = read_json_no_bom::<T>(&p)
            {
                return Some(val);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct CfgSnap {
        rev: u32,
    }

    #[test]
    fn lkg_ring_rotates_and_recovers_previous_generation_on_corruption() {
        let Ok(td) = tempfile::tempdir() else { return };
        let ring = LkgRingStore::<CfgSnap>::for_out_dir(td.path(), "policy", 3);
        assert!(ring.commit(&CfgSnap { rev: 1 }).is_ok());
        assert!(ring.commit(&CfgSnap { rev: 2 }).is_ok());
        assert_eq!(ring.load_latest_valid(), Some(CfgSnap { rev: 2 }));

        // Corrupt primary generation -> seamlessly falls back to prev1 (rev 1)
        assert!(std::fs::write(ring.latest_path(), b"{broken-json").is_ok());
        assert_eq!(ring.load_latest_valid(), Some(CfgSnap { rev: 1 }));
    }
}
