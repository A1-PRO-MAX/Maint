//! Deterministic PAL test doubles (`FixedClockPort`, `FakeFileSystem`, `FakeRegistry`).

use maint_core::error::{MaintError, Result};
use maint_core::pal::{ClockPort, DirEntryMeta, FileSystemPort};
use maint_core::utc_time::UtcTimestamp;
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};

fn lock_unpoisoned<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[derive(Debug, Clone)]
pub struct FixedClockPort {
    now: UtcTimestamp,
}

impl FixedClockPort {
    #[must_use]
    pub fn new(now: UtcTimestamp) -> Self {
        Self { now }
    }
}

impl ClockPort for FixedClockPort {
    fn now_utc(&self) -> UtcTimestamp {
        self.now
    }
}

#[derive(Debug, Default)]
pub struct FakeFileSystem {
    files: Mutex<HashMap<String, String>>,
    dirs: Mutex<HashMap<String, Vec<DirEntryMeta>>>,
}

impl FakeFileSystem {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_file(&self, path: impl AsRef<Path>, content: impl Into<String>) {
        let key = path
            .as_ref()
            .to_string_lossy()
            .replace('/', "\\")
            .to_ascii_lowercase();
        lock_unpoisoned(&self.files).insert(key, content.into());
    }

    pub fn insert_dir_entry(
        &self,
        parent: impl AsRef<Path>,
        name: &str,
        is_dir: bool,
        size_bytes: u64,
        modified_utc: UtcTimestamp,
    ) {
        let key = parent
            .as_ref()
            .to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase();
        lock_unpoisoned(&self.dirs)
            .entry(key)
            .or_default()
            .push(DirEntryMeta::simple(
                name.to_owned(),
                is_dir,
                size_bytes,
                modified_utc,
            ));
    }
}

impl FileSystemPort for FakeFileSystem {
    fn exists(&self, path: &Path) -> bool {
        self.is_file(path) || self.is_dir(path)
    }

    fn is_dir(&self, path: &Path) -> bool {
        let trimmed = path
            .to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase();
        if lock_unpoisoned(&self.dirs).contains_key(&trimmed) {
            return true;
        }
        let key = format!("{trimmed}\\");
        lock_unpoisoned(&self.files)
            .keys()
            .any(|k| k.starts_with(&key))
    }

    fn is_file(&self, path: &Path) -> bool {
        let key = path
            .to_string_lossy()
            .replace('/', "\\")
            .to_ascii_lowercase();
        lock_unpoisoned(&self.files).contains_key(&key)
    }

    fn read_to_string(&self, path: &Path) -> Result<String> {
        let key = path
            .to_string_lossy()
            .replace('/', "\\")
            .to_ascii_lowercase();
        lock_unpoisoned(&self.files)
            .get(&key)
            .cloned()
            .ok_or_else(|| MaintError::IoPath {
                path: path.to_path_buf(),
                source: std::io::Error::new(std::io::ErrorKind::NotFound, "mock missing"),
            })
    }

    fn read_dir_entries(&self, path: &Path) -> Result<Vec<DirEntryMeta>> {
        let key = path
            .to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase();
        Ok(lock_unpoisoned(&self.dirs)
            .get(&key)
            .cloned()
            .unwrap_or_default())
    }
}

#[derive(Debug, Clone)]
enum FakeRegVal {
    Str(String),
    U32(u32),
    U64(u64),
}

#[derive(Debug, Default)]
pub struct FakeRegistry {
    values: Mutex<HashMap<(String, String), FakeRegVal>>,
}

impl FakeRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_str(&self, key: &str, name: &str, val: &str) {
        lock_unpoisoned(&self.values).insert(
            (key.to_ascii_lowercase(), name.to_owned()),
            FakeRegVal::Str(val.to_owned()),
        );
    }

    pub fn set_u32(&self, key: &str, name: &str, val: u32) {
        lock_unpoisoned(&self.values).insert(
            (key.to_ascii_lowercase(), name.to_owned()),
            FakeRegVal::U32(val),
        );
    }

    pub fn set_u64(&self, key: &str, name: &str, val: u64) {
        lock_unpoisoned(&self.values).insert(
            (key.to_ascii_lowercase(), name.to_owned()),
            FakeRegVal::U64(val),
        );
    }

    #[must_use]
    pub fn get_str(&self, key: &str, name: &str) -> Option<String> {
        match lock_unpoisoned(&self.values).get(&(key.to_ascii_lowercase(), name.to_owned())) {
            Some(FakeRegVal::Str(s)) => Some(s.clone()),
            _ => None,
        }
    }

    #[must_use]
    pub fn get_u32(&self, key: &str, name: &str) -> Option<u32> {
        match lock_unpoisoned(&self.values).get(&(key.to_ascii_lowercase(), name.to_owned())) {
            Some(FakeRegVal::U32(n)) => Some(*n),
            _ => None,
        }
    }

    #[must_use]
    pub fn get_u64(&self, key: &str, name: &str) -> Option<u64> {
        match lock_unpoisoned(&self.values).get(&(key.to_ascii_lowercase(), name.to_owned())) {
            Some(FakeRegVal::U64(n)) => Some(*n),
            _ => None,
        }
    }
}
