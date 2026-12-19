use super::PoolStats;
use super::config_cache::global_policy_pool;
use crate::FastHashMap;
use crate::config::local_overlay_path;
use crate::error::{MaintError, Result};
use std::collections::VecDeque;
use std::fs;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

fn decode_pointer_tokens(pointer: &str) -> Result<Vec<String>> {
    let trimmed = pointer.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if !trimmed.starts_with('/') {
        return Err(MaintError::InvalidConfig(format!(
            "JSON pointer `{pointer}` must be empty or start with `/`"
        )));
    }
    Ok(trimmed[1..]
        .split('/')
        .map(|seg| seg.replace("~1", "/").replace("~0", "~"))
        .collect())
}

/// Read an arbitrary RFC 6901 JSON Pointer value inside `root`.
#[must_use]
pub fn read_json_pointer_value<'a>(
    root: &'a serde_json::Value,
    pointer: &str,
) -> Option<&'a serde_json::Value> {
    let trimmed = pointer.trim();
    if trimmed.is_empty() {
        return Some(root);
    }
    root.pointer(trimmed)
}

/// Apply `value` at RFC 6901 `pointer` inside `root`.
pub fn apply_json_pointer_value(
    root: &mut serde_json::Value,
    pointer: &str,
    value: serde_json::Value,
    merge_objects: bool,
) -> Result<()> {
    let tokens = decode_pointer_tokens(pointer)?;
    if tokens.is_empty() {
        if merge_objects && root.is_object() && value.is_object() {
            crate::config::merge_json_overlay(root, value);
        } else {
            *root = value;
        }
        return Ok(());
    }
    let mut cur = root;
    for seg in &tokens[..tokens.len() - 1] {
        if !cur.is_object() {
            *cur = serde_json::json!({});
        }
        let Some(map) = cur.as_object_mut() else {
            return Err(MaintError::InvalidConfig(
                "expected JSON object while traversing pointer".to_owned(),
            ));
        };
        cur = map
            .entry(seg.clone())
            .or_insert_with(|| serde_json::json!({}));
    }
    if !cur.is_object() {
        *cur = serde_json::json!({});
    }
    let last = &tokens[tokens.len() - 1];
    let Some(map) = cur.as_object_mut() else {
        return Err(MaintError::InvalidConfig(
            "expected JSON object at target parent".to_owned(),
        ));
    };
    if merge_objects
        && value.is_object()
        && let Some(existing) = map.get_mut(last).filter(|v| v.is_object())
    {
        crate::config::merge_json_overlay(existing, value);
        return Ok(());
    }
    map.insert(last.clone(), value);
    Ok(())
}

/// Remove a key identified by RFC 6901 `pointer` from `root`.
pub fn remove_json_pointer_value(root: &mut serde_json::Value, pointer: &str) -> Result<bool> {
    let tokens = decode_pointer_tokens(pointer)?;
    if tokens.is_empty() {
        let had_data = root.as_object().is_some_and(|m| !m.is_empty());
        *root = serde_json::json!({});
        return Ok(had_data);
    }
    let mut cur = root;
    for seg in &tokens[..tokens.len() - 1] {
        let Some(next) = cur.as_object_mut().and_then(|m| m.get_mut(seg)) else {
            return Ok(false);
        };
        cur = next;
    }
    Ok(cur
        .as_object_mut()
        .is_some_and(|m| m.remove(&tokens[tokens.len() - 1]).is_some()))
}

/// Atomically upsert top-level keys or RFC 6901 pointer patches into `<base>.local.json`.
pub fn update_config_local_overlay(
    base_path: &Path,
    pointer_patches: &[(&str, serde_json::Value)],
    merge_objects: bool,
) -> Result<std::path::PathBuf> {
    let local_path = local_overlay_path(base_path).ok_or_else(|| {
        MaintError::InvalidConfig(format!(
            "cannot derive .local overlay path for {}",
            base_path.display()
        ))
    })?;
    if let Some(parent) = local_path.parent() {
        fs::create_dir_all(parent).map_err(|e| MaintError::IoPath {
            path: parent.to_path_buf(),
            source: e,
        })?;
    }
    let mut local_val =
        crate::config::read_optional_overlay(&local_path)?.unwrap_or_else(|| serde_json::json!({}));
    for (ptr, val) in pointer_patches {
        let norm_ptr = if ptr.is_empty() || ptr.starts_with('/') {
            (*ptr).to_owned()
        } else {
            format!("/{ptr}")
        };
        apply_json_pointer_value(&mut local_val, &norm_ptr, val.clone(), merge_objects)?;
    }
    let mut rendered = crate::to_pretty_json(&local_val).map_err(MaintError::from)?;
    rendered.push('\n');
    crate::sync::write_atomic_utf8(&local_path, &rendered)?;
    Ok(local_path)
}

/// Reset specific JSON pointer keys (or entire `<base>.local.json` when `pointers` is empty).
pub fn reset_config_local_overlay(
    base_path: &Path,
    pointers: &[&str],
) -> Result<(std::path::PathBuf, bool)> {
    let local_path = local_overlay_path(base_path).ok_or_else(|| {
        MaintError::InvalidConfig(format!(
            "cannot derive .local overlay path for {}",
            base_path.display()
        ))
    })?;
    if !local_path.is_file() {
        return Ok((local_path, false));
    }
    if pointers.is_empty() || pointers.iter().any(|p| p.trim().is_empty()) {
        fs::remove_file(&local_path).map_err(|e| MaintError::IoPath {
            path: local_path.clone(),
            source: e,
        })?;
        return Ok((local_path, true));
    }
    let Some(mut local_val) = crate::config::read_optional_overlay(&local_path)? else {
        return Ok((local_path, false));
    };
    let mut changed = false;
    for ptr in pointers {
        let norm_ptr = if ptr.starts_with('/') {
            (*ptr).to_owned()
        } else {
            format!("/{ptr}")
        };
        changed |= remove_json_pointer_value(&mut local_val, &norm_ptr)?;
    }
    if changed {
        if local_val.as_object().is_some_and(|m| m.is_empty()) {
            let _ = fs::remove_file(&local_path);
        } else {
            let mut rendered = crate::to_pretty_json(&local_val).map_err(MaintError::from)?;
            rendered.push('\n');
            crate::sync::write_atomic_utf8(&local_path, &rendered)?;
        }
    }
    Ok((local_path, changed))
}

/// Atomically upsert top-level keys into `config/policy.local.json`, then force-reload [`global_policy_pool`].
pub fn update_policy_local_overlay(
    main_dir: &Path,
    patches: &[(&str, serde_json::Value)],
) -> Result<std::path::PathBuf> {
    let pol_path = crate::HomePaths::new(main_dir).policy();
    let local_path = update_config_local_overlay(&pol_path, patches, false)?;
    let _ = global_policy_pool().force_reload(main_dir);
    Ok(local_path)
}

/// Bounded amortized-O(1) LRU cache backed by `FastHashMap` + monotonic generation tombstone queue.
pub struct BoundedLruCache<K, V> {
    map: FastHashMap<K, (V, u64)>,
    order: VecDeque<(K, u64)>,
    clock: u64,
    max_entries: usize,
    hits: u64,
    misses: u64,
    evictions: u64,
}

impl<K: Eq + std::hash::Hash + Clone, V: Clone> BoundedLruCache<K, V> {
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            map: FastHashMap::default(),
            order: VecDeque::new(),
            clock: 0,
            max_entries: max_entries.max(1),
            hits: 0,
            misses: 0,
            evictions: 0,
        }
    }

    pub fn get(&mut self, key: &K) -> Option<V> {
        let val = if let Some((val, stamp)) = self.map.get_mut(key) {
            self.clock = self.clock.wrapping_add(1);
            *stamp = self.clock;
            self.hits = self.hits.saturating_add(1);
            Some((val.clone(), self.clock))
        } else {
            None
        };
        if let Some((v, seq)) = val {
            self.order.push_back((key.clone(), seq));
            self.compact_order_if_bloated();
            Some(v)
        } else {
            None
        }
    }

    pub fn insert(&mut self, key: K, value: V) {
        self.misses = self.misses.saturating_add(1);
        if !self.map.contains_key(&key) {
            self.evict_excess(self.max_entries.saturating_sub(1));
        }
        self.clock = self.clock.wrapping_add(1);
        let seq = self.clock;
        self.order.push_back((key.clone(), seq));
        self.map.insert(key, (value, seq));
        self.compact_order_if_bloated();
    }

    pub fn set_max_entries(&mut self, max_entries: usize) {
        self.max_entries = max_entries.max(1);
        self.evict_excess(self.max_entries);
    }

    pub fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
    }

    #[must_use]
    pub fn stats(&self) -> PoolStats {
        PoolStats {
            hits: self.hits,
            misses: self.misses,
            evictions: self.evictions,
            entries: self.map.len(),
        }
    }

    fn compact_order_if_bloated(&mut self) {
        if self.order.len() > self.max_entries.saturating_mul(4).max(32) {
            self.order
                .retain(|(k, seq)| self.map.get(k).is_some_and(|(_, cur)| cur == seq));
        }
    }

    fn evict_excess(&mut self, target_len: usize) {
        while self.map.len() > target_len {
            if let Some((k, seq)) = self.order.pop_front() {
                if self.map.get(&k).is_some_and(|(_, cur)| *cur == seq) {
                    self.map.remove(&k);
                    self.evictions = self.evictions.saturating_add(1);
                }
            } else if let Some(vk) = self.map.keys().next().cloned() {
                self.map.remove(&vk);
                self.evictions = self.evictions.saturating_add(1);
            } else {
                break;
            }
        }
    }
}

static ACTIVE_SCAN_THREADS: AtomicUsize = AtomicUsize::new(4);
static ACTIVE_BG_PRIORITY: AtomicBool = AtomicBool::new(true);

pub fn set_guard_pool_hints(threads: usize, bg_priority: bool) {
    ACTIVE_SCAN_THREADS.store(threads.clamp(1, 8), Ordering::Relaxed);
    ACTIVE_BG_PRIORITY.store(bg_priority, Ordering::Relaxed);
}

#[must_use]
pub fn active_guard_pool_hints() -> (usize, bool) {
    (
        ACTIVE_SCAN_THREADS.load(Ordering::Relaxed).clamp(1, 8),
        ACTIVE_BG_PRIORITY.load(Ordering::Relaxed),
    )
}

/// Execute parallel work over `items` with bounded std-thread workers (`1..=8`) without requiring Rayon.
pub fn scope_map_bounded<T: Sync, R: Send>(items: &[T], f: &(dyn Fn(&T) -> R + Sync)) -> Vec<R> {
    if items.is_empty() {
        return Vec::new();
    }
    let (hint_threads, _) = active_guard_pool_hints();
    let workers = hint_threads.clamp(1, 8).min(items.len());
    if workers <= 1 {
        return items.iter().map(f).collect();
    }
    let cursor = AtomicUsize::new(0);
    let results: Mutex<Vec<(usize, R)>> = Mutex::new(Vec::with_capacity(items.len()));
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                let mut local = Vec::new();
                loop {
                    let idx = cursor.fetch_add(1, Ordering::Relaxed);
                    if idx >= items.len() {
                        break;
                    }
                    local.push((idx, f(&items[idx])));
                }
                if !local.is_empty()
                    && let Ok(mut guard) = results.lock()
                {
                    guard.extend(local);
                }
            });
        }
    });
    let mut collected = results.into_inner().unwrap_or_default();
    collected.sort_unstable_by_key(|(idx, _)| *idx);
    collected.into_iter().map(|(_, val)| val).collect()
}
