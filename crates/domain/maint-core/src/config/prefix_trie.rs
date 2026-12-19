//! O(depth) component-wise prefix trie for `policy.protected_prefixes`, unified atop
//! [`maint_primitives::CompactUriRadixTrie`] and [`maint_primitives::PathStyle`].

use crate::config::expand_env_vars;
use maint_primitives::{CompactUriRadixBuilder, CompactUriRadixTrie, PathStyle};
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

fn prefix_trie_epoch_ms() -> u64 {
    static BASE: OnceLock<Instant> = OnceLock::new();
    let base = BASE.get_or_init(Instant::now);
    base.elapsed().as_millis().min(u128::from(u64::MAX)) as u64
}

static TRIE_REVISION_COUNTER: AtomicU64 = AtomicU64::new(1);

/// OS-neutral component prefix trie compiled from `Policy.protected_prefixes`.
///
/// Backed by bare-metal [`CompactUriRadixTrie`] with monotonic `revision` + content/env hashes
/// (eliminating `(raw_ptr, raw_len)` aliasing bugs).
#[derive(Debug, Clone)]
pub struct PathPrefixTrie {
    trie: CompactUriRadixTrie<()>,
    style: PathStyle,
    raw_hash: u64,
    env_hash: u64,
    revision: u64,
    non_empty_prefixes: usize,
    watched_env_keys: Vec<String>,
    last_env_ok_ms: Arc<AtomicU64>,
}

impl Default for PathPrefixTrie {
    fn default() -> Self {
        let style = PathStyle::for_separator(std::path::MAIN_SEPARATOR);
        Self {
            trie: CompactUriRadixTrie::new(style.case_sensitive),
            style,
            raw_hash: maint_primitives::FNV1A_OFFSET_BASIS,
            env_hash: maint_primitives::FNV1A_OFFSET_BASIS,
            revision: 0,
            non_empty_prefixes: 0,
            watched_env_keys: Vec::new(),
            last_env_ok_ms: Arc::new(AtomicU64::new(0)),
        }
    }
}

/// Fast zero-alloc word-wise hash extension for cache-coherence verification across `Policy` clones.
#[inline]
fn fast_hash_extend(mut hash: u64, bytes: &[u8]) -> u64 {
    const K: u64 = 0x517c_c1b7_2722_0a95;
    hash = hash.wrapping_add(bytes.len() as u64);
    let (chunks, rem) = bytes.as_chunks::<8>();
    for c in chunks {
        hash = (hash ^ u64::from_ne_bytes(*c)).wrapping_mul(K);
    }
    if !rem.is_empty() {
        let mut tail = 0u64;
        for (i, &b) in rem.iter().enumerate() {
            tail |= u64::from(b) << (i * 8);
        }
        hash = (hash ^ tail).wrapping_mul(K);
    }
    hash
}

fn fnv1a_extend(hash: u64, bytes: &[u8]) -> u64 {
    fast_hash_extend(hash, bytes)
}

fn extract_env_keys(raw_prefixes: &[String]) -> Vec<String> {
    let mut keys = BTreeSet::new();
    for raw in raw_prefixes {
        let bytes = raw.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'%'
                && let Some(rel_end) = raw[i + 1..].find('%')
            {
                let end = i + 1 + rel_end;
                let key = &raw[i + 1..end];
                if !key.is_empty() && !key.contains(['\\', '/', ' ']) {
                    keys.insert(key.to_ascii_uppercase());
                    i = end + 1;
                    continue;
                }
            }
            if let Some(ch) = raw[i..].chars().next() {
                i += ch.len_utf8();
            } else {
                break;
            }
        }
    }
    keys.into_iter().collect()
}

pub(crate) fn compute_raw_prefixes_hash(raw_prefixes: &[String]) -> u64 {
    let mut h = maint_primitives::FNV1A_OFFSET_BASIS ^ (raw_prefixes.len() as u64);
    for p in raw_prefixes {
        h = fast_hash_extend(h, p.as_bytes());
    }
    h
}

pub(crate) fn compute_env_keys_hash(watched_env_keys: &[String]) -> u64 {
    let mut h = maint_primitives::FNV1A_OFFSET_BASIS;
    for k in watched_env_keys {
        h = fnv1a_extend(h, k.as_bytes());
        if let Ok(v) = std::env::var(k) {
            h = fnv1a_extend(h, v.as_bytes());
        }
    }
    h
}

impl PathPrefixTrie {
    /// Compile a component trie from raw `protected_prefixes` entries, expanding `%VAR%` placeholders once.
    ///
    /// Selects `PathStyle::WINDOWS` (dual-separator, ASCII case-insensitive) on Windows hosts OR when
    /// any prefix uses Windows backslash/drive-letter syntax so cross-platform tests and policies never
    /// bypass Windows protected roots on POSIX hosts.
    #[must_use]
    pub fn compile(raw_prefixes: &[String]) -> Self {
        let mut style = PathStyle::for_separator(std::path::MAIN_SEPARATOR);
        if style.case_sensitive
            && raw_prefixes.iter().any(|raw| {
                let expanded = expand_env_vars(raw);
                PathStyle::for_path_hint(&expanded, std::path::MAIN_SEPARATOR) == PathStyle::WINDOWS
            })
        {
            style = PathStyle::WINDOWS;
        }
        Self::compile_with_style(raw_prefixes, style)
    }

    /// Compile a component trie using an explicit [`PathStyle`].
    #[must_use]
    pub fn compile_with_style(raw_prefixes: &[String], style: PathStyle) -> Self {
        let watched_env_keys = extract_env_keys(raw_prefixes);
        let raw_hash = compute_raw_prefixes_hash(raw_prefixes);
        let env_hash = compute_env_keys_hash(&watched_env_keys);
        let mut builder = CompactUriRadixBuilder::<()>::new(style);
        let mut non_empty_prefixes = 0usize;

        for raw in raw_prefixes {
            let expanded = expand_env_vars(raw);
            let stripped = Self::normalize_str_view(expanded.trim());
            let trimmed = stripped.trim_matches(['\\', '/']);
            if trimmed.is_empty() && !stripped.starts_with('/') {
                continue;
            }
            if stripped.trim().is_empty() {
                continue;
            }
            non_empty_prefixes += 1;
            builder.insert(stripped, ());
        }

        Self {
            trie: builder.build(),
            style,
            raw_hash,
            env_hash,
            revision: TRIE_REVISION_COUNTER.fetch_add(1, Ordering::Relaxed),
            non_empty_prefixes,
            watched_env_keys,
            last_env_ok_ms: Arc::new(AtomicU64::new(prefix_trie_epoch_ms())),
        }
    }

    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    /// Verify cache validity strictly by content hash + env hash (zero `(raw_ptr, raw_len)` aliasing).
    #[must_use]
    pub fn matches_current(&self, raw_prefixes: &[String]) -> bool {
        if compute_raw_prefixes_hash(raw_prefixes) != self.raw_hash {
            return false;
        }
        if self.watched_env_keys.is_empty() {
            return true;
        }
        let now_ms = prefix_trie_epoch_ms();
        let last_ms = self.last_env_ok_ms.load(Ordering::Relaxed);
        if now_ms.saturating_sub(last_ms) < 2_000 {
            return true;
        }
        if compute_env_keys_hash(&self.watched_env_keys) == self.env_hash {
            self.last_env_ok_ms.store(now_ms, Ordering::Relaxed);
            return true;
        }
        false
    }

    #[must_use]
    pub const fn non_empty_prefix_count(&self) -> usize {
        self.non_empty_prefixes
    }

    fn normalize_str_view(raw: &str) -> &str {
        raw.strip_prefix(r"\\?\")
            .or_else(|| raw.strip_prefix("//?/"))
            .unwrap_or(raw)
    }

    /// Return `true` when `candidate` equals or sits inside any registered protected prefix.
    #[must_use]
    pub fn contains_or_is_descendant(&self, candidate: &Path) -> bool {
        let lossy = candidate.to_string_lossy();
        let view = Self::normalize_str_view(lossy.trim());
        if view.trim_matches(['\\', '/']).is_empty() {
            return true;
        }
        self.trie.has_any_prefix_match(view, self.style)
    }

    /// Return `true` when `candidate` is an ancestor of (or equal to) any protected prefix.
    #[must_use]
    pub fn is_ancestor_or_equal(&self, candidate: &Path) -> bool {
        let lossy = candidate.to_string_lossy();
        let view = Self::normalize_str_view(lossy.trim());
        if view.trim_matches(['\\', '/']).is_empty() {
            return true;
        }
        self.trie.is_ancestor_or_equal(view, self.style)
    }

    /// Single-pass check returning `true` when `candidate` is either inside a protected prefix
    /// OR an ancestor of (or equal to) any protected prefix.
    #[must_use]
    pub fn contains_or_is_ancestor(&self, candidate: &Path) -> bool {
        let lossy = candidate.to_string_lossy();
        let view = Self::normalize_str_view(lossy.trim());
        if view.trim_matches(['\\', '/']).is_empty() {
            return true;
        }
        self.trie.subtree_may_contain_match(view, self.style)
    }
}
