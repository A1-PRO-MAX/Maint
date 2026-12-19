//! Contiguous string interners, compact inline strings, compressed path tries, and typestate guards.

mod inline_text;
mod interner;
mod path_trie;

use alloc::vec;
use alloc::vec::Vec;
use core::marker::PhantomData;
use core::mem;

pub use inline_text::{CompactName, InlineText};
pub use interner::{FastBuildHasher, FastHasher, StringInterner, SymId};
#[cfg(feature = "std")]
pub use interner::{FastHashMap, FastHashSet};
pub use path_trie::{PathNodeId, PathStyle, PathTrieArena};

/// Partition items by computed key `K`, keeping only collision buckets (`len >= 2`) via unstable sort + linear scan.
/// Avoids heap-heavy `HashMap<K, Vec<T>>` allocations during size/hash grouping.
pub fn partition_duplicates_by<T, K: Ord>(
    items: Vec<T>,
    mut key_fn: impl FnMut(&T) -> Option<K>,
) -> Vec<(K, Vec<T>)> {
    let mut keyed: Vec<(K, T)> = Vec::with_capacity(items.len());
    for item in items {
        if let Some(k) = key_fn(&item) {
            keyed.push((k, item));
        }
    }
    group_sorted_collisions(keyed)
}

/// Group already-keyed `(K, T)` records into duplicate buckets (`len >= 2`).
pub fn group_sorted_collisions<T, K: Ord>(mut keyed: Vec<(K, T)>) -> Vec<(K, Vec<T>)> {
    if keyed.len() < 2 {
        return Vec::new();
    }
    keyed.sort_unstable_by(|a, b| a.0.cmp(&b.0));

    let mut out = Vec::new();
    let mut it = keyed.into_iter();
    let Some((mut cur_key, first_val)) = it.next() else {
        return out;
    };
    let mut cur_bucket = vec![first_val];
    for (k, v) in it {
        if k == cur_key {
            cur_bucket.push(v);
        } else {
            if cur_bucket.len() >= 2 {
                out.push((cur_key, mem::take(&mut cur_bucket)));
            } else {
                cur_bucket.clear();
            }
            cur_key = k;
            cur_bucket.push(v);
        }
    }
    if cur_bucket.len() >= 2 {
        out.push((cur_key, cur_bucket));
    }
    out
}

/// Zero-sized typestate marker: target has not passed path/lock safety validation yet.
#[derive(Debug, Clone, Copy)]
pub struct Unchecked;

/// Zero-sized typestate marker: target passed `protected_prefixes` / safelist validation.
#[derive(Debug, Clone, Copy)]
pub struct Validated;

/// Compile-time state-enforced action wrapper guaranteeing mutating executors receive only `Validated` targets.
#[derive(Debug, Clone)]
pub struct GuardedTarget<S, T> {
    payload: T,
    _state: PhantomData<S>,
}

impl<T> GuardedTarget<Unchecked, T> {
    #[must_use]
    pub fn new(payload: T) -> Self {
        Self {
            payload,
            _state: PhantomData,
        }
    }

    pub fn validate_with<E>(
        self,
        check: impl FnOnce(&T) -> Result<(), E>,
    ) -> Result<GuardedTarget<Validated, T>, E> {
        check(&self.payload)?;
        Ok(GuardedTarget {
            payload: self.payload,
            _state: PhantomData,
        })
    }
}

impl<T> GuardedTarget<Validated, T> {
    #[must_use]
    pub fn into_inner(self) -> T {
        self.payload
    }

    #[must_use]
    pub fn as_inner(&self) -> &T {
        &self.payload
    }
}
