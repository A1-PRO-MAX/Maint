#[cfg(not(feature = "std"))]
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::hash::{BuildHasherDefault, Hasher};
#[cfg(feature = "std")]
use std::collections::{HashMap, HashSet};

/// Compact handle indexing an interned UTF-8 slice inside [`StringInterner`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SymId(pub u32);

#[inline]
pub(crate) fn fast_hash_bytes(bytes: &[u8]) -> u64 {
    const K1: u64 = 0x9e37_79b9_7f4a_7c15;
    const K2: u64 = 0xbf58_476d_1ce4_e5b9;
    let mut h = (bytes.len() as u64).wrapping_mul(K1) ^ 0x517c_c1b7_2722_0a95;
    let (chunks, rem) = bytes.as_chunks::<8>();
    for c in chunks {
        let w = u64::from_le_bytes(*c);
        h = (h ^ w).wrapping_mul(K2);
        h = h.rotate_left(27);
    }
    if !rem.is_empty() {
        let mut tail = 0u64;
        for (i, &b) in rem.iter().enumerate() {
            tail |= u64::from(b) << (i * 8);
        }
        h = (h ^ tail).wrapping_mul(K1);
    }
    h ^ (h >> 31)
}

/// Zero-overhead identity/mix hasher for pre-hashed `u64` keys and `(u32, u32)` node pairs.
#[cfg(feature = "std")]
#[derive(Default)]
pub(crate) struct U64PassHasher(u64);

#[cfg(feature = "std")]
impl Hasher for U64PassHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        self.0 = fast_hash_bytes(bytes);
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.0 = (self.0 << 32) | u64::from(i);
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0 = i;
    }
}

#[cfg(feature = "std")]
pub(crate) type U64PassBuild = BuildHasherDefault<U64PassHasher>;

/// Fast, zero-dependency non-cryptographic hasher tuned for PIDs, FileIds, and short keys in internal hash tables.
#[derive(Default)]
pub struct FastHasher(u64);

impl Hasher for FastHasher {
    #[inline]
    fn finish(&self) -> u64 {
        let mut x = self.0.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        x ^= x >> 30;
        x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x ^ (x >> 27)
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        self.0 ^= fast_hash_bytes(bytes);
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.0 = self.0.rotate_left(5).wrapping_add(u64::from(i));
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0 = self.0.rotate_left(7) ^ i;
    }

    #[inline]
    fn write_u128(&mut self, i: u128) {
        let lo = i as u64;
        let hi = (i >> 64) as u64;
        self.0 = (self.0.rotate_left(13) ^ lo).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ hi;
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.write_u64(i as u64);
    }
}

pub type FastBuildHasher = BuildHasherDefault<FastHasher>;
#[cfg(feature = "std")]
pub type FastHashMap<K, V> = HashMap<K, V, FastBuildHasher>;
#[cfg(feature = "std")]
pub type FastHashSet<K> = HashSet<K, FastBuildHasher>;

#[cfg(feature = "std")]
type InternerBuckets = HashMap<u64, u32, U64PassBuild>;
#[cfg(not(feature = "std"))]
type InternerBuckets = BTreeMap<u64, u32>;

/// Zero-unsafe contiguous arena string interner backed by a single backing `String` slab.
#[derive(Debug, Default, Clone)]
pub struct StringInterner {
    buf: String,
    spans: Vec<(u32, u32)>,
    next_in_bucket: Vec<u32>,
    buckets: InternerBuckets,
}

impl StringInterner {
    #[must_use]
    pub fn with_capacity(bytes_hint: usize, symbols_hint: usize) -> Self {
        #[cfg(feature = "std")]
        let buckets = HashMap::with_capacity_and_hasher(symbols_hint, U64PassBuild::default());
        #[cfg(not(feature = "std"))]
        let buckets = BTreeMap::new();
        Self {
            buf: String::with_capacity(bytes_hint),
            spans: Vec::with_capacity(symbols_hint),
            next_in_bucket: Vec::with_capacity(symbols_hint),
            buckets,
        }
    }

    pub fn intern(&mut self, s: &str) -> SymId {
        let hash = fast_hash_bytes(s.as_bytes());
        let mut cur = self.buckets.get(&hash).copied().unwrap_or(u32::MAX);
        while cur != u32::MAX {
            if let Some(&(start, len)) = self.spans.get(cur as usize) {
                let st = start as usize;
                let en = st + (len as usize);
                if self.buf.as_bytes().get(st..en) == Some(s.as_bytes()) {
                    return SymId(cur);
                }
            }
            cur = self
                .next_in_bucket
                .get(cur as usize)
                .copied()
                .unwrap_or(u32::MAX);
        }

        let id = u32::try_from(self.spans.len())
            .ok()
            .filter(|&v| v < u32::MAX)
            .unwrap_or(u32::MAX - 1);
        let start = u32::try_from(self.buf.len()).unwrap_or(u32::MAX);
        let len = u32::try_from(s.len()).unwrap_or(u32::MAX);
        if id == u32::MAX - 1 || start == u32::MAX || start.checked_add(len).is_none() {
            return SymId(id);
        }
        self.buf.push_str(s);
        self.spans.push((start, len));
        let prev_head = self.buckets.insert(hash, id).unwrap_or(u32::MAX);
        self.next_in_bucket.push(prev_head);
        SymId(id)
    }

    /// Look up an already-interned string without mutating the arena.
    #[inline]
    #[must_use]
    pub fn get(&self, s: &str) -> Option<SymId> {
        let hash = fast_hash_bytes(s.as_bytes());
        let mut cur = self.buckets.get(&hash).copied().unwrap_or(u32::MAX);
        while cur != u32::MAX {
            if let Some(&(start, len)) = self.spans.get(cur as usize) {
                let st = start as usize;
                let en = st + (len as usize);
                if self.buf.as_bytes().get(st..en) == Some(s.as_bytes()) {
                    return Some(SymId(cur));
                }
            }
            cur = self
                .next_in_bucket
                .get(cur as usize)
                .copied()
                .unwrap_or(u32::MAX);
        }
        None
    }

    /// Iterate over all interned `(SymId, &str)` pairs in insertion order without allocation.
    #[inline]
    pub fn iter(&self) -> impl Iterator<Item = (SymId, &str)> {
        self.spans.iter().enumerate().map(|(idx, &(start, len))| {
            let st = start as usize;
            let en = st.saturating_add(len as usize);
            (SymId(idx as u32), self.buf.get(st..en).unwrap_or(""))
        })
    }

    #[inline]
    #[must_use]
    pub fn resolve(&self, id: SymId) -> &str {
        let Some(&(start, len)) = self.spans.get(id.0 as usize) else {
            return "";
        };
        let st = start as usize;
        let en = st.saturating_add(len as usize);
        self.buf.get(st..en).unwrap_or("")
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.spans.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.spans.is_empty()
    }

    #[must_use]
    pub fn arena_bytes(&self) -> usize {
        self.buf.len()
    }
}
