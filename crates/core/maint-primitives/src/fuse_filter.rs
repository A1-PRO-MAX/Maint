//! `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` 8-bit Binary Fuse Filter
//! (Graf & Lemire, *Binary Fuse Filters: Fast and Smaller Than Xor Filters*, ACM JEA 2022).
//!
//! Achieves ~9.04 bits/key (~1.13 bytes/key), `< 0.39%` false-positive rate, `0%` false-negative rate,
//! `O(N)` peeling construction, and fixed 3-probe `O(1)` membership queries without pointer chasing.

use alloc::vec;
use alloc::vec::Vec;

use crate::stats::{floor_f64, ln_f64};

const BINARY_FUSE8_MAGIC: [u8; 4] = *b"BF08";
const BINARY_FUSE8_VERSION: u16 = 1;
const MAX_SEED_RETRIES: u64 = 128;

#[inline]
const fn murmur64(mut h: u64) -> u64 {
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    h = h.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    h ^ (h >> 33)
}

#[inline]
const fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

#[inline]
const fn mix_hash(key: u64, seed: u64) -> u64 {
    murmur64(key.wrapping_add(seed))
}

#[inline]
const fn fingerprint8(hash: u64) -> u8 {
    (hash ^ (hash >> 32)) as u8
}

#[inline]
const fn mul_high_u64(a: u64, b: u64) -> u64 {
    ((a as u128).wrapping_mul(b as u128) >> 64) as u64
}

fn calculate_segment_length(size: usize) -> u32 {
    if size <= 1 {
        return 4;
    }
    let ln_n = ln_f64(size as f64);
    let ln_base = ln_f64(3.33);
    if ln_base <= 0.0 {
        return 4;
    }
    let exp = floor_f64(ln_n / ln_base + 2.25);
    let shift = if exp < 2.0 {
        2u32
    } else if exp > 18.0 {
        18u32
    } else {
        exp as u32
    };
    1u32 << shift
}

fn calculate_size_factor(size: usize) -> f64 {
    if size <= 2 {
        return 1.5;
    }
    let ln_n = ln_f64(size as f64);
    if ln_n <= 0.0 {
        return 1.5;
    }
    let ln_1m = ln_f64(1_000_000.0);
    let factor = 0.875 + 0.25 * (ln_1m / ln_n);
    factor.clamp(1.125, 2.0)
}

/// Static immutable 8-bit Binary Fuse Filter for O(1) negative-lookup short-circuiting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinaryFuse8 {
    seed: u64,
    segment_length: u32,
    segment_length_mask: u32,
    segment_count: u32,
    segment_count_length: u32,
    fingerprints: Vec<u8>,
}

impl BinaryFuse8 {
    /// Construct a [`BinaryFuse8`] filter from `keys` (duplicates handled safely).
    ///
    /// Returns `Some(empty_filter)` for empty input (always returns `false` on [`Self::contains`]),
    /// or `None` only if peeling fails after `MAX_SEED_RETRIES` or dimensions overflow `u32`.
    #[must_use]
    pub fn build(keys: &[u64]) -> Option<Self> {
        if keys.len() <= 1 {
            return Self::build_from_unique(keys);
        }
        let mut uniq = keys.to_vec();
        uniq.sort_unstable();
        uniq.dedup();
        Self::build_from_unique(&uniq)
    }

    /// Construct a [`BinaryFuse8`] filter from a caller-deduplicated slice of keys.
    #[must_use]
    pub fn build_from_unique(uniq: &[u64]) -> Option<Self> {
        let size = uniq.len();
        if size == 0 {
            return Some(Self {
                seed: 0,
                segment_length: 0,
                segment_length_mask: 0,
                segment_count: 0,
                segment_count_length: 0,
                fingerprints: Vec::new(),
            });
        }
        if size == 1 {
            // Single key maps into 3 strictly disjoint 4-slot segments ([0..4), [4..8), [8..12)),
            // so peeling always succeeds in O(1) on the first seed with zero auxiliary buffers.
            const SEG_LEN: u32 = 4;
            const SEG_MASK: u32 = 3;
            const SEG_COUNT: u32 = 3;
            const SEG_COUNT_LEN: u32 = 4;
            let mut rng_state = 0x726b_2b9d_438b_9d4d_u64 ^ 1;
            let seed = splitmix64(&mut rng_state);
            let h = mix_hash(uniq[0], seed);
            let (h0, _h1, _h2) = Self::three_slots(h, SEG_LEN, SEG_MASK, SEG_COUNT_LEN);
            let mut fingerprints = vec![0u8; 12];
            fingerprints[h0] = fingerprint8(h);
            return Some(Self {
                seed,
                segment_length: SEG_LEN,
                segment_length_mask: SEG_MASK,
                segment_count: SEG_COUNT,
                segment_count_length: SEG_COUNT_LEN,
                fingerprints,
            });
        }

        let segment_length = calculate_segment_length(size);
        let segment_length_mask = segment_length.saturating_sub(1);
        let seg_len_usize = segment_length as usize;
        let factor = calculate_size_factor(size);
        let raw_cap = ((size as f64) * factor) as usize;
        let padded_cap = raw_cap.saturating_add(seg_len_usize).saturating_sub(1);
        let mut segment_count = (padded_cap / seg_len_usize).max(3);
        let mut array_len = segment_count.checked_mul(seg_len_usize)?;
        if array_len < size.saturating_add(2 * seg_len_usize) {
            segment_count = segment_count.saturating_add(1);
            array_len = segment_count.checked_mul(seg_len_usize)?;
        }
        let segment_count_u32 = u32::try_from(segment_count).ok()?;
        let segment_count_length = segment_count_u32
            .checked_sub(2)?
            .checked_mul(segment_length)?;
        if segment_count_length == 0 {
            return None;
        }

        let mut t2count = vec![0u32; array_len];
        let mut t2hash = vec![0u64; array_len];
        let mut alone = Vec::with_capacity(array_len);
        let mut reverse_hash = Vec::with_capacity(size);
        let mut reverse_slot = Vec::with_capacity(size);
        let mut rng_state = 0x726b_2b9d_438b_9d4d_u64 ^ (size as u64);

        for _attempt in 0..MAX_SEED_RETRIES {
            let seed = splitmix64(&mut rng_state);
            t2count.fill(0);
            t2hash.fill(0);
            alone.clear();
            reverse_hash.clear();
            reverse_slot.clear();

            for &key in uniq {
                let h = mix_hash(key, seed);
                let (h0, h1, h2) =
                    Self::three_slots(h, segment_length, segment_length_mask, segment_count_length);
                t2count[h0] = t2count[h0].saturating_add(1);
                t2hash[h0] ^= h;
                t2count[h1] = t2count[h1].saturating_add(1);
                t2hash[h1] ^= h;
                t2count[h2] = t2count[h2].saturating_add(1);
                t2hash[h2] ^= h;
            }

            for (slot, &cnt) in t2count.iter().enumerate() {
                if cnt == 1 {
                    alone.push(slot as u32);
                }
            }

            let mut cursor = 0usize;
            while cursor < alone.len() {
                let slot = alone[cursor] as usize;
                cursor += 1;
                if t2count[slot] != 1 {
                    continue;
                }
                let h = t2hash[slot];
                let (h0, h1, h2) =
                    Self::three_slots(h, segment_length, segment_length_mask, segment_count_length);
                reverse_hash.push(h);
                reverse_slot.push(slot as u32);
                for s in [h0, h1, h2] {
                    t2hash[s] ^= h;
                    t2count[s] = t2count[s].saturating_sub(1);
                    if t2count[s] == 1 {
                        alone.push(s as u32);
                    }
                }
            }

            if reverse_hash.len() == size {
                let mut fingerprints = vec![0u8; array_len];
                for idx in (0..size).rev() {
                    let h = reverse_hash[idx];
                    let found = reverse_slot[idx] as usize;
                    let (h0, h1, h2) = Self::three_slots(
                        h,
                        segment_length,
                        segment_length_mask,
                        segment_count_length,
                    );
                    let xor_other = if found == h0 {
                        fingerprints[h1] ^ fingerprints[h2]
                    } else if found == h1 {
                        fingerprints[h0] ^ fingerprints[h2]
                    } else {
                        fingerprints[h0] ^ fingerprints[h1]
                    };
                    fingerprints[found] = fingerprint8(h) ^ xor_other;
                }
                return Some(Self {
                    seed,
                    segment_length,
                    segment_length_mask,
                    segment_count: segment_count_u32,
                    segment_count_length,
                    fingerprints,
                });
            }
        }
        None
    }

    #[inline]
    fn three_slots(
        hash: u64,
        segment_length: u32,
        segment_length_mask: u32,
        segment_count_length: u32,
    ) -> (usize, usize, usize) {
        let hi = mul_high_u64(hash, u64::from(segment_count_length)) as usize;
        let seg_len = segment_length as usize;
        let mask = segment_length_mask as usize;
        let h0 = hi;
        let h1 = (h0 + seg_len) ^ (((hash >> 18) as usize) & mask);
        let h2 = (h0 + 2 * seg_len) ^ ((hash as usize) & mask);
        (h0, h1, h2)
    }

    /// O(1) membership test: guaranteed zero false negatives for every key passed to [`Self::build`].
    #[inline]
    #[must_use]
    pub fn contains(&self, key: u64) -> bool {
        if self.fingerprints.is_empty() || self.segment_count_length == 0 {
            return false;
        }
        let h = mix_hash(key, self.seed);
        let (h0, h1, h2) = Self::three_slots(
            h,
            self.segment_length,
            self.segment_length_mask,
            self.segment_count_length,
        );
        let Some(&f0) = self.fingerprints.get(h0) else {
            return false;
        };
        let Some(&f1) = self.fingerprints.get(h1) else {
            return false;
        };
        let Some(&f2) = self.fingerprints.get(h2) else {
            return false;
        };
        (f0 ^ f1 ^ f2) == fingerprint8(h)
    }

    /// Number of fingerprint slots allocated in this filter.
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.fingerprints.len()
    }

    /// True if constructed from an empty key set.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.fingerprints.is_empty()
    }

    /// Heap footprint in bytes of the backing fingerprint table.
    #[inline]
    #[must_use]
    pub fn heap_bytes(&self) -> usize {
        self.fingerprints.len()
    }

    /// Serialize into a compact deterministic binary representation (`26 + len` bytes).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(26 + self.fingerprints.len());
        out.extend_from_slice(&BINARY_FUSE8_MAGIC);
        out.extend_from_slice(&BINARY_FUSE8_VERSION.to_le_bytes());
        out.extend_from_slice(&self.seed.to_le_bytes());
        out.extend_from_slice(&self.segment_length.to_le_bytes());
        out.extend_from_slice(&self.segment_count.to_le_bytes());
        out.extend_from_slice(&(self.fingerprints.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.fingerprints);
        out
    }

    /// Deserialize from bytes emitted by [`Self::to_bytes`], rejecting malformed headers safely.
    #[must_use]
    pub fn from_bytes(raw: &[u8]) -> Option<Self> {
        if raw.len() < 26 || raw[0..4] != BINARY_FUSE8_MAGIC {
            return None;
        }
        let ver = u16::from_le_bytes([raw[4], raw[5]]);
        if ver != BINARY_FUSE8_VERSION {
            return None;
        }
        let seed = u64::from_le_bytes([
            raw[6], raw[7], raw[8], raw[9], raw[10], raw[11], raw[12], raw[13],
        ]);
        let segment_length = u32::from_le_bytes([raw[14], raw[15], raw[16], raw[17]]);
        let segment_count = u32::from_le_bytes([raw[18], raw[19], raw[20], raw[21]]);
        let fp_len = u32::from_le_bytes([raw[22], raw[23], raw[24], raw[25]]) as usize;
        if raw.len() != 26usize.checked_add(fp_len)? {
            return None;
        }
        if fp_len == 0 {
            return Some(Self {
                seed: 0,
                segment_length: 0,
                segment_length_mask: 0,
                segment_count: 0,
                segment_count_length: 0,
                fingerprints: Vec::new(),
            });
        }
        if !segment_length.is_power_of_two() || segment_count < 3 {
            return None;
        }
        let expected_len = (segment_count as usize).checked_mul(segment_length as usize)?;
        if expected_len != fp_len {
            return None;
        }
        let segment_count_length = segment_count.checked_sub(2)?.checked_mul(segment_length)?;
        Some(Self {
            seed,
            segment_length,
            segment_length_mask: segment_length.saturating_sub(1),
            segment_count,
            segment_count_length,
            fingerprints: raw[26..].to_vec(),
        })
    }
}
