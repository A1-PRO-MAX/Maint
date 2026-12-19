//! Umbra-style 16-byte German Strings (`GermanString16`, CIDR 2020) backed by a contiguous `#![no_std]` byte arena.
//!
//! Invariants:
//! - Strings `<= 12` bytes store all UTF-8 bytes inline with zero heap allocations.
//! - Strings `> 12` bytes store a 4-byte inline prefix + `u64` byte offset into [`GermanStringArena`],
//!   short-circuiting >95% of non-equal comparisons in a single 64-bit `(len, prefix)` register compare.

use alloc::string::String;
use core::cmp::Ordering;

/// Maximum UTF-8 byte length stored completely inline inside [`GermanString16`].
pub const GERMAN_STR_INLINE_MAX: usize = 12;

/// Fixed 16-byte compact string handle (CIDR 2020 Umbra layout, `#![forbid(unsafe_code)]`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GermanString16 {
    len: u32,
    prefix: [u8; 4],
    tail_or_off: u64,
}

const _: () = assert!(core::mem::size_of::<GermanString16>() == 16);
const _: () = assert!(core::mem::align_of::<GermanString16>() == 8);

impl Default for GermanString16 {
    fn default() -> Self {
        Self::empty()
    }
}

impl GermanString16 {
    /// Empty inline string (`len == 0`, zero arena storage).
    #[inline]
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            len: 0,
            prefix: [0u8; 4],
            tail_or_off: 0,
        }
    }

    /// Construct an inline [`GermanString16`] directly when `s.len() <= 12` without an arena.
    #[inline]
    #[must_use]
    pub const fn try_from_inline(s: &str) -> Option<Self> {
        let b = s.as_bytes();
        if b.len() > GERMAN_STR_INLINE_MAX {
            return None;
        }
        let mut prefix = [0u8; 4];
        let mut tail = [0u8; 8];
        let mut i = 0usize;
        while i < b.len() {
            if i < 4 {
                prefix[i] = b[i];
            } else {
                tail[i - 4] = b[i];
            }
            i += 1;
        }
        Some(Self {
            len: b.len() as u32,
            prefix,
            tail_or_off: u64::from_le_bytes(tail),
        })
    }

    #[inline]
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    #[inline]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    #[must_use]
    pub const fn is_inline(&self) -> bool {
        (self.len as usize) <= GERMAN_STR_INLINE_MAX
    }

    /// 4-byte inline prefix (zero-padded when `len < 4`).
    #[inline]
    #[must_use]
    pub const fn prefix4(&self) -> [u8; 4] {
        self.prefix
    }

    /// Packed `(len, prefix)` 64-bit header for single-instruction equality rejection.
    #[inline]
    #[must_use]
    pub const fn head_u64(&self) -> u64 {
        let p = u32::from_le_bytes(self.prefix);
        (self.len as u64) | ((p as u64) << 32)
    }

    /// Copy inline bytes into a 12-byte stack buffer, returning the exact UTF-8 byte count.
    #[inline]
    #[must_use]
    pub const fn copy_inline_bytes(&self) -> ([u8; GERMAN_STR_INLINE_MAX], usize) {
        let mut out = [0u8; GERMAN_STR_INLINE_MAX];
        let tail = self.tail_or_off.to_le_bytes();
        out[0] = self.prefix[0];
        out[1] = self.prefix[1];
        out[2] = self.prefix[2];
        out[3] = self.prefix[3];
        out[4] = tail[0];
        out[5] = tail[1];
        out[6] = tail[2];
        out[7] = tail[3];
        out[8] = tail[4];
        out[9] = tail[5];
        out[10] = tail[6];
        out[11] = tail[7];
        let n = if (self.len as usize) <= GERMAN_STR_INLINE_MAX {
            self.len as usize
        } else {
            GERMAN_STR_INLINE_MAX
        };
        (out, n)
    }

    /// Arena byte offset for out-of-line strings (`None` when stored inline).
    #[inline]
    #[must_use]
    pub const fn arena_offset(&self) -> Option<usize> {
        if self.is_inline() {
            None
        } else {
            Some(self.tail_or_off as usize)
        }
    }

    #[inline]
    const fn from_arena_parts(len: u32, prefix: [u8; 4], offset: u64) -> Self {
        Self {
            len,
            prefix,
            tail_or_off: offset,
        }
    }
}

/// Contiguous UTF-8 slab backing out-of-line [`GermanString16`] values (`len > 12`).
#[derive(Debug, Default, Clone)]
pub struct GermanStringArena {
    text: String,
}

impl GermanStringArena {
    #[must_use]
    pub fn with_capacity(bytes: usize) -> Self {
        Self {
            text: String::with_capacity(bytes),
        }
    }

    #[inline]
    #[must_use]
    pub fn byte_len(&self) -> usize {
        self.text.len()
    }

    pub fn clear(&mut self) {
        self.text.clear();
    }

    /// Release excess backing capacity after batch ingestion to minimize resident memory.
    pub fn shrink_to_fit(&mut self) {
        self.text.shrink_to_fit();
    }

    /// Store `s` as a 16-byte [`GermanString16`]. Strings `<= 12` bytes consume zero arena bytes.
    #[must_use]
    pub fn push(&mut self, s: &str) -> GermanString16 {
        if let Some(inline) = GermanString16::try_from_inline(s) {
            return inline;
        }
        let mut cap = s.len().min(u32::MAX as usize);
        while cap > 0 && !s.is_char_boundary(cap) {
            cap -= 1;
        }
        let capped_str = &s[..cap];
        let raw = capped_str.as_bytes();
        let prefix = [raw[0], raw[1], raw[2], raw[3]];
        let offset = self.text.len() as u64;
        self.text.push_str(capped_str);
        GermanString16::from_arena_parts(cap as u32, prefix, offset)
    }

    /// Resolve an out-of-line [`GermanString16`] into a borrowed `&str` slice with zero UTF-8 revalidation.
    /// Returns `None` for inline strings (use [`Self::eq_str`] or [`GermanString16::copy_inline_bytes`])
    /// or corrupted out-of-bounds handles.
    #[inline]
    #[must_use]
    pub fn get_out_of_line(&self, handle: GermanString16) -> Option<&str> {
        let off = handle.arena_offset()?;
        let end = off.checked_add(handle.len())?;
        self.text.get(off..end)
    }

    #[inline]
    fn get_out_of_line_bytes(&self, handle: GermanString16) -> Option<&[u8]> {
        let off = handle.arena_offset()?;
        let end = off.checked_add(handle.len())?;
        self.text.as_bytes().get(off..end)
    }

    /// Fast equality against a borrowed `&str` using length + 4-byte prefix short-circuiting.
    #[inline]
    #[must_use]
    pub fn eq_str(&self, handle: GermanString16, other: &str) -> bool {
        let ob = other.as_bytes();
        if handle.len() != ob.len() {
            return false;
        }
        if ob.is_empty() {
            return true;
        }
        if handle.is_inline() {
            let (buf, n) = handle.copy_inline_bytes();
            return &buf[..n] == ob;
        }
        // Length > 12 implies `ob.len() >= 4`.
        if handle.prefix != [ob[0], ob[1], ob[2], ob[3]] {
            return false;
        }
        self.get_out_of_line_bytes(handle).is_some_and(|b| b == ob)
    }

    /// Fast equality between two [`GermanString16`] values from this arena.
    #[inline]
    #[must_use]
    pub fn eq_pair(&self, a: GermanString16, b: GermanString16) -> bool {
        if a.head_u64() != b.head_u64() {
            return false;
        }
        if a.is_inline() {
            return a.tail_or_off == b.tail_or_off;
        }
        if a.tail_or_off == b.tail_or_off {
            return true;
        }
        match (self.get_out_of_line_bytes(a), self.get_out_of_line_bytes(b)) {
            (Some(sa), Some(sb)) => sa == sb,
            _ => false,
        }
    }

    /// Fast lexicographical ordering using 4-byte big-endian prefix comparison before arena deref.
    #[inline]
    #[must_use]
    pub fn cmp_pair(&self, a: GermanString16, b: GermanString16) -> Ordering {
        let pa = u32::from_be_bytes(a.prefix);
        let pb = u32::from_be_bytes(b.prefix);
        if pa != pb {
            return pa.cmp(&pb);
        }
        if a.is_inline() && b.is_inline() {
            let (ba, na) = a.copy_inline_bytes();
            let (bb, nb) = b.copy_inline_bytes();
            return ba[..na].cmp(&bb[..nb]);
        }
        let sa = if a.is_inline() {
            None
        } else {
            self.get_out_of_line_bytes(a)
        };
        let sb = if b.is_inline() {
            None
        } else {
            self.get_out_of_line_bytes(b)
        };
        let (ba, na) = a.copy_inline_bytes();
        let (bb, nb) = b.copy_inline_bytes();
        let left = sa.unwrap_or(&ba[..na]);
        let right = sb.unwrap_or(&bb[..nb]);
        left.cmp(right)
    }
}
