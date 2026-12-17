//! Bounded dirty-rectangle coalescer (`DirtyRectCoalescer`, `0` unsafe, `0` alloc).
//!
//! Clips every submitted rect against `(screen_w, screen_h)`, merges overlapping/adjacent
//! rectangles, and smoothly degrades to bounding-box union on saturation so every output
//! rectangle is mechanically guaranteed in-bounds.

use os_abi::constants::RING0_MAX_DIRTY_RECTS;
use os_abi::display_abi::DirtyRectV2;

#[inline]
const fn rects_touch_or_overlap(a: DirtyRectV2, b: DirtyRectV2) -> bool {
    a.x as u32 <= b.right()
        && b.x as u32 <= a.right()
        && a.y as u32 <= b.bottom()
        && b.y as u32 <= a.bottom()
}

#[inline]
const fn rect_union(a: DirtyRectV2, b: DirtyRectV2) -> DirtyRectV2 {
    let x0 = if a.x < b.x { a.x } else { b.x };
    let y0 = if a.y < b.y { a.y } else { b.y };
    let r = if a.right() > b.right() {
        a.right()
    } else {
        b.right()
    };
    let bot = if a.bottom() > b.bottom() {
        a.bottom()
    } else {
        b.bottom()
    };
    DirtyRectV2 {
        x: x0,
        y: y0,
        width: (r - x0 as u32) as u16,
        height: (bot - y0 as u32) as u16,
    }
}

/// Zero-heap dirty-rectangle damage coalescer bounded to `N <= RING0_MAX_DIRTY_RECTS`.
#[derive(Debug, Clone, Copy)]
pub struct DirtyRectCoalescer<const N: usize = RING0_MAX_DIRTY_RECTS> {
    screen_w: u16,
    screen_h: u16,
    rects: [DirtyRectV2; N],
    len: usize,
    total_merged: u64,
}

impl<const N: usize> DirtyRectCoalescer<N> {
    #[must_use]
    pub const fn new(screen_w: u16, screen_h: u16) -> Self {
        assert!(N > 0 && N <= RING0_MAX_DIRTY_RECTS);
        Self {
            screen_w,
            screen_h,
            rects: [DirtyRectV2 {
                x: 0,
                y: 0,
                width: 0,
                height: 0,
            }; N],
            len: 0,
            total_merged: 0,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn total_merged(&self) -> u64 {
        self.total_merged
    }

    #[must_use]
    pub fn as_slice(&self) -> &[DirtyRectV2] {
        &self.rects[..self.len]
    }

    /// Clip `raw` to screen bounds and coalesce into the pending damage set.
    pub fn push(&mut self, raw: DirtyRectV2) {
        let clipped = raw.clip(self.screen_w, self.screen_h);
        if clipped.is_empty() {
            return;
        }
        let mut i = 0usize;
        while i < self.len {
            if rects_touch_or_overlap(self.rects[i], clipped) {
                self.rects[i] = rect_union(self.rects[i], clipped);
                self.total_merged = self.total_merged.saturating_add(1);
                return;
            }
            i += 1;
        }
        if self.len < N {
            self.rects[self.len] = clipped;
            self.len += 1;
        } else {
            // Saturated: collapse into bounding box of slot 0..N to prevent unbounded lists.
            let mut bbox = clipped;
            let mut j = 0usize;
            while j < self.len {
                bbox = rect_union(bbox, self.rects[j]);
                j += 1;
            }
            self.rects[0] = bbox;
            self.len = 1;
            self.total_merged = self.total_merged.saturating_add(1);
        }
    }

    /// Drain all pending coalesced dirty rectangles into `out`, returning the count copied.
    pub fn drain_into(&mut self, out: &mut [DirtyRectV2]) -> usize {
        let take = self.len.min(out.len());
        let mut i = 0usize;
        while i < take {
            out[i] = self.rects[i];
            i += 1;
        }
        self.len = 0;
        take
    }
}
