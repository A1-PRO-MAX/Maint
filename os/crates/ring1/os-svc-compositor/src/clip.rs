//! Exact integer rectangle intersection and occluder subtraction (`0` unsafe, `0` alloc).
//!
//! Used by `CompositorScene` to guarantee that Layer 0/1 client surfaces NEVER overwrite any
//! pixel belonging to an active Layer 2 Trusted Approval overlay.

use os_abi::display_abi::DirtyRectV2;

/// Compute the intersection of two rectangles (returns empty rect if disjoint).
#[inline]
#[must_use]
pub const fn intersect_rect(a: DirtyRectV2, b: DirtyRectV2) -> DirtyRectV2 {
    if a.is_empty() || b.is_empty() {
        return DirtyRectV2 {
            x: 0,
            y: 0,
            width: 0,
            height: 0,
        };
    }
    let a_x0 = a.x as u32;
    let a_y0 = a.y as u32;
    let a_x1 = a.right();
    let a_y1 = a.bottom();
    let b_x0 = b.x as u32;
    let b_y0 = b.y as u32;
    let b_x1 = b.right();
    let b_y1 = b.bottom();

    let x0 = if a_x0 > b_x0 { a_x0 } else { b_x0 };
    let y0 = if a_y0 > b_y0 { a_y0 } else { b_y0 };
    let x1 = if a_x1 < b_x1 { a_x1 } else { b_x1 };
    let y1 = if a_y1 < b_y1 { a_y1 } else { b_y1 };
    if x1 <= x0 || y1 <= y0 {
        return DirtyRectV2 {
            x: 0,
            y: 0,
            width: 0,
            height: 0,
        };
    }
    DirtyRectV2 {
        x: x0 as u16,
        y: y0 as u16,
        width: (x1 - x0) as u16,
        height: (y1 - y0) as u16,
    }
}

/// Subtract an occluder rectangle `occ` from `src`, emitting `0..=4` pairwise-disjoint strips
/// whose union equals `src \ occ` and whose intersection with `occ` is mathematically empty.
#[must_use]
pub const fn subtract_occluder_rect(
    src: DirtyRectV2,
    occ: DirtyRectV2,
) -> ([DirtyRectV2; 4], usize) {
    let empty = DirtyRectV2 {
        x: 0,
        y: 0,
        width: 0,
        height: 0,
    };
    let mut out = [empty; 4];
    if src.is_empty() {
        return (out, 0);
    }
    let inter = intersect_rect(src, occ);
    if inter.is_empty() {
        out[0] = src;
        return (out, 1);
    }

    let mut count = 0usize;
    let sx0 = src.x as u32;
    let sy0 = src.y as u32;
    let sx1 = src.right();
    let sy1 = src.bottom();
    let ix0 = inter.x as u32;
    let inter_y0 = inter.y as u32;
    let ix1 = inter.right();
    let inter_y1 = inter.bottom();

    // 1. Top strip above occluder.
    if inter_y0 > sy0 {
        out[count] = DirtyRectV2 {
            x: sx0 as u16,
            y: sy0 as u16,
            width: (sx1 - sx0) as u16,
            height: (inter_y0 - sy0) as u16,
        };
        count += 1;
    }
    // 2. Bottom strip below occluder.
    if sy1 > inter_y1 {
        out[count] = DirtyRectV2 {
            x: sx0 as u16,
            y: inter_y1 as u16,
            width: (sx1 - sx0) as u16,
            height: (sy1 - inter_y1) as u16,
        };
        count += 1;
    }
    // 3. Left strip beside occluder (within vertical span `[inter_y0, inter_y1)`).
    if ix0 > sx0 {
        out[count] = DirtyRectV2 {
            x: sx0 as u16,
            y: inter_y0 as u16,
            width: (ix0 - sx0) as u16,
            height: (inter_y1 - inter_y0) as u16,
        };
        count += 1;
    }
    // 4. Right strip beside occluder (within vertical span `[inter_y0, inter_y1)`).
    if sx1 > ix1 {
        out[count] = DirtyRectV2 {
            x: ix1 as u16,
            y: inter_y0 as u16,
            width: (sx1 - ix1) as u16,
            height: (inter_y1 - inter_y0) as u16,
        };
        count += 1;
    }
    (out, count)
}
