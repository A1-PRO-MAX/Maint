//! Exact integer rectangle intersection and occluder subtraction (`OcclusionClipper`,
//! `0` unsafe, `0` alloc), delegating directly to `os_abi::display_geom::DirtyRectV2`.

use os_abi::display_abi::DirtyRectV2;

/// Canonical Ring 1 occlusion clipping facade delegating to `os-abi` SSOT geometry.
#[derive(Debug, Clone, Copy, Default)]
pub struct OcclusionClipper;

impl OcclusionClipper {
    #[inline(always)]
    #[must_use]
    pub const fn intersect(a: DirtyRectV2, b: DirtyRectV2) -> DirtyRectV2 {
        a.intersect(b)
    }

    #[inline(always)]
    #[must_use]
    pub const fn subtract_occluder(
        src: DirtyRectV2,
        occ: DirtyRectV2,
    ) -> ([DirtyRectV2; 4], usize) {
        src.subtract_occluder(occ)
    }
}

/// Compute the intersection of two rectangles via `os-abi` SSOT (returns empty rect if disjoint).
#[inline(always)]
#[must_use]
pub const fn intersect_rect(a: DirtyRectV2, b: DirtyRectV2) -> DirtyRectV2 {
    a.intersect(b)
}

/// Subtract an occluder rectangle `occ` from `src` via `os-abi` SSOT, emitting `0..=4` strips.
#[inline(always)]
#[must_use]
pub const fn subtract_occluder_rect(
    src: DirtyRectV2,
    occ: DirtyRectV2,
) -> ([DirtyRectV2; 4], usize) {
    src.subtract_occluder(occ)
}
