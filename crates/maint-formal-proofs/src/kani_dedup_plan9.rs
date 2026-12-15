//! Shard 3 Kani symbolic proofs: `maint-remediate/dedup` & Plan 9 / ABI invariants (2 migrated + expanded in v3.20).

use maint_remediate::dedup::{
    EdgeCacheRecord, build_edge_bucket_bounds, for_each_merged_edge_record,
};

#[kani::proof]
#[kani::unwind(260)]
fn kani_edge_bucket_bounds_monotonic_and_complete() {
    let mut recs = [EdgeCacheRecord {
        path_hash128: [0u8; 16],
        len: 0,
        mtime_ft: 0,
        edge_blake3: [0u8; 32],
    }; 2];
    let b0: u8 = kani::any();
    let b1: u8 = kani::any();
    kani::assume(b0 <= b1);
    recs[0].path_hash128[0] = b0;
    recs[1].path_hash128[0] = b1;

    let bounds = build_edge_bucket_bounds(&recs);
    assert!(bounds[0] == 0);
    assert!(bounds[256] == 2);
    let idx: usize = kani::any();
    kani::assume(idx < 256);
    assert!(bounds[idx] <= bounds[idx + 1]);
}

#[kani::proof]
#[kani::unwind(6)]
fn kani_merged_edge_record_sorted_unique_updates_precedence() {
    let k_e0: u8 = kani::any();
    let k_e1: u8 = kani::any();
    let k_u0: u8 = kani::any();
    let k_u1: u8 = kani::any();
    kani::assume(k_e0 < k_e1 && k_u0 < k_u1);

    let make = |k: u8, tag: u64| EdgeCacheRecord {
        path_hash128: [k, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        len: tag,
        mtime_ft: 0,
        edge_blake3: [0u8; 32],
    };
    let existing = [make(k_e0, 1), make(k_e1, 1)];
    let updates = [make(k_u0, 2), make(k_u1, 2)];

    let mut out_keys = [0u8; 4];
    let mut out_tags = [0u64; 4];
    let mut count = 0usize;
    for_each_merged_edge_record(&existing, &updates, |r| {
        out_keys[count] = r.path_hash128[0];
        out_tags[count] = r.len;
        count += 1;
    });

    assert!((2..=4).contains(&count));
    for i in 1..count {
        assert!(out_keys[i - 1] < out_keys[i]);
    }
    for i in 0..count {
        if out_keys[i] == k_u0 || out_keys[i] == k_u1 {
            assert!(out_tags[i] == 2);
        }
    }
}
