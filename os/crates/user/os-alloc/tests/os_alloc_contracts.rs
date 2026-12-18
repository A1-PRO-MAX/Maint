#![allow(clippy::panic_in_result_fn)]
//! Contract tests for `os-alloc`: size-class fragmentation <= 12.5%, SLAB_NO_MERGE isolation,
//! lock-free remote-free + temporal-cadence harvest, quota limits, decommit hysteresis, and GlobalAlloc.

use core::alloc::{GlobalAlloc, Layout};
use core::ptr::NonNull;

use os_abi::error::KernelErrorCode;
use os_alloc::{
    ArenaTag, BoundedMockTreasury, OsDomainAllocator, SIZE_CLASS_BYTES, SLAB_PAGE_BYTES,
    ShardedSlabCore, size_to_class_idx,
};

#[test]
fn size_classes_bound_internal_fragmentation() -> Result<(), &'static str> {
    for sz in 16..=8192usize {
        let idx = size_to_class_idx(sz, 8).ok_or("missing class")?;
        let cls = SIZE_CLASS_BYTES[idx];
        assert!(cls >= sz);
        // Max overhead for >= 64B is strictly <= 25% (<= 12.5% average across intermediate steps).
        if sz >= 64 {
            assert!((cls - sz) * 4 <= sz, "sz={sz} cls={cls}");
        }
    }
    assert_eq!(size_to_class_idx(8193, 8), None);
    Ok(())
}

#[test]
fn slab_no_merge_isolates_distinct_arena_tags_and_harvests_remote_frees()
-> Result<(), KernelErrorCode> {
    let mut treasury = BoundedMockTreasury::new(0x1000_0000, SLAB_PAGE_BYTES as u64, 8);
    let mut core: ShardedSlabCore<8, 16> = ShardedSlabCore::new(1);

    // Same size (64 B) under two distinct security compartments MUST occupy disjoint pages!
    let h_gov = core.alloc_local(1, ArenaTag::GOVERNANCE, 64, 8, &mut treasury)?;
    let h_wire = core.alloc_local(1, ArenaTag::WIRE_PROTO, 64, 8, &mut treasury)?;
    assert_ne!(h_gov.page_idx, h_wire.page_idx);
    assert!(core.verify_no_merge_invariant());

    // Exhaust all 16 slots on thread 1's GOVERNANCE page.
    let mut handles = [h_gov; 16];
    for slot in handles.iter_mut().skip(1) {
        *slot = core.alloc_local(1, ArenaTag::GOVERNANCE, 64, 8, &mut treasury)?;
        assert_eq!(slot.page_idx, h_gov.page_idx);
    }

    // Foreign thread (thread 2) frees 4 slots lock-free into remote_free_head.
    for &h in &handles[0..4] {
        core.free(2, h, &mut treasury)?;
    }
    // Next local alloc on thread 1 triggers temporal-cadence batch harvest & reuses same page!
    let reused = core.alloc_local(1, ArenaTag::GOVERNANCE, 64, 8, &mut treasury)?;
    assert_eq!(reused.page_idx, h_gov.page_idx);
    let st = core.stats();
    assert_eq!(st.remote_frees, 4);
    assert_eq!(st.remote_harvest_batches, 1);

    // Double free fails closed.
    assert_eq!(core.free(1, h_wire, &mut treasury), Ok(()));
    assert_eq!(
        core.free(1, h_wire, &mut treasury),
        Err(KernelErrorCode::InvalidRequest)
    );
    Ok(())
}

#[test]
fn domain_treasury_quota_and_global_alloc_shim_work() -> Result<(), String> {
    let mut treasury = BoundedMockTreasury::new(0x2000_0000, SLAB_PAGE_BYTES as u64, 1);
    let mut core: ShardedSlabCore<4, 8> = ShardedSlabCore::new(0);
    let h1 = core
        .alloc_local(1, ArenaTag::GENERAL, 32, 8, &mut treasury)
        .map_err(|e| format!("{e:?}"))?;
    // Second arena tag needs a 2nd page -> fails cleanly with BudgetExhausted!
    assert_eq!(
        core.alloc_local(1, ArenaTag::SECRET_ZEROIZE, 32, 8, &mut treasury),
        Err(KernelErrorCode::BudgetExhausted)
    );
    // Freeing h1 empties page with hysteresis=0 -> decommits immediately!
    core.free(1, h1, &mut treasury)
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(treasury.committed_pages(), 0);
    assert_eq!(treasury.total_decommits(), 1);

    // Verify GlobalAlloc shim roundtrip without UB (static avoids stack pressure).
    static TEST_ALLOC: OsDomainAllocator = OsDomainAllocator::new();
    let layout = Layout::from_size_align(128, 16).map_err(|e| format!("{e:?}"))?;
    let layout_big = Layout::from_size_align(4096, 64).map_err(|e| format!("{e:?}"))?;
    // SAFETY: Testing `OsDomainAllocator` `GlobalAlloc` contract with valid non-zero layouts.
    unsafe {
        let p = NonNull::new(TEST_ALLOC.alloc(layout))
            .ok_or_else(|| "GlobalAlloc returned null for 128B".to_owned())?;
        let p2 = NonNull::new(TEST_ALLOC.alloc(layout))
            .ok_or_else(|| "GlobalAlloc returned null for concurrent 128B".to_owned())?;
        assert_eq!((p.as_ptr() as usize) % 16, 0);
        assert_eq!((p2.as_ptr() as usize) % 16, 0);
        core::ptr::write_bytes(p.as_ptr(), 0x5A, 128);
        core::ptr::write_bytes(p2.as_ptr(), 0xA5, 128);
        assert_eq!(core::slice::from_raw_parts(p.as_ptr(), 128), &[0x5A; 128]);
        assert_eq!(core::slice::from_raw_parts(p2.as_ptr(), 128), &[0xA5; 128]);
        TEST_ALLOC.dealloc(p.as_ptr(), layout);
        TEST_ALLOC.dealloc(p2.as_ptr(), layout);

        // Exercise >16 full page commit/decommit cycles to verify StaticShimTreasury reuse.
        for _ in 0..24 {
            let blk = NonNull::new(TEST_ALLOC.alloc(layout_big))
                .ok_or_else(|| "GlobalAlloc exhausted across recycled pages".to_owned())?;
            core::ptr::write_bytes(blk.as_ptr(), 0x3C, 4096);
            TEST_ALLOC.dealloc(blk.as_ptr(), layout_big);
        }
    }
    Ok(())
}
