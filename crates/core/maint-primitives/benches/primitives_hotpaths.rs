#[allow(dead_code)]
#[path = "../../../../benches/support/bench_harness.rs"]
mod common;

use common::BenchRunner;
use maint_primitives::{BinaryFuse8, BitSet64, CachePadded, EytzingerIndex, GermanStringArena};

fn main() {
    let mut runner = BenchRunner::new("maint-primitives");

    let keys_10k: Vec<u64> = (0..10_000u64)
        .map(|i| i.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x55AA_55AA)
        .collect();
    runner.run("binary_fuse8_build_10k", 3, 20, || {
        BinaryFuse8::build(&keys_10k).map_or(0, |f| f.heap_bytes())
    });

    if let Some(filter) = BinaryFuse8::build(&keys_10k) {
        let probes: Vec<u64> = (0..10_000u64)
            .map(|i| {
                if i % 2 == 0 {
                    keys_10k[(i as usize) % keys_10k.len()]
                } else {
                    i.wrapping_mul(0xbf58_476d_1ce4_e5b9).wrapping_add(17)
                }
            })
            .collect();
        runner.run_batched("binary_fuse8_10k_probes_zero_alloc", 5, 30, 5, || {
            let mut hits = 0usize;
            for &k in &probes {
                if filter.contains(k) {
                    hits += 1;
                }
            }
            hits
        });
    }

    let sorted_64k: Vec<u64> = (0..65_536u64).map(|i| i * 7 + 3).collect();
    let eytz = EytzingerIndex::from_sorted(&sorted_64k);
    let queries_1k: Vec<u64> = (0..1024u64)
        .map(|i| ((i.wrapping_mul(2654435761)) % 65_536) * 7 + 3)
        .collect();
    runner.run_batched("eytzinger_search_64k_zero_alloc", 5, 30, 10, || {
        let mut found = 0usize;
        for &q in &queries_1k {
            if eytz.find_orig_index(q).is_some() {
                found += 1;
            }
        }
        found
    });

    let mut bs = BitSet64::with_bits(65_536);
    for i in (0..65_536usize).step_by(13) {
        bs.set(i);
    }
    runner.run_batched("bitset64_filter_64k_zero_alloc", 5, 30, 20, || {
        let mut acc = 0usize;
        for idx in bs.iter_ones() {
            acc = acc.wrapping_add(idx);
        }
        acc ^ bs.count_ones()
    });

    let mut gs_arena = GermanStringArena::with_capacity(64 * 1024);
    let gs_items: Vec<_> = (0..10_000usize)
        .map(|i| {
            if i % 2 == 0 {
                gs_arena.push(&format!("op_{i:05}"))
            } else {
                gs_arena.push(&format!("kern.vfs://workspace/item_{i:05}.bin"))
            }
        })
        .collect();
    let mut gs_scratch = gs_items.clone();
    runner.run("german_string16_10k_eq_and_sort", 3, 20, || {
        gs_scratch.copy_from_slice(&gs_items);
        gs_scratch.sort_unstable_by(|&a, &b| gs_arena.cmp_pair(a, b));
        let mut matches = 0usize;
        for w in gs_scratch.windows(2) {
            if gs_arena.eq_pair(w[0], w[1]) {
                matches += 1;
            }
        }
        matches ^ gs_scratch.len()
    });

    let mut counters = [CachePadded::new(0u64); 8];
    runner.run_batched("cache_padded_counter_64k_zero_alloc", 5, 30, 10, || {
        for i in 0..65_536u64 {
            let slot = &mut counters[(i as usize) & 7];
            **slot = (**slot).wrapping_add(i);
        }
        *counters[0] ^ *counters[7]
    });
}
