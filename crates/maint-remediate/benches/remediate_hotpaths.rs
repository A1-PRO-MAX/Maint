#[allow(dead_code)]
#[path = "../../maint-core/benches/support/common.rs"]
mod common;

use common::BenchRunner;

fn main() {
    let mut runner = BenchRunner::new("maint-remediate");

    if let Ok(td) = tempfile::tempdir() {
        let pol = maint_core::config::Policy::default();
        for i in 0..120usize {
            let p = td.path().join(format!("blob_{i:03}.bin"));
            let tag = (i % 30) as u8;
            let mut data = vec![tag; 70 * 1024];
            data[35_000] = (i % 40) as u8;
            let _ = std::fs::write(&p, data);
        }
        let opts_blake3 = maint_remediate::dedup::DedupOpts {
            root: td.path().to_path_buf(),
            min_kb: 64,
            refs_clone: false,
            dry_run: true,
            ignore_hw_guard: false,
            cache_dir: None,
            ..Default::default()
        };
        runner.run("dedup_120_files_blake3", 2, 10, || {
            maint_remediate::dedup::run_dedup(&pol, &opts_blake3)
                .map(|r| r.duplicate_files)
                .unwrap_or(0)
        });
    }

    {
        use maint_remediate::dedup::{EdgeCacheIndex, EdgeCacheRecord};
        let entry_count = 40_000usize;
        let queries = 128usize;
        let mut records = Vec::with_capacity(entry_count);
        for i in 0..entry_count {
            let mut key = [0u8; 16];
            key[..8].copy_from_slice(&(i as u64).to_be_bytes());
            records.push(EdgeCacheRecord {
                path_hash128: key,
                len: 4096 + i as u64,
                mtime_ft: 100,
                edge_blake3: [0xABu8; 32],
            });
        }
        records.sort_unstable_by_key(|r| r.path_hash128);
        let idx = EdgeCacheIndex::from_records(records);
        runner.run_batched("mded05_edge_cache_lookup", 10, 40, 200, || {
            let mut hits = 0usize;
            for q in 0..queries {
                let mut needle = [0u8; 16];
                needle[..8].copy_from_slice(&(((q * 7919) % entry_count) as u64).to_be_bytes());
                if idx.lookup(needle).is_some() {
                    hits += 1;
                }
            }
            hits
        });
    }

    if let Ok(td) = tempfile::tempdir() {
        let tgt = td.path().join("target");
        let prof = tgt.join("x86_64-pc-windows-msvc").join("debug");
        let _ = std::fs::create_dir_all(prof.join(".fingerprint"));
        let _ = std::fs::create_dir_all(prof.join("deps"));
        let _ = std::fs::create_dir_all(prof.join("incremental"));
        for i in 0..40usize {
            let hash = format!("{i:016x}");
            let _ = std::fs::create_dir_all(
                prof.join(".fingerprint")
                    .join(format!("crate_{i:02}-{hash}")),
            );
            let _ = std::fs::write(
                prof.join("deps")
                    .join(format!("libcrate_{i:02}-{hash}.rlib")),
                vec![0x11u8; 4096],
            );
        }
        let pol = maint_core::config::Policy::default();
        let prune_opts = maint_remediate::autogc::cargo_pruner::NativeCargoPruneOpts {
            cap_mb: 1024,
            max_age_days: 14,
            force_age_prune: true,
            preserve_binaries: true,
            keep_incremental_sessions: 2,
            dry_run: true,
        };
        runner.run("native_cargo_pruner_fingerprint_graph", 3, 15, || {
            maint_remediate::autogc::cargo_pruner::prune_cargo_target_native(&pol, &tgt, prune_opts)
                .map(|r| r.protected_hashes + r.pruned_entries)
                .unwrap_or(0)
        });
    }
}
