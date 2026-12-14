//! Formal verification harnesses (`#[cfg(kani)]`) and 200-seed Deterministic Simulation Tests
//! (`#[cfg(test)]`) for the OS-agnostic Data Domain (`maint-data`).

#[cfg(kani)]
mod kani_proofs {
    use crate::framing::{
        crc32c, crc32c_update, decode_framed_records_recovering, encode_framed_record_with_flags,
    };
    use crate::upcast::{MAX_UPCAST_HOPS, validate_upcast_transition};

    #[kani::proof]
    #[kani::unwind(8)]
    fn kani_crc32c_streaming_associative_split() {
        let buf: [u8; 4] = kani::any();
        let split: usize = kani::any();
        kani::assume(split <= buf.len());
        let whole = crc32c(&buf);
        let inc = crc32c_update(crc32c(&buf[..split]), &buf[split..]);
        assert!(whole == inc);
    }

    #[kani::proof]
    #[kani::unwind(24)]
    fn kani_framed_record_roundtrip_and_partition_conservation() {
        let schema_version: u16 = kani::any();
        let flags: u16 = kani::any();
        let payload_arr: [u8; 3] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= payload_arr.len());
        let payload = &payload_arr[..len];

        let encoded = encode_framed_record_with_flags(schema_version, flags, payload);
        assert!(encoded.is_ok());
        if let Ok(bytes) = encoded {
            let full = decode_framed_records_recovering(&bytes);
            assert!(full.records.len() == 1);
            assert!(full.valid_prefix_bytes == bytes.len());
            assert!(full.truncated_tail_bytes == 0);
            assert!(full.stop_reason.is_none());
            assert!(full.records[0].schema_version == schema_version);
            assert!(full.records[0].flags == flags);
            assert!(full.records[0].payload.as_slice() == payload);

            // Any strict prefix truncation must recover cleanly with exact byte conservation.
            let cut: usize = kani::any();
            kani::assume(cut < bytes.len());
            let trunc = decode_framed_records_recovering(&bytes[..cut]);
            assert!(trunc.valid_prefix_bytes + trunc.truncated_tail_bytes == cut);
            assert!(trunc.records.is_empty());
        }
    }

    #[kani::proof]
    fn kani_upcaster_chain_strict_monotonic_and_bounded_hops() {
        let cur: u32 = kani::any();
        let next: u32 = kani::any();
        let target: u32 = kani::any();
        let hops: usize = kani::any();
        let res = validate_upcast_transition(cur, next, target, hops);
        let expected_ok = cur <= target && hops < MAX_UPCAST_HOPS && next > cur && next <= target;
        assert!(res.is_ok() == expected_ok);
    }
}

#[cfg(test)]
mod dst_tests {
    use crate::atomic_json::AtomicJsonStore;
    use crate::dst::{FaultInjectFs, FaultSchedule};
    use crate::framing::{decode_framed_records_recovering, encode_framed_record};
    use crate::lkg_ring::LkgRingStore;
    use serde::{Deserialize, Serialize};
    use std::path::PathBuf;

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct SimConfigDoc {
        rev: u32,
        tag: String,
    }

    #[test]
    fn dst_lkg_ring_and_atomic_json_200_seeds() {
        let ring = LkgRingStore::<SimConfigDoc>::in_dir(PathBuf::from("/sim/lkg"), "policy", 3);
        let atomic = AtomicJsonStore::<SimConfigDoc>::new(PathBuf::from("/sim/state/doc.json"));

        for seed in 1..=200_u64 {
            // Seed clean baseline v1 first, then apply hostile crash/torn-write schedule.
            let fs = FaultInjectFs::new(FaultSchedule {
                seed,
                torn_write_pct: 35,
                bitflip_pct: 0,
                io_denied_pct: 20,
            });
            let mut initialized_lkg = false;
            let mut initialized_atomic = false;

            for rev in 1..=12_u32 {
                let doc = SimConfigDoc {
                    rev,
                    tag: format!("seed-{seed}-rev-{rev}"),
                };
                if ring.commit_with_fs(&fs, &doc).is_ok() {
                    initialized_lkg = true;
                }
                if initialized_lkg {
                    let loaded = ring.load_latest_valid_with_fs(&fs);
                    assert!(
                        loaded.is_some(),
                        "seed={seed} rev={rev}: LkgRingStore lost all valid generations under crash injection!"
                    );
                    if let Some(v) = loaded {
                        assert!(v.rev >= 1 && v.rev <= rev);
                    }
                }

                if atomic.save_with_fs(&fs, &doc).is_ok() {
                    initialized_atomic = true;
                }
                if initialized_atomic {
                    let loaded = atomic.load_optional_with_fs(&fs);
                    assert!(
                        loaded.is_some(),
                        "seed={seed} rev={rev}: AtomicJsonStore exposed torn/corrupt document!"
                    );
                    if let Some(v) = loaded {
                        assert!(v.rev >= 1 && v.rev <= rev);
                    }
                }
            }
        }
    }

    #[test]
    fn dst_lkg_ring_recovers_previous_generation_under_primary_bitflip() {
        let ring = LkgRingStore::<SimConfigDoc>::in_dir(PathBuf::from("/sim/lkg"), "network", 3);
        let fs = FaultInjectFs::new(FaultSchedule::clean(7));
        assert!(
            ring.commit_with_fs(
                &fs,
                &SimConfigDoc {
                    rev: 1,
                    tag: "v1".to_owned(),
                },
            )
            .is_ok()
        );
        assert!(
            ring.commit_with_fs(
                &fs,
                &SimConfigDoc {
                    rev: 2,
                    tag: "v2".to_owned(),
                },
            )
            .is_ok()
        );
        // Inject raw corruption directly onto primary generation
        assert!(
            fs.write_raw(&ring.latest_path(), b"{corrupted-by-bitflip")
                .is_ok()
        );
        assert_eq!(
            ring.load_latest_valid_with_fs(&fs).map(|d| d.rev),
            Some(1),
            "must fail over cleanly to intact prev1 generation"
        );
    }

    #[test]
    fn fuzz_seed_regression_smoke() {
        let valid = encode_framed_record(1, br#"{"ok":true}"#).unwrap_or_default();
        let seeds: &[&[u8]] = &[
            b"",
            b"MFR",
            b"MFR1\x00\x00\x01\x00\xff\xff\xff\xff",
            b"BAD!\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
            &valid,
        ];
        for seed in seeds {
            let rec = decode_framed_records_recovering(seed);
            assert_eq!(
                rec.valid_prefix_bytes + rec.truncated_tail_bytes,
                seed.len()
            );
        }
    }
}
