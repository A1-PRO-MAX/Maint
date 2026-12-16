use maint_data_core::{
    ColumnarTelemetryBatch, CoreFnUpcaster, CoreUpcasterChain, FrameStopReason, ObjectMetaV1,
    ObjectMutability, ReplicaTier, VersionedEnvelope, ZnsPlacementHint, crc32c, crc32c_scalar_ref,
    crc32c_update, decode_dict_rle_u16, decode_f32_gorilla, decode_f64_gorilla,
    decode_framed_records_recovering, decode_telemetry_stream_mfr1, decode_timestamps_dod,
    encode_dict_rle_u16, encode_f32_gorilla, encode_f64_gorilla, encode_framed_record_core,
    encode_telemetry_block_mfr1, encode_timestamps_dod, for_each_framed_record_recovering,
    validate_upcast_transition,
};
use serde_json::json;

#[test]
fn crc32c_and_mfr1_framing_roundtrip_on_core() {
    assert_eq!(crc32c(b""), 0);
    assert_eq!(crc32c(b"123456789"), 0xE306_9283);
    assert_eq!(crc32c_update(crc32c(b"1234"), b"56789"), 0xE306_9283);

    let f1 = encode_framed_record_core(1, 0, b"hello-kernel").unwrap_or_default();
    let rec = decode_framed_records_recovering(&f1);
    assert_eq!(rec.records.len(), 1);
    assert_eq!(rec.records[0].payload, b"hello-kernel");
    assert_eq!(rec.stop_reason, None);

    // Slicing-by-8 equivalence across unaligned slices and lengths 0..257.
    let mut sample = Vec::with_capacity(260);
    for i in 0..260u32 {
        sample.push((i.wrapping_mul(37).wrapping_add(13)) as u8);
    }
    for start in 0..8 {
        for len in 0..=128 {
            let slice = &sample[start..start + len];
            assert_eq!(
                crc32c_update(0x1234_5678, slice),
                crc32c_scalar_ref(0x1234_5678, slice),
                "mismatch at start={start} len={len}"
            );
        }
    }

    // Zero-copy streaming frame recovery matches allocating decoder identically.
    let mut stream = f1.clone();
    let f2 = encode_framed_record_core(2, 5, b"second-frame-payload").unwrap_or_default();
    stream.extend_from_slice(&f2);
    stream.extend_from_slice(&f1[..f1.len() - 3]); // torn tail
    let alloc_rec = decode_framed_records_recovering(&stream);
    let mut borrowed_payloads: Vec<&[u8]> = Vec::new();
    let summary = for_each_framed_record_recovering(&stream, |frame| {
        borrowed_payloads.push(frame.payload);
    });
    assert_eq!(summary.valid_records, 2);
    assert_eq!(summary.valid_prefix_bytes, alloc_rec.valid_prefix_bytes);
    assert_eq!(summary.truncated_tail_bytes, alloc_rec.truncated_tail_bytes);
    assert_eq!(summary.stop_reason, Some(FrameStopReason::TornPayload));
    assert_eq!(
        borrowed_payloads,
        vec![
            b"hello-kernel".as_slice(),
            b"second-frame-payload".as_slice()
        ]
    );
}

#[test]
fn core_upcaster_chain_enforces_strict_monotonic_transitions() {
    assert!(validate_upcast_transition(1, 2, 3, 0).is_ok());
    assert!(validate_upcast_transition(3, 4, 2, 0).is_err());
    assert!(validate_upcast_transition(1, 1, 2, 0).is_err());

    let mut chain = CoreUpcasterChain::new();
    assert!(
        chain
            .register(CoreFnUpcaster::new("obj", 1, 2, |mut v| {
                if let Some(m) = v.as_object_mut() {
                    m.insert("v".into(), json!(2));
                }
                Ok(v)
            }))
            .is_ok()
    );
    let out = chain.upcast_to(VersionedEnvelope::new(1, "obj", json!({})), 2);
    assert_eq!(out.ok().map(|r| r.envelope.schema_version), Some(2));
}

#[test]
fn object_meta_v1_validates_ttl_and_zns_placement_handles() {
    let handle = ObjectMetaV1::recommended_placement_handle(
        ReplicaTier::R1Single,
        ObjectMutability::EphemeralScratch,
        true,
    );
    let meta = ObjectMetaV1 {
        blake3_oid: [0xAB; 32],
        owner_principal_hash: 0xDEAD_BEEF,
        schema_id: 7,
        byte_len: 4096,
        created_epoch_secs: 1_000,
        ttl_epoch_secs: 1_600,
        gen_epoch: 1,
        placement: ZnsPlacementHint {
            placement_handle: handle,
            replica_tier: ReplicaTier::R1Single,
            mutability: ObjectMutability::EphemeralScratch,
        },
    };
    assert!(meta.is_valid());
    assert!(!meta.is_expired_at(1_599));
    assert!(meta.is_expired_at(1_600));
    assert_eq!(
        ReplicaTier::from_u8(meta.placement.replica_tier.as_u8()),
        Some(ReplicaTier::R1Single)
    );
}

#[test]
fn columnar_mcol1_gorilla_dod_and_dict_rle_roundtrip_achieves_high_compression() {
    // 1. Edge cases for Gorilla f64/f32 including -0.0, subnormals, NaN payloads, infinities.
    let f64_edge = [
        0.0f64,
        -0.0,
        f64::MIN_POSITIVE,
        f64::from_bits(1),
        f64::INFINITY,
        f64::NEG_INFINITY,
        f64::from_bits(0x7ff8_0000_0000_0042),
        42.125,
        42.125,
    ];
    let enc64 = encode_f64_gorilla(&f64_edge);
    let dec64 = decode_f64_gorilla(&enc64, f64_edge.len()).unwrap_or_default();
    assert_eq!(dec64.len(), f64_edge.len());
    for (a, b) in f64_edge.iter().zip(dec64.iter()) {
        assert_eq!(a.to_bits(), b.to_bits());
    }

    let f32_edge = [0.0f32, -0.0, f32::from_bits(1), 55.25, 55.25, f32::INFINITY];
    let enc32 = encode_f32_gorilla(&f32_edge);
    let dec32 = decode_f32_gorilla(&enc32, f32_edge.len()).unwrap_or_default();
    for (a, b) in f32_edge.iter().zip(dec32.iter()) {
        assert_eq!(a.to_bits(), b.to_bits());
    }

    // 2. Realistic 3072-row telemetry batch (typical 10-minute host trend).
    let n = 3072usize;
    let mut batch = ColumnarTelemetryBatch {
        timestamps_sec: Vec::with_capacity(n),
        mem_used_pct: Vec::with_capacity(n),
        commit_pct: Vec::with_capacity(n),
        paged_pool_mb: Vec::with_capacity(n),
        nonpaged_pool_mb: Vec::with_capacity(n),
        top_driver: Vec::with_capacity(n),
    };
    let drivers = ["ntfs.sys", "nvlddmkm.sys", "dxgkrnl.sys", "tcpip.sys"];
    for i in 0..n {
        let jitter = if i % 97 == 0 { 1 } else { 0 };
        batch
            .timestamps_sec
            .push(1_760_000_000i64 + (i as i64) * 600 + jitter);
        batch.mem_used_pct.push(48.0 + ((i / 16) % 8) as f32 * 0.25);
        batch.commit_pct.push(52.5 + ((i / 32) % 6) as f32 * 0.5);
        batch
            .paged_pool_mb
            .push(640.0 + ((i / 64) % 4) as f32 * 2.0);
        batch
            .nonpaged_pool_mb
            .push(280.0 + ((i / 64) % 4) as f32 * 1.0);
        batch
            .top_driver
            .push(drivers[(i / 128) % drivers.len()].to_owned());
    }

    let ts_enc = encode_timestamps_dod(&batch.timestamps_sec);
    assert_eq!(
        decode_timestamps_dod(&ts_enc, n).as_deref(),
        Some(batch.timestamps_sec.as_slice())
    );
    let drv_refs: Vec<&str> = batch.top_driver.iter().map(String::as_str).collect();
    let drv_enc = encode_dict_rle_u16(&drv_refs).unwrap_or_default();
    assert_eq!(
        decode_dict_rle_u16(&drv_enc, n),
        Some(batch.top_driver.clone())
    );

    let framed = encode_telemetry_block_mfr1(&batch).unwrap_or_default();
    let bytes_per_row = framed.len() as f64 / n as f64;
    assert!(
        bytes_per_row < 12.0,
        "expected <12 bytes/row columnar density, got {bytes_per_row:.2} B/row ({} B total)",
        framed.len()
    );
    let decoded = decode_telemetry_stream_mfr1(&framed);
    assert_eq!(decoded.len(), 1);
    assert_eq!(decoded[0], batch);
}

#[test]
fn columnar_dod_timestamps_roundtrip_all_signed_bucket_boundaries() {
    // Regression test for 7/9/12-bit two's-complement boundaries caught by Kani:
    // +64, +256, and +2048 must spill to the wider bucket instead of sign-extending negative.
    let boundary_dods = [
        -2049i64, -2048, -2047, -257, -256, -255, -65, -64, -63, -1, 0, 1, 63, 64, 65, 255, 256,
        257, 2047, 2048, 2049, 100_000, -100_000,
    ];
    for &dod in &boundary_dods {
        let t0 = 1_700_000_000i64;
        let t1 = t0.wrapping_add(10);
        let t2 = t1.wrapping_add(10i64.wrapping_add(dod));
        let ts = [t0, t1, t2];
        let enc = encode_timestamps_dod(&ts);
        let dec = decode_timestamps_dod(&enc, 3);
        assert_eq!(
            dec.as_deref(),
            Some(ts.as_slice()),
            "DoD boundary mismatch for dod={dod}"
        );
    }
    // Extreme wrapping deltas covering full i64 range.
    let extreme = [i64::MIN, i64::MAX, i64::MIN + 64, 0, i64::MAX - 64];
    let enc = encode_timestamps_dod(&extreme);
    assert_eq!(
        decode_timestamps_dod(&enc, extreme.len()).as_deref(),
        Some(extreme.as_slice())
    );
}
