use maint_data_core::{
    CoreFnUpcaster, CoreUpcasterChain, ObjectMetaV1, ObjectMutability, ReplicaTier,
    VersionedEnvelope, ZnsPlacementHint, crc32c, crc32c_update, decode_framed_records_recovering,
    encode_framed_record_core, validate_upcast_transition,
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
