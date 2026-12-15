use maint_data::framing::{
    crc32c, crc32c_update, decode_framed_records_recovering, encode_framed_record,
};
use maint_testkit::{FaultInjectFs, FaultSchedule};
use std::path::Path;

#[test]
fn crc32c_matches_rfc3720_test_vector() {
    assert_eq!(crc32c(b""), 0x0000_0000);
    assert_eq!(crc32c(b"123456789"), 0xE306_9283);
    let inc = crc32c_update(crc32c(b"1234"), b"56789");
    assert_eq!(inc, 0xE306_9283);
}

#[test]
fn framed_records_roundtrip_and_recover_every_torn_tail_boundary() {
    let f1 = encode_framed_record(1, br#"{"event":"alpha"}"#).unwrap_or_default();
    let f2 = encode_framed_record(2, br#"{"event":"beta","n":42}"#).unwrap_or_default();
    let mut stream = Vec::new();
    stream.extend_from_slice(&f1);
    stream.extend_from_slice(&f2);

    let full = decode_framed_records_recovering(&stream);
    assert_eq!(full.records.len(), 2);
    assert_eq!(full.valid_prefix_bytes, stream.len());
    assert_eq!(full.truncated_tail_bytes, 0);
    assert_eq!(full.stop_reason, None);
    assert_eq!(full.records[0].schema_version, 1);
    assert_eq!(full.records[1].schema_version, 2);

    for cut in (f1.len() + 1)..stream.len() {
        let rec = decode_framed_records_recovering(&stream[..cut]);
        assert_eq!(rec.records.len(), 1, "cut={cut}");
        assert_eq!(rec.valid_prefix_bytes, f1.len(), "cut={cut}");
        assert_eq!(rec.truncated_tail_bytes, cut - f1.len(), "cut={cut}");
        assert!(rec.stop_reason.is_some());
    }
}

#[test]
fn framed_records_detect_any_single_bit_flip() {
    let frame = encode_framed_record(1, b"governance-receipt-payload").unwrap_or_default();
    for idx in 0..frame.len() {
        let mut mutated = frame.clone();
        mutated[idx] ^= 0x01;
        let rec = decode_framed_records_recovering(&mutated);
        assert!(
            rec.records.is_empty(),
            "bitflip at byte {idx} was not rejected"
        );
        assert_eq!(rec.valid_prefix_bytes, 0);
        assert!(rec.stop_reason.is_some());
    }
}

#[test]
fn dst_200_seeds_framed_log_never_returns_corrupted_payloads() {
    let path = Path::new("/sim/framed.log");
    let canonical_payloads: Vec<Vec<u8>> = (0..12)
        .map(|i| format!(r#"{{"seq":{i},"kind":"audit","ok":true}}"#).into_bytes())
        .collect();

    for seed in 0u64..200 {
        let fs = FaultInjectFs::new(FaultSchedule {
            seed,
            torn_write_pct: 25,
            bitflip_pct: 20,
            io_denied_pct: 10,
        });
        let mut log_buf = Vec::new();
        let mut clean_reads = 0usize;

        for (i, payload) in canonical_payloads.iter().enumerate() {
            let ver = ((i % 3) + 1) as u16;
            let frame = encode_framed_record(ver, payload).unwrap_or_default();
            let mut next_buf = log_buf.clone();
            next_buf.extend_from_slice(&frame);

            let write_ok = fs.write_raw(path, &next_buf).is_ok();
            if let Ok(on_disk) = fs.read_bytes(path) {
                let rec = decode_framed_records_recovering(&on_disk);
                let mut prev_pos: Option<usize> = None;
                for frame_dec in &rec.records {
                    let pos = canonical_payloads
                        .iter()
                        .position(|p| p == &frame_dec.payload);
                    assert!(
                        pos.is_some(),
                        "seed={seed} seq={i}: CRC32C failed to reject corrupted payload!"
                    );
                    if let (Some(prev), Some(curr)) = (prev_pos, pos) {
                        assert!(
                            curr > prev,
                            "seed={seed} seq={i}: non-monotonic frame order {prev} -> {curr}"
                        );
                    }
                    prev_pos = pos;
                }
                if write_ok && rec.stop_reason.is_none() {
                    clean_reads += 1;
                }
                log_buf = on_disk[..rec.valid_prefix_bytes].to_vec();
            }
        }
        assert!(
            clean_reads > 0 || fs.stats().writes_attempted > 0,
            "seed={seed} executed no operations"
        );
    }
}
