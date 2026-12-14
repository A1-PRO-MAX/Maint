#![no_main]

use libfuzzer_sys::fuzz_target;
use maint_data::decode_framed_records_recovering;

fuzz_target!(|data: &[u8]| {
    let rec = decode_framed_records_recovering(data);
    assert_eq!(
        rec.valid_prefix_bytes + rec.truncated_tail_bytes,
        data.len()
    );
});
