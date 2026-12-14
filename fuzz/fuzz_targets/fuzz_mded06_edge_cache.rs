#![no_main]

use libfuzzer_sys::fuzz_target;
use maint_remediate::dedup::parse_mded06_edge_cache;

fuzz_target!(|data: &[u8]| {
    let idx = parse_mded06_edge_cache(data);
    let _ = idx.lookup([0u8; 16]);
});
