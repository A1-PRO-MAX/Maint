#[allow(dead_code)]
#[path = "../../../../benches/support/bench_harness.rs"]
mod common;

use common::{BenchExtraMetrics, BenchRunner};
use maint_data::{
    ColumnarTelemetryBatch, crc32c, decode_telemetry_stream_mfr1, encode_framed_record_raw,
    encode_telemetry_block_mfr1, for_each_framed_record_recovering,
};

fn main() {
    let mut runner = BenchRunner::new("maint-data");

    let payload_1mb: Vec<u8> = (0..1_048_576u32)
        .map(|i| (i.wrapping_mul(31).wrapping_add(7)) as u8)
        .collect();
    runner.run_batched_with_metrics(
        "crc32c_slicing8_1mb_throughput",
        5,
        30,
        2,
        BenchExtraMetrics {
            payload_bytes: Some(payload_1mb.len() as u64),
            ..Default::default()
        },
        || crc32c(&payload_1mb),
    );

    let mut stream_4k = Vec::with_capacity(4096 * 96);
    let sample_body = b"{\"ts\":\"2026-12-15T00:00:00Z\",\"memPct\":48.5,\"commitPct\":52.1,\"drv\":\"ntfs.sys\"}";
    for _ in 0..4096 {
        if let Some(frame) = encode_framed_record_raw(1, 0, sample_body) {
            stream_4k.extend_from_slice(&frame);
        }
    }
    runner.run_batched_with_metrics(
        "binary_frame_v1_zero_copy_scan_4k_frames",
        5,
        30,
        2,
        BenchExtraMetrics {
            payload_bytes: Some(stream_4k.len() as u64),
            ..Default::default()
        },
        || {
            let mut total_bytes = 0usize;
            let summary = for_each_framed_record_recovering(&stream_4k, |f| {
                total_bytes += f.payload.len();
            });
            total_bytes ^ summary.valid_records
        },
    );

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
    let mut jsonl_raw_bytes = 0usize;
    for i in 0..n {
        let ts = 1_760_000_000i64 + (i as i64) * 600 + i64::from(i % 97 == 0);
        let mem = 48.0 + ((i / 16) % 8) as f32 * 0.25;
        let com = 52.5 + ((i / 32) % 6) as f32 * 0.5;
        let pp = 640.0 + ((i / 64) % 4) as f32 * 2.0;
        let np = 280.0 + ((i / 64) % 4) as f32 * 1.0;
        let drv = drivers[(i / 128) % drivers.len()];
        batch.timestamps_sec.push(ts);
        batch.mem_used_pct.push(mem);
        batch.commit_pct.push(com);
        batch.paged_pool_mb.push(pp);
        batch.nonpaged_pool_mb.push(np);
        batch.top_driver.push(drv.to_owned());
        jsonl_raw_bytes += format!(
            "{{\"ts\":{ts},\"memUsedPct\":{mem:.2},\"commitPct\":{com:.2},\"pagedPoolMb\":{pp:.1},\"nonpagedPoolMb\":{np:.1},\"topDriver\":\"{drv}\"}}\n"
        )
        .len();
    }
    let sample_encoded = encode_telemetry_block_mfr1(&batch).unwrap_or_default();
    let bytes_per_record = sample_encoded.len() as f64 / n as f64;
    let compression_ratio = jsonl_raw_bytes as f64 / sample_encoded.len().max(1) as f64;
    runner.run_batched_with_metrics(
        "columnar_telemetry_3072_encode_decode",
        3,
        20,
        1,
        BenchExtraMetrics {
            payload_bytes: Some(jsonl_raw_bytes as u64),
            bytes_per_record: Some(bytes_per_record),
            compression_ratio: Some(compression_ratio),
        },
        || {
            let encoded = encode_telemetry_block_mfr1(&batch).unwrap_or_default();
            let decoded = decode_telemetry_stream_mfr1(&encoded);
            decoded.first().map_or(0, ColumnarTelemetryBatch::len)
        },
    );
}
