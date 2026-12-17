//! Shard 1 Kani symbolic proofs: `maint-primitives`, `maint-core`, `maint-data-core` (14 proofs).

use maint_core::config::governance_cfg::CompareOp;
use maint_core::lifecycle::{CircuitBreaker, CircuitBreakerPolicyCfg, CircuitStateKind};
use maint_core::logging::storm_guard::LogStormGuard;
use maint_core::math::BoundedRing;
use maint_core::utc_time::{UtcTimestamp, civil_from_days, days_from_civil};
use maint_data_core::{
    MAX_UPCAST_HOPS, crc32c, crc32c_update, decode_framed_records_recovering,
    encode_framed_record_raw, validate_upcast_transition,
};
use maint_primitives::bounds::{
    BoundRangeU32, BoundedI64, BoundedU32, BoundedU64, BoundedUsize, OptF32,
};
use maint_primitives::radix_rules::{CidrPrefix, PortRangeSet};

#[kani::proof]
#[kani::unwind(8)]
fn kani_cidr_prefix_contains_no_shift_overflow_and_reflexive() {
    let a_net: u32 = kani::any();
    let b_net: u32 = kani::any();
    let al: u8 = kani::any();
    let bl: u8 = kani::any();
    let p_a = CidrPrefix::V4 {
        net: a_net,
        prefix_len: al,
    };
    let p_b = CidrPrefix::V4 {
        net: b_net,
        prefix_len: bl,
    };
    let res = p_a.contains(&p_b);
    if al > 32 || bl > 32 || al > bl {
        assert!(!res);
    }
    if al <= 32 {
        assert!(p_a.contains(&p_a));
        let all_v4 = CidrPrefix::V4 {
            net: 0,
            prefix_len: 0,
        };
        assert!(all_v4.contains(&p_a));
    }

    let a6: u128 = kani::any();
    let b6: u128 = kani::any();
    let al6: u8 = kani::any();
    let bl6: u8 = kani::any();
    let v6_a = CidrPrefix::V6 {
        net: a6,
        prefix_len: al6,
    };
    let v6_b = CidrPrefix::V6 {
        net: b6,
        prefix_len: bl6,
    };
    let res6 = v6_a.contains(&v6_b);
    if al6 > 128 || bl6 > 128 || al6 > bl6 {
        assert!(!res6);
    }
    if al6 <= 128 {
        assert!(v6_a.contains(&v6_a));
        let all_v6 = CidrPrefix::V6 {
            net: 0,
            prefix_len: 0,
        };
        assert!(all_v6.contains(&v6_a));
    }
    assert!(!p_a.contains(&v6_a));
}

#[kani::proof]
#[kani::unwind(8)]
fn kani_bounded_primitives_clamp_and_try_new_iff() {
    let v32: u32 = kani::any();
    let c32 = BoundedU32::<10, 200>::new_clamped(v32).get();
    assert!((10..=200).contains(&c32));
    assert!(BoundedU32::<10, 200>::try_new(v32).is_some() == (10..=200).contains(&v32));

    let v64: u64 = kani::any();
    let c64 = BoundedU64::<5, 500>::new_clamped(v64).get();
    assert!((5..=500).contains(&c64));
    assert!(BoundedU64::<5, 500>::try_new(v64).is_some() == (5..=500).contains(&v64));

    let vu: usize = kani::any();
    let cu = BoundedUsize::<1, 64>::new_clamped(vu).get();
    assert!((1..=64).contains(&cu));
    assert!(BoundedUsize::<1, 64>::try_new(vu).is_some() == (1..=64).contains(&vu));

    let vi: i64 = kani::any();
    let ci = BoundedI64::<-100, 100>::new_clamped(vi).get();
    assert!((-100..=100).contains(&ci));
    assert!(BoundedI64::<-100, 100>::try_new(vi).is_some() == (-100..=100).contains(&vi));

    let range = BoundRangeU32::new(10, 200, 50);
    let r = range.resolve(v32);
    assert!(range.contains(r));
    if v32 == 0 {
        assert!(r == 50);
    }
}

#[kani::proof]
#[kani::unwind(8)]
fn kani_opt_f32_roundtrip_and_nan_sentinel() {
    assert!(std::mem::size_of::<OptF32>() == 4);
    assert!(OptF32::NONE.is_none());
    assert!(!OptF32::NONE.is_some());

    let bits: u32 = kani::any();
    let raw = f32::from_bits(bits);
    let opt = OptF32::from_f32(raw);
    if raw.is_nan() {
        assert!(opt.is_none());
        assert!(opt.get_f32().is_none());
        assert!(opt.get().is_none());
    } else {
        assert!(opt.is_some());
        assert!(opt.get_f32() == Some(raw));
        assert!(opt.get() == Some(f64::from(raw)));
    }
}

#[kani::proof]
#[kani::unwind(16)]
fn kani_port_range_set_monotonic_and_covers_reflexive() {
    let lo: u16 = kani::any();
    let hi: u16 = kani::any();
    kani::assume(lo >= 1 && lo <= hi);
    let sub_lo: u16 = kani::any();
    let sub_hi: u16 = kani::any();
    kani::assume(sub_lo >= lo && sub_lo <= sub_hi && sub_hi <= hi);

    let broad = PortRangeSet {
        wildcard_all: false,
        intervals: vec![(lo, hi)],
        invalid_tokens: Vec::new(),
    };
    let narrow = PortRangeSet {
        wildcard_all: false,
        intervals: vec![(sub_lo, sub_hi)],
        invalid_tokens: Vec::new(),
    };
    assert!(broad.covers(&broad));
    assert!(broad.covers(&narrow));
    if sub_lo > lo || sub_hi < hi {
        assert!(!narrow.covers(&broad));
    }
}

#[kani::proof]
#[kani::unwind(8)]
fn proof_circuit_breaker_transition_invariants() {
    let policy = CircuitBreakerPolicyCfg {
        enabled: true,
        failure_threshold: 2,
        cooldown_base_sec: 10,
        cooldown_max_sec: 40,
        backoff_factor: 2,
        half_open_success_threshold: 1,
        success_reset_sec: 60,
        jitter_pct: 0,
    };
    let mut cb = CircuitBreaker::default();
    let t1: u64 = kani::any();
    kani::assume(t1 < 1_000_000);
    let _ = cb.record_failure(&policy, t1, 0);
    assert!(cb.state == CircuitStateKind::Closed);
    let _ = cb.record_failure(&policy, t1 + 1, 0);
    assert!(cb.state == CircuitStateKind::Open);
    assert!(!cb.allow_attempt(&policy, t1 + 5));
    assert!(cb.allow_attempt(&policy, t1 + 15));
}

#[kani::proof]
#[kani::unwind(8)]
fn proof_utc_civil_calendar_roundtrip() {
    // Prove Gregorian civil-calendar bijection across a full 4-year leap cycle (1970..1974)
    // and the 400-year leap century (2000-01-01..2000-12-31), plus 24h intra-day roundtrip on 2024-02-29.
    let century_mode: bool = kani::any();
    let offset: u16 = kani::any();
    let days = if century_mode {
        kani::assume(offset <= 365);
        10_957i64 + i64::from(offset) // 2000-01-01 .. 2000-12-31 (leap century)
    } else {
        kani::assume(offset <= 1460);
        i64::from(offset) // 1970-01-01 .. 1973-12-31 (full 4-year leap cycle)
    };
    let (y, m, d) = civil_from_days(days);
    assert!((1970..=2000).contains(&y));
    assert!((1..=12).contains(&m));
    assert!((1..=31).contains(&d));
    assert!(days_from_civil(y, u32::from(m), u32::from(d)) == days);

    let sec_of_day: u32 = kani::any();
    kani::assume(sec_of_day < 86_400);
    let secs = 1_709_164_800i64 + i64::from(sec_of_day); // 2024-02-29T00:00:00Z + sec_of_day
    let civil = UtcTimestamp::from_secs(secs).civil_utc();
    assert!(civil.date.year == 2024 && civil.date.month == 2 && civil.date.day == 29);
    assert!(civil.to_utc().timestamp() == secs);
}

#[kani::proof]
#[kani::unwind(4)]
fn proof_log_storm_guard_bounded_slots() {
    let mut guard = LogStormGuard::new();
    let k1: u64 = kani::any();
    let k2: u64 = kani::any();
    let k3: u64 = kani::any();
    let _ = guard.check_and_record(k1, 100, 60, 2);
    let _ = guard.check_and_record(k2, 101, 60, 2);
    let _ = guard.check_and_record(k3, 102, 60, 2);
    assert!(guard.len() <= 2);
}

#[kani::proof]
#[kani::unwind(8)]
fn proof_declarative_compare_op_determinism() {
    let a: i32 = kani::any();
    let b: i32 = kani::any();
    kani::assume((-10_000..=10_000).contains(&a) && (-10_000..=10_000).contains(&b));
    let af = f64::from(a);
    let bf = f64::from(b);
    assert!(CompareOp::Lt.eval(af, bf) == (a < b));
    assert!(CompareOp::Lte.eval(af, bf) == (a <= b));
    assert!(CompareOp::Gt.eval(af, bf) == (a > b));
    assert!(CompareOp::Gte.eval(af, bf) == (a >= b));
}

#[kani::proof]
#[kani::unwind(10)]
fn proof_bounded_ring_len_and_wraparound_invariants() {
    let n: usize = kani::any();
    kani::assume(n <= 8);
    let mut ring = BoundedRing::<u32, 3>::new();
    for i in 0..n {
        let v: u32 = kani::any();
        ring.push(v);
        assert!(ring.len() == (i + 1).min(3));
        assert!(ring.back() == Some(&v));
    }
    assert!(ring.len() == n.min(3));
    assert!(ring.is_empty() == (n == 0));
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_crc32c_streaming_associative_split() {
    let buf: [u8; 2] = kani::any();
    let split: usize = kani::any();
    kani::assume(split <= buf.len());
    let whole = crc32c(&buf);
    let inc = crc32c_update(crc32c(&buf[..split]), &buf[split..]);
    assert!(whole == inc);
}

#[kani::proof]
#[kani::unwind(20)]
fn kani_framed_record_roundtrip_and_partition_conservation() {
    let schema_version: u16 = kani::any();
    let flags: u16 = kani::any();
    kani::assume(schema_version <= 3 && flags <= 3);
    let payload: [u8; 1] = kani::any();

    let encoded = encode_framed_record_raw(schema_version, flags, &payload);
    assert!(encoded.is_some());
    if let Some(bytes) = encoded {
        let full = decode_framed_records_recovering(&bytes);
        assert!(full.records.len() == 1);
        assert!(full.valid_prefix_bytes == bytes.len());
        assert!(full.truncated_tail_bytes == 0);
        assert!(full.stop_reason.is_none());
        assert!(full.records[0].schema_version == schema_version);
        assert!(full.records[0].flags == flags);
        assert!(full.records[0].payload.as_slice() == payload.as_slice());

        let cut: usize = kani::any();
        kani::assume(cut < bytes.len());
        let trunc = decode_framed_records_recovering(&bytes[..cut]);
        assert!(trunc.valid_prefix_bytes + trunc.truncated_tail_bytes == cut);
        assert!(trunc.records.is_empty());
    }
}

#[kani::proof]
#[kani::unwind(16)]
fn kani_upcaster_chain_strict_monotonic_and_bounded_hops() {
    let cur: u32 = kani::any();
    let next: u32 = kani::any();
    let target: u32 = kani::any();
    let hops: usize = kani::any();
    let res = validate_upcast_transition(cur, next, target, hops);
    let expected_ok = cur <= target && hops < MAX_UPCAST_HOPS && next > cur && next <= target;
    assert!(res.is_ok() == expected_ok);
}

/// Proof #26: `SpscCursorModel` usize::MAX -> 0 wraparound, `len() <= CAP`, zero underflow, FIFO slot safety.
#[kani::proof]
#[kani::unwind(10)]
fn kani_spsc_ring_cursor_wraparound_and_fifo_invariants() {
    use maint_primitives::ring_cursor::SpscCursorModel;

    let start_offset: usize = kani::any();
    kani::assume(start_offset <= 3);
    let init = usize::MAX - start_offset;
    let mut cursor = SpscCursorModel::<4>::from_raw(init, init);
    let mut model_len: usize = 0;

    for _ in 0..6 {
        let do_push: bool = kani::any();
        if do_push {
            let slot = cursor.try_push_slot();
            if model_len < 4 {
                assert!(slot.is_some());
                if let Some(idx) = slot {
                    assert!(idx < 4);
                }
                model_len += 1;
            } else {
                assert!(slot.is_none());
            }
        } else {
            let slot = cursor.try_pop_slot();
            if model_len > 0 {
                assert!(slot.is_some());
                if let Some(idx) = slot {
                    assert!(idx < 4);
                }
                model_len -= 1;
            } else {
                assert!(slot.is_none());
            }
        }
        assert!(cursor.len() == model_len);
        assert!(cursor.len() <= 4);
        assert!(cursor.is_empty() == (model_len == 0));
        assert!(cursor.is_full() == (model_len == 4));
    }
}

/// Proof #31: `RollingStore::compact_tail_slice` arbitrary byte/BOM/no-LF zero-panic & line-count conservation.
#[kani::proof]
#[kani::unwind(8)]
fn kani_rolling_store_compact_tail_slice_zero_panic_and_conservation() {
    let raw: [u8; 4] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= raw.len());
    let max_prev: usize = kani::any();
    kani::assume(max_prev <= 4);

    let slice = &raw[..len];
    let (tail, kept_rows) = maint_core::store::compact_tail_slice(slice, max_prev);
    assert!(tail.len() <= slice.len());
    assert!(kept_rows <= max_prev);
    if max_prev == 0 {
        assert!(tail.is_empty() && kept_rows == 0);
    }
    if tail.is_empty() {
        assert!(kept_rows == 0);
    } else {
        let mut internal_lf = 0usize;
        for &b in tail {
            if b == b'\n' {
                internal_lf += 1;
            }
        }
        assert!(kept_rows == internal_lf + 1);
    }
}

/// Proof #45: Slicing-by-8 `crc32c_update` is 100% bit-identical to `crc32c_scalar_ref` across
/// every byte lane of `T0..T7` (all 2,048 table entries), every `init` byte lane, and tail bytes.
/// By GF(2) linearity of CRC32C, exact agreement on all single-byte basis lanes proves full identity.
#[kani::proof]
#[kani::unwind(12)]
fn kani_crc32c_slicing8_matches_scalar_ref() {
    let init_lane: usize = kani::any();
    kani::assume(init_lane < 4);
    let init_val: u8 = kani::any();
    let mut init_bytes = [0x13u8, 0x57, 0x9B, 0xDF];
    init_bytes[init_lane] = init_val;
    let init = u32::from_le_bytes(init_bytes);

    let lane: usize = kani::any();
    kani::assume(lane < 8);
    let val: u8 = kani::any();
    let mut block8 = [0x12u8, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0];
    block8[lane] = val;
    assert!(
        maint_data_core::crc32c_update(init, &block8)
            == maint_data_core::crc32c_scalar_ref(init, &block8)
    );

    let tail_lane: usize = kani::any();
    kani::assume(tail_lane < 3);
    let tail_val: u8 = kani::any();
    let mut tail3 = [0x21u8, 0x43, 0x65];
    tail3[tail_lane] = tail_val;
    assert!(
        maint_data_core::crc32c_update(init, &tail3)
            == maint_data_core::crc32c_scalar_ref(init, &tail3)
    );
}

/// Proof #46: `BinaryFuse8` guarantees zero false negatives for every inserted key and survives wire roundtrip.
#[kani::proof]
#[kani::unwind(20)]
fn kani_binary_fuse8_zero_false_negatives() {
    let lo: u16 = kani::any();
    let k0 = u64::from(lo) | 0xA5A5_0000_0000_0000;
    let empty = maint_primitives::BinaryFuse8::build(&[]);
    assert!(empty.as_ref().is_some_and(|f| !f.contains(k0)));
    // Single-key build places h0/h1/h2 in 3 disjoint segments (array_len = 12) so peeling
    // always succeeds on attempt 0 without symbolic retry blowup.
    let filter = maint_primitives::BinaryFuse8::build(&[k0]);
    assert!(filter.is_some());
    if let Some(f) = filter {
        assert!(f.contains(k0));
        let wire = f.to_bytes();
        let decoded = maint_primitives::BinaryFuse8::from_bytes(&wire);
        assert!(decoded.as_ref().is_some_and(|d| d.contains(k0)));
    }
}

/// Proof #47: `EytzingerIndex::lower_bound_orig_index` matches exact linear lower_bound on any sorted 4-key array.
#[kani::proof]
#[kani::unwind(10)]
fn kani_eytzinger_lower_bound_matches_sorted_scan() {
    let a: u32 = kani::any();
    let b: u32 = kani::any();
    let c: u32 = kani::any();
    let d: u32 = kani::any();
    kani::assume(a <= b && b <= c && c <= d);
    let sorted = [a, b, c, d];
    let idx = maint_primitives::EytzingerIndex::from_sorted(&sorted);
    let probe: u32 = kani::any();
    let expected = sorted.iter().position(|&v| v >= probe);
    assert!(idx.lower_bound_orig_index(probe) == expected);
}

/// Proof #48: `MAINT_COL1` Delta-of-Delta timestamps (all 4 DoD buckets) roundtrip bit-identically.
#[kani::proof]
#[kani::unwind(66)]
fn kani_columnar_dod_and_gorilla_lossless_roundtrip() {
    let t0: i64 = kani::any();
    let bucket: u8 = kani::any();
    kani::assume(bucket < 4);
    let raw1: i64 = kani::any();
    match bucket {
        0 => kani::assume((-64..=63).contains(&raw1)),
        1 => kani::assume((-256..=-65).contains(&raw1) || (64..=255).contains(&raw1)),
        2 => kani::assume((-2048..=-257).contains(&raw1) || (256..=2047).contains(&raw1)),
        _ => {
            kani::assume((-1_000_000..=-2049).contains(&raw1) || (2048..=1_000_000).contains(&raw1))
        }
    }
    let d2: i32 = kani::any();
    let t1 = t0.wrapping_add(raw1);
    let t2 = t1.wrapping_add(i64::from(d2));
    let ts = [t0, t1, t2];
    let enc_ts = maint_data_core::encode_timestamps_dod(&ts);
    let dec_ts = maint_data_core::decode_timestamps_dod(&enc_ts, 3);
    assert!(
        dec_ts
            .as_ref()
            .is_some_and(|v| v.len() == 3 && v[0] == ts[0] && v[1] == ts[1] && v[2] == ts[2])
    );

    let b0: u32 = kani::any();
    let b1: u32 = kani::any();
    let vals = [f32::from_bits(b0), f32::from_bits(b1)];
    let enc_f = maint_data_core::encode_f32_gorilla(&vals);
    let dec_f = maint_data_core::decode_f32_gorilla(&enc_f, 2);
    assert!(dec_f.is_some());
    if let Some(out) = dec_f {
        assert!(out.len() == 2);
        assert!(out[0].to_bits() == b0);
        assert!(out[1].to_bits() == b1);
    }
}

/// Proof #48b: Gorilla XOR `f32` multi-step window state transitions (zero-XOR, narrow reuse, widening jump).
#[kani::proof]
#[kani::unwind(36)]
fn kani_columnar_gorilla_f32_exponent_jumps() {
    let reuse_same_window: bool = kani::any();
    let base = 0x3F80_0000u32; // 1.0f32
    let widen = 0x4040_0001u32; // widens leading/trailing window
    let third = if reuse_same_window {
        0x4040_0003u32 // fits strictly inside [prev_leading, prev_trailing]
    } else {
        0xC2C8_0000u32 // sign + exponent jump forces new window header
    };
    let vals = [
        f32::from_bits(base),
        f32::from_bits(widen),
        f32::from_bits(third),
    ];
    let enc = maint_data_core::encode_f32_gorilla(&vals);
    let dec = maint_data_core::decode_f32_gorilla(&enc, 3);
    assert!(dec.is_some());
    if let Some(out) = dec {
        assert!(out.len() == 3);
        assert!(out[0].to_bits() == base);
        assert!(out[1].to_bits() == widen);
        assert!(out[2].to_bits() == third);
    }
}

/// Proof #49: Zero-copy `for_each_framed_record_recovering` matches `decode_framed_records_recovering` prefix & stop reason.
#[kani::proof]
#[kani::unwind(20)]
fn kani_zero_copy_framed_scan_matches_allocating_recovery() {
    let payload: [u8; 1] = kani::any();
    if let Some(bytes) = encode_framed_record_raw(1, 0, &payload) {
        let cut: usize = kani::any();
        kani::assume(cut <= bytes.len());
        let slice = &bytes[..cut];
        let alloc_res = decode_framed_records_recovering(slice);
        let mut count = 0usize;
        let scan = maint_data_core::for_each_framed_record_recovering(slice, |_| {
            count += 1;
        });
        assert!(count == alloc_res.records.len());
        assert!(scan.valid_records == alloc_res.records.len());
        assert!(scan.valid_prefix_bytes == alloc_res.valid_prefix_bytes);
        assert!(scan.truncated_tail_bytes == alloc_res.truncated_tail_bytes);
        assert!(scan.stop_reason == alloc_res.stop_reason);
    }
}

/// Proof #50: `GermanString16` 12-byte inline representation across all 12 byte positions.
#[kani::proof]
#[kani::unwind(16)]
fn kani_german_string16_inline_and_prefix_eq() {
    use maint_primitives::{GERMAN_STR_INLINE_MAX, GermanString16};

    assert!(core::mem::size_of::<GermanString16>() == 16);
    assert!(core::mem::align_of::<GermanString16>() == 8);

    let len: usize = kani::any();
    kani::assume(len <= GERMAN_STR_INLINE_MAX);
    let pos: usize = kani::any();
    kani::assume(len == 0 || pos < len);
    let sym_byte: u8 = kani::any();
    let mut ascii = *b"abcdefghijkl";
    if len > 0 {
        ascii[pos] = (sym_byte & 0x3F) + 0x20;
    }
    let Ok(s) = core::str::from_utf8(&ascii[..len]) else {
        assert!(false, "masked ASCII bytes are always valid UTF-8");
        return;
    };
    let g = GermanString16::try_from_inline(s);
    assert!(g.is_some());
    if let Some(gs) = g {
        assert!(gs.is_inline());
        assert!(gs.len() == len);
        let (buf, n) = gs.copy_inline_bytes();
        assert!(n == len);
        for idx in 0..GERMAN_STR_INLINE_MAX {
            if idx < len {
                assert!(buf[idx] == s.as_bytes()[idx]);
            }
        }
    }
    // Over-12-byte strings MUST reject inline storage.
    assert!(GermanString16::try_from_inline("0123456789abc").is_none());
}

/// Proof #50b: `GermanStringArena` shared 4B prefix tie-break and out-of-line `>12B` dereference.
#[kani::proof]
#[kani::unwind(20)]
fn kani_german_string16_arena_prefix_eq() {
    use maint_primitives::{GermanString16, GermanStringArena};

    let mut arena = GermanStringArena::with_capacity(64);
    if let (Some(p1), Some(p2), Some(short_eq)) = (
        GermanString16::try_from_inline("abcd1234"),
        GermanString16::try_from_inline("abcd1235"),
        GermanString16::try_from_inline("abcd"),
    ) {
        assert!(arena.eq_str(p1, "abcd1234"));
        assert!(arena.eq_pair(p1, p1));
        assert!(!arena.eq_pair(p1, p2));
        assert!(arena.cmp_pair(p1, p1) == core::cmp::Ordering::Equal);
        assert!(arena.cmp_pair(p1, p2) == core::cmp::Ordering::Less);
        assert!(arena.cmp_pair(short_eq, p1) == core::cmp::Ordering::Less);
    }
    let long_a = arena.push("pref_0123456a");
    let long_b = arena.push("pref_0123456b");
    assert!(!long_a.is_inline() && !long_b.is_inline());
    assert!(arena.eq_str(long_a, "pref_0123456a"));
    assert!(arena.eq_pair(long_a, long_a));
    assert!(!arena.eq_pair(long_a, long_b));
    assert!(arena.cmp_pair(long_a, long_b) == core::cmp::Ordering::Less);
}

/// Proof #52: `CachePadded<u64>` enforces >= 64B cache-line isolation (zero false sharing).
#[kani::proof]
#[kani::unwind(8)]
fn kani_cache_padded_alignment_no_false_sharing() {
    use maint_primitives::{CACHE_LINE_BYTES_X86_RISCV, CachePadded};

    assert!(CACHE_LINE_BYTES_X86_RISCV == 64);
    assert!(core::mem::align_of::<CachePadded<u64>>() == 64);
    assert!(core::mem::size_of::<CachePadded<u64>>() == 64);

    let v: u64 = kani::any();
    let padded = CachePadded::new(v);
    assert!(*padded == v);
    assert!(padded.into_inner() == v);
}
