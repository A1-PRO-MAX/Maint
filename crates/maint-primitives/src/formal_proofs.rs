//! Formal verification harnesses (`#[cfg(kani)]`) and deterministic property tests (`#[cfg(test)]`)
//! for Layer 0 OS-agnostic primitives (`maint-primitives`).

#[cfg(kani)]
mod kani_proofs {
    use crate::bounds::{BoundRangeU32, BoundedI64, BoundedU32, BoundedU64, BoundedUsize, OptF32};
    use crate::radix_rules::{CidrPrefix, PortRangeSet};

    #[kani::proof]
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
}

#[cfg(test)]
mod property_tests {
    use crate::bounds::OptF32;
    use crate::radix_rules::CidrPrefix;
    use crate::stats::{DdSketch, EwmaTracker};

    struct SplitMix64(u64);
    impl SplitMix64 {
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
    }

    #[test]
    fn prop_ddsketch_quantile_monotonic_and_merge_count_conservation() {
        let mut rng = SplitMix64(0x3130_0001);
        for _ in 0..32 {
            let mut a = DdSketch::new(0.02);
            let mut b = DdSketch::new(0.02);
            for _ in 0..24 {
                let va = ((rng.next_u64() % 10_000) as f64) * 0.1;
                let vb = ((rng.next_u64() % 10_000) as f64) * 0.1;
                a.add(va);
                b.add(vb);
            }
            let expected_count = a.count() + b.count();
            assert!(a.merge(&b).is_ok());
            assert_eq!(a.count(), expected_count);
            let q10 = a.quantile(0.10).unwrap_or(0.0);
            let q50 = a.quantile(0.50).unwrap_or(0.0);
            let q95 = a.quantile(0.95).unwrap_or(0.0);
            let q99 = a.quantile(0.99).unwrap_or(0.0);
            assert!(q10 <= q50 && q50 <= q95 && q95 <= q99);
        }
    }

    #[test]
    fn prop_ewma_tracker_non_negative_variance_and_finite_guard() {
        let mut rng = SplitMix64(0x3130_0002);
        let mut tracker = EwmaTracker::new(0.25);
        assert!(tracker.observe(f64::NAN).is_none());
        assert!(tracker.observe(f64::INFINITY).is_none());
        for _ in 0..64 {
            let sample = ((rng.next_u64() % 5000) as f64) - 2500.0;
            let st = tracker.observe(sample);
            assert!(st.is_some());
            if let Some(s) = st {
                assert!(s.mean.is_finite());
                assert!(s.std_dev.is_finite() && s.std_dev >= 0.0);
                assert!(s.z_score.is_finite());
            }
        }
    }

    #[test]
    fn prop_cidr_invalid_prefix_lengths_never_panic_and_opt_f32_nan_safe() {
        for plen in [33u8, 64, 129, 255] {
            let bad4 = CidrPrefix::V4 {
                net: 0x0A00_0001,
                prefix_len: plen,
            };
            assert!(!bad4.contains(&bad4));
            let bad6 = CidrPrefix::V6 {
                net: 1,
                prefix_len: plen.max(129),
            };
            assert!(!bad6.contains(&bad6));
        }
        assert!(OptF32::from_f32(f32::NAN).is_none());
        assert_eq!(OptF32::from_f32(-0.0).get_f32(), Some(-0.0));
    }
}
