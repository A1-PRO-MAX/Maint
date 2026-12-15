use maint_core::ClockPort;
use maint_testkit::{FaultInjectFs, FaultSchedule, VirtualClock};
use std::path::PathBuf;

#[test]
fn dst_atomic_write_never_exposes_torn_prefix_across_200_hostile_seeds() {
    let target = PathBuf::from("/sim/state/policy.lkg.json");
    let valid_v1 = br#"{"schema":1,"version":"v1","ok":true}"#;
    let valid_v2 = br#"{"schema":1,"version":"v2","ok":true}"#;

    for seed in 1..=200_u64 {
        let fs = FaultInjectFs::new(FaultSchedule {
            seed,
            torn_write_pct: 40,
            bitflip_pct: 0,
            io_denied_pct: 20,
        });
        let clean_fs = FaultInjectFs::new(FaultSchedule::clean(seed));
        assert!(clean_fs.write_atomic(&target, valid_v1).is_ok());

        let _ = fs.write_atomic(&target, valid_v1);
        for _ in 0..8 {
            let _ = fs.write_atomic(&target, valid_v2);
            if let Ok(bytes) = fs.read_bytes(&target) {
                assert!(
                    bytes == valid_v1 || bytes == valid_v2,
                    "seed={seed}: atomic target observed partial/corrupt write!"
                );
            }
        }
    }
}

#[test]
fn dst_virtual_clock_and_bitflip_schedule_are_100_percent_deterministic() {
    let clk = VirtualClock::new(1_700_000_000);
    assert_eq!(clk.now_utc().timestamp(), 1_700_000_000);
    clk.advance_secs(3600);
    assert_eq!(clk.now_utc().timestamp(), 1_700_003_600);

    let p = PathBuf::from("/sim/ledger.bin");
    let run_once = |seed: u64| {
        let fs = FaultInjectFs::new(FaultSchedule::hostile(seed));
        let _ = fs.write_raw(&p, b"deterministic-payload-bytes-0123456789");
        let r = fs.read_bytes(&p).ok();
        (r, fs.stats())
    };
    assert_eq!(run_once(0xDEAD_BEEF), run_once(0xDEAD_BEEF));
}
