//! Zero-copy SoA plumber routing contracts (`PlumberRouter::dispatch_ref`, power-of-2 wrap,
//! hop enforcement, and approval fail-closed).

use os_abi::error::KernelErrorCode;
use os_svc_bus::plumber::{PLUMBER_MAX_HOPS, PlumberDispatch, PlumberRouter};

#[test]
fn soa_plumber_zero_copy_dispatch_ref_and_power_of_two_wrap() {
    let mut router: PlumberRouter<16, 4> = PlumberRouter::new();
    assert_eq!(router.add_rule(101, 10, 20, 7, 3), Ok(()));
    assert_eq!(router.add_rule(102, 10, 30, 8, PLUMBER_MAX_HOPS), Ok(()));

    let valid = PlumberDispatch {
        event_kind: 7,
        requires_approval: false,
        destructive: false,
        hops_so_far: 0,
    };

    // Destructive or approval-gated dispatch MUST fail closed even on zero-copy path.
    assert_eq!(
        router.dispatch_ref(
            101,
            10,
            0xABCD,
            2,
            64,
            128,
            &PlumberDispatch {
                destructive: true,
                ..valid
            },
        ),
        Err(KernelErrorCode::ApprovalRequired)
    );
    assert_eq!(
        router.dispatch_ref(
            101,
            10,
            0xABCD,
            2,
            64,
            128,
            &PlumberDispatch {
                hops_so_far: 3,
                ..valid
            },
        ),
        Err(KernelErrorCode::Overrun)
    );
    assert_eq!(
        router.dispatch_ref(101, 99, 0xABCD, 2, 64, 128, &valid),
        Err(KernelErrorCode::IdentityMismatch)
    );

    // Fill capacity 4, verify BackpressureFull on 5th, pop 2, push 2 across power-of-2 wrap.
    for i in 0..4u32 {
        let Ok(ev_id) =
            router.dispatch_ref(101, 10, 0x55 + u64::from(i), i as u16, i * 64, 64, &valid)
        else {
            std::process::exit(101);
        };
        assert_eq!(ev_id, u64::from(i) + 1);
    }
    assert_eq!(
        router.dispatch_ref(101, 10, 0x99, 0, 0, 64, &valid),
        Err(KernelErrorCode::BackpressureFull)
    );

    let Some(e0) = router.pop_ref_event() else {
        std::process::exit(101);
    };
    assert_eq!(e0.event_id, 1);
    assert_eq!(e0.buf_slot, 0);
    assert_eq!(e0.buf_offset, 0);
    assert_eq!(e0.buf_len, 64);
    assert_eq!(e0.hops, 1);
    assert!(router.pop_ref_event().is_some());

    // Wrap around indices 0 and 1.
    assert_eq!(
        router.dispatch_ref(101, 10, 0x77, 5, 320, 96, &valid),
        Ok(5)
    );
    assert_eq!(
        router.dispatch_ref(101, 10, 0x88, 6, 416, 32, &valid),
        Ok(6)
    );

    let mut ids = [0u64; 4];
    for slot in &mut ids {
        let Some(ev) = router.pop_ref_event() else {
            std::process::exit(101);
        };
        *slot = ev.event_id;
    }
    assert_eq!(ids, [3, 4, 5, 6]);
    assert!(router.pop_ref_event().is_none());
}
