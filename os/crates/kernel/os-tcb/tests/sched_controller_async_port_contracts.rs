//! Contract tests for Ring 0 `HierarchicalTimerWheel`, `ThreadSchedController`, and `KernelAsyncPort`.

use os_abi::async_abi::{
    ASYNC_SQE_FLAG_DOORBELL_COALESCE, AsyncCqeV2, AsyncEventKind, AsyncPriorityClass, AsyncSqeV2,
};
use os_abi::error::KernelErrorCode;
use os_tcb::async_port::KernelAsyncPort;
use os_tcb::objects::SchedulingContext;
use os_tcb::sched::{
    DualBandPick, EevdfTaskSpec, ExpiredTimer, HierarchicalTimerWheel, IpcTcbMeta, SwitchDecision,
    TcbSchedState, ThreadSchedController,
};

#[test]
fn timer_wheel_levels_cancel_zero_aba_and_large_jump() {
    let mut wheel: HierarchicalTimerWheel<16> = HierarchicalTimerWheel::new(10);
    let h_l0 = wheel.arm(1, 15, 101).ok().unwrap_or_default();
    let h_l1 = wheel.arm(1, 200, 102).ok().unwrap_or_default();
    let h_l2 = wheel.arm(2, 10_000, 103).ok().unwrap_or_default();
    assert_eq!(wheel.active_count(), 3);

    // Owner mismatch must fail closed.
    assert_eq!(wheel.cancel(h_l0, 99), Err(KernelErrorCode::OwnerMismatch));
    assert_eq!(wheel.cancel(h_l0, 1), Ok(()));
    // Stale generation retry must fail closed (zero ABA).
    assert_eq!(
        wheel.cancel(h_l0, 1),
        Err(KernelErrorCode::InvalidGeneration)
    );

    let mut out = [ExpiredTimer::default(); 8];
    assert_eq!(wheel.advance_to(199, &mut out), 0);
    assert_eq!(wheel.advance_to(200, &mut out), 1);
    assert_eq!(out[0].notif_token, 102);

    // Large tick jump fires L2 without missing deadline.
    assert_eq!(wheel.advance_to(20_000, &mut out), 1);
    assert_eq!(out[0].notif_token, 103);
    assert_eq!(wheel.active_count(), 0);
    let _ = h_l1;
    let _ = h_l2;
}

#[test]
fn sched_controller_unifies_bands_direct_ipc_and_telemetry() {
    let mut ctrl: ThreadSchedController<16> = ThreadSchedController::new(0, 0);
    assert_eq!(ctrl.enqueue_rt(1, 40, 1, 0), Ok(()));
    assert_eq!(
        ctrl.enqueue_fair(EevdfTaskSpec {
            tcb_idx: 2,
            nice_idx: 20,
            slice_ticks: 4,
        }),
        Ok(())
    );
    // Band 0 RT strictly preempts Band 1 fair.
    assert!(matches!(
        ctrl.pick_next_on_cpu(),
        Some(DualBandPick::RtMcs { tcb_idx: 1, .. })
    ));
    assert!(matches!(
        ctrl.pick_next_on_cpu(),
        Some(DualBandPick::FairEevdf { tcb_idx: 2, .. })
    ));

    let mut caller = IpcTcbMeta::new(3, 30, 0, TcbSchedState::Running)
        .ok()
        .unwrap_or(IpcTcbMeta {
            tcb_id: 3,
            base_prio: 30,
            effective_prio: 30,
            state: TcbSchedState::Running,
            home_sc_idx: 0,
            active_sc_idx: 0,
            caller_tcb: u16::MAX,
            borrowed_depth: 0,
        });
    let mut server = IpcTcbMeta::new(4, 10, 1, TcbSchedState::BlockedOnRecv)
        .ok()
        .unwrap_or(IpcTcbMeta {
            tcb_id: 4,
            base_prio: 10,
            effective_prio: 10,
            state: TcbSchedState::BlockedOnRecv,
            home_sc_idx: 1,
            active_sc_idx: 1,
            caller_tcb: u16::MAX,
            borrowed_depth: 0,
        });
    let sc0_res = SchedulingContext::new(1, 1, 100, 1000, 0, 30);
    assert!(sc0_res.is_ok());
    let Ok(sc0) = sc0_res else {
        return;
    };
    let sc1_res = SchedulingContext::new(2, 1, 50, 1000, 0, 10);
    assert!(sc1_res.is_ok());
    let Ok(sc1) = sc1_res else {
        return;
    };
    let mut scs = [sc0, sc1];
    let sw = ctrl.direct_ipc_call_switch(&mut caller, &mut server, &mut scs);
    assert!(matches!(
        sw,
        Ok(SwitchDecision::DirectSwitch { to_tcb: 4, .. })
    ));

    let snap = ctrl.snapshot_sched_telemetry();
    assert_eq!(snap.rt_picks, 1);
    assert_eq!(snap.fair_picks, 1);
    assert_eq!(snap.direct_ipc_switches, 1);
}

#[test]
fn async_port_batch_submit_complete_and_domain_teardown() {
    let mut wheel: HierarchicalTimerWheel<16> = HierarchicalTimerWheel::new(10);
    let mut port: KernelAsyncPort<16> = KernelAsyncPort::new();
    assert!(port.arm_doorbell_if_empty());

    let sqes = [
        AsyncSqeV2 {
            magic: 0,
            abi_version: 0,
            event_kind: AsyncEventKind::TimerArm as u8,
            priority_class: AsyncPriorityClass::InteractiveForeground as u8,
            domain_id: 5,
            cancel_epoch: 1,
            task_token: 501,
            target_cap_slot: 0,
            target_cap_gen: 0,
            deadline_or_arg0: 25,
            arg1: 0,
            arg2: 0,
            flags: ASYNC_SQE_FLAG_DOORBELL_COALESCE,
            reserved0: 0,
            crc32c: 0,
        }
        .seal(),
        AsyncSqeV2 {
            magic: 0,
            abi_version: 0,
            event_kind: AsyncEventKind::DriverIoSubmit as u8,
            priority_class: AsyncPriorityClass::ControlPlane as u8,
            domain_id: 5,
            cancel_epoch: 1,
            task_token: 502,
            target_cap_slot: 1,
            target_cap_gen: 1,
            deadline_or_arg0: 0,
            arg1: 0,
            arg2: 0,
            flags: 0,
            reserved0: 0,
            crc32c: 0,
        }
        .seal(),
        AsyncSqeV2 {
            magic: 0,
            abi_version: 0,
            event_kind: AsyncEventKind::TimerArm as u8,
            priority_class: AsyncPriorityClass::BackgroundBatch as u8,
            domain_id: 9,
            cancel_epoch: 1,
            task_token: 901,
            target_cap_slot: 0,
            target_cap_gen: 0,
            deadline_or_arg0: 500,
            arg1: 0,
            arg2: 0,
            flags: 0,
            reserved0: 0,
            crc32c: 0,
        }
        .seal(),
    ];
    let res = port.submit_batch(&sqes, &mut wheel, 10);
    assert_eq!(res.accepted, 3);
    assert_eq!(res.rejected, 0);
    assert_eq!(port.pending_count(), 3);

    // Cross-domain completion denied.
    assert_eq!(
        port.complete_by_token(9, 502, 4096, 0, 12),
        Err(KernelErrorCode::OwnerMismatch)
    );
    assert_eq!(port.complete_by_token(5, 502, 4096, 0, 12), Ok(()));
    assert_eq!(port.poll_timer_completions(&mut wheel, 25), 1);

    let mut cqes = [AsyncCqeV2 {
        magic: 0,
        abi_version: 0,
        event_kind: 1,
        status_code: 0,
        task_token: 0,
        result_value: 0,
        completed_tick_low: 0,
        crc32c: 0,
    }; 4];
    let n = port.drain_cqes(&mut cqes);
    assert_eq!(n, 2);
    assert_eq!(cqes[0].validate(), Ok(()));
    assert_eq!(cqes[1].validate(), Ok(()));

    // Domain 9 teardown cleans both async slot and wheel timer.
    assert_eq!(port.teardown_domain(9, &mut wheel), 1);
    assert_eq!(port.pending_count(), 0);
    assert_eq!(wheel.active_count(), 0);
}
