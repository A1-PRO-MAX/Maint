//! Contract tests for Ring 1 cooperative `AsyncTaskScheduler`.

use os_abi::async_abi::{AsyncCqeV2, AsyncEventKind, AsyncPriorityClass, AsyncSqeV2};
use os_svc_procmgr::{AsyncTaskScheduler, AsyncTaskSpec};

#[test]
fn async_task_scheduler_priority_dag_wakeup_and_cancel_subtree() {
    let mut sched: AsyncTaskScheduler<16> = AsyncTaskScheduler::new();
    let t_bg = sched
        .spawn_task(AsyncTaskSpec {
            domain_id: 2,
            task_token: 201,
            priority: AsyncPriorityClass::BackgroundBatch,
            budget_tokens: 4,
            dep_mask: 0,
            event_kind: AsyncEventKind::DriverIoSubmit,
            deadline_or_arg0: 0,
        })
        .ok()
        .unwrap_or(usize::MAX);
    let t_fg = sched
        .spawn_task(AsyncTaskSpec {
            domain_id: 1,
            task_token: 101,
            priority: AsyncPriorityClass::InteractiveForeground,
            budget_tokens: 4,
            dep_mask: 0,
            event_kind: AsyncEventKind::TimerArm,
            deadline_or_arg0: 50,
        })
        .ok()
        .unwrap_or(usize::MAX);
    let t_child = sched
        .spawn_task(AsyncTaskSpec {
            domain_id: 1,
            task_token: 102,
            priority: AsyncPriorityClass::InteractiveForeground,
            budget_tokens: 2,
            dep_mask: 1u64 << t_fg,
            event_kind: AsyncEventKind::SurfaceCommit,
            deadline_or_arg0: 0,
        })
        .ok()
        .unwrap_or(usize::MAX);
    assert_ne!(t_bg, usize::MAX);
    assert_ne!(t_child, usize::MAX);

    let mut batch = [AsyncSqeV2 {
        magic: 0,
        abi_version: 0,
        event_kind: 1,
        priority_class: 0,
        domain_id: 0,
        cancel_epoch: 0,
        task_token: 0,
        target_cap_slot: 0,
        target_cap_gen: 0,
        deadline_or_arg0: 0,
        arg1: 0,
        arg2: 0,
        flags: 0,
        reserved0: 0,
        crc32c: 0,
    }; 4];
    // Foreground task MUST be staged before background task; child waits for parent completion.
    let staged = sched.stage_sqe_batch(&mut batch);
    assert_eq!(staged, 2);
    assert_eq!(batch[0].task_token, 101);
    assert_eq!(batch[1].task_token, 201);

    // Complete parent foreground task -> wakes dependent child zero-syscall.
    let cqe = AsyncCqeV2 {
        magic: 0,
        abi_version: 0,
        event_kind: AsyncEventKind::TimerArm as u8,
        status_code: 0,
        task_token: 101,
        result_value: 50,
        completed_tick_low: 50,
        crc32c: 0,
    }
    .seal();
    assert_eq!(sched.on_cqe_batch(&[cqe]), 1);
    assert_eq!(sched.stage_sqe_batch(&mut batch), 1);
    assert_eq!(batch[0].task_token, 102);

    // Spawn parent+child in domain 9 and verify cascading cancel_subtree.
    let p = sched
        .spawn_task(AsyncTaskSpec {
            domain_id: 9,
            task_token: 901,
            priority: AsyncPriorityClass::ControlPlane,
            budget_tokens: 2,
            dep_mask: 0,
            event_kind: AsyncEventKind::NotifyWait,
            deadline_or_arg0: 0,
        })
        .ok()
        .unwrap_or(0);
    let _ = sched.spawn_task(AsyncTaskSpec {
        domain_id: 9,
        task_token: 902,
        priority: AsyncPriorityClass::ControlPlane,
        budget_tokens: 2,
        dep_mask: 1u64 << p,
        event_kind: AsyncEventKind::NotifyWait,
        deadline_or_arg0: 0,
    });
    assert_eq!(sched.cancel_subtree(p), 2);
}
