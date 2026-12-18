//! Contract tests for Ring 2 `os-user-procmgr`: capability attenuation envelope,
//! Ring 1 domain isolation, Focus-Free foreground/background rules, and `Ctrl+C` pipeline cancel.

use os_abi::constants::{
    RING0_CAP_RIGHT_INVOKE, RING0_CAP_RIGHT_READ, RING0_CAP_RIGHT_WRITE, RING0_DOMAIN_PROCMGR,
    RING0_PRINCIPAL_HUMAN_CLI, RING0_TIER_T0_READ_ONLY, RING0_TIER_T1_REVERSIBLE,
    RING0_TIER_T2_ELEVATED,
};
use os_abi::error::KernelErrorCode;
use os_abi::pipeline_abi::{UserJobStateV2, UserSessionScopeV2};
use os_user_procmgr::{UserJobKind, UserJobSpawnSpec, UserProcessManager};

fn make_session(id: u32, badge: u64) -> UserSessionScopeV2 {
    UserSessionScopeV2 {
        principal_kind: RING0_PRINCIPAL_HUMAN_CLI,
        max_tier: RING0_TIER_T1_REVERSIBLE,
        session_id: id,
        max_rights_mask: RING0_CAP_RIGHT_READ | RING0_CAP_RIGHT_INVOKE,
        session_badge: badge,
        ns_epoch: 1,
        max_mem_pages: 64,
        max_concurrent_jobs: 4,
        focus_window_id: 1,
        created_tick: 1,
        ..UserSessionScopeV2::empty()
    }
    .seal()
}

#[test]
fn user_procmgr_enforces_attenuation_ring1_isolation_and_focus_free() {
    let mut mgr = UserProcessManager::<16, 4>::new();
    assert_eq!(mgr.register_session(make_session(1, 0x1001)), Ok(0));

    // Reject touching Ring 1 system domain (1..=15).
    assert_eq!(
        mgr.spawn_job(
            &UserJobSpawnSpec {
                session_id: 1,
                group_id: 0,
                kind: UserJobKind::InteractiveCommand,
                foreground: true,
                target_user_domain: u32::from(RING0_DOMAIN_PROCMGR),
                requested_tier: RING0_TIER_T0_READ_ONLY,
                requested_rights: RING0_CAP_RIGHT_READ,
                mem_pages_quota: 4,
                stage_count: 1,
                label: "bad.ring1",
            },
            2,
        ),
        Err(KernelErrorCode::PermissionDenied)
    );

    // Reject capability escalation beyond session envelope (T2 or WRITE).
    assert_eq!(
        mgr.spawn_job(
            &UserJobSpawnSpec {
                session_id: 1,
                group_id: 0,
                kind: UserJobKind::InteractiveCommand,
                foreground: true,
                target_user_domain: 100,
                requested_tier: RING0_TIER_T2_ELEVATED,
                requested_rights: RING0_CAP_RIGHT_READ,
                mem_pages_quota: 4,
                stage_count: 1,
                label: "escalate.tier",
            },
            2,
        ),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert_eq!(
        mgr.spawn_job(
            &UserJobSpawnSpec {
                session_id: 1,
                group_id: 0,
                kind: UserJobKind::InteractiveCommand,
                foreground: true,
                target_user_domain: 100,
                requested_tier: RING0_TIER_T1_REVERSIBLE,
                requested_rights: RING0_CAP_RIGHT_WRITE,
                mem_pages_quota: 4,
                stage_count: 1,
                label: "escalate.right",
            },
            2,
        ),
        Err(KernelErrorCode::PermissionDenied)
    );

    // Reject BackgroundAgentTask claiming foreground focus (Focus-Free invariant).
    assert_eq!(
        mgr.spawn_job(
            &UserJobSpawnSpec {
                session_id: 1,
                group_id: 0,
                kind: UserJobKind::BackgroundAgentTask,
                foreground: true,
                target_user_domain: 101,
                requested_tier: RING0_TIER_T0_READ_ONLY,
                requested_rights: RING0_CAP_RIGHT_READ,
                mem_pages_quota: 4,
                stage_count: 1,
                label: "agent.steal_focus",
            },
            2,
        ),
        Err(KernelErrorCode::PermissionDenied)
    );
}

#[test]
fn pipeline_job_group_interrupt_and_session_teardown_release_quotas() {
    let mut mgr = UserProcessManager::<16, 4>::new();
    assert!(mgr.register_session(make_session(1, 0x2001)).is_ok());
    let Ok(gid) = mgr.alloc_group_id() else {
        return;
    };

    let j1 = mgr.spawn_job(
        &UserJobSpawnSpec {
            session_id: 1,
            group_id: gid,
            kind: UserJobKind::TypedPipelineGroup,
            foreground: true,
            target_user_domain: 100,
            requested_tier: RING0_TIER_T0_READ_ONLY,
            requested_rights: RING0_CAP_RIGHT_READ,
            mem_pages_quota: 16,
            stage_count: 3,
            label: "dev.list |> where",
        },
        10,
    );
    let j2 = mgr.spawn_job(
        &UserJobSpawnSpec {
            session_id: 1,
            group_id: gid,
            kind: UserJobKind::TypedPipelineGroup,
            foreground: false,
            target_user_domain: 101,
            requested_tier: RING0_TIER_T0_READ_ONLY,
            requested_rights: RING0_CAP_RIGHT_READ,
            mem_pages_quota: 16,
            stage_count: 3,
            label: "stage2.select",
        },
        10,
    );
    assert!(j1.is_ok() && j2.is_ok());
    assert_eq!(mgr.sessions().used_mem_pages(1), Some(32));

    // Ctrl+C cancels entire foreground pipeline job group atomically and frees quota.
    assert_eq!(mgr.interrupt_foreground(1, 15), 2);
    assert_eq!(mgr.sessions().used_mem_pages(1), Some(0));
    assert_eq!(
        j1.ok().and_then(|id| mgr.job(id)).map(|r| r.state),
        Some(UserJobStateV2::Cancelled)
    );
    let table = mgr.export_jobs_table(1);
    assert_eq!(table.row_count, 2);
    assert_eq!(mgr.teardown_session(1, 20), Ok(0));
    assert_eq!(mgr.stats().live_sessions, 0);
}
