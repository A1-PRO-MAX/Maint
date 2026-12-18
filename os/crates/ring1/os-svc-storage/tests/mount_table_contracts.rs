//! Stage 2 Ring 1 storage mount contracts (`MemoryVolumeTable`).

use os_abi::constants::DOMAIN_STORAGE;
use os_abi::error::KernelErrorCode;
use os_abi::operation_abi::{MountAccessMode, MountLifetime};
use os_svc_storage::MemoryVolumeTable;

#[test]
fn volume_mount_rejects_ro_journal_replay_replug_gen_drift_and_cleans_session() {
    let mut tbl = MemoryVolumeTable::<8, 16>::new();
    assert!(tbl.register_volume(10, 7, "data-vol", false, false).is_ok());
    assert!(tbl.register_volume(11, 1, "dirty-vol", false, true).is_ok());
    assert!(tbl.register_volume(12, 1, "ro-media", true, false).is_ok());

    // Read-only mount on volume needing journal replay fails closed.
    assert_eq!(
        tbl.preview_mount(
            "dirty-vol",
            100,
            MountAccessMode::ReadOnly,
            MountLifetime::Session,
            1,
            DOMAIN_STORAGE
        ),
        Err(KernelErrorCode::InvalidMountFlags)
    );
    // Read-write mount on read-only media fails closed.
    assert_eq!(
        tbl.preview_mount(
            "ro-media",
            100,
            MountAccessMode::ReadWrite,
            MountLifetime::Session,
            1,
            DOMAIN_STORAGE
        ),
        Err(KernelErrorCode::PermissionDenied)
    );

    // Preview RW plan at generation 7.
    let plan7_res = tbl.preview_mount(
        "data-vol",
        200,
        MountAccessMode::ReadWrite,
        MountLifetime::Session,
        42,
        DOMAIN_STORAGE,
    );
    assert!(plan7_res.is_ok());
    let Ok(plan_gen7) = plan7_res else {
        return;
    };
    assert!(plan_gen7.requires_rw_approval);
    assert_eq!(plan_gen7.volume_ref.generation, 7);

    // Unapproved RW commit fails closed.
    assert_eq!(
        tbl.commit_mount(&plan_gen7, false),
        Err(KernelErrorCode::ApprovalRequired)
    );

    // Hot-unplug / replug bumps generation 7 -> 8; old plan fails with StalePolicyEpoch!
    assert_eq!(tbl.replug_volume(10), Ok(8));
    assert_eq!(
        tbl.commit_mount(&plan_gen7, true),
        Err(KernelErrorCode::StalePolicyEpoch)
    );

    // Fresh plan at generation 8 commits cleanly and tears down on session exit.
    let plan8_res = tbl.preview_mount(
        "data-vol",
        200,
        MountAccessMode::ReadWrite,
        MountLifetime::Session,
        42,
        DOMAIN_STORAGE,
    );
    assert!(plan8_res.is_ok());
    let Ok(plan_gen8) = plan8_res else {
        return;
    };
    let mount_res = tbl.commit_mount(&plan_gen8, true);
    assert!(mount_res.is_ok());
    let Ok(mount_ref) = mount_res else {
        return;
    };
    assert_eq!(tbl.active_mount_count(), 1);

    // Wrong session cannot unmount.
    assert_eq!(
        tbl.unmount(mount_ref.resource_id, 99),
        Err(KernelErrorCode::PermissionDenied)
    );

    // Session teardown drains and unmounts all session-lifetime mounts.
    assert_eq!(tbl.teardown_session_mounts(42), 1);
    assert_eq!(tbl.active_mount_count(), 0);
}
