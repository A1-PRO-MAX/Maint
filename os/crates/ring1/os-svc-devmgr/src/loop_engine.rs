//! Standardized 6-stage Ring 1 Device Discovery & Driver Manager Loop (`DevMgrLoop`, `#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap, bounded per-tick discovery & lifecycle progression).

use os_abi::constants::RING0_MAX_DEVMGR_PROBES;
use os_abi::device_abi::{
    BusEnumeratorPort, DeviceAdmissionPort, DeviceLifecycleState, DriverClassManagerPort,
};
use os_abi::error::KernelErrorCode;
use os_abi::procmgr_abi::ProcControlPort;

use crate::matcher::DriverMatchTable;
use crate::orchestrator::DriverOrchestrator;
use crate::prober::DeviceProber;

/// Telemetry report produced by one bounded 6-stage `DevMgrLoop` tick (`M0..=M5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DevMgrTickReport {
    pub ticks_executed: u64,
    pub discovered: usize,
    pub hot_unplugged: usize,
    pub brought_online: usize,
    pub quarantined: usize,
    pub rebinds_triggered: usize,
    pub should_park: bool,
}

/// Ring 1 Device Discovery & Extensible Driver Lifecycle Loop (`M0..=M5`).
#[derive(Debug, Clone, Copy, Default)]
pub struct DevMgrLoop {
    ticks_executed: u64,
}

impl DevMgrLoop {
    #[must_use]
    pub const fn new() -> Self {
        Self { ticks_executed: 0 }
    }

    /// Execute Stages `M0..=M5` across pluggable buses, declarative rules, governance admission,
    /// open class managers, and `ProcControlPort` without blocking on any peer CPL3 domain.
    // ALLOW_REASON: zero-copy orchestrator tick borrows independent Ring 1 subsystems without alloc.
    #[allow(clippy::too_many_arguments)]
    pub fn step_tick<
        const MAX_DEVS: usize,
        const RULES: usize,
        A: DeviceAdmissionPort,
        C: ProcControlPort,
    >(
        &mut self,
        prober: &mut DeviceProber<MAX_DEVS>,
        orch: &mut DriverOrchestrator<MAX_DEVS>,
        rules: &DriverMatchTable<RULES>,
        enumerators: &mut [&mut dyn BusEnumeratorPort],
        class_managers: &mut [&mut dyn DriverClassManagerPort],
        gov: &mut A,
        proc_ctrl: &mut C,
        rebind_uids: &[u32],
    ) -> Result<DevMgrTickReport, KernelErrorCode> {
        self.ticks_executed = self.ticks_executed.saturating_add(1);
        let mut rep = DevMgrTickReport {
            ticks_executed: self.ticks_executed,
            ..DevMgrTickReport::default()
        };

        // M0: Poll all dynamically registered BusEnumeratorPort backends for arrivals & removals.
        for bus in enumerators.iter_mut() {
            let delta = prober.probe_bus(*bus)?;
            for &uid in &delta.added_uids[..delta.added_count] {
                if let Some(desc) = prober.get(uid).copied()
                    && orch.on_discovered_verified(desc).is_ok()
                {
                    rep.discovered += 1;
                }
            }
            for &uid in &delta.removed_uids[..delta.removed_count] {
                if orch.on_hot_unplug(uid, class_managers, proc_ctrl).is_ok() {
                    rep.hot_unplugged += 1;
                }
            }
        }

        // M5 (rebind trigger from procmgr HalfOpen): transition Quarantined -> Matched.
        for &uid in rebind_uids.iter().take(RING0_MAX_DEVMGR_PROBES) {
            if orch.request_rebind(uid).is_ok() {
                rep.rebinds_triggered += 1;
            }
        }

        // M1..M4: Progress bounded slots along Discovered -> Matched -> Admitted -> Binding -> Online.
        let mut scan = orch.occupied_mask();
        let mut budget = RING0_MAX_DEVMGR_PROBES;
        while scan != 0 && budget > 0 {
            let slot = scan.trailing_zeros() as usize;
            scan &= scan - 1;
            let Some(prev_state) = orch.record_by_slot(slot).map(|r| r.state) else {
                continue;
            };
            if matches!(
                prev_state,
                DeviceLifecycleState::Discovered
                    | DeviceLifecycleState::Matched
                    | DeviceLifecycleState::Admitted
            ) {
                budget -= 1;
                let next =
                    orch.drive_slot_toward_online(slot, rules, gov, class_managers, proc_ctrl)?;
                if next == DeviceLifecycleState::Online {
                    rep.brought_online += 1;
                } else if next == DeviceLifecycleState::Quarantined {
                    rep.quarantined += 1;
                }
            }
        }

        rep.should_park = rep.discovered == 0
            && rep.hot_unplugged == 0
            && rep.brought_online == 0
            && rep.quarantined == 0
            && rep.rebinds_triggered == 0;
        Ok(rep)
    }
}
