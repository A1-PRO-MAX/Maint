//! Standardized Ring 0 Kernel Main Loop (`KernelMainLoop`, `#![no_std]`, `#![forbid(unsafe_code)]`,
//! zero heap, zero XMM/FPU).
//!
//! Bootstraps the 3 primordial Ring 1 control-plane domains (`procmgr`, `govsvc`, `devmgr`),
//! seals read-only hardware inventory, drives `KernelTickCoordinator` across all 7 stages, and
//! supports dual startup modes (`RING0_BOOT_FLAG_SELFCHECK_EXIT` deterministic closed-loop smoke vs
//! native continuous event/UMWAIT/HLT execution).

use os_abi::arch_port::ArchPort;
use os_abi::boot_info::KernelBootInfoV2;
use os_abi::constants::{
    RING0_BOOT_FLAG_SELFCHECK_EXIT, RING0_DOMAIN_DEVMGR, RING0_DOMAIN_GOV, RING0_DOMAIN_PROCMGR,
    RING0_PRIMORDIAL_IPC_BASE_VA, RING0_PRIMORDIAL_IPC_STRIDE, RING0_PRIMORDIAL_PT_DEVMGR,
    RING0_PRIMORDIAL_PT_GOV, RING0_PRIMORDIAL_PT_PROCMGR, RING0_SELFCHECK_LOOP_TICKS,
};
use os_abi::device_abi::DeviceDescV2;
use os_abi::error::KernelErrorCode;
use os_abi::firmware_abi::FirmwareNodeDescV2;
use os_abi::procmgr_abi::KernelLoopTelemetryV2;
use os_abi::topology::{CoreTopologyTable, CpuCoreClass};
use os_tcb::ipc::Notification;
use os_tcb::objects::{DeviceInventoryTable, DriverAuthorityTable, FirmwareInventoryTable};
use os_tcb::sched::{
    IdleAction, KernelTickCoordinator, KernelTickInput, KernelTickOutcome, ProcSpawnSpec,
    ProcessArena, ProcessHandle, SharedEpochTracker, ThreadArena,
};

/// Primordial Ring 1 control-plane process handles bootstrapped by Ring 0 before entering the loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrimordialControlHandles {
    pub procmgr: ProcessHandle,
    pub govsvc: ProcessHandle,
    pub devmgr: ProcessHandle,
}

/// Standardized zero-heap Ring 0 kernel execution loop controller.
pub struct KernelMainLoop<
    const PROCS: usize = 16,
    const THREADS: usize = 32,
    const DRIVERS: usize = 8,
    const DEVS: usize = 16,
    const CPUS: usize = 8,
    const FW: usize = 4,
> {
    pub topology: CoreTopologyTable<CPUS>,
    pub procs: ProcessArena<PROCS>,
    pub threads: ThreadArena<THREADS>,
    pub drivers: DriverAuthorityTable<DRIVERS>,
    pub inventory: DeviceInventoryTable<DEVS>,
    pub firmware: FirmwareInventoryTable<FW>,
    pub qsbr: SharedEpochTracker,
    pub tick_coord: KernelTickCoordinator,
    pub primordial: Option<PrimordialControlHandles>,
    pub selfcheck_exit_mode: bool,
}

impl<
    const PROCS: usize,
    const THREADS: usize,
    const DRIVERS: usize,
    const DEVS: usize,
    const CPUS: usize,
    const FW: usize,
> KernelMainLoop<PROCS, THREADS, DRIVERS, DEVS, CPUS, FW>
{
    #[must_use]
    pub fn from_boot_info(boot: &KernelBootInfoV2, online_cpus: u16) -> Self {
        let cpu_cnt = usize::from(online_cpus).clamp(1, CPUS);
        Self {
            topology: CoreTopologyTable::new_symmetric(cpu_cnt),
            procs: ProcessArena::new(),
            threads: ThreadArena::new(),
            drivers: DriverAuthorityTable::new(),
            inventory: DeviceInventoryTable::new(),
            firmware: FirmwareInventoryTable::new(),
            qsbr: SharedEpochTracker::new(),
            tick_coord: KernelTickCoordinator::new(16),
            primordial: None,
            selfcheck_exit_mode: (boot.boot_flags & RING0_BOOT_FLAG_SELFCHECK_EXIT) != 0,
        }
    }

    /// Seed initial read-only devices, seal boot device & firmware inventories, and bootstrap the
    /// 3 primordial Ring 1 control-plane domains (`procmgr`, `govsvc`, `devmgr`).
    pub fn bootstrap_control_plane(
        &mut self,
        discovered: &[DeviceDescV2],
    ) -> Result<PrimordialControlHandles, KernelErrorCode> {
        self.bootstrap_control_plane_with_firmware(discovered, &[])
    }

    /// Seed initial read-only hardware devices + validated firmware nodes, seal both tables
    /// permanently read-only, and bootstrap the 3 primordial Ring 1 control-plane domains.
    pub fn bootstrap_control_plane_with_firmware(
        &mut self,
        discovered: &[DeviceDescV2],
        fw_nodes: &[FirmwareNodeDescV2],
    ) -> Result<PrimordialControlHandles, KernelErrorCode> {
        for &dev in discovered {
            let _ = self.inventory.register_boot_device(dev)?;
        }
        self.inventory.seal_boot_inventory();
        for &node in fw_nodes {
            let _ = self.firmware.register_boot_node(node)?;
        }
        self.firmware.seal_boot_firmware();

        let online_mask = self.topology.online_mask().max(1);
        let spawn_primordial =
            |procs: &mut ProcessArena<PROCS>, domain_id: u16, asid: u16, pt_root: u64, prio: u8| {
                procs.spawn(&ProcSpawnSpec {
                    vspace_id: u64::from(domain_id),
                    page_table_root_phys: pt_root,
                    domain_id: u32::from(domain_id),
                    asid,
                    active_sc_idx: 0,
                    home_cpu: 0,
                    prio,
                    parent: None,
                    cspace_root_cap: u32::from(domain_id),
                    ipc_buffer_vaddr: RING0_PRIMORDIAL_IPC_BASE_VA
                        + u64::from(domain_id) * RING0_PRIMORDIAL_IPC_STRIDE,
                    affinity_mask: online_mask,
                })
            };

        let procmgr = spawn_primordial(
            &mut self.procs,
            RING0_DOMAIN_PROCMGR,
            1,
            RING0_PRIMORDIAL_PT_PROCMGR,
            1,
        )?;
        let govsvc = spawn_primordial(
            &mut self.procs,
            RING0_DOMAIN_GOV,
            2,
            RING0_PRIMORDIAL_PT_GOV,
            2,
        )?;
        let devmgr = spawn_primordial(
            &mut self.procs,
            RING0_DOMAIN_DEVMGR,
            3,
            RING0_PRIMORDIAL_PT_DEVMGR,
            3,
        )?;
        let handles = PrimordialControlHandles {
            procmgr,
            govsvc,
            devmgr,
        };
        self.primordial = Some(handles);
        Ok(handles)
    }

    /// Execute one bounded 7-stage Ring 0 tick via `KernelTickCoordinator`.
    // ALLOW_REASON: zero-copy kernel loop tick receives arch/notifications/tick inputs without heap struct.
    #[allow(clippy::too_many_arguments)]
    pub fn step_once<P: ArchPort>(
        &mut self,
        cpu_id: u16,
        core_class: CpuCoreClass,
        has_waitpkg: bool,
        active_tick: u64,
        sleep_tick: u64,
        pending_irqs: &[u16],
        sqes_pumped: u32,
        procmgr_heartbeat_seen: bool,
        rescue_frame_pending: bool,
        notifications: &mut [Notification],
        arch: &mut P,
    ) -> Result<KernelTickOutcome, KernelErrorCode> {
        let input = KernelTickInput {
            cpu_id,
            online_cpu_mask: self.topology.online_mask().max(1),
            core_class,
            has_waitpkg,
            active_tick,
            sleep_tick,
            pending_irqs,
            faults_pending: 0,
            sqes_pumped,
            runnable_threads: self.threads.live_count() as u32,
            active_procs: self.procs.live_count() as u16,
            inventory_devs: self.inventory.live_count() as u16,
            procmgr_heartbeat_seen,
            rescue_frame_pending,
        };
        let out = self.tick_coord.step_tick(
            &input,
            &mut self.drivers,
            notifications,
            arch,
            &self.qsbr,
            &mut self.threads,
        )?;
        if out.scrub_budget_pages > 0 {
            self.tick_coord
                .record_scrubbed_frames(out.scrub_budget_pages as u32);
        }
        Ok(out)
    }

    /// Execute deterministic multi-tick closed-loop verification (`RING0_SELFCHECK_LOOP_TICKS`)
    /// used in headless QEMU CI and host contracts, returning a CRC32C-sealed telemetry snapshot.
    pub fn run_selfcheck_ticks<P: ArchPort, F: FnMut(IdleAction)>(
        &mut self,
        has_waitpkg: bool,
        ticks: u32,
        notifications: &mut [Notification],
        arch: &mut P,
        mut on_idle: F,
    ) -> Result<KernelLoopTelemetryV2, KernelErrorCode> {
        let count = ticks.clamp(1, RING0_SELFCHECK_LOOP_TICKS * 4);
        let mut t = 1u64;
        while t <= u64::from(count) {
            let sqes = if t <= 2 { 4 } else { 0 };
            let out = self.step_once(
                0,
                CpuCoreClass::Performance,
                has_waitpkg,
                t,
                t,
                &[],
                sqes,
                true,
                false,
                notifications,
                arch,
            )?;
            if out.idle_action != IdleAction::Continue {
                on_idle(out.idle_action);
            }
            t += 1;
        }
        let tel = self
            .tick_coord
            .snapshot_telemetry(u16::from(self.selfcheck_exit_mode));
        tel.validate()?;
        Ok(tel)
    }
}
