//! Unified Ring 0 `KernelRuntime` orchestrating all 18 closed microkernel syscalls across
//! `KernelState`, `PreAuthLaneTable`, `FixedBufTable`, `DriverAuthorityTable`, `AccelAuthorityTable`,
//! `DeviceInventoryTable`, `MemoryCommitController`, `ProcessArena`, `ThreadArena`, and
//! `CoreTopologyTable` (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).

use os_abi::arch_port::ArchPort;
use os_abi::error::KernelErrorCode;
use os_abi::procmgr_abi::ProcExitNotifyV2;
use os_abi::topology::CoreTopologyTable;
use os_tcb::KernelState;
use os_tcb::endpoint_ctx::TrustedEndpointHandle;
use os_tcb::mm::MemoryCommitController;
use os_tcb::objects::{
    AccelAuthorityTable, DeviceInventoryTable, DriverAuthorityTable, FixedBufTable,
};
use os_tcb::preauth::PreAuthLaneTable;
use os_tcb::sched::{
    DomainHwTeardownCtx, ProcSpawnSpec, ProcessArena, ProcessHandle, ThreadArena,
    teardown_domain_cascade,
};

use crate::syscall_dispatch::{
    DeviceInventoryAction, KernelSyscallArgs, KernelSyscallResult, MemCommitAction,
    ProcLifecycleAction, ThreadSchedAction, dispatch_closed_syscall, dispatch_driver_syscall,
    dispatch_preauth_batch_syscall,
};

/// Unified zero-heap Ring 0 runtime binding all kernel subsystems behind one 18-op syscall entry.
pub struct KernelRuntime<
    'a,
    P: ArchPort,
    const CAPS: usize,
    const AUDIT: usize,
    const APPROVALS: usize,
    const LANES: usize,
    const BUFS: usize,
    const DRIVERS: usize,
    const ACCEL: usize,
    const DEVS: usize,
    const DOMAINS: usize,
    const VMAS: usize,
    const SHARED: usize,
    const PROCS: usize,
    const THREADS: usize,
    const CPUS: usize,
> {
    pub state: &'a mut KernelState<P, CAPS, AUDIT, APPROVALS>,
    pub lanes: &'a mut PreAuthLaneTable<LANES>,
    pub fixed_bufs: &'a mut FixedBufTable<BUFS>,
    pub drivers: &'a mut DriverAuthorityTable<DRIVERS>,
    pub accel: &'a mut AccelAuthorityTable<ACCEL>,
    pub inventory: &'a DeviceInventoryTable<DEVS>,
    pub driver_arch: &'a mut P,
    pub mem: &'a mut MemoryCommitController<DOMAINS, VMAS, SHARED>,
    pub procs: &'a mut ProcessArena<PROCS>,
    pub threads: &'a mut ThreadArena<THREADS>,
    pub topology: &'a CoreTopologyTable<CPUS>,
}

impl<
    P: ArchPort,
    const CAPS: usize,
    const AUDIT: usize,
    const APPROVALS: usize,
    const LANES: usize,
    const BUFS: usize,
    const DRIVERS: usize,
    const ACCEL: usize,
    const DEVS: usize,
    const DOMAINS: usize,
    const VMAS: usize,
    const SHARED: usize,
    const PROCS: usize,
    const THREADS: usize,
    const CPUS: usize,
>
    KernelRuntime<
        '_,
        P,
        CAPS,
        AUDIT,
        APPROVALS,
        LANES,
        BUFS,
        DRIVERS,
        ACCEL,
        DEVS,
        DOMAINS,
        VMAS,
        SHARED,
        PROCS,
        THREADS,
        CPUS,
    >
{
    /// Single canonical entrypoint dispatching all 18 closed Ring 0 syscalls without heap alloc.
    pub fn dispatch_syscall(
        &mut self,
        caller: TrustedEndpointHandle,
        args: KernelSyscallArgs<'_>,
    ) -> Result<KernelSyscallResult, KernelErrorCode> {
        match args {
            KernelSyscallArgs::DriverDmaControl { .. } | KernelSyscallArgs::IrqAckWait { .. } => {
                dispatch_driver_syscall(self.state, self.drivers, self.driver_arch, args)
            }
            KernelSyscallArgs::PreAuthBatchSubmit {
                handle,
                sqes,
                cqes_out,
            } => {
                let summary = dispatch_preauth_batch_syscall(
                    self.state,
                    self.lanes,
                    Some(&*self.fixed_bufs),
                    handle,
                    sqes,
                    cqes_out,
                )?;
                Ok(KernelSyscallResult::PreAuthBatch(summary))
            }
            KernelSyscallArgs::ServiceBindChannel(desc) => {
                desc.validate()?;
                Ok(KernelSyscallResult::ServiceChannelBound {
                    service_id: desc.service_id,
                    generation: desc.generation,
                })
            }
            KernelSyscallArgs::MemCommitOp(action) => match action {
                MemCommitAction::Reserve {
                    domain_id,
                    base_vaddr,
                    pages,
                    class,
                    perms,
                } => {
                    let vma = self
                        .mem
                        .reserve_vma(domain_id, base_vaddr, pages, class, perms)?;
                    Ok(KernelSyscallResult::VmaReserved(vma))
                }
                MemCommitAction::Commit { vma, pages } => {
                    let committed = self.mem.commit_pages(vma, pages)?;
                    Ok(KernelSyscallResult::Count(committed))
                }
                MemCommitAction::Release { vma } => {
                    let freed = self.mem.release_vma(vma)?;
                    Ok(KernelSyscallResult::Count(freed))
                }
            },
            KernelSyscallArgs::ThreadSchedOp(action) => match action {
                ThreadSchedAction::Spawn(desc) => {
                    let handle = self.threads.spawn(desc)?;
                    Ok(KernelSyscallResult::ThreadSpawned(handle))
                }
                ThreadSchedAction::BeginDrain {
                    handle,
                    retire_epoch,
                    exit_code,
                } => {
                    self.threads.begin_drain(handle, retire_epoch, exit_code)?;
                    Ok(KernelSyscallResult::Count(1))
                }
                ThreadSchedAction::ReapReady { min_active_epoch } => {
                    let reaped = self.threads.reap_ready(min_active_epoch);
                    Ok(KernelSyscallResult::Count(reaped as u64))
                }
            },
            KernelSyscallArgs::TopologyQuery => Ok(KernelSyscallResult::TopologySummary {
                online_cpus: self.topology.online_mask().count_ones() as u16,
                p_cores: self.topology.p_core_mask().count_ones() as u16,
                e_cores: self.topology.e_core_mask().count_ones() as u16,
                lpe_cores: self.topology.lpe_core_mask().count_ones() as u16,
            }),
            KernelSyscallArgs::ProcLifecycleOp(action) => match action {
                ProcLifecycleAction::Spawn(req) => {
                    req.validate()?;
                    let ph = self.procs.spawn(&ProcSpawnSpec {
                        vspace_id: req.vspace_id,
                        page_table_root_phys: req.page_table_root_phys,
                        domain_id: req.domain_id,
                        asid: req.asid,
                        active_sc_idx: 0,
                        home_cpu: req.home_cpu,
                        prio: req.prio,
                        parent: None,
                        cspace_root_cap: req.cspace_root_cap,
                        ipc_buffer_vaddr: 0,
                        affinity_mask: req.affinity_mask,
                    })?;
                    Ok(KernelSyscallResult::ProcSpawned(ph.to_gen_handle()))
                }
                ProcLifecycleAction::TeardownCascade {
                    handle,
                    retire_epoch,
                    exit_code,
                } => {
                    let ph = ProcessHandle::from_gen_handle(handle);
                    let tick = self.state.tick();
                    let mut hw = DomainHwTeardownCtx {
                        drivers: self.drivers,
                        accel: self.accel,
                        cspace: self.state.cspace_mut(),
                        arch: self.driver_arch,
                    };
                    let rep = teardown_domain_cascade(
                        self.procs,
                        self.threads,
                        self.lanes,
                        self.fixed_bufs,
                        self.mem,
                        Some(&mut hw),
                        ph,
                        retire_epoch,
                        exit_code,
                    )?;
                    Ok(KernelSyscallResult::ProcCascadeExited(ProcExitNotifyV2 {
                        pid: handle.slot,
                        reason_code: 0,
                        generation: handle.generation,
                        domain_id: rep.domain_id,
                        exit_code,
                        drivers_quarantined: rep.drivers_quarantined as u16,
                        accel_quarantined: rep.accel_queues_quarantined as u16,
                        threads_drained: rep.threads_draining as u32,
                        tick,
                    }))
                }
                ProcLifecycleAction::Reap { handle } => {
                    let _ = self.procs.reap(ProcessHandle::from_gen_handle(handle))?;
                    Ok(KernelSyscallResult::Count(1))
                }
            },
            KernelSyscallArgs::DeviceInventoryQuery(action) => match action {
                DeviceInventoryAction::Snapshot { bus_filter, out } => {
                    let count = self.inventory.snapshot(bus_filter, out);
                    Ok(KernelSyscallResult::InventoryRead {
                        count,
                        inventory_epoch: self.inventory.inventory_epoch(),
                    })
                }
                DeviceInventoryAction::LookupUid { device_uid, out } => {
                    let Some(dev) = self.inventory.get_by_uid(device_uid) else {
                        return Err(KernelErrorCode::ResourceNotFound);
                    };
                    *out = *dev;
                    Ok(KernelSyscallResult::InventoryRead {
                        count: 1,
                        inventory_epoch: self.inventory.inventory_epoch(),
                    })
                }
            },
            other => dispatch_closed_syscall(self.state, caller, other),
        }
    }
}
