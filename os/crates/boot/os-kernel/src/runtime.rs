//! Unified Ring 0 `KernelRuntime` orchestrating all 16 closed microkernel syscalls
//! across `KernelState`, `PreAuthLaneTable`, `FixedBufTable`, `DriverAuthorityTable`,
//! `MemoryCommitController`, `ThreadArena`, and `CoreTopologyTable` (`#![no_std]`, `0` unsafe).

use os_abi::arch_port::ArchPort;
use os_abi::error::KernelErrorCode;
use os_abi::topology::CoreTopologyTable;
use os_tcb::KernelState;
use os_tcb::endpoint_ctx::TrustedEndpointHandle;
use os_tcb::mm::MemoryCommitController;
use os_tcb::objects::{DriverAuthorityTable, FixedBufTable};
use os_tcb::preauth::PreAuthLaneTable;
use os_tcb::sched::ThreadArena;

use crate::syscall_dispatch::{
    KernelSyscallArgs, KernelSyscallResult, MemCommitAction, ThreadSchedAction,
    dispatch_closed_syscall, dispatch_driver_syscall, dispatch_preauth_batch_syscall,
};

/// Unified zero-heap Ring 0 runtime binding all kernel subsystems behind one syscall dispatch entry.
pub struct KernelRuntime<
    'a,
    P: ArchPort,
    const CAPS: usize,
    const AUDIT: usize,
    const APPROVALS: usize,
    const LANES: usize,
    const BUFS: usize,
    const DRIVERS: usize,
    const DOMAINS: usize,
    const VMAS: usize,
    const SHARED: usize,
    const THREADS: usize,
    const CPUS: usize,
> {
    pub state: &'a mut KernelState<P, CAPS, AUDIT, APPROVALS>,
    pub lanes: &'a mut PreAuthLaneTable<LANES>,
    pub fixed_bufs: &'a FixedBufTable<BUFS>,
    pub drivers: &'a mut DriverAuthorityTable<DRIVERS>,
    pub driver_arch: &'a mut P,
    pub mem: &'a mut MemoryCommitController<DOMAINS, VMAS, SHARED>,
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
    const DOMAINS: usize,
    const VMAS: usize,
    const SHARED: usize,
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
        DOMAINS,
        VMAS,
        SHARED,
        THREADS,
        CPUS,
    >
{
    /// Single canonical entrypoint dispatching all 16 closed Ring 0 syscalls without heap alloc.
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
                    Some(self.fixed_bufs),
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
            other => dispatch_closed_syscall(self.state, caller, other),
        }
    }
}
