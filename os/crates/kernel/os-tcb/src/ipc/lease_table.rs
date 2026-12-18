//! Hubris-inspired Ring 0 zero-copy call-scoped IPC lease table (`IpcLeaseTable<CAP>`,
//! `#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
//!
//! Allows Ring 1 servers to access bounded Ring 2 buffers for the duration of a single IPC call
//! with strict read/write exclusivity (no writable overlap), caller generation binding, and
//! automatic bulk revocation upon call return or process teardown.

use os_abi::codec::ranges_overlap_u64;
use os_abi::error::KernelErrorCode;
use os_abi::lease::CallScopedLeaseV2;

/// Typed access request against a live Ring 0 call-scoped lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseAccessReq {
    pub lease_id: u64,
    pub borrower_domain_id: u16,
    pub caller_gen: u32,
    pub revocation_epoch: u64,
    pub offset: u32,
    pub sub_len: u32,
    pub write: bool,
}

/// One active Ring 0 tracked call-scoped lease slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActiveIpcLease {
    pub active: bool,
    pub lease_id: u64,
    pub owner_pid: u16,
    pub borrower_domain_id: u16,
    pub desc: CallScopedLeaseV2,
}

impl ActiveIpcLease {
    const fn empty() -> Self {
        Self {
            active: false,
            lease_id: 0,
            owner_pid: 0,
            borrower_domain_id: 0,
            desc: CallScopedLeaseV2 {
                caller_domain_id: 0,
                caller_generation: 0,
                revocation_epoch: 0,
                base_vaddr: 0,
                len: 0,
                flags: 0,
                reserved: 0,
                cap_slot: 0,
                cap_generation: 0,
            },
        }
    }
}

/// Fixed-capacity (`CAP <= 64`) Ring 0 call-scoped IPC lease table.
#[derive(Debug, Clone)]
pub struct IpcLeaseTable<const CAP: usize = 32> {
    active_mask: u64,
    next_lease_id: u64,
    slots: [ActiveIpcLease; CAP],
}

impl<const CAP: usize> Default for IpcLeaseTable<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> IpcLeaseTable<CAP> {
    const VALID_MASK: u64 = {
        assert!(CAP > 0 && CAP <= 64);
        if CAP == 64 {
            u64::MAX
        } else {
            (1u64 << CAP) - 1
        }
    };

    #[must_use]
    pub const fn new() -> Self {
        let _ = Self::VALID_MASK;
        Self {
            active_mask: 0,
            next_lease_id: 1,
            slots: [const { ActiveIpcLease::empty() }; CAP],
        }
    }

    #[must_use]
    pub const fn active_count(&self) -> usize {
        self.active_mask.count_ones() as usize
    }

    /// Grant a call-scoped lease after validating descriptor bounds and non-aliasing write exclusivity.
    pub fn grant_lease(
        &mut self,
        owner_pid: u16,
        borrower_domain_id: u16,
        desc: CallScopedLeaseV2,
    ) -> Result<u64, KernelErrorCode> {
        if owner_pid == 0 || borrower_domain_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        desc.validate()?;

        // Enforce Rust aliasing discipline across active leases of the same caller:
        // a writable lease conflicts with ANY overlapping lease (read or write).
        let mut scan = self.active_mask;
        while scan != 0 {
            let i = scan.trailing_zeros() as usize;
            scan &= scan - 1;
            let ex = &self.slots[i];
            if ex.owner_pid == owner_pid
                && ex.desc.caller_generation == desc.caller_generation
                && ranges_overlap_u64(
                    desc.base_vaddr,
                    u64::from(desc.len),
                    ex.desc.base_vaddr,
                    u64::from(ex.desc.len),
                )
                && (desc.is_writable() || ex.desc.is_writable())
            {
                return Err(KernelErrorCode::ProviderConflict);
            }
        }

        let free = (!self.active_mask) & Self::VALID_MASK;
        if free == 0 {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let slot = free.trailing_zeros() as usize;
        let lid = self.next_lease_id;
        self.next_lease_id = self
            .next_lease_id
            .checked_add(1)
            .ok_or(KernelErrorCode::CapRetired)?;
        self.active_mask |= 1u64 << slot;
        self.slots[slot] = ActiveIpcLease {
            active: true,
            lease_id: lid,
            owner_pid,
            borrower_domain_id,
            desc,
        };
        Ok(lid)
    }

    /// Validate borrower identity, liveness, rights, and `[offset, offset + sub_len)` window.
    pub fn access_window(&self, req: &LeaseAccessReq) -> Result<u64, KernelErrorCode> {
        let mut scan = self.active_mask;
        while scan != 0 {
            let i = scan.trailing_zeros() as usize;
            scan &= scan - 1;
            let entry = &self.slots[i];
            if entry.lease_id == req.lease_id {
                if entry.borrower_domain_id != req.borrower_domain_id {
                    return Err(KernelErrorCode::PermissionDenied);
                }
                if !entry.desc.is_live(req.caller_gen, req.revocation_epoch) {
                    return Err(KernelErrorCode::InvalidGeneration);
                }
                return entry
                    .desc
                    .checked_window(req.offset, req.sub_len, req.write);
            }
        }
        Err(KernelErrorCode::ResourceNotFound)
    }

    /// Explicitly revoke one lease upon synchronous call completion.
    pub fn revoke_lease(
        &mut self,
        lease_id: u64,
        owner_pid: u16,
        owner_proc_gen: u32,
    ) -> Result<(), KernelErrorCode> {
        let mut scan = self.active_mask;
        while scan != 0 {
            let i = scan.trailing_zeros() as usize;
            scan &= scan - 1;
            let entry = &self.slots[i];
            if entry.lease_id == lease_id {
                if entry.owner_pid != owner_pid || entry.desc.caller_generation != owner_proc_gen {
                    return Err(KernelErrorCode::OwnerMismatch);
                }
                self.active_mask &= !(1u64 << i);
                self.slots[i] = ActiveIpcLease::empty();
                return Ok(());
            }
        }
        Err(KernelErrorCode::ResourceNotFound)
    }

    /// Bulk-revoke every active lease belonging to `(owner_pid, owner_proc_gen)` on process exit/fault.
    pub fn revoke_by_caller(&mut self, owner_pid: u16, owner_proc_gen: u32) -> usize {
        let mut scan = self.active_mask;
        let mut revoked = 0usize;
        while scan != 0 {
            let i = scan.trailing_zeros() as usize;
            scan &= scan - 1;
            if self.slots[i].owner_pid == owner_pid
                && self.slots[i].desc.caller_generation == owner_proc_gen
            {
                self.active_mask &= !(1u64 << i);
                self.slots[i] = ActiveIpcLease::empty();
                revoked += 1;
            }
        }
        revoked
    }
}
