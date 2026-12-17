//! Kernel Hardware Authority Table (`DriverAuthorityTable`) & unified CPL3 driver access points.
//!
//! Ring 0 keeps exclusive physical authority over PCIe BDF ownership, ACS isolation group
//! exclusivity, non-overlapping MMIO BAR ranges, O(1) IRQ line dispatch (`irq_to_slot[256]`),
//! and single-call atomic driver quarantine (Mask IRQ + IOMMU IOTLB flush + CNode revocation).

use os_abi::arch_port::ArchPort;
use os_abi::constants::{
    RING0_OBJ_DEVICE, RING0_OBJ_IOMMU_DOMAIN, RING0_OBJ_IRQ_HANDLER, RING0_OBJ_NOTIFICATION,
    RING0_OBJ_SHM_RING,
};
use os_abi::driver_grant::DriverGrantBundleV2;
use os_abi::error::KernelErrorCode;

use crate::cspace::CapSpace;
use crate::ipc::Notification;
use crate::objects::affine_tokens::IrqToken;
use crate::objects::iommu::IommuDomain;
use crate::objects::vspace::BatchUnmapReport;

const NO_DRIVER_SLOT: u8 = u8::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DriverRecord {
    driver_domain_id: u32,
    driver_generation: u32,
    pcie_bdf: u16,
    acs_group_id: u16,
    irq_line: u16,
    irq_signal_bit: u8,
    notif_index: u8,
    mmio_bar_phys: u64,
    mmio_bar_len: u64,
    iommu_domain_id: u64,
    dma_budget_bytes: u64,
    dma_allocated_bytes: u64,
    bar_cap_slot: u32,
    bar_cap_gen: u32,
    irq_cap_slot: u32,
    irq_cap_gen: u32,
    iommu_cap_slot: u32,
    iommu_cap_gen: u32,
}

impl DriverRecord {
    const fn empty() -> Self {
        Self {
            driver_domain_id: 0,
            driver_generation: 0,
            pcie_bdf: 0,
            acs_group_id: 0,
            irq_line: 0,
            irq_signal_bit: 0,
            notif_index: 0,
            mmio_bar_phys: 0,
            mmio_bar_len: 0,
            iommu_domain_id: 0,
            dma_budget_bytes: 0,
            dma_allocated_bytes: 0,
            bar_cap_slot: 0,
            bar_cap_gen: 0,
            irq_cap_slot: 0,
            irq_cap_gen: 0,
            iommu_cap_slot: 0,
            iommu_cap_gen: 0,
        }
    }
}

/// Outcome of an O(1) Ring 0 hardware IRQ capture and Notification wakeup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IrqForwardOutcome {
    pub driver_slot: u8,
    pub driver_domain_id: u32,
    pub irq_line: u16,
    pub pending_signals: u64,
}

/// Outcome of a single-call atomic CPL3 driver quarantine & hardware disconnect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DriverQuarantineReport {
    pub driver_domain_id: u32,
    pub new_generation: u32,
    pub irq_masked: bool,
    pub caps_revoked: usize,
    pub iommu_report: BatchUnmapReport,
}

#[inline]
const fn ranges_overlap(a_start: u64, a_len: u64, b_start: u64, b_len: u64) -> bool {
    let Some(a_end) = a_start.checked_add(a_len) else {
        return true;
    };
    let Some(b_end) = b_start.checked_add(b_len) else {
        return true;
    };
    a_start < b_end && b_start < a_end
}

/// Kernel-authoritative CPL3 driver registry with O(1) `irq_to_slot[256]` interrupt routing.
#[derive(Debug)]
pub struct DriverAuthorityTable<const MAX_DRIVERS: usize = 16> {
    irq_to_slot: [u8; 256],
    live_mask: u32,
    bdf_table: [u16; MAX_DRIVERS],
    acs_groups: [u16; MAX_DRIVERS],
    bar_ranges: [(u64, u64); MAX_DRIVERS],
    driver_generations: [u32; MAX_DRIVERS],
    in_flight_irq: [Option<IrqToken>; MAX_DRIVERS],
    records: [DriverRecord; MAX_DRIVERS],
}

impl<const MAX_DRIVERS: usize> Default for DriverAuthorityTable<MAX_DRIVERS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_DRIVERS: usize> DriverAuthorityTable<MAX_DRIVERS> {
    const VALID_MASK: u32 = {
        assert!(MAX_DRIVERS <= 32);
        os_abi::bitset_pool::valid_mask_u64(MAX_DRIVERS) as u32
    };

    #[must_use]
    pub const fn new() -> Self {
        let _ = Self::VALID_MASK;
        Self {
            irq_to_slot: [NO_DRIVER_SLOT; 256],
            live_mask: 0,
            bdf_table: [0u16; MAX_DRIVERS],
            acs_groups: [0u16; MAX_DRIVERS],
            bar_ranges: [(0u64, 0u64); MAX_DRIVERS],
            driver_generations: [0u32; MAX_DRIVERS],
            in_flight_irq: [const { None }; MAX_DRIVERS],
            records: [const { DriverRecord::empty() }; MAX_DRIVERS],
        }
    }

    #[must_use]
    pub const fn live_count(&self) -> usize {
        self.live_mask.count_ones() as usize
    }

    #[inline]
    fn slot_for_irq(&self, irq_line: u16) -> Option<usize> {
        if irq_line < 256 {
            let s = self.irq_to_slot[usize::from(irq_line)];
            if s != NO_DRIVER_SLOT && usize::from(s) < MAX_DRIVERS {
                return Some(usize::from(s));
            }
            return None;
        }
        let mut mask = self.live_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.records[idx].irq_line == irq_line {
                return Some(idx);
            }
        }
        None
    }

    fn slot_for_domain(&self, driver_domain_id: u32) -> Option<usize> {
        let mut mask = self.live_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.records[idx].driver_domain_id == driver_domain_id {
                return Some(idx);
            }
        }
        None
    }

    /// Register a CPL3 driver domain after verifying BDF uniqueness, ACS exclusivity,
    /// non-overlapping MMIO BAR vs existing drivers & reserved kernel memory, and all 5 CNode caps.
    pub fn register_driver<const N: usize, const E: usize>(
        &mut self,
        bundle: &DriverGrantBundleV2,
        notif_index: u8,
        cspace: &CapSpace<N, E>,
        kernel_reserved_ranges: &[(u64, u64)],
    ) -> Result<u8, KernelErrorCode> {
        bundle.validate()?;
        let Some(bar_cap) = cspace.lookup_hot(bundle.bar_cap_slot, bundle.bar_cap_gen) else {
            return Err(KernelErrorCode::InvalidGeneration);
        };
        let Some(irq_cap) = cspace.lookup_hot(bundle.irq_cap_slot, bundle.irq_cap_gen) else {
            return Err(KernelErrorCode::InvalidGeneration);
        };
        let Some(iommu_cap) = cspace.lookup_hot(bundle.iommu_cap_slot, bundle.iommu_cap_gen) else {
            return Err(KernelErrorCode::InvalidGeneration);
        };
        if bar_cap.kind != RING0_OBJ_DEVICE
            || irq_cap.kind != RING0_OBJ_IRQ_HANDLER
            || iommu_cap.kind != RING0_OBJ_IOMMU_DOMAIN
        {
            return Err(KernelErrorCode::InvalidObjectKind);
        }
        if bar_cap.owner_domain_id != bundle.driver_domain_id
            || irq_cap.owner_domain_id != bundle.driver_domain_id
            || iommu_cap.owner_domain_id != bundle.driver_domain_id
        {
            return Err(KernelErrorCode::OwnerMismatch);
        }
        if !cspace.has_live_owned_slot(
            bundle.shm_cap_slot,
            bundle.driver_domain_id,
            RING0_OBJ_SHM_RING,
        ) || !cspace.has_live_owned_slot(
            bundle.notif_cap_slot,
            bundle.driver_domain_id,
            RING0_OBJ_NOTIFICATION,
        ) {
            return Err(KernelErrorCode::PermissionDenied);
        }
        for &(r_base, r_len) in kernel_reserved_ranges {
            if ranges_overlap(bundle.mmio_bar_phys, bundle.mmio_bar_len, r_base, r_len) {
                return Err(KernelErrorCode::PermissionDenied);
            }
        }
        if self.slot_for_irq(bundle.irq_line).is_some() {
            return Err(KernelErrorCode::ProviderConflict);
        }
        let mut mask = self.live_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.bdf_table[idx] == bundle.pcie_bdf {
                return Err(KernelErrorCode::ProviderConflict);
            }
            if self.acs_groups[idx] == bundle.acs_group_id
                && self.records[idx].driver_domain_id != bundle.driver_domain_id
            {
                return Err(KernelErrorCode::PermissionDenied);
            }
            let (b_phys, b_len) = self.bar_ranges[idx];
            if ranges_overlap(bundle.mmio_bar_phys, bundle.mmio_bar_len, b_phys, b_len) {
                return Err(KernelErrorCode::PermissionDenied);
            }
            if self.records[idx].driver_domain_id == bundle.driver_domain_id {
                return Err(KernelErrorCode::ProviderConflict);
            }
        }
        let free = (!self.live_mask) & Self::VALID_MASK;
        if free == 0 {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let slot = free.trailing_zeros() as usize;
        if bundle.driver_generation <= self.driver_generations[slot] {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        self.live_mask |= 1u32 << slot;
        self.bdf_table[slot] = bundle.pcie_bdf;
        self.acs_groups[slot] = bundle.acs_group_id;
        self.bar_ranges[slot] = (bundle.mmio_bar_phys, bundle.mmio_bar_len);
        self.driver_generations[slot] = bundle.driver_generation;
        if bundle.irq_line < 256 {
            self.irq_to_slot[usize::from(bundle.irq_line)] = slot as u8;
        }
        self.records[slot] = DriverRecord {
            driver_domain_id: bundle.driver_domain_id,
            driver_generation: bundle.driver_generation,
            pcie_bdf: bundle.pcie_bdf,
            acs_group_id: bundle.acs_group_id,
            irq_line: bundle.irq_line,
            irq_signal_bit: bundle.irq_signal_bit,
            notif_index,
            mmio_bar_phys: bundle.mmio_bar_phys,
            mmio_bar_len: bundle.mmio_bar_len,
            iommu_domain_id: bundle.iommu_domain_id,
            dma_budget_bytes: bundle.dma_budget_bytes,
            dma_allocated_bytes: 0,
            bar_cap_slot: bundle.bar_cap_slot,
            bar_cap_gen: bundle.bar_cap_gen,
            irq_cap_slot: bundle.irq_cap_slot,
            irq_cap_gen: bundle.irq_cap_gen,
            iommu_cap_slot: bundle.iommu_cap_slot,
            iommu_cap_gen: bundle.iommu_cap_gen,
        };
        Ok(slot as u8)
    }

    /// O(1) Ring 0 hardware IRQ capture: masks IRQ line, issues linear `IrqToken`, and signals
    /// the owning CPL3 driver's `Notification` bitmap (0 loops, target <= 30 ns).
    #[inline]
    pub fn on_hardware_irq<P: ArchPort>(
        &mut self,
        irq_line: u16,
        arch: &mut P,
        notifications: &mut [Notification],
    ) -> Result<IrqForwardOutcome, KernelErrorCode> {
        let Some(slot) = self.slot_for_irq(irq_line) else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        if self.in_flight_irq[slot].is_some() {
            return Err(KernelErrorCode::Overrun);
        }
        let rec = &self.records[slot];
        let Some(notif) = notifications.get_mut(usize::from(rec.notif_index)) else {
            return Err(KernelErrorCode::SlotNotFound);
        };
        arch.irq_mask(irq_line)
            .map_err(|_| KernelErrorCode::InternalCorruption)?;
        let token = IrqToken::issue(irq_line, rec.driver_domain_id)?;
        let pending_signals = notif.signal(1u64 << rec.irq_signal_bit)?;
        self.in_flight_irq[slot] = Some(token);
        Ok(IrqForwardOutcome {
            driver_slot: slot as u8,
            driver_domain_id: rec.driver_domain_id,
            irq_line,
            pending_signals,
        })
    }

    /// Driver-side IRQ acknowledgment: verifies domain ownership and in-flight linear `IrqToken`,
    /// consumes token, and issues hardware `arch.irq_ack(irq_line)`.
    pub fn ack_driver_irq<P: ArchPort>(
        &mut self,
        driver_domain_id: u32,
        irq_line: u16,
        arch: &mut P,
    ) -> Result<(), KernelErrorCode> {
        let Some(slot) = self.slot_for_irq(irq_line) else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        if self.records[slot].driver_domain_id != driver_domain_id {
            return Err(KernelErrorCode::OwnerMismatch);
        }
        let Some(token) = self.in_flight_irq[slot].take() else {
            return Err(KernelErrorCode::InvalidRequest);
        };
        let ack_res = arch
            .irq_ack(irq_line)
            .map_err(|_| KernelErrorCode::InternalCorruption);
        if ack_res.is_err() {
            self.in_flight_irq[slot] = Some(token);
            return ack_res;
        }
        let _ = token.ack();
        Ok(())
    }

    /// Validate and account a bounded CPL3 driver DMA window request against its `dma_budget_bytes`.
    pub fn authorize_dma_allocation(
        &mut self,
        driver_domain_id: u32,
        len_bytes: u64,
    ) -> Result<u64, KernelErrorCode> {
        if len_bytes == 0 || !len_bytes.is_multiple_of(4096) {
            return Err(KernelErrorCode::InvalidField);
        }
        let Some(slot) = self.slot_for_domain(driver_domain_id) else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        let next = self.records[slot]
            .dma_allocated_bytes
            .checked_add(len_bytes)
            .ok_or(KernelErrorCode::BudgetExhausted)?;
        if next > self.records[slot].dma_budget_bytes {
            return Err(KernelErrorCode::BudgetExhausted);
        }
        self.records[slot].dma_allocated_bytes = next;
        Ok(self.records[slot].iommu_domain_id)
    }

    fn clear_slot_atomic<P: ArchPort, const N: usize, const E: usize>(
        &mut self,
        slot: usize,
        cspace: &mut CapSpace<N, E>,
        arch: &mut P,
    ) -> (bool, usize, u32) {
        let rec = self.records[slot];
        let irq_masked = arch.irq_mask(rec.irq_line).is_ok();
        if let Some(tok) = self.in_flight_irq[slot].take() {
            let _ = tok.ack();
        }
        let epoch = cspace.revocation_epoch();
        let mut caps_revoked = 0usize;
        for (c_slot, c_gen) in [
            (rec.bar_cap_slot, rec.bar_cap_gen),
            (rec.irq_cap_slot, rec.irq_cap_gen),
            (rec.iommu_cap_slot, rec.iommu_cap_gen),
        ] {
            if let Ok(n) = cspace.revoke(c_slot, c_gen, epoch) {
                caps_revoked = caps_revoked.saturating_add(n);
            }
        }
        if rec.irq_line < 256 {
            self.irq_to_slot[usize::from(rec.irq_line)] = NO_DRIVER_SLOT;
        }
        self.live_mask &= !(1u32 << slot);
        self.bdf_table[slot] = 0;
        self.acs_groups[slot] = 0;
        self.bar_ranges[slot] = (0, 0);
        let new_generation = self.driver_generations[slot].saturating_add(1);
        self.driver_generations[slot] = new_generation;
        self.records[slot] = DriverRecord::empty();
        (irq_masked, caps_revoked, new_generation)
    }

    /// Single-call atomic driver quarantine: masks IRQ, consumes in-flight token, flushes IOMMU
    /// IOTLB, revokes BAR/IRQ/IOMMU capabilities in `cspace`, clears routing, and bumps generation.
    pub fn quarantine_driver<P: ArchPort, const N: usize, const E: usize, const M: usize>(
        &mut self,
        driver_domain_id: u32,
        cspace: &mut CapSpace<N, E>,
        iommu: &mut IommuDomain<P, M>,
        arch: &mut P,
    ) -> Result<DriverQuarantineReport, KernelErrorCode> {
        let Some(slot) = self.slot_for_domain(driver_domain_id) else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        let iommu_report = iommu.quarantine_report();
        let (irq_masked, caps_revoked, new_generation) = self.clear_slot_atomic(slot, cspace, arch);
        Ok(DriverQuarantineReport {
            driver_domain_id,
            new_generation,
            irq_masked,
            caps_revoked,
            iommu_report,
        })
    }

    /// Atomic owner-wide teardown used by `teardown_domain_cascade`: masks IRQs, consumes tokens,
    /// revokes BAR/IRQ/IOMMU capabilities, clears IRQ routing, and bumps generations for `owner_domain_id`.
    pub fn quarantine_by_owner<P: ArchPort, const N: usize, const E: usize>(
        &mut self,
        owner_domain_id: u32,
        cspace: &mut CapSpace<N, E>,
        arch: &mut P,
    ) -> usize {
        let mut mask = self.live_mask & Self::VALID_MASK;
        let mut count = 0usize;
        let mut steps = 0usize;
        while mask != 0 && steps < MAX_DRIVERS {
            steps += 1;
            let slot = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.records[slot].driver_domain_id == owner_domain_id {
                let _ = self.clear_slot_atomic(slot, cspace, arch);
                count += 1;
            }
        }
        count
    }
}
