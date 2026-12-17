//! Pluggable bus discovery prober (`DeviceProber<MAX_DEVS>`, `#![no_std]`, 0 heap).
//!
//! Aggregates any number of open `BusEnumeratorPort` implementations (PCIe ECAM read-only
//! snapshot, ACPI/VirtIO-MMIO platform bus, or future external USB/CXL/Virtual buses).

use os_abi::bitset_pool::valid_mask_u64;
use os_abi::constants::{RING0_BUS_KIND_ACPI_PLATFORM, RING0_MAX_DEVMGR_PROBES};
use os_abi::device_abi::{BusEnumeratorPort, BusKind, DeviceDescV2};
use os_abi::error::KernelErrorCode;

/// Read-only bus enumerator wrapping a snapshot slice exported from Ring 0 `DeviceInventoryQuery`.
#[derive(Debug, Clone, Copy)]
pub struct SliceBusEnumerator<'a> {
    bus_kind: BusKind,
    snapshot: &'a [DeviceDescV2],
}

impl<'a> SliceBusEnumerator<'a> {
    #[must_use]
    pub const fn new(bus_kind: BusKind, snapshot: &'a [DeviceDescV2]) -> Self {
        Self { bus_kind, snapshot }
    }
}

impl BusEnumeratorPort for SliceBusEnumerator<'_> {
    fn bus_kind(&self) -> BusKind {
        self.bus_kind
    }

    fn enumerate(&mut self, out: &mut [DeviceDescV2]) -> Result<usize, KernelErrorCode> {
        let mut written = 0usize;
        for dev in self.snapshot {
            if written >= out.len() {
                break;
            }
            if dev.bus_kind == self.bus_kind.0 {
                dev.validate()?;
                out[written] = *dev;
                written += 1;
            }
        }
        Ok(written)
    }
}

/// Fixed-capacity ACPI/VirtIO-MMIO platform bus enumerator (`0` heap).
#[derive(Debug, Clone)]
pub struct PlatformBusEnumerator<const N: usize = 16> {
    bus_kind: BusKind,
    entries: [DeviceDescV2; N],
    count: usize,
}

impl<const N: usize> Default for PlatformBusEnumerator<N> {
    fn default() -> Self {
        Self::new(BusKind(RING0_BUS_KIND_ACPI_PLATFORM))
    }
}

impl<const N: usize> PlatformBusEnumerator<N> {
    #[must_use]
    pub const fn new(bus_kind: BusKind) -> Self {
        Self {
            bus_kind,
            entries: [const {
                DeviceDescV2 {
                    magic: 0,
                    abi_version: 0,
                    flags: 0,
                    device_uid: 0,
                    bus_kind: 0,
                    segment: 0,
                    bus_addr_bdf: 0,
                    vendor_id: 0,
                    device_id: 0,
                    class_code: 0,
                    subclass: 0,
                    prog_if: 0,
                    revision: 0,
                    bar_count: 0,
                    iommu_unit_idx: 0,
                    irq_hint: 0,
                    compat_hash: 0,
                    bar0_phys: 0,
                    bar0_len: 0,
                    acs_group_id: 0,
                    crc32c: 0,
                }
            }; N],
            count: 0,
        }
    }

    pub fn push_device(&mut self, desc: DeviceDescV2) -> Result<(), KernelErrorCode> {
        desc.validate()?;
        if desc.bus_kind != self.bus_kind.0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.count >= N {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        self.entries[self.count] = desc;
        self.count += 1;
        Ok(())
    }
}

impl<const N: usize> BusEnumeratorPort for PlatformBusEnumerator<N> {
    fn bus_kind(&self) -> BusKind {
        self.bus_kind
    }

    fn enumerate(&mut self, out: &mut [DeviceDescV2]) -> Result<usize, KernelErrorCode> {
        let take = self.count.min(out.len());
        out[..take].copy_from_slice(&self.entries[..take]);
        Ok(take)
    }
}

/// Summary of newly discovered and hot-unplugged devices detected during one bus probe pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProbeDeltaReport {
    pub scanned: usize,
    pub added_count: usize,
    pub removed_count: usize,
    pub added_uids: [u32; RING0_MAX_DEVMGR_PROBES],
    pub removed_uids: [u32; RING0_MAX_DEVMGR_PROBES],
}

/// Zero-heap stateful device discovery tracker detecting arrivals & removals across arbitrary buses.
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct DeviceProber<const MAX_DEVS: usize = 32> {
    live_mask: u64,
    uids: [u32; MAX_DEVS],
    bus_kinds: [u16; MAX_DEVS],
    descs: [DeviceDescV2; MAX_DEVS],
}

impl<const MAX_DEVS: usize> Default for DeviceProber<MAX_DEVS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_DEVS: usize> DeviceProber<MAX_DEVS> {
    const VALID_MASK: u64 = {
        assert!(MAX_DEVS > 0 && MAX_DEVS <= 64);
        valid_mask_u64(MAX_DEVS)
    };

    #[must_use]
    pub const fn new() -> Self {
        let _ = Self::VALID_MASK;
        Self {
            live_mask: 0,
            uids: [0u32; MAX_DEVS],
            bus_kinds: [0u16; MAX_DEVS],
            descs: [const {
                DeviceDescV2 {
                    magic: 0,
                    abi_version: 0,
                    flags: 0,
                    device_uid: 0,
                    bus_kind: 0,
                    segment: 0,
                    bus_addr_bdf: 0,
                    vendor_id: 0,
                    device_id: 0,
                    class_code: 0,
                    subclass: 0,
                    prog_if: 0,
                    revision: 0,
                    bar_count: 0,
                    iommu_unit_idx: 0,
                    irq_hint: 0,
                    compat_hash: 0,
                    bar0_phys: 0,
                    bar0_len: 0,
                    acs_group_id: 0,
                    crc32c: 0,
                }
            }; MAX_DEVS],
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn live_count(&self) -> usize {
        self.live_mask.count_ones() as usize
    }

    #[must_use]
    pub fn get(&self, device_uid: u32) -> Option<&DeviceDescV2> {
        let mut mask = self.live_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.uids[idx] == device_uid {
                return Some(&self.descs[idx]);
            }
        }
        None
    }

    /// Probe one open `BusEnumeratorPort`, reconciling arrivals & hot-unplug removals for that bus.
    pub fn probe_bus<E: BusEnumeratorPort + ?Sized>(
        &mut self,
        enumerator: &mut E,
    ) -> Result<ProbeDeltaReport, KernelErrorCode> {
        let bus = enumerator.bus_kind();
        if !bus.is_valid() {
            return Err(KernelErrorCode::InvalidField);
        }
        let mut buf = [DeviceDescV2::default(); RING0_MAX_DEVMGR_PROBES];
        let count = enumerator.enumerate(&mut buf)?;
        let mut report = ProbeDeltaReport {
            scanned: count,
            ..ProbeDeltaReport::default()
        };
        let mut seen_mask = 0u64;

        for dev in &buf[..count] {
            dev.validate()?;
            if dev.bus_kind != bus.0 {
                return Err(KernelErrorCode::IdentityMismatch);
            }
            if let Some(existing) = self.find_slot(dev.device_uid) {
                self.descs[existing] = *dev;
                seen_mask |= 1u64 << existing;
            } else {
                let free = (!self.live_mask) & Self::VALID_MASK;
                if free == 0 {
                    return Err(KernelErrorCode::QuotaExceeded);
                }
                let slot = free.trailing_zeros() as usize;
                self.live_mask |= 1u64 << slot;
                self.uids[slot] = dev.device_uid;
                self.bus_kinds[slot] = bus.0;
                self.descs[slot] = *dev;
                seen_mask |= 1u64 << slot;
                if report.added_count < RING0_MAX_DEVMGR_PROBES {
                    report.added_uids[report.added_count] = dev.device_uid;
                    report.added_count += 1;
                }
            }
        }

        // Any previously tracked device on this bus that disappeared is flagged as removed.
        let mut scan = self.live_mask;
        while scan != 0 {
            let slot = scan.trailing_zeros() as usize;
            scan &= scan - 1;
            if self.bus_kinds[slot] == bus.0 && ((seen_mask >> slot) & 1) == 0 {
                let uid = self.uids[slot];
                self.live_mask &= !(1u64 << slot);
                self.uids[slot] = 0;
                self.bus_kinds[slot] = 0;
                if report.removed_count < RING0_MAX_DEVMGR_PROBES {
                    report.removed_uids[report.removed_count] = uid;
                    report.removed_count += 1;
                }
            }
        }

        Ok(report)
    }

    #[inline]
    fn find_slot(&self, uid: u32) -> Option<usize> {
        let mut mask = self.live_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.uids[idx] == uid {
                return Some(idx);
            }
        }
        None
    }
}
