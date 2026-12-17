//! Open Ring 1 driver framework ports & governance device admission descriptors
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).

use crate::bitset_pool::{GenHandle, valid_mask_u64};
use crate::codec::{crc32c_abi, write_bytes};
use crate::constants::{
    RING0_ABI_VERSION, RING0_DEV_ADMIT_REQ_MAGIC, RING0_DEV_ADMIT_VERDICT_MAGIC,
};
use crate::device_abi::{
    BusKind, DeviceDescV2, DriverBindPlanV2, DriverClassId, DriverMatchRuleV2,
};
use crate::error::KernelErrorCode;
use crate::service_channel::ServiceChannelDescV2;

/// 64-byte device admission request sent from Ring 1 `devmgr` to Ring 1 `govsvc`.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DeviceAdmissionReqV2 {
    pub magic: u32,
    pub abi_version: u16,
    pub flags: u16,
    pub driver_image_hash_prefix: u64,
    pub requested_dma_bytes: u64,
    pub policy_epoch: u64,
    pub device_uid: u32,
    pub rule_id: u32,
    pub acs_group_id: u32,
    pub requested_pasid: u32,
    pub bus_kind: u16,
    pub class_id: u16,
    pub vendor_id: u16,
    pub device_id: u16,
    pub dev_flags: u16,
    pub reserved0: u16,
    pub crc32c: u32,
}

/// 32-byte sealed governance verdict returned by `govsvc` to `devmgr` / `procmgr` / Ring 0.
#[repr(C, align(32))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DeviceAdmissionVerdictV2 {
    pub magic: u32,
    pub abi_version: u16,
    pub admitted: u8,
    pub deny_reason: u8,
    pub policy_epoch: u64,
    pub device_uid: u32,
    pub approved_dma_mb: u16,
    pub approved_pasid_flag: u8,
    pub reserved0: u8,
    pub audit_seq: u32,
    pub crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<DeviceAdmissionReqV2>() == 64);
    assert!(core::mem::align_of::<DeviceAdmissionReqV2>() == 64);
    assert!(core::mem::offset_of!(DeviceAdmissionReqV2, crc32c) == 60);
    assert!(core::mem::size_of::<DeviceAdmissionVerdictV2>() == 32);
    assert!(core::mem::align_of::<DeviceAdmissionVerdictV2>() == 32);
    assert!(core::mem::offset_of!(DeviceAdmissionVerdictV2, crc32c) == 28);
};

impl DeviceAdmissionReqV2 {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            magic: 0,
            abi_version: 0,
            flags: 0,
            driver_image_hash_prefix: 0,
            requested_dma_bytes: 0,
            policy_epoch: 0,
            device_uid: 0,
            rule_id: 0,
            acs_group_id: 0,
            requested_pasid: 0,
            bus_kind: 0,
            class_id: 0,
            vendor_id: 0,
            device_id: 0,
            dev_flags: 0,
            reserved0: 0,
            crc32c: 0,
        }
    }

    fn encode_body(&self) -> [u8; 60] {
        let mut out = [0u8; 60];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.flags.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.driver_image_hash_prefix.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.requested_dma_bytes.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.policy_epoch.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.device_uid.to_le_bytes());
        let _ = write_bytes(&mut out, 36, &self.rule_id.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.acs_group_id.to_le_bytes());
        let _ = write_bytes(&mut out, 44, &self.requested_pasid.to_le_bytes());
        let _ = write_bytes(&mut out, 48, &self.bus_kind.to_le_bytes());
        let _ = write_bytes(&mut out, 50, &self.class_id.to_le_bytes());
        let _ = write_bytes(&mut out, 52, &self.vendor_id.to_le_bytes());
        let _ = write_bytes(&mut out, 54, &self.device_id.to_le_bytes());
        let _ = write_bytes(&mut out, 56, &self.dev_flags.to_le_bytes());
        let _ = write_bytes(&mut out, 58, &self.reserved0.to_le_bytes());
        out
    }

    #[must_use]
    pub fn seal(mut self) -> Self {
        self.magic = RING0_DEV_ADMIT_REQ_MAGIC;
        self.abi_version = RING0_ABI_VERSION;
        self.crc32c = crc32c_abi(&self.encode_body());
        self
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != RING0_DEV_ADMIT_REQ_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != RING0_ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if self.device_uid == 0 || self.rule_id == 0 || self.bus_kind == 0 || self.class_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.reserved0 != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if crc32c_abi(&self.encode_body()) != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}

impl DeviceAdmissionVerdictV2 {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            magic: 0,
            abi_version: 0,
            admitted: 0,
            deny_reason: 0,
            policy_epoch: 0,
            device_uid: 0,
            approved_dma_mb: 0,
            approved_pasid_flag: 0,
            reserved0: 0,
            audit_seq: 0,
            crc32c: 0,
        }
    }

    fn encode_body(&self) -> [u8; 28] {
        let mut out = [0u8; 28];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &[self.admitted, self.deny_reason]);
        let _ = write_bytes(&mut out, 8, &self.policy_epoch.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.device_uid.to_le_bytes());
        let _ = write_bytes(&mut out, 20, &self.approved_dma_mb.to_le_bytes());
        let _ = write_bytes(&mut out, 22, &[self.approved_pasid_flag, self.reserved0]);
        let _ = write_bytes(&mut out, 24, &self.audit_seq.to_le_bytes());
        out
    }

    #[must_use]
    pub fn seal(mut self) -> Self {
        self.magic = RING0_DEV_ADMIT_VERDICT_MAGIC;
        self.abi_version = RING0_ABI_VERSION;
        self.crc32c = crc32c_abi(&self.encode_body());
        self
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != RING0_DEV_ADMIT_VERDICT_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != RING0_ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if self.device_uid == 0 || self.admitted > 1 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.reserved0 != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if crc32c_abi(&self.encode_body()) != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_admitted(&self) -> bool {
        self.admitted == 1
    }
}

/// Pluggable bus discovery port implemented by PCIe ECAM, ACPI/Platform, Firmware, or external buses.
pub trait BusEnumeratorPort {
    fn bus_kind(&self) -> BusKind;
    /// Optional monotonic inventory epoch (`0` = always poll; non-zero enables O(1) unchanged skip).
    fn current_epoch(&self) -> u64 {
        0
    }
    fn enumerate(&mut self, out: &mut [DeviceDescV2]) -> Result<usize, KernelErrorCode>;
}

/// Open driver class manager plugin port (Block, Accel, FirmwarePlatform, and future Net/Display/Input).
pub trait DriverClassManagerPort {
    fn class_id(&self) -> DriverClassId;
    fn build_bind_plan(
        &self,
        dev: &DeviceDescV2,
        rule: &DriverMatchRuleV2,
    ) -> Result<DriverBindPlanV2, KernelErrorCode>;
    fn on_bound(
        &mut self,
        device_uid: u32,
        proc_handle: GenHandle,
        channel: ServiceChannelDescV2,
    ) -> Result<(), KernelErrorCode>;
    fn on_fault_or_unplug(&mut self, device_uid: u32, reason: u16) -> Result<(), KernelErrorCode>;
}

/// Governance admission port implemented by Ring 1 `os-svc-governance::DevicePolicyAdmission`.
pub trait DeviceAdmissionPort {
    fn evaluate_device_admission(
        &mut self,
        req: &DeviceAdmissionReqV2,
    ) -> Result<DeviceAdmissionVerdictV2, KernelErrorCode>;
}

/// Zero-heap, power-of-two bitmask FIFO ring for CPL3 driver hosts (zero runtime `%` division).
#[derive(Debug, Clone)]
pub struct FixedDriverRing<T: Copy, const Q: usize> {
    buf: [Option<T>; Q],
    head: usize,
    tail: usize,
    len: usize,
}

impl<T: Copy, const Q: usize> Default for FixedDriverRing<T, Q> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Copy, const Q: usize> FixedDriverRing<T, Q> {
    const MASK: usize = {
        assert!(Q > 0 && Q.is_power_of_two() && Q <= 256);
        Q - 1
    };

    #[must_use]
    pub const fn new() -> Self {
        let _ = Self::MASK;
        Self {
            buf: [None; Q],
            head: 0,
            tail: 0,
            len: 0,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline(always)]
    pub fn push(&mut self, item: T) -> Result<(), KernelErrorCode> {
        if self.len >= Q {
            return Err(KernelErrorCode::BackpressureFull);
        }
        self.buf[self.tail] = Some(item);
        self.tail = (self.tail + 1) & Self::MASK;
        self.len += 1;
        Ok(())
    }

    #[inline(always)]
    pub fn pop(&mut self) -> Option<T> {
        if self.len == 0 {
            return None;
        }
        let item = self.buf[self.head].take();
        self.head = (self.head + 1) & Self::MASK;
        self.len -= 1;
        item
    }

    #[inline(always)]
    pub fn clear(&mut self) {
        self.head = 0;
        self.tail = 0;
        self.len = 0;
    }
}

/// Generic bitset-indexed bound device registry shared by all Ring 1 `DriverClassManagerPort` impls.
#[derive(Debug, Clone)]
pub struct BoundDeviceTable<M: Copy, const MAX_DEVS: usize = 8> {
    live_mask: u64,
    uids: [u32; MAX_DEVS],
    handles: [GenHandle; MAX_DEVS],
    channels: [ServiceChannelDescV2; MAX_DEVS],
    metas: [M; MAX_DEVS],
    fault_events: u32,
}

impl<M: Copy, const MAX_DEVS: usize> BoundDeviceTable<M, MAX_DEVS> {
    const VALID_MASK: u64 = {
        assert!(MAX_DEVS > 0 && MAX_DEVS <= 64);
        valid_mask_u64(MAX_DEVS)
    };

    #[must_use]
    pub const fn new(default_meta: M) -> Self {
        let _ = Self::VALID_MASK;
        Self {
            live_mask: 0,
            uids: [0u32; MAX_DEVS],
            handles: [GenHandle::new(0, 0); MAX_DEVS],
            channels: [ServiceChannelDescV2::empty(); MAX_DEVS],
            metas: [default_meta; MAX_DEVS],
            fault_events: 0,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn bound_count(&self) -> usize {
        self.live_mask.count_ones() as usize
    }

    #[inline(always)]
    #[must_use]
    pub const fn fault_events(&self) -> u32 {
        self.fault_events
    }

    #[inline]
    fn find_slot(&self, device_uid: u32) -> Option<usize> {
        let mut scan = self.live_mask & Self::VALID_MASK;
        while scan != 0 {
            let idx = scan.trailing_zeros() as usize;
            scan &= scan - 1;
            if self.uids[idx] == device_uid {
                return Some(idx);
            }
        }
        None
    }

    pub fn bind(
        &mut self,
        device_uid: u32,
        proc_handle: GenHandle,
        channel: ServiceChannelDescV2,
        meta: M,
    ) -> Result<usize, KernelErrorCode> {
        let slot = if let Some(existing) = self.find_slot(device_uid) {
            existing
        } else {
            let free = (!self.live_mask) & Self::VALID_MASK;
            if free == 0 {
                return Err(KernelErrorCode::QuotaExceeded);
            }
            free.trailing_zeros() as usize
        };
        self.live_mask |= 1u64 << slot;
        self.uids[slot] = device_uid;
        self.handles[slot] = proc_handle;
        self.channels[slot] = channel;
        self.metas[slot] = meta;
        Ok(slot)
    }

    pub fn unbind_on_fault(&mut self, device_uid: u32) {
        self.fault_events = self.fault_events.saturating_add(1);
        if let Some(slot) = self.find_slot(device_uid) {
            self.live_mask &= !(1u64 << slot);
            self.uids[slot] = 0;
        }
    }

    #[must_use]
    pub fn get(&self, device_uid: u32) -> Option<(M, GenHandle, ServiceChannelDescV2)> {
        let slot = self.find_slot(device_uid)?;
        Some((self.metas[slot], self.handles[slot], self.channels[slot]))
    }
}
