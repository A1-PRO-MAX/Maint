//! Open, non-hardcoded device discovery, declarative driver matching, and class-manager ABI
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, 64 B cache-line-aligned descriptors).

use crate::bitset_pool::GenHandle;
use crate::codec::{crc32c_abi, write_bytes};
use crate::constants::{
    RING0_ABI_VERSION, RING0_BIND_PLAN_MAGIC, RING0_BUS_KIND_ACPI_PLATFORM,
    RING0_BUS_KIND_EXT_BASE, RING0_BUS_KIND_PCIE_ECAM, RING0_BUS_KIND_VIRTIO_MMIO,
    RING0_BUS_KIND_VIRTUAL_SYNTH, RING0_DEV_FLAG_ALL, RING0_DEV_STATE_ADMITTED,
    RING0_DEV_STATE_BINDING, RING0_DEV_STATE_DEGRADED, RING0_DEV_STATE_DETACHED,
    RING0_DEV_STATE_DISCOVERED, RING0_DEV_STATE_MATCHED, RING0_DEV_STATE_ONLINE,
    RING0_DEV_STATE_QUARANTINED, RING0_DEVICE_DESC_MAGIC, RING0_DRIVER_CLASS_ACCEL,
    RING0_DRIVER_CLASS_BLOCK, RING0_DRIVER_CLASS_DISPLAY, RING0_DRIVER_CLASS_EXT_BASE,
    RING0_DRIVER_CLASS_INPUT, RING0_DRIVER_CLASS_NET, RING0_DRIVER_CLASS_SERIAL_RESCUE,
    RING0_MATCH_ALL, RING0_MATCH_RULE_MAGIC, RING0_MAX_PASID,
};
use crate::error::KernelErrorCode;
use crate::procmgr_abi::{DeviceAdmissionReqV2, DeviceAdmissionVerdictV2};
use crate::service_channel::ServiceChannelDescV2;
use crate::thread_abi::TaskPlacementClass;

/// Open bus identifier (never a closed enum; `>= RING0_BUS_KIND_EXT_BASE` open for extensions).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct BusKind(pub u16);

impl BusKind {
    pub const PCIE_ECAM: Self = Self(RING0_BUS_KIND_PCIE_ECAM);
    pub const ACPI_PLATFORM: Self = Self(RING0_BUS_KIND_ACPI_PLATFORM);
    pub const VIRTIO_MMIO: Self = Self(RING0_BUS_KIND_VIRTIO_MMIO);
    pub const VIRTUAL_SYNTH: Self = Self(RING0_BUS_KIND_VIRTUAL_SYNTH);

    #[inline(always)]
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.0 != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_external(self) -> bool {
        self.0 >= RING0_BUS_KIND_EXT_BASE
    }
}

/// Open driver class identifier (never a closed enum; `>= RING0_DRIVER_CLASS_EXT_BASE` open).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct DriverClassId(pub u16);

impl DriverClassId {
    pub const BLOCK: Self = Self(RING0_DRIVER_CLASS_BLOCK);
    pub const ACCEL: Self = Self(RING0_DRIVER_CLASS_ACCEL);
    pub const NET: Self = Self(RING0_DRIVER_CLASS_NET);
    pub const DISPLAY: Self = Self(RING0_DRIVER_CLASS_DISPLAY);
    pub const INPUT: Self = Self(RING0_DRIVER_CLASS_INPUT);
    pub const SERIAL_RESCUE: Self = Self(RING0_DRIVER_CLASS_SERIAL_RESCUE);

    #[inline(always)]
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.0 != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_external(self) -> bool {
        self.0 >= RING0_DRIVER_CLASS_EXT_BASE
    }
}

/// Canonical 8-state device lifecycle aligned 1:1 with `state_machine::DEVICE_FSM`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DeviceLifecycleState {
    #[default]
    Discovered = RING0_DEV_STATE_DISCOVERED,
    Matched = RING0_DEV_STATE_MATCHED,
    Admitted = RING0_DEV_STATE_ADMITTED,
    Binding = RING0_DEV_STATE_BINDING,
    Online = RING0_DEV_STATE_ONLINE,
    Degraded = RING0_DEV_STATE_DEGRADED,
    Quarantined = RING0_DEV_STATE_QUARANTINED,
    Detached = RING0_DEV_STATE_DETACHED,
}

impl DeviceLifecycleState {
    #[inline(always)]
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            RING0_DEV_STATE_DISCOVERED => Some(Self::Discovered),
            RING0_DEV_STATE_MATCHED => Some(Self::Matched),
            RING0_DEV_STATE_ADMITTED => Some(Self::Admitted),
            RING0_DEV_STATE_BINDING => Some(Self::Binding),
            RING0_DEV_STATE_ONLINE => Some(Self::Online),
            RING0_DEV_STATE_DEGRADED => Some(Self::Degraded),
            RING0_DEV_STATE_QUARANTINED => Some(Self::Quarantined),
            RING0_DEV_STATE_DETACHED => Some(Self::Detached),
            _ => None,
        }
    }
}

/// 64-byte cache-line-aligned read-only hardware device inventory descriptor.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DeviceDescV2 {
    pub magic: u32,
    pub abi_version: u16,
    pub flags: u16,
    pub device_uid: u32,
    pub bus_kind: u16,
    pub segment: u16,
    pub bus_addr_bdf: u32,
    pub vendor_id: u16,
    pub device_id: u16,
    pub class_code: u8,
    pub subclass: u8,
    pub prog_if: u8,
    pub revision: u8,
    pub bar_count: u8,
    pub iommu_unit_idx: u8,
    pub irq_hint: u16,
    pub compat_hash: u64,
    pub bar0_phys: u64,
    pub bar0_len: u64,
    pub acs_group_id: u32,
    pub crc32c: u32,
}

/// 64-byte cache-line-aligned declarative driver matching rule (zero hardcoded vendor tables).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DriverMatchRuleV2 {
    pub magic: u32,
    pub abi_version: u16,
    pub match_mask: u16,
    pub rule_id: u32,
    pub class_id: u16,
    pub bus_kind: u16,
    pub driver_image_hash_prefix: u64,
    pub compat_hash: u64,
    pub vendor_id: u16,
    pub device_id: u16,
    pub class_code: u8,
    pub subclass: u8,
    pub prog_if: u8,
    pub reserved0: u8,
    pub priority: u16,
    pub max_dma_budget_mb: u16,
    pub required_caps: u32,
    pub service_id_hint: u32,
    pub reserved1: [u32; 2],
    pub crc32c: u32,
}

/// 64-byte cache-line-aligned typed binding plan emitted by a [`DriverClassManagerPort`].
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DriverBindPlanV2 {
    pub magic: u32,
    pub abi_version: u16,
    pub flags: u16,
    pub device_uid: u32,
    pub rule_id: u32,
    pub class_id: u16,
    pub placement_class: u8,
    pub requested_pasid_flag: u8,
    pub domain_id: u32,
    pub service_id: u32,
    pub irq_line: u16,
    pub reserved0: u16,
    pub requested_dma_bytes: u64,
    pub bar0_phys: u64,
    pub bar0_len: u64,
    pub requested_pasid: u32,
    pub crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<DeviceDescV2>() == 64);
    assert!(core::mem::align_of::<DeviceDescV2>() == 64);
    assert!(core::mem::offset_of!(DeviceDescV2, crc32c) == 60);
    assert!(core::mem::size_of::<DriverMatchRuleV2>() == 64);
    assert!(core::mem::align_of::<DriverMatchRuleV2>() == 64);
    assert!(core::mem::offset_of!(DriverMatchRuleV2, crc32c) == 60);
    assert!(core::mem::size_of::<DriverBindPlanV2>() == 64);
    assert!(core::mem::align_of::<DriverBindPlanV2>() == 64);
    assert!(core::mem::offset_of!(DriverBindPlanV2, crc32c) == 60);
};

impl DeviceDescV2 {
    #[inline]
    fn encode_body(&self) -> [u8; 60] {
        let mut out = [0u8; 60];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.flags.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.device_uid.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.bus_kind.to_le_bytes());
        let _ = write_bytes(&mut out, 14, &self.segment.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.bus_addr_bdf.to_le_bytes());
        let _ = write_bytes(&mut out, 20, &self.vendor_id.to_le_bytes());
        let _ = write_bytes(&mut out, 22, &self.device_id.to_le_bytes());
        let _ = write_bytes(
            &mut out,
            24,
            &[
                self.class_code,
                self.subclass,
                self.prog_if,
                self.revision,
                self.bar_count,
                self.iommu_unit_idx,
            ],
        );
        let _ = write_bytes(&mut out, 30, &self.irq_hint.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.compat_hash.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.bar0_phys.to_le_bytes());
        let _ = write_bytes(&mut out, 48, &self.bar0_len.to_le_bytes());
        let _ = write_bytes(&mut out, 56, &self.acs_group_id.to_le_bytes());
        out
    }

    #[must_use]
    pub fn seal(mut self) -> Self {
        self.magic = RING0_DEVICE_DESC_MAGIC;
        self.abi_version = RING0_ABI_VERSION;
        self.crc32c = crc32c_abi(&self.encode_body());
        self
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != RING0_DEVICE_DESC_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != RING0_ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if (self.flags & !RING0_DEV_FLAG_ALL) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        if self.device_uid == 0 || !BusKind(self.bus_kind).is_valid() {
            return Err(KernelErrorCode::InvalidField);
        }
        if crc32c_abi(&self.encode_body()) != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}

impl DriverMatchRuleV2 {
    #[inline]
    fn encode_body(&self) -> [u8; 60] {
        let mut out = [0u8; 60];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.match_mask.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.rule_id.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.class_id.to_le_bytes());
        let _ = write_bytes(&mut out, 14, &self.bus_kind.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.driver_image_hash_prefix.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.compat_hash.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.vendor_id.to_le_bytes());
        let _ = write_bytes(&mut out, 34, &self.device_id.to_le_bytes());
        let _ = write_bytes(
            &mut out,
            36,
            &[self.class_code, self.subclass, self.prog_if, self.reserved0],
        );
        let _ = write_bytes(&mut out, 40, &self.priority.to_le_bytes());
        let _ = write_bytes(&mut out, 42, &self.max_dma_budget_mb.to_le_bytes());
        let _ = write_bytes(&mut out, 44, &self.required_caps.to_le_bytes());
        let _ = write_bytes(&mut out, 48, &self.service_id_hint.to_le_bytes());
        let _ = write_bytes(&mut out, 52, &self.reserved1[0].to_le_bytes());
        let _ = write_bytes(&mut out, 56, &self.reserved1[1].to_le_bytes());
        out
    }

    #[must_use]
    pub fn seal(mut self) -> Self {
        self.magic = RING0_MATCH_RULE_MAGIC;
        self.abi_version = RING0_ABI_VERSION;
        self.crc32c = crc32c_abi(&self.encode_body());
        self
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != RING0_MATCH_RULE_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != RING0_ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if (self.match_mask & !RING0_MATCH_ALL) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        if self.rule_id == 0
            || !DriverClassId(self.class_id).is_valid()
            || self.match_mask == 0
            || self.driver_image_hash_prefix == 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.reserved0 != 0 || self.reserved1 != [0, 0] {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if crc32c_abi(&self.encode_body()) != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}

impl DriverBindPlanV2 {
    #[inline]
    fn encode_body(&self) -> [u8; 60] {
        let mut out = [0u8; 60];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.flags.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.device_uid.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.rule_id.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.class_id.to_le_bytes());
        let _ = write_bytes(
            &mut out,
            18,
            &[self.placement_class, self.requested_pasid_flag],
        );
        let _ = write_bytes(&mut out, 20, &self.domain_id.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.service_id.to_le_bytes());
        let _ = write_bytes(&mut out, 28, &self.irq_line.to_le_bytes());
        let _ = write_bytes(&mut out, 30, &self.reserved0.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.requested_dma_bytes.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.bar0_phys.to_le_bytes());
        let _ = write_bytes(&mut out, 48, &self.bar0_len.to_le_bytes());
        let _ = write_bytes(&mut out, 56, &self.requested_pasid.to_le_bytes());
        out
    }

    #[must_use]
    pub fn seal(mut self) -> Self {
        self.magic = RING0_BIND_PLAN_MAGIC;
        self.abi_version = RING0_ABI_VERSION;
        self.crc32c = crc32c_abi(&self.encode_body());
        self
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != RING0_BIND_PLAN_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != RING0_ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if self.device_uid == 0
            || self.rule_id == 0
            || !DriverClassId(self.class_id).is_valid()
            || self.domain_id == 0
            || self.service_id == 0
            || TaskPlacementClass::from_u8(self.placement_class).is_none()
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.requested_pasid_flag != 0
            && (self.requested_pasid == 0 || self.requested_pasid > RING0_MAX_PASID)
        {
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

/// Pluggable bus discovery port implemented by PCIe ECAM, ACPI/Platform, VirtIO-MMIO, or external buses.
pub trait BusEnumeratorPort {
    fn bus_kind(&self) -> BusKind;
    fn enumerate(&mut self, out: &mut [DeviceDescV2]) -> Result<usize, KernelErrorCode>;
}

/// Open driver class manager plugin port (implemented by Block, Accel, and future Net/Display/Input classes).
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
