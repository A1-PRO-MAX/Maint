//! Unified 5-class open driver registration helpers and live `dev.tree` topology table export
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, zero hardcoded device rows).

use os_abi::constants::{
    RING0_BUS_KIND_ACPI_PLATFORM, RING0_BUS_KIND_FIRMWARE_TABLE, RING0_BUS_KIND_PCIE_ECAM,
    RING0_BUS_KIND_VIRTIO_MMIO, RING0_BUS_KIND_VIRTUAL_SYNTH, RING0_DRIVER_CLASS_ACCEL,
    RING0_DRIVER_CLASS_BLOCK, RING0_DRIVER_CLASS_DISPLAY, RING0_DRIVER_CLASS_FIRMWARE_PLATFORM,
    RING0_DRIVER_CLASS_INPUT, RING0_DRIVER_CLASS_NET, RING0_DRIVER_CLASS_SERIAL_RESCUE,
};
use os_abi::device_abi::{BusKind, DeviceLifecycleState, DriverClassId, DriverMatchRuleV2};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{IdlCellV2, IdlColumnDescV2, IdlResultTableV2};

use crate::matcher::DriverMatchTable;
use crate::orchestrator::DriverOrchestrator;

#[must_use]
pub const fn bus_kind_label(bus: BusKind) -> &'static str {
    match bus.0 {
        RING0_BUS_KIND_PCIE_ECAM => "PCIe",
        RING0_BUS_KIND_ACPI_PLATFORM => "ACPI-PLAT",
        RING0_BUS_KIND_VIRTIO_MMIO => "VIRTIO",
        RING0_BUS_KIND_VIRTUAL_SYNTH => "VIRTUAL",
        RING0_BUS_KIND_FIRMWARE_TABLE => "FW-TABLE",
        _ => "EXT-BUS",
    }
}

#[must_use]
pub const fn driver_class_label(class_id: DriverClassId) -> &'static str {
    match class_id.0 {
        RING0_DRIVER_CLASS_BLOCK => "BLOCK",
        RING0_DRIVER_CLASS_ACCEL => "ACCEL",
        RING0_DRIVER_CLASS_NET => "NET",
        RING0_DRIVER_CLASS_DISPLAY => "DISPLAY",
        RING0_DRIVER_CLASS_INPUT => "INPUT",
        RING0_DRIVER_CLASS_SERIAL_RESCUE => "RESCUE",
        RING0_DRIVER_CLASS_FIRMWARE_PLATFORM => "FW-PLAT",
        _ => "EXT-CLS",
    }
}

#[must_use]
pub const fn lifecycle_state_label(state: DeviceLifecycleState) -> &'static str {
    match state {
        DeviceLifecycleState::Discovered => "DISCOVERED",
        DeviceLifecycleState::Matched => "MATCHED",
        DeviceLifecycleState::Admitted => "ADMITTED",
        DeviceLifecycleState::Binding => "BINDING",
        DeviceLifecycleState::Online => "ONLINE",
        DeviceLifecycleState::Degraded => "DEGRADED",
        DeviceLifecycleState::Quarantined => "QUARANTINED",
        DeviceLifecycleState::Detached => "DETACHED",
    }
}

/// Export live device & bound driver topology from `DriverOrchestrator` as an `IdlResultTableV2`.
#[must_use]
pub fn export_device_tree_table<const N: usize>(orch: &DriverOrchestrator<N>) -> IdlResultTableV2 {
    let mut table = IdlResultTableV2::new("UNIFIED DEVICE MANAGER TOPOLOGY (dev.tree)");
    let _ = table.add_column(IdlColumnDescV2::new("UID", 5));
    let _ = table.add_column(IdlColumnDescV2::new("BUS", 10));
    let _ = table.add_column(IdlColumnDescV2::new("CLASS", 8));
    let _ = table.add_column(IdlColumnDescV2::new("STATE", 12));
    let _ = table.add_column(IdlColumnDescV2::new("VENDOR", 10));
    let _ = table.add_column(IdlColumnDescV2::new("FAULTS", 6));

    let mut mask = orch.occupied_mask();
    while mask != 0 {
        let idx = mask.trailing_zeros() as usize;
        mask &= mask - 1;
        if let Some(rec) = orch.record_by_slot(idx) {
            let class_lbl = rec
                .matched_rule
                .map(|r| driver_class_label(DriverClassId(r.class_id)))
                .unwrap_or("UNBOUND");
            let row = [
                IdlCellV2::U64(u64::from(rec.device.device_uid)),
                IdlCellV2::text(bus_kind_label(BusKind(rec.device.bus_kind))),
                IdlCellV2::text(class_lbl),
                IdlCellV2::text(lifecycle_state_label(rec.state)),
                IdlCellV2::Hex32(u32::from(rec.device.vendor_id)),
                IdlCellV2::U64(u64::from(rec.fault_count)),
            ];
            if table.push_row(&row).is_err() {
                break;
            }
        }
    }
    table
}

/// Register a batch of open declarative `DriverMatchRuleV2` slices across all 5+ driver classes.
pub fn register_class_rules_batch<const CAP: usize>(
    table: &mut DriverMatchTable<CAP>,
    rule_sets: &[&[DriverMatchRuleV2]],
) -> Result<usize, KernelErrorCode> {
    let mut registered = 0usize;
    for rules in rule_sets {
        for &rule in *rules {
            table.register_rule(rule)?;
            registered += 1;
        }
    }
    Ok(registered)
}
