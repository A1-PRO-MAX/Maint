//! Open bus kinds, open driver class IDs, managed unit kinds, match flags, and FSM state IDs.

/// Well-known open bus kind identifiers (`0x8000..=0xFFFF` reserved for external buses).
pub const RING0_BUS_KIND_PCIE_ECAM: u16 = 1;
pub const RING0_BUS_KIND_ACPI_PLATFORM: u16 = 2;
pub const RING0_BUS_KIND_VIRTIO_MMIO: u16 = 3;
pub const RING0_BUS_KIND_VIRTUAL_SYNTH: u16 = 4;
pub const RING0_BUS_KIND_EXT_BASE: u16 = 0x8000;

/// Well-known open driver class identifiers (`0x8000..=0xFFFF` reserved for external classes).
pub const RING0_DRIVER_CLASS_BLOCK: u16 = 1;
pub const RING0_DRIVER_CLASS_ACCEL: u16 = 2;
pub const RING0_DRIVER_CLASS_NET: u16 = 3;
pub const RING0_DRIVER_CLASS_DISPLAY: u16 = 4;
pub const RING0_DRIVER_CLASS_INPUT: u16 = 5;
pub const RING0_DRIVER_CLASS_SERIAL_RESCUE: u16 = 6;
pub const RING0_DRIVER_CLASS_EXT_BASE: u16 = 0x8000;

/// Well-known open managed unit kinds for Ring 1 `ProcessManager`.
pub const RING0_UNIT_KIND_CONTROL_PLANE: u16 = 1;
pub const RING0_UNIT_KIND_SERVICE: u16 = 2;
pub const RING0_UNIT_KIND_DRIVER: u16 = 3;
pub const RING0_UNIT_KIND_RESCUE: u16 = 4;
pub const RING0_UNIT_KIND_EXT_BASE: u16 = 0x8000;

/// Declarative driver match predicate bitmask (`DriverMatchRuleV2::match_mask`).
pub const RING0_MATCH_BUS: u16 = 1 << 0;
pub const RING0_MATCH_VENDOR: u16 = 1 << 1;
pub const RING0_MATCH_DEVICE: u16 = 1 << 2;
pub const RING0_MATCH_CLASS: u16 = 1 << 3;
pub const RING0_MATCH_SUBCLASS: u16 = 1 << 4;
pub const RING0_MATCH_PROGIF: u16 = 1 << 5;
pub const RING0_MATCH_COMPAT_HASH: u16 = 1 << 6;
pub const RING0_MATCH_REQUIRE_ACS: u16 = 1 << 7;
pub const RING0_MATCH_ALL: u16 = 0x00FF;

/// Hardware device descriptor flags (`DeviceDescV2::flags`).
pub const RING0_DEV_FLAG_ACS_ISOLATED: u16 = 1 << 0;
pub const RING0_DEV_FLAG_MSIX_CAPABLE: u16 = 1 << 1;
pub const RING0_DEV_FLAG_IOMMU_PROTECTED: u16 = 1 << 2;
pub const RING0_DEV_FLAG_HOTPLUGGABLE: u16 = 1 << 3;
pub const RING0_DEV_FLAG_ALL: u16 = 0x000F;

/// Device lifecycle states aligned 1:1 with `state_machine::DEVICE_FSM`.
pub const RING0_DEV_STATE_DISCOVERED: u8 = 0;
pub const RING0_DEV_STATE_MATCHED: u8 = 1;
pub const RING0_DEV_STATE_ADMITTED: u8 = 2;
pub const RING0_DEV_STATE_BINDING: u8 = 3;
pub const RING0_DEV_STATE_ONLINE: u8 = 4;
pub const RING0_DEV_STATE_DEGRADED: u8 = 5;
pub const RING0_DEV_STATE_QUARANTINED: u8 = 6;
pub const RING0_DEV_STATE_DETACHED: u8 = 7;

/// Circuit breaker states aligned 1:1 with `state_machine::CIRCUIT_FSM`.
pub const RING0_CIRCUIT_CLOSED: u8 = 0;
pub const RING0_CIRCUIT_OPEN: u8 = 1;
pub const RING0_CIRCUIT_HALF_OPEN: u8 = 2;

/// Isolated CPL3 driver domain loop states aligned 1:1 with `state_machine::DRIVER_LOOP_FSM`.
pub const RING0_DRIVER_LOOP_INIT: u8 = 0;
pub const RING0_DRIVER_LOOP_ARMED: u8 = 1;
pub const RING0_DRIVER_LOOP_RUNNING: u8 = 2;
pub const RING0_DRIVER_LOOP_QUIESCING: u8 = 3;
pub const RING0_DRIVER_LOOP_FAULTED: u8 = 4;
pub const RING0_DRIVER_LOOP_STOPPED: u8 = 5;
