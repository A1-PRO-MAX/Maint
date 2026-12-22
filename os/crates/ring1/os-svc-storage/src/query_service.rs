//! Live Disk & Storage Pool Query Service (`DiskStorageQueryService`, `#![no_std]`, zero unsafe).
//!
//! Exports live non-hardcoded `IdlResultTableV2` views for `disk.list`, `storage.pool.inspect`,
//! and 72-hour storage growth attribution (`storage.growth`).

use os_abi::constants::ABI_PAGE_BYTES;
use os_abi::idl::{IdlCellV2, IdlColumnDescV2, IdlResultTableV2};

use crate::storage_pool::NativeStoragePool;
use crate::storage_types::{BlockMediaProfileId, PhysicalDevice, PoolCapacitySummary};

/// Structured storage growth attribution record for time-window auditing (`storage.growth`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageGrowthAttributionEntry {
    pub owner_domain_id: u32,
    pub purpose_label: &'static str,
    pub added_bytes: u64,
    pub freed_bytes: u64,
    pub retained_ref_bytes: u64,
    pub attributed: bool,
}

/// Stateless query service projecting live `NativeStoragePool` state into `IdlResultTableV2`.
pub struct DiskStorageQueryService;

impl DiskStorageQueryService {
    #[must_use]
    pub const fn media_label(kind: BlockMediaProfileId) -> &'static str {
        match kind {
            BlockMediaProfileId::CONVENTIONAL => "CONV-BLK",
            BlockMediaProfileId::ZNS_ZONE => "NVME-ZNS",
            BlockMediaProfileId::FDP_HINTED => "NVME-FDP",
            _ => "EXT-BLK",
        }
    }

    /// Export live attached physical/virtual disks (`disk.list`).
    #[must_use]
    pub fn query_disk_list<const D: usize, const O: usize, const L: usize>(
        pool: &NativeStoragePool<D, O, L>,
    ) -> IdlResultTableV2 {
        let mut table = IdlResultTableV2::new("STORAGE DISKS & MEDIA PROFILES (disk.list)");
        let _ = table.add_column(IdlColumnDescV2::new("DISK", 6));
        let _ = table.add_column(IdlColumnDescV2::new("MEDIA", 10));
        let _ = table.add_column(IdlColumnDescV2::new("FDOM", 6));
        let _ = table.add_column(IdlColumnDescV2::new("USED_BLK", 10));
        let _ = table.add_column(IdlColumnDescV2::new("CAP_BLK", 10));
        let _ = table.add_column(IdlColumnDescV2::new("STATE", 8));

        let count = pool.device_count.min(D);
        for dev in pool.devices.iter().take(count) {
            let state = if dev.online { "ONLINE" } else { "OFFLINE" };
            let row = [
                IdlCellV2::U64(u64::from(dev.device_id)),
                IdlCellV2::text(Self::media_label(dev.kind)),
                IdlCellV2::U64(u64::from(dev.fault_domain_id)),
                IdlCellV2::U64(dev.used_blocks),
                IdlCellV2::U64(dev.capacity_blocks),
                IdlCellV2::text(state),
            ];
            if table.push_row(&row).is_err() {
                break;
            }
        }
        table
    }

    /// Export live pool capacity, fault domains, and S0 epoch (`storage.pool.inspect`).
    #[must_use]
    pub fn query_pool_inspect<const D: usize, const O: usize, const L: usize>(
        pool: &NativeStoragePool<D, O, L>,
    ) -> IdlResultTableV2 {
        let cap = pool.capacity_summary();
        let mut table = IdlResultTableV2::new("NATIVE STORAGE POOL (storage.pool.inspect)");
        let _ = table.add_column(IdlColumnDescV2::new("METRIC", 22));
        let _ = table.add_column(IdlColumnDescV2::new("VALUE", 16));
        let _ = table.add_column(IdlColumnDescV2::new("DETAIL", 16));

        let _ = table.push_row(&[
            IdlCellV2::text("pool_epoch"),
            IdlCellV2::U64(pool.pool_epoch()),
            IdlCellV2::text("S0-CRC32C"),
        ]);
        let _ = table.push_row(&[
            IdlCellV2::text("online_fault_domains"),
            IdlCellV2::U64(u64::from(cap.online_fault_domains)),
            IdlCellV2::text(if cap.degraded { "DEGRADED" } else { "HEALTHY" }),
        ]);
        let _ = table.push_row(&[
            IdlCellV2::text("total_online_blocks"),
            IdlCellV2::U64(cap.total_online_blocks),
            IdlCellV2::text("4KiB-blks"),
        ]);
        let _ = table.push_row(&[
            IdlCellV2::text("r2_dual_capacity"),
            IdlCellV2::U64(cap.r2_dual_capacity_blocks),
            IdlCellV2::text("cross-domain"),
        ]);
        let _ = table.push_row(&[
            IdlCellV2::text("r1_single_capacity"),
            IdlCellV2::U64(cap.r1_single_capacity_blocks),
            IdlCellV2::text("reclaimable"),
        ]);
        let _ = table.push_row(&[
            IdlCellV2::text("live_objects"),
            IdlCellV2::U64(u64::from(pool.live_obj_mask.count_ones())),
            IdlCellV2::text("CoW-CAS"),
        ]);
        table
    }

    /// Export time-window storage growth attribution (`storage.growth`), explicitly separating
    /// attributed bytes from unattributed/residual bytes.
    #[must_use]
    pub fn query_storage_growth(
        entries: &[StorageGrowthAttributionEntry],
        window_hours: u64,
    ) -> IdlResultTableV2 {
        let mut table = IdlResultTableV2::new("STORAGE GROWTH ATTRIBUTION (storage.growth)");
        let _ = table.add_column(IdlColumnDescV2::new("DOMAIN", 7));
        let _ = table.add_column(IdlColumnDescV2::new("PURPOSE", 12));
        let _ = table.add_column(IdlColumnDescV2::new("ADDED", 11));
        let _ = table.add_column(IdlColumnDescV2::new("FREED", 11));
        let _ = table.add_column(IdlColumnDescV2::new("RETAINED", 11));
        let _ = table.add_column(IdlColumnDescV2::new("STATUS", 12));

        for entry in entries {
            let row = [
                IdlCellV2::U64(u64::from(entry.owner_domain_id)),
                IdlCellV2::text(entry.purpose_label),
                IdlCellV2::Bytes(entry.added_bytes),
                IdlCellV2::Bytes(entry.freed_bytes),
                IdlCellV2::Bytes(entry.retained_ref_bytes),
                IdlCellV2::text(if entry.attributed {
                    "ATTRIBUTED"
                } else {
                    "UNATTRIBUTED"
                }),
            ];
            if table.push_row(&row).is_err() {
                break;
            }
        }
        let _ = table.push_row(&[
            IdlCellV2::U64(0),
            IdlCellV2::text("window"),
            IdlCellV2::DurationSecs(window_hours.saturating_mul(3600)),
            IdlCellV2::Empty,
            IdlCellV2::Empty,
            IdlCellV2::text("PROVEN"),
        ]);
        table
    }

    /// Zero-stack-copy in-place projection for live disks (`disk.list`) with typed byte capacities.
    pub fn query_disk_list_into(devices: &[PhysicalDevice], out: &mut IdlResultTableV2) {
        let pgb = ABI_PAGE_BYTES as u64;
        out.reset_with_title_bytes(b"STORAGE DISKS & MEDIA PROFILES (disk.list)");
        let _ = out.add_column(IdlColumnDescV2::new("DISK", 6));
        let _ = out.add_column(IdlColumnDescV2::new("MEDIA", 10));
        let _ = out.add_column(IdlColumnDescV2::new("USED", 14));
        let _ = out.add_column(IdlColumnDescV2::new("CAPACITY", 16));
        let _ = out.add_column(IdlColumnDescV2::new("GEN", 5));
        let _ = out.add_column(IdlColumnDescV2::new("STATE", 8));
        for dev in devices {
            let state = if dev.online { "ONLINE" } else { "OFFLINE" };
            let row = [
                IdlCellV2::U64(u64::from(dev.device_id)),
                IdlCellV2::text(Self::media_label(dev.kind)),
                IdlCellV2::Bytes(dev.used_blocks.saturating_mul(pgb)),
                IdlCellV2::Bytes(dev.capacity_blocks.saturating_mul(pgb)),
                IdlCellV2::U64(dev.gen_epoch),
                IdlCellV2::text(state),
            ];
            if out.push_row(&row).is_err() {
                break;
            }
        }
    }

    /// Zero-stack-copy in-place projection for storage pool inspection (`storage.pool.inspect`).
    pub fn query_pool_inspect_into(
        pool_epoch: u64,
        live_objects: u64,
        cap: &PoolCapacitySummary,
        used_bytes: u64,
        out: &mut IdlResultTableV2,
    ) {
        let pgb = ABI_PAGE_BYTES as u64;
        let total_bytes = cap.total_online_blocks.saturating_mul(pgb);
        out.reset_with_title_bytes(b"NATIVE STORAGE POOL (storage.pool.inspect)");
        let _ = out.add_column(IdlColumnDescV2::new("METRIC", 22));
        let _ = out.add_column(IdlColumnDescV2::new("VALUE", 22));
        let _ = out.add_column(IdlColumnDescV2::new("DETAIL", 16));
        let _ = out.push_row(&[
            IdlCellV2::text("pool_epoch"),
            IdlCellV2::U64(pool_epoch),
            IdlCellV2::text("S0-CRC32C"),
        ]);
        let _ = out.push_row(&[
            IdlCellV2::text("online_fault_domains"),
            IdlCellV2::U64(u64::from(cap.online_fault_domains)),
            IdlCellV2::text(if cap.degraded { "DEGRADED" } else { "HEALTHY" }),
        ]);
        let _ = out.push_row(&[
            IdlCellV2::text("pool_used"),
            IdlCellV2::Bytes(used_bytes),
            IdlCellV2::text("CoW-live"),
        ]);
        let _ = out.push_row(&[
            IdlCellV2::text("pool_capacity"),
            IdlCellV2::Bytes(total_bytes),
            IdlCellV2::text("online-disk"),
        ]);
        let _ = out.push_row(&[
            IdlCellV2::text("r2_dual_capacity"),
            IdlCellV2::Bytes(cap.r2_dual_capacity_blocks.saturating_mul(pgb)),
            IdlCellV2::text("cross-domain"),
        ]);
        let _ = out.push_row(&[
            IdlCellV2::text("r1_single_capacity"),
            IdlCellV2::Bytes(cap.r1_single_capacity_blocks.saturating_mul(pgb)),
            IdlCellV2::text("reclaimable"),
        ]);
        let _ = out.push_row(&[
            IdlCellV2::text("live_objects"),
            IdlCellV2::U64(live_objects),
            IdlCellV2::text("CoW-CAS"),
        ]);
    }

    /// Zero-stack-copy in-place projection for `storage.growth`.
    pub fn query_storage_growth_into(
        entries: &[StorageGrowthAttributionEntry],
        window_secs: u64,
        out: &mut IdlResultTableV2,
    ) {
        out.reset_with_title_bytes(b"STORAGE GROWTH ATTRIBUTION (storage.growth)");
        let _ = out.add_column(IdlColumnDescV2::new("DOMAIN", 7));
        let _ = out.add_column(IdlColumnDescV2::new("PURPOSE", 12));
        let _ = out.add_column(IdlColumnDescV2::new("ADDED", 14));
        let _ = out.add_column(IdlColumnDescV2::new("FREED", 14));
        let _ = out.add_column(IdlColumnDescV2::new("RETAINED", 14));
        let _ = out.add_column(IdlColumnDescV2::new("STATUS", 12));
        for entry in entries {
            let row = [
                IdlCellV2::U64(u64::from(entry.owner_domain_id)),
                IdlCellV2::text(entry.purpose_label),
                IdlCellV2::Bytes(entry.added_bytes),
                IdlCellV2::Bytes(entry.freed_bytes),
                IdlCellV2::Bytes(entry.retained_ref_bytes),
                IdlCellV2::text(if entry.attributed {
                    "ATTRIBUTED"
                } else {
                    "UNATTRIBUTED"
                }),
            ];
            if out.push_row(&row).is_err() {
                break;
            }
        }
        let _ = out.push_row(&[
            IdlCellV2::U64(0),
            IdlCellV2::text("window"),
            IdlCellV2::DurationSecs(window_secs),
            IdlCellV2::Empty,
            IdlCellV2::Empty,
            IdlCellV2::text("PROVEN"),
        ]);
    }
}
