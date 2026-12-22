//! Persistent zero-`.data` Ring 1 storage runtime state (`SHT_NOBITS` `.bss`, `<= 450` lines).

use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
use os_abi::block_abi::BlockTransportPort;
use os_abi::constants::ABI_PAGE_BYTES;
use os_svc_storage::{BlockMediaProfileId, BlockPoolStore, PhysicalDevice, PoolCapacitySummary};
use os_user_rt::Ring1PortalView;

use crate::blk_persist::{BlkDrvHandle, Q2_PERSIST_POOL_UUID};

const SNAPSHOT_OBJECT_ID_BASE: u64 = 0x534E_4150_0000_0000;

/// Deferred real-disk side effect executed immediately outside `portal.with_regions` borrow scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingBlkOp {
    None,
    FlushBlk0,
    PersistSnapshot(u32),
}

/// Persistent zero-`.data` Ring 1 storage state owned by `SysdRuntimeState` (`SHT_NOBITS` `.bss`).
#[derive(Debug, Clone)]
pub struct SysdStorageState {
    pub blk_handle: BlkDrvHandle,
    pub blk_store: BlockPoolStore<16>,
    pub devices: [PhysicalDevice; 4],
    pub device_count: u8,
    pub snapshot_count: u32,
    pub r1_reclaimable_bytes: u64,
    pub pending_op: PendingBlkOp,
}

impl SysdStorageState {
    /// All-zero sentinel guaranteeing `SHT_NOBITS` `.bss` placement (`0 B` `.data`).
    pub const ZERO: Self = Self {
        blk_handle: BlkDrvHandle::ZERO,
        blk_store: BlockPoolStore::ZERO,
        devices: [const { empty_phys_device() }; 4],
        device_count: 0,
        snapshot_count: 0,
        r1_reclaimable_bytes: 0,
        pending_op: PendingBlkOp::None,
    };

    pub fn init_zeroed(&mut self) {
        self.blk_store.init_zeroed(Q2_PERSIST_POOL_UUID);
    }

    pub fn sync_online_blk0(&mut self, capacity_blocks: u64, used_bytes: u64, gen_epoch: u64) {
        if capacity_blocks == 0 {
            return;
        }
        self.devices[0] = PhysicalDevice {
            device_id: 1,
            fault_domain_id: 1,
            kind: BlockMediaProfileId::CONVENTIONAL,
            capacity_blocks,
            used_blocks: used_bytes.div_ceil(ABI_PAGE_BYTES as u64),
            online: true,
            gen_epoch: gen_epoch.max(1),
            dirty_bitmap: 0,
            zns_write_pointer: 0,
            zns_open_zones: 0,
            zns_max_open_zones: 0,
            fdp_placement_hint: 0,
        };
        if self.device_count == 0 {
            self.device_count = 1;
        }
    }

    /// Execute any deferred real `BLKDRV.ELF` sector flush or durable snapshot write.
    pub fn drain_pending_blk_op(&mut self, portal: &mut Ring1PortalView) {
        let op = self.pending_op;
        self.pending_op = PendingBlkOp::None;
        if !self.blk_handle.attached {
            return;
        }
        match op {
            PendingBlkOp::None => {}
            PendingBlkOp::FlushBlk0 => {
                let _ = self.blk_handle.with_port(portal, |blk| blk.flush());
            }
            PendingBlkOp::PersistSnapshot(snap_id) => {
                if !self.blk_store.is_formatted() {
                    return;
                }
                let mut tag = [0u8; 32];
                let mut tp = copy_ascii_at(&mut tag, 0, "COW-SNAP-");
                tp = write_u64_dec(&mut tag, tp, u64::from(snap_id));
                let obj_id = SNAPSHOT_OBJECT_ID_BASE | u64::from(snap_id);
                if let Some(Ok(_)) = self.blk_handle.with_port(portal, |blk| {
                    self.blk_store.put_durable_object(blk, obj_id, &tag[..tp])
                }) {
                    let cap = self.blk_handle.total_4k_blocks();
                    let live = self.live_used_bytes();
                    let ep = self.blk_store.gen_epoch();
                    self.sync_online_blk0(cap, live, ep);
                }
            }
        }
    }

    #[must_use]
    pub fn active_devices(&self) -> &[PhysicalDevice] {
        &self.devices[..usize::from(self.device_count).min(self.devices.len())]
    }

    #[must_use]
    pub fn capacity_summary(&self) -> PoolCapacitySummary {
        let mut total = 0u64;
        let mut domains = 0u16;
        let mut degraded = false;
        for d in self.active_devices() {
            if d.online {
                total = total.saturating_add(d.capacity_blocks);
                domains = domains.saturating_add(1);
            } else {
                degraded = true;
            }
        }
        PoolCapacitySummary {
            total_online_blocks: total,
            online_fault_domains: domains,
            r2_dual_capacity_blocks: if domains >= 2 { total / 2 } else { 0 },
            r1_single_capacity_blocks: total,
            degraded,
        }
    }

    #[must_use]
    pub const fn live_used_bytes(&self) -> u64 {
        self.blk_store.live_physical_bytes()
    }
}

const fn empty_phys_device() -> PhysicalDevice {
    PhysicalDevice {
        device_id: 0,
        fault_domain_id: 0,
        kind: BlockMediaProfileId::CONVENTIONAL,
        capacity_blocks: 0,
        used_blocks: 0,
        online: false,
        gen_epoch: 0,
        dirty_bitmap: 0,
        zns_write_pointer: 0,
        zns_open_zones: 0,
        zns_max_open_zones: 0,
        fdp_placement_hint: 0,
    }
}
