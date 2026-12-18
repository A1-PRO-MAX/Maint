//! Non-hardcoded 15-domain whole-machine live query dispatcher (`SystemQueryDispatcher`).
//!
//! Translates live Ring 0 / Ring 1 runtime snapshots (`SystemLiveSnapshot`) into strongly-typed
//! zero-heap `IdlResultTableV2` responses for both the human Ring 2 console and AI agents.

use os_abi::constants::{
    RING0_OP_COMPOSITOR_STATS, RING0_OP_CONSOLE_HELP, RING0_OP_CONSOLE_STATUS,
    RING0_OP_DEVMGR_PROBE, RING0_OP_DEVMGR_TREE, RING0_OP_FW_TELEMETRY_READ, RING0_OP_GOV_INSPECT,
    RING0_OP_IDL_SCHEMA_LIST, RING0_OP_PROCMGR_INSPECT, RING0_OP_PROCMGR_MEM_STATS,
    RING0_OP_PROCMGR_SCHED_STATS, RING0_OP_STORAGE_DISK_LIST, RING0_OP_STORAGE_GROWTH_QUERY,
    RING0_OP_STORAGE_POOL_INSPECT, RING0_PAGE_BYTES, RING0_TIER_T2_ELEVATED,
};
use os_abi::idl::{IdlCellV2, IdlColumnDescV2, IdlResultTableV2};
use os_abi::theme_abi::ConsoleThemePreset;

use crate::idl_registry::IdlSchemaRegistry;

/// Live non-hardcoded telemetry snapshot collected from Ring 0 and Ring 1 subsystems.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SystemLiveSnapshot {
    pub ticks_executed: u64,
    pub active_procs: u16,
    pub runnable_rt: u16,
    pub runnable_fair: u16,
    pub active_timers: u16,
    pub direct_ipc_switches: u64,
    pub async_pending: u16,
    pub async_completed: u64,
    pub devices_discovered: u16,
    pub devices_online: u16,
    pub fw_nodes_verified: u16,
    pub mem_committed_pages: u64,
    pub mem_total_pages: u64,
    pub fb_width: u32,
    pub fb_height: u32,
    pub compositor_frames: u64,
    pub compositor_direct_blits: u64,
    pub compositor_occlusions: u64,
    pub policy_epoch: u64,
    pub disks_online: u16,
    pub pool_used_blocks: u64,
    pub pool_total_blocks: u64,
    pub theme_preset_id: u16,
}

/// Stateless dispatcher rendering live machine snapshots into `IdlResultTableV2`.
pub struct SystemQueryDispatcher;

impl SystemQueryDispatcher {
    /// Materialize a live structured table for read-only whole-machine IDL operations.
    #[must_use]
    pub fn dispatch_live_table<const CAP: usize>(
        operation_id: u32,
        snap: &SystemLiveSnapshot,
        registry: &IdlSchemaRegistry<CAP>,
        held_rights_mask: u32,
    ) -> Option<IdlResultTableV2> {
        match operation_id {
            RING0_OP_CONSOLE_STATUS => Some(Self::build_sys_status(snap)),
            RING0_OP_PROCMGR_SCHED_STATS => Some(Self::build_sched_stats(snap)),
            RING0_OP_PROCMGR_MEM_STATS => Some(Self::build_mem_stats(snap)),
            RING0_OP_COMPOSITOR_STATS => Some(Self::build_compositor_stats(snap)),
            RING0_OP_DEVMGR_PROBE | RING0_OP_DEVMGR_TREE => Some(Self::build_dev_summary(snap)),
            RING0_OP_STORAGE_DISK_LIST | RING0_OP_STORAGE_POOL_INSPECT => {
                Some(Self::build_storage_summary(snap))
            }
            RING0_OP_STORAGE_GROWTH_QUERY => Some(Self::build_growth_summary(snap)),
            RING0_OP_PROCMGR_INSPECT => Some(Self::build_proc_summary(snap)),
            RING0_OP_FW_TELEMETRY_READ => Some(Self::build_fw_summary(snap)),
            RING0_OP_GOV_INSPECT => Some(Self::build_gov_summary(snap)),
            RING0_OP_CONSOLE_HELP | RING0_OP_IDL_SCHEMA_LIST => {
                Some(Self::build_idl_list(registry, held_rights_mask))
            }
            _ => None,
        }
    }

    fn kv_table(title: &str) -> IdlResultTableV2 {
        let mut t = IdlResultTableV2::new(title);
        let _ = t.add_column(IdlColumnDescV2::new("METRIC", 22));
        let _ = t.add_column(IdlColumnDescV2::new("VALUE", 16));
        let _ = t.add_column(IdlColumnDescV2::new("DOMAIN", 14));
        t
    }

    fn build_sys_status(s: &SystemLiveSnapshot) -> IdlResultTableV2 {
        let mut t = Self::kv_table("GATEOS LIVE SYSTEM STATUS (sys.status)");
        let theme = ConsoleThemePreset::from_u16(s.theme_preset_id)
            .map_or("catppuccin-mocha", ConsoleThemePreset::name);
        let _ = t.push_row(&[
            IdlCellV2::text("kernel_ticks"),
            IdlCellV2::U64(s.ticks_executed),
            IdlCellV2::text("ring0.tick"),
        ]);
        let _ = t.push_row(&[
            IdlCellV2::text("active_processes"),
            IdlCellV2::U64(u64::from(s.active_procs)),
            IdlCellV2::text("ring1.procmgr"),
        ]);
        let _ = t.push_row(&[
            IdlCellV2::text("devices_online"),
            IdlCellV2::U64(u64::from(s.devices_online)),
            IdlCellV2::text("ring1.devmgr"),
        ]);
        let _ = t.push_row(&[
            IdlCellV2::text("mem_committed"),
            IdlCellV2::Bytes(
                s.mem_committed_pages
                    .saturating_mul(RING0_PAGE_BYTES as u64),
            ),
            IdlCellV2::text("ring0.mm"),
        ]);
        let _ = t.push_row(&[
            IdlCellV2::text("policy_epoch"),
            IdlCellV2::U64(s.policy_epoch),
            IdlCellV2::text("ring1.gov"),
        ]);
        let _ = t.push_row(&[
            IdlCellV2::text("fb_resolution_w"),
            IdlCellV2::U64(u64::from(s.fb_width)),
            IdlCellV2::text("drv.display"),
        ]);
        let _ = t.push_row(&[
            IdlCellV2::text("fb_resolution_h"),
            IdlCellV2::U64(u64::from(s.fb_height)),
            IdlCellV2::text("drv.display"),
        ]);
        let _ = t.push_row(&[
            IdlCellV2::text("console_theme"),
            IdlCellV2::text(theme),
            IdlCellV2::text("ring2.console"),
        ]);
        t
    }

    fn build_sched_stats(s: &SystemLiveSnapshot) -> IdlResultTableV2 {
        let mut t = Self::kv_table("RING0 THREAD & RING1 ASYNC SCHEDULER");
        let _ = t.push_row(&[
            IdlCellV2::text("band0_rt_runnable"),
            IdlCellV2::U64(u64::from(s.runnable_rt)),
            IdlCellV2::text("ring0.sched"),
        ]);
        let _ = t.push_row(&[
            IdlCellV2::text("band1_eevdf_runnable"),
            IdlCellV2::U64(u64::from(s.runnable_fair)),
            IdlCellV2::text("ring0.sched"),
        ]);
        let _ = t.push_row(&[
            IdlCellV2::text("direct_ipc_switches"),
            IdlCellV2::U64(s.direct_ipc_switches),
            IdlCellV2::text("ring0.sched"),
        ]);
        let _ = t.push_row(&[
            IdlCellV2::text("timer_wheel_active"),
            IdlCellV2::U64(u64::from(s.active_timers)),
            IdlCellV2::text("ring0.timer"),
        ]);
        let _ = t.push_row(&[
            IdlCellV2::text("async_tasks_pending"),
            IdlCellV2::U64(u64::from(s.async_pending)),
            IdlCellV2::text("ring1.async"),
        ]);
        let _ = t.push_row(&[
            IdlCellV2::text("async_cqe_completed"),
            IdlCellV2::U64(s.async_completed),
            IdlCellV2::text("ring1.async"),
        ]);
        t
    }

    fn build_mem_stats(s: &SystemLiveSnapshot) -> IdlResultTableV2 {
        let mut t = Self::kv_table("MEMORY COMMIT & POOL TELEMETRY");
        let _ = t.push_row(&[
            IdlCellV2::text("committed_bytes"),
            IdlCellV2::Bytes(
                s.mem_committed_pages
                    .saturating_mul(RING0_PAGE_BYTES as u64),
            ),
            IdlCellV2::text("ring0.mm"),
        ]);
        let _ = t.push_row(&[
            IdlCellV2::text("total_managed_bytes"),
            IdlCellV2::Bytes(s.mem_total_pages.saturating_mul(RING0_PAGE_BYTES as u64)),
            IdlCellV2::text("ring0.mm"),
        ]);
        t
    }

    fn build_compositor_stats(s: &SystemLiveSnapshot) -> IdlResultTableV2 {
        let mut t = Self::kv_table("DOD RENDER COMPOSITOR TELEMETRY");
        let _ = t.push_row(&[
            IdlCellV2::text("frames_committed"),
            IdlCellV2::U64(s.compositor_frames),
            IdlCellV2::text("ring1.comp"),
        ]);
        let _ = t.push_row(&[
            IdlCellV2::text("direct_blit_hits"),
            IdlCellV2::U64(s.compositor_direct_blits),
            IdlCellV2::text("ring1.comp"),
        ]);
        let _ = t.push_row(&[
            IdlCellV2::text("layer2_occlusions"),
            IdlCellV2::U64(s.compositor_occlusions),
            IdlCellV2::text("ring1.comp"),
        ]);
        t
    }

    fn build_dev_summary(s: &SystemLiveSnapshot) -> IdlResultTableV2 {
        let mut t = Self::kv_table("DEVICE MANAGER LIVE SUMMARY");
        let _ = t.push_row(&[
            IdlCellV2::text("devices_discovered"),
            IdlCellV2::U64(u64::from(s.devices_discovered)),
            IdlCellV2::text("ring1.devmgr"),
        ]);
        let _ = t.push_row(&[
            IdlCellV2::text("devices_online"),
            IdlCellV2::U64(u64::from(s.devices_online)),
            IdlCellV2::text("ring1.devmgr"),
        ]);
        t
    }

    fn build_storage_summary(s: &SystemLiveSnapshot) -> IdlResultTableV2 {
        let mut t = Self::kv_table("STORAGE POOL & DISKS LIVE SUMMARY");
        let _ = t.push_row(&[
            IdlCellV2::text("disks_online"),
            IdlCellV2::U64(u64::from(s.disks_online)),
            IdlCellV2::text("ring1.storage"),
        ]);
        let _ = t.push_row(&[
            IdlCellV2::text("pool_used"),
            IdlCellV2::Bytes(s.pool_used_blocks.saturating_mul(RING0_PAGE_BYTES as u64)),
            IdlCellV2::text("ring1.storage"),
        ]);
        let _ = t.push_row(&[
            IdlCellV2::text("pool_capacity"),
            IdlCellV2::Bytes(s.pool_total_blocks.saturating_mul(RING0_PAGE_BYTES as u64)),
            IdlCellV2::text("ring1.storage"),
        ]);
        t
    }

    fn build_growth_summary(s: &SystemLiveSnapshot) -> IdlResultTableV2 {
        let mut t = Self::kv_table("STORAGE GROWTH SNAPSHOT");
        let _ = t.push_row(&[
            IdlCellV2::text("used_attributed"),
            IdlCellV2::Bytes(s.pool_used_blocks.saturating_mul(RING0_PAGE_BYTES as u64)),
            IdlCellV2::text("ring1.storage"),
        ]);
        let _ = t.push_row(&[
            IdlCellV2::text("free_capacity"),
            IdlCellV2::Bytes(
                s.pool_total_blocks
                    .saturating_sub(s.pool_used_blocks)
                    .saturating_mul(RING0_PAGE_BYTES as u64),
            ),
            IdlCellV2::text("ring1.storage"),
        ]);
        t
    }

    fn build_proc_summary(s: &SystemLiveSnapshot) -> IdlResultTableV2 {
        let mut t = Self::kv_table("ACTIVE PROCESS & SERVICE SUMMARY");
        let _ = t.push_row(&[
            IdlCellV2::text("active_processes"),
            IdlCellV2::U64(u64::from(s.active_procs)),
            IdlCellV2::text("ring1.procmgr"),
        ]);
        let _ = t.push_row(&[
            IdlCellV2::text("async_pending"),
            IdlCellV2::U64(u64::from(s.async_pending)),
            IdlCellV2::text("ring1.procmgr"),
        ]);
        t
    }

    fn build_fw_summary(s: &SystemLiveSnapshot) -> IdlResultTableV2 {
        let mut t = Self::kv_table("FIRMWARE INVENTORY SUMMARY");
        let _ = t.push_row(&[
            IdlCellV2::text("verified_nodes"),
            IdlCellV2::U64(u64::from(s.fw_nodes_verified)),
            IdlCellV2::text("drv.fw"),
        ]);
        t
    }

    fn build_gov_summary(s: &SystemLiveSnapshot) -> IdlResultTableV2 {
        let mut t = Self::kv_table("GOVERNANCE KERNEL POLICY SUMMARY");
        let _ = t.push_row(&[
            IdlCellV2::text("policy_epoch"),
            IdlCellV2::U64(s.policy_epoch),
            IdlCellV2::text("ring1.gov"),
        ]);
        t
    }

    fn build_idl_list<const CAP: usize>(
        registry: &IdlSchemaRegistry<CAP>,
        held_rights_mask: u32,
    ) -> IdlResultTableV2 {
        let mut t = IdlResultTableV2::new("CAPABILITY-SCOPED NATIVE IDL COMMANDS");
        let _ = t.add_column(IdlColumnDescV2::new("VERB", 24));
        let _ = t.add_column(IdlColumnDescV2::new("TIER", 5));
        let _ = t.add_column(IdlColumnDescV2::new("DOMAIN", 7));
        let _ = t.add_column(IdlColumnDescV2::new("SUMMARY", 32));
        registry.for_each_scoped(RING0_TIER_T2_ELEVATED, held_rights_mask, "", |c| {
            let tier = match c.required_tier {
                0 => "T0",
                1 => "T1",
                _ => "T2",
            };
            t.push_row(&[
                IdlCellV2::text(c.name_str()),
                IdlCellV2::text(tier),
                IdlCellV2::U64(u64::from(c.domain_id)),
                IdlCellV2::text(c.summary_str()),
            ])
            .is_ok()
        });
        t
    }
}
