//! Read-only live telemetry query provider (`LiveTelemetryQueryProvider`) for `os-sysd-bin` (`<= 450` lines).

use os_abi::color_abi::ConsoleThemePreset;
use os_abi::console_shm::ConsoleLiveTelemetryV2;
use os_abi::constants::{
    ABI_PAGE_BYTES, DOMAIN_CONSOLE, KERN_BOOT_INFRA_EXTRA_PAGES, KERN_BOOT_PT_POOL_PAGES,
    KERN_DRV_BLK_STACK_PAGES, KERN_KERNEL_STACK_PAGES, KERN_RING1_PRIVATE_PAGES,
    KERN_RING1_SYSD_STACK_PAGES, KERN_USER_CONSOLE_STACK_PAGES, OP_COMPOSITOR_STATS,
    OP_CONSOLE_STATUS, OP_DEVMGR_PROBE, OP_DEVMGR_TREE, OP_FW_TELEMETRY_READ, OP_GOV_INSPECT,
    OP_PROCMGR_INSPECT, OP_PROCMGR_MEM_STATS, OP_PROCMGR_SCHED_STATS,
};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{IdlCellV2, IdlColumnDescV2, IdlResultTableV2};
use os_abi::operation_abi::DataFreshness;
use os_svc_bus::{QueryContext, QueryProviderPort};
use os_svc_compositor::CompositorStatsSnapshot;

pub use crate::route_registry::{
    CORE_CATALOG_ROUTES, CORE_STORAGE_QUERY_ROUTES, CORE_TELEMETRY_ROUTES, IdlCatalogQueryProvider,
    register_core_query_routes,
};

const BOOT_INFRA_BYTES: u64 = ((KERN_BOOT_PT_POOL_PAGES
    + KERN_RING1_SYSD_STACK_PAGES
    + KERN_USER_CONSOLE_STACK_PAGES
    + KERN_DRV_BLK_STACK_PAGES
    + KERN_KERNEL_STACK_PAGES
    + KERN_RING1_PRIVATE_PAGES
    + KERN_BOOT_INFRA_EXTRA_PAGES) as u64)
    * (ABI_PAGE_BYTES as u64);

const KV_COLS: [IdlColumnDescV2; 3] = [
    IdlColumnDescV2::new("METRIC", 22),
    IdlColumnDescV2::new("VALUE", 20),
    IdlColumnDescV2::new("DOMAIN", 16),
];

const DOM_TICK: IdlCellV2 = IdlCellV2::text("ring0.tick");
const DOM_PROCMGR: IdlCellV2 = IdlCellV2::text("ring1.procmgr");
const DOM_DEVMGR: IdlCellV2 = IdlCellV2::text("ring1.devmgr");
const DOM_MM: IdlCellV2 = IdlCellV2::text("ring0.mm");
const DOM_BOOT_MM: IdlCellV2 = IdlCellV2::text("boot.mm");
const DOM_GOV: IdlCellV2 = IdlCellV2::text("ring1.gov");
const DOM_DISP: IdlCellV2 = IdlCellV2::text("drv.display");
const DOM_CONSOLE: IdlCellV2 = IdlCellV2::text("ring2.console");
const DOM_BRIDGE: IdlCellV2 = IdlCellV2::text("ring0.bridge");
const DOM_SCHED: IdlCellV2 = IdlCellV2::text("ring0.sched");
const DOM_TIMER: IdlCellV2 = IdlCellV2::text("ring0.timer");
const DOM_ASYNC: IdlCellV2 = IdlCellV2::text("ring1.async");
const DOM_COMP: IdlCellV2 = IdlCellV2::text("ring1.comp");
const DOM_STORAGE: IdlCellV2 = IdlCellV2::text("ring1.storage");
const DOM_INPUT: IdlCellV2 = IdlCellV2::text("drv.input");
const DOM_TCB: IdlCellV2 = IdlCellV2::text("ring0.tcb");
const DOM_FW: IdlCellV2 = IdlCellV2::text("drv.fw");

#[inline(never)]
fn reset_kv_table(t: &mut IdlResultTableV2, title: &str) {
    t.reset_with_title_bytes(title.as_bytes());
    for col in KV_COLS {
        let _ = t.add_column(col);
    }
}

#[inline(never)]
fn push_const_rows(t: &mut IdlResultTableV2, rows: &[(IdlCellV2, IdlCellV2, IdlCellV2)]) {
    for &(k, v, d) in rows {
        let _ = t.push_row(&[k, v, d]);
    }
}

/// Read-only query provider projecting live Ring 0/Ring 1 telemetry & compositor counters.
pub struct LiveTelemetryQueryProvider {
    pub telem: ConsoleLiveTelemetryV2,
    pub comp: CompositorStatsSnapshot,
    pub active_theme_id: u16,
    pub disks_online: u16,
}

impl QueryProviderPort for LiveTelemetryQueryProvider {
    fn domain_id(&self) -> u16 {
        DOMAIN_CONSOLE
    }

    fn query(
        &self,
        ctx: &QueryContext<'_>,
        out: &mut IdlResultTableV2,
    ) -> Result<bool, KernelErrorCode> {
        let s = self.telem;
        let pgb = ABI_PAGE_BYTES as u64;
        let freshness = DataFreshness::from_u8(s.freshness).unwrap_or(DataFreshness::Unavailable);
        let devices_online_cell = if s.provider_ready_flags == 0 && s.devices_online == 0 {
            IdlCellV2::text("unavailable")
        } else {
            IdlCellV2::U64(u64::from(s.devices_online))
        };
        let disks_online = s.disks_online.max(self.disks_online);
        match ctx.operation_id {
            OP_CONSOLE_STATUS => {
                reset_kv_table(out, "GATEOS LIVE SYSTEM STATUS (sys.status)");
                let theme = ConsoleThemePreset::from_u16(self.active_theme_id)
                    .or_else(|| ConsoleThemePreset::from_u16(s.theme_preset_id))
                    .unwrap_or(ConsoleThemePreset::SlateDark)
                    .name();
                push_const_rows(
                    out,
                    &[
                        (
                            const { IdlCellV2::text("kernel_ticks") },
                            IdlCellV2::U64(s.ticks_executed),
                            DOM_TICK,
                        ),
                        (
                            const { IdlCellV2::text("active_processes") },
                            IdlCellV2::U64(u64::from(s.active_procs)),
                            DOM_PROCMGR,
                        ),
                        (
                            const { IdlCellV2::text("devices_online") },
                            devices_online_cell,
                            DOM_DEVMGR,
                        ),
                        (
                            const { IdlCellV2::text("mem_committed") },
                            IdlCellV2::Bytes(s.mem_committed_pages.saturating_mul(pgb)),
                            DOM_MM,
                        ),
                        (
                            const { IdlCellV2::text("policy_epoch") },
                            IdlCellV2::U64(s.policy_epoch),
                            DOM_GOV,
                        ),
                        (
                            const { IdlCellV2::text("fb_resolution_w") },
                            IdlCellV2::U64(u64::from(s.fb_width)),
                            DOM_DISP,
                        ),
                        (
                            const { IdlCellV2::text("fb_resolution_h") },
                            IdlCellV2::U64(u64::from(s.fb_height)),
                            DOM_DISP,
                        ),
                        (
                            const { IdlCellV2::text("console_theme") },
                            IdlCellV2::text(theme),
                            DOM_CONSOLE,
                        ),
                        (
                            const { IdlCellV2::text("req_seq") },
                            IdlCellV2::U64(u64::from(s.req_seq)),
                            DOM_BRIDGE,
                        ),
                        (
                            const { IdlCellV2::text("snapshot_seq") },
                            IdlCellV2::U64(u64::from(s.snapshot_seq)),
                            DOM_BRIDGE,
                        ),
                        (
                            const { IdlCellV2::text("freshness") },
                            IdlCellV2::text(freshness.label()),
                            DOM_BRIDGE,
                        ),
                    ],
                );
            }
            OP_PROCMGR_SCHED_STATS => {
                reset_kv_table(out, "RING0 THREAD & RING1 ASYNC SCHEDULER");
                push_const_rows(
                    out,
                    &[
                        (
                            const { IdlCellV2::text("band0_rt_runnable") },
                            IdlCellV2::U64(u64::from(s.runnable_rt)),
                            DOM_SCHED,
                        ),
                        (
                            const { IdlCellV2::text("band1_eevdf_runnable") },
                            IdlCellV2::U64(u64::from(s.runnable_fair)),
                            DOM_SCHED,
                        ),
                        (
                            const { IdlCellV2::text("direct_ipc_switches") },
                            IdlCellV2::U64(s.direct_ipc_switches),
                            DOM_SCHED,
                        ),
                        (
                            const { IdlCellV2::text("timer_wheel_active") },
                            IdlCellV2::U64(u64::from(s.active_timers)),
                            DOM_TIMER,
                        ),
                        (
                            const { IdlCellV2::text("async_tasks_pending") },
                            IdlCellV2::U64(u64::from(s.async_pending)),
                            DOM_ASYNC,
                        ),
                        (
                            const { IdlCellV2::text("async_cqe_completed") },
                            IdlCellV2::U64(s.async_completed),
                            DOM_ASYNC,
                        ),
                    ],
                );
            }
            OP_PROCMGR_MEM_STATS => {
                reset_kv_table(out, "MEMORY COMMIT & POOL TELEMETRY");
                let shm_elf_bytes = s.mem_committed_pages.saturating_mul(pgb);
                push_const_rows(
                    out,
                    &[
                        (
                            const { IdlCellV2::text("shm_elf_committed") },
                            IdlCellV2::Bytes(shm_elf_bytes),
                            DOM_MM,
                        ),
                        (
                            const { IdlCellV2::text("stacks_and_pt_pool") },
                            IdlCellV2::Bytes(BOOT_INFRA_BYTES),
                            DOM_BOOT_MM,
                        ),
                        (
                            const { IdlCellV2::text("total_boot_committed") },
                            IdlCellV2::Bytes(shm_elf_bytes.saturating_add(BOOT_INFRA_BYTES)),
                            DOM_MM,
                        ),
                        (
                            const { IdlCellV2::text("total_managed_bytes") },
                            IdlCellV2::Bytes(s.mem_total_pages.saturating_mul(pgb)),
                            DOM_MM,
                        ),
                    ],
                );
            }
            OP_COMPOSITOR_STATS => {
                reset_kv_table(out, "RENDER COMPOSITOR TELEMETRY");
                push_const_rows(
                    out,
                    &[
                        (
                            const { IdlCellV2::text("frames_committed") },
                            IdlCellV2::U64(self.comp.frames_committed),
                            DOM_COMP,
                        ),
                        (
                            const { IdlCellV2::text("direct_blit_hits") },
                            IdlCellV2::U64(self.comp.direct_blit_hits),
                            DOM_COMP,
                        ),
                        (
                            const { IdlCellV2::text("layer2_occlusions") },
                            IdlCellV2::U64(self.comp.approval_occlusions),
                            DOM_COMP,
                        ),
                        (
                            const { IdlCellV2::text("active_layers") },
                            IdlCellV2::U64(u64::from(self.comp.active_layers)),
                            DOM_COMP,
                        ),
                    ],
                );
            }
            OP_DEVMGR_PROBE => {
                reset_kv_table(out, "HARDWARE DEVICE INVENTORY (dev.list)");
                push_const_rows(
                    out,
                    &[
                        (
                            const { IdlCellV2::text("devices_discovered") },
                            IdlCellV2::U64(u64::from(s.devices_discovered)),
                            DOM_DEVMGR,
                        ),
                        (
                            const { IdlCellV2::text("devices_online") },
                            devices_online_cell,
                            DOM_DEVMGR,
                        ),
                        (
                            const { IdlCellV2::text("disks_online") },
                            IdlCellV2::U64(u64::from(disks_online)),
                            DOM_STORAGE,
                        ),
                        (
                            const { IdlCellV2::text("input_pointer_bus") },
                            const { IdlCellV2::text("ps2+virtio+usb-hid") },
                            DOM_INPUT,
                        ),
                        (
                            const { IdlCellV2::text("snapshot_seq") },
                            IdlCellV2::U64(u64::from(s.snapshot_seq)),
                            DOM_BRIDGE,
                        ),
                        (
                            const { IdlCellV2::text("freshness") },
                            IdlCellV2::text(freshness.label()),
                            DOM_BRIDGE,
                        ),
                    ],
                );
            }
            OP_DEVMGR_TREE => {
                reset_kv_table(out, "DEVICE MANAGER BINDING TOPOLOGY (dev.tree)");
                push_const_rows(
                    out,
                    &[
                        (
                            const { IdlCellV2::text("root_bus_topology") },
                            const { IdlCellV2::text("pcie+acpi+fw+usb-hid") },
                            DOM_DEVMGR,
                        ),
                        (
                            const { IdlCellV2::text("devices_discovered") },
                            IdlCellV2::U64(u64::from(s.devices_discovered)),
                            DOM_DEVMGR,
                        ),
                        (
                            const { IdlCellV2::text("devices_online") },
                            devices_online_cell,
                            DOM_DEVMGR,
                        ),
                        (
                            const { IdlCellV2::text("isolation_policy") },
                            const { IdlCellV2::text("ring0-ocap-exclusive") },
                            DOM_TCB,
                        ),
                        (
                            const { IdlCellV2::text("policy_epoch") },
                            IdlCellV2::U64(s.policy_epoch),
                            DOM_GOV,
                        ),
                        (
                            const { IdlCellV2::text("freshness") },
                            IdlCellV2::text(freshness.label()),
                            DOM_BRIDGE,
                        ),
                    ],
                );
            }
            OP_PROCMGR_INSPECT => {
                reset_kv_table(out, "ACTIVE PROCESS & SERVICE SUMMARY");
                push_const_rows(
                    out,
                    &[
                        (
                            const { IdlCellV2::text("active_processes") },
                            IdlCellV2::U64(u64::from(s.active_procs)),
                            DOM_PROCMGR,
                        ),
                        (
                            const { IdlCellV2::text("async_pending") },
                            IdlCellV2::U64(u64::from(s.async_pending)),
                            DOM_PROCMGR,
                        ),
                    ],
                );
            }
            OP_FW_TELEMETRY_READ => {
                reset_kv_table(out, "FIRMWARE INVENTORY SUMMARY");
                push_const_rows(
                    out,
                    &[(
                        const { IdlCellV2::text("verified_nodes") },
                        IdlCellV2::U64(u64::from(s.fw_nodes_verified)),
                        DOM_FW,
                    )],
                );
            }
            OP_GOV_INSPECT => {
                reset_kv_table(out, "GOVERNANCE KERNEL POLICY SUMMARY");
                push_const_rows(
                    out,
                    &[(
                        const { IdlCellV2::text("policy_epoch") },
                        IdlCellV2::U64(s.policy_epoch),
                        DOM_GOV,
                    )],
                );
            }
            _ => return Ok(false),
        }
        Ok(true)
    }
}
