//! Ring 1 visual disk partition & hierarchical catalog tree query/handler modules
//! (`disk.partitions`, `storage.list`, `storage.stat`, `storage.collection.create`,
//! `storage.delete` / `--restore`, `#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap, `<= 450` L).

use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
use os_abi::constants::{
    DOMAIN_STORAGE, OP_STORAGE_COLLECTION_CREATE, OP_STORAGE_DELETE, OP_STORAGE_DISK_PARTITIONS,
    OP_STORAGE_LIST, OP_STORAGE_STAT,
};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{IdlCellV2, IdlColumnDescV2, IdlFieldValue, IdlResultTableV2};
use os_abi::storage_fs_abi::{StorageDirEntryV2, StorageEntryKind, StorageWatchKind};
use os_svc_bus::{HandlerContext, QueryContext, ServiceDispatchOutcome, ServiceHandlerPort};
use os_svc_storage::CATALOG_ROOT_ENTRY_ID;

use crate::services::open_wire_reader;
use crate::storage_state::SysdStorageState;

/// Read-only `disk.partitions`, `storage.list`, and `storage.stat` query dispatch helper.
#[inline(never)]
pub(crate) fn handle_storage_fs_query(
    storage: &SysdStorageState,
    ctx: &QueryContext<'_>,
    schema_fingerprint: u64,
    out: &mut IdlResultTableV2,
) -> Result<bool, KernelErrorCode> {
    match ctx.operation_id {
        OP_STORAGE_DISK_PARTITIONS => {
            out.reset_with_title_bytes(b"BLOCK PARTITION TABLE (disk.partitions)");
            for col in [
                IdlColumnDescV2::new("PART", 6),
                IdlColumnDescV2::new("SCHEME", 8),
                IdlColumnDescV2::new("START_LBA", 11),
                IdlColumnDescV2::new("SIZE", 22),
                IdlColumnDescV2::new("NAME", 18),
            ] {
                let _ = out.add_column(col);
            }
            let parts = storage.active_partitions();
            let scheme_lbl = storage.partition_scheme.label();
            if parts.is_empty() {
                let total_b = storage.blk_handle.total_sectors.saturating_mul(512);
                let _ = out.push_row(&[
                    IdlCellV2::U64(0),
                    IdlCellV2::text(scheme_lbl),
                    IdlCellV2::U64(0),
                    IdlCellV2::Bytes(total_b),
                    IdlCellV2::text(if storage.blk_handle.attached {
                        "raw-s0-pool"
                    } else {
                        "no-disk"
                    }),
                ]);
            } else {
                for p in parts {
                    let name = if p.name_str().is_empty() {
                        "unnamed"
                    } else {
                        p.name_str()
                    };
                    let _ = out.push_row(&[
                        IdlCellV2::U64(u64::from(p.index)),
                        IdlCellV2::text(p.scheme_kind().label()),
                        IdlCellV2::U64(p.start_lba),
                        IdlCellV2::Bytes(p.byte_len(512)),
                        IdlCellV2::text(name),
                    ]);
                }
            }
            Ok(true)
        }
        OP_STORAGE_LIST => {
            let (mut parent_id, mut cursor, mut limit, mut purpose) =
                (CATALOG_ROOT_ENTRY_ID, 0u32, 16u16, 0u16);
            if let Some(mut rdr) = open_wire_reader(
                DOMAIN_STORAGE,
                ctx.operation_id,
                schema_fingerprint,
                ctx.wire_args,
            ) {
                while let Ok(Some(f)) = rdr.next_field() {
                    match (f.field_id, f.value) {
                        (1, IdlFieldValue::U64(v)) => parent_id = v.max(1),
                        (2, IdlFieldValue::U64(v)) => cursor = v.min(u64::from(u32::MAX)) as u32,
                        (3, IdlFieldValue::U64(v)) => limit = (v.clamp(1, 20)) as u16,
                        (4, IdlFieldValue::U64(v)) => purpose = v.min(u64::from(u16::MAX)) as u16,
                        _ => {}
                    }
                }
            }
            out.reset_with_title_bytes(b"STORAGE CATALOG LIST (storage.list)");
            for col in [
                IdlColumnDescV2::new("ID", 5),
                IdlColumnDescV2::new("KIND", 11),
                IdlColumnDescV2::new("NAME", 20),
                IdlColumnDescV2::new("SIZE", 22),
                IdlColumnDescV2::new("VER", 5),
            ] {
                let _ = out.add_column(col);
            }
            let mut page = [StorageDirEntryV2::ZERO; 20];
            let pf = if purpose == 0 { None } else { Some(purpose) };
            let (n, cur) = storage
                .catalog
                .list_children_page(parent_id, cursor, limit, pf, false, &mut page);
            for e in page.iter().take(n) {
                let _ = out.push_row(&[
                    IdlCellV2::U64(e.entry_id),
                    IdlCellV2::text(e.kind().label()),
                    IdlCellV2::text(e.name_str()),
                    IdlCellV2::Bytes(e.logical_bytes),
                    IdlCellV2::U64(e.version),
                ]);
            }
            if n == 0 {
                let _ = out.push_row(&[
                    IdlCellV2::U64(parent_id),
                    IdlCellV2::text("empty"),
                    IdlCellV2::text("(no entries)"),
                    IdlCellV2::Bytes(0),
                    IdlCellV2::U64(u64::from(cur.total_rows)),
                ]);
            }
            Ok(true)
        }
        OP_STORAGE_STAT => {
            let (mut entry_id, mut include_tree) = (CATALOG_ROOT_ENTRY_ID, false);
            if let Some(mut rdr) = open_wire_reader(
                DOMAIN_STORAGE,
                ctx.operation_id,
                schema_fingerprint,
                ctx.wire_args,
            ) {
                while let Ok(Some(f)) = rdr.next_field() {
                    match (f.field_id, f.value) {
                        (1, IdlFieldValue::U64(v)) => entry_id = v.max(1),
                        (2, IdlFieldValue::Bool(v)) => include_tree = v,
                        _ => {}
                    }
                }
            }
            let e = storage
                .catalog
                .stat_entry(entry_id)
                .ok_or(KernelErrorCode::ResourceNotFound)?;
            out.reset_with_title_bytes(b"STORAGE ENTRY METADATA (storage.stat)");
            for col in [
                IdlColumnDescV2::new("METRIC", 22),
                IdlColumnDescV2::new("VALUE", 26),
                IdlColumnDescV2::new("DOMAIN", 14),
            ] {
                let _ = out.add_column(col);
            }
            let base_rows = [
                ("entry_id", IdlCellV2::U64(e.entry_id)),
                ("parent_id", IdlCellV2::U64(e.parent_id)),
                ("kind", IdlCellV2::text(e.kind().label())),
                ("name", IdlCellV2::text(e.name_str())),
                ("logical_bytes", IdlCellV2::Bytes(e.logical_bytes)),
                ("physical_bytes", IdlCellV2::Bytes(e.physical_bytes)),
                ("version", IdlCellV2::U64(e.version)),
            ];
            for &(k, v) in &base_rows {
                let _ = out.push_row(&[IdlCellV2::text(k), v, IdlCellV2::text("ring1.storage")]);
            }
            if include_tree && let Ok(sz) = storage.catalog.size_tree_for(entry_id) {
                let tree_rows = [
                    ("tree_entries", IdlCellV2::U64(u64::from(sz.total_entries))),
                    ("tree_logical", IdlCellV2::Bytes(sz.logical_bytes)),
                    (
                        "tree_exclusive",
                        IdlCellV2::Bytes(sz.exclusive_physical_bytes),
                    ),
                    (
                        "tree_shared_snap",
                        IdlCellV2::Bytes(sz.shared_snapshot_bytes),
                    ),
                    (
                        "tree_quarantined",
                        IdlCellV2::U64(u64::from(sz.quarantined_count)),
                    ),
                ];
                for &(k, v) in &tree_rows {
                    let _ = out.push_row(&[IdlCellV2::text(k), v, IdlCellV2::text("ring1.tree")]);
                }
            }
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// T1 handler for `storage.collection.create` and `storage.delete` (`handler_idx = 3`).
pub struct StorageFsHandler<'a> {
    pub storage: &'a mut SysdStorageState,
    pub schema_fingerprint: u64,
}

impl ServiceHandlerPort for StorageFsHandler<'_> {
    fn domain_id(&self) -> u16 {
        DOMAIN_STORAGE
    }

    fn handle(
        &mut self,
        ctx: &HandlerContext<'_>,
        _out_table: &mut IdlResultTableV2,
    ) -> Result<Option<ServiceDispatchOutcome>, KernelErrorCode> {
        let mut rdr = open_wire_reader(
            DOMAIN_STORAGE,
            ctx.operation_id,
            self.schema_fingerprint,
            ctx.wire_args,
        )
        .ok_or(KernelErrorCode::InvalidRequest)?;
        let mut buf = [0u8; 128];

        match ctx.operation_id {
            OP_STORAGE_COLLECTION_CREATE => {
                let (mut parent_id, mut kind, mut purpose) =
                    (CATALOG_ROOT_ENTRY_ID, StorageEntryKind::Collection, 1u16);
                let mut name: Option<&str> = None;
                while let Ok(Some(f)) = rdr.next_field() {
                    match (f.field_id, f.value) {
                        (1, IdlFieldValue::U64(v)) => parent_id = v.max(1),
                        (2, IdlFieldValue::Utf8(s)) => name = Some(s),
                        (3, IdlFieldValue::Utf8(s)) => {
                            kind = StorageEntryKind::from_str_token(s)
                                .ok_or(KernelErrorCode::InvalidField)?;
                        }
                        (4, IdlFieldValue::U64(v)) => purpose = v.min(u64::from(u16::MAX)) as u16,
                        _ => {}
                    }
                }
                let entry_name = name.ok_or(KernelErrorCode::InvalidField)?;
                os_svc_storage::validate_entry_name(entry_name)?;
                if ctx.is_preview() {
                    let mut p = copy_ascii_at(&mut buf, 0, "storage.collection.create PREVIEW: ");
                    p = copy_ascii_at(&mut buf, p, kind.label());
                    p = copy_ascii_at(&mut buf, p, " ");
                    p = copy_ascii_at(&mut buf, p, entry_name);
                    return Ok(Some(ServiceDispatchOutcome::message_bytes(&buf[..p])));
                }
                let eid = self.storage.catalog.create_entry(
                    parent_id,
                    entry_name,
                    kind,
                    purpose,
                    0,
                    0,
                    ctx.now_tick,
                )?;
                self.storage
                    .record_watch(StorageWatchKind::EntryCreated, 1, parent_id, eid);
                let mut p = copy_ascii_at(&mut buf, 0, "CREATED id=");
                p = write_u64_dec(&mut buf, p, eid);
                p = copy_ascii_at(&mut buf, p, " kind=");
                p = copy_ascii_at(&mut buf, p, kind.label());
                p = copy_ascii_at(&mut buf, p, " name=");
                p = copy_ascii_at(&mut buf, p, entry_name);
                Ok(Some(ServiceDispatchOutcome::message_bytes(&buf[..p])))
            }
            OP_STORAGE_DELETE => {
                let (mut entry_id, mut restore) = (0u64, false);
                while let Ok(Some(f)) = rdr.next_field() {
                    match (f.field_id, f.value) {
                        (1, IdlFieldValue::U64(v)) => entry_id = v,
                        (2, IdlFieldValue::Bool(v)) => restore = v,
                        _ => {}
                    }
                }
                if entry_id < 2 {
                    return Err(KernelErrorCode::PermissionDenied);
                }
                let parent_id = self
                    .storage
                    .catalog
                    .stat_entry(entry_id)
                    .map(|e| e.parent_id)
                    .ok_or(KernelErrorCode::ResourceNotFound)?;
                if ctx.is_preview() {
                    let mut p = copy_ascii_at(
                        &mut buf,
                        0,
                        if restore {
                            "storage.delete PREVIEW restore id="
                        } else {
                            "storage.delete PREVIEW quarantine id="
                        },
                    );
                    p = write_u64_dec(&mut buf, p, entry_id);
                    return Ok(Some(ServiceDispatchOutcome::message_bytes(&buf[..p])));
                }
                if restore {
                    self.storage
                        .catalog
                        .restore_quarantined(entry_id, ctx.now_tick)?;
                    self.storage.record_watch(
                        StorageWatchKind::EntryRestored,
                        1,
                        parent_id,
                        entry_id,
                    );
                    let mut p = copy_ascii_at(&mut buf, 0, "RESTORED FROM QUARANTINE id=");
                    p = write_u64_dec(&mut buf, p, entry_id);
                    Ok(Some(ServiceDispatchOutcome::message_bytes(&buf[..p])))
                } else {
                    let receipt = self
                        .storage
                        .catalog
                        .quarantine_delete(entry_id, ctx.now_tick)?;
                    self.storage.record_watch(
                        StorageWatchKind::EntryQuarantined,
                        1,
                        parent_id,
                        entry_id,
                    );
                    let mut p = copy_ascii_at(&mut buf, 0, "QUARANTINED (reversible) id=");
                    p = write_u64_dec(&mut buf, p, receipt);
                    Ok(Some(ServiceDispatchOutcome::message_bytes(&buf[..p])))
                }
            }
            _ => Ok(None),
        }
    }
}
