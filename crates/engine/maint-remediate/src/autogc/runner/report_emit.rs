use super::super::append_gc_log;
use super::preflight::AutoGcScanCtx;
use super::{AutoGcOpts, AutoGcReport};
use crate::reclaim_ledger::write_reclaim_event;
use maint_core::OutPaths;
use maint_core::UtcTimestamp;
use maint_core::error::Result;
use maint_core::logging::{LogLevel, MaintEvent, MaintEventMeta, write_maint_event_meta};
use maint_core::math::round_n;
use maint_core::sync::write_atomic_utf8;
use maint_observe::storage_reclaim::{
    ReclaimLedgerEvent, ReclaimLedgerItem, build_maint_storage_reclaim_report,
};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Instant;

pub(super) struct AutoGcLedgerEmitInput<'a> {
    pub ctx: &'a AutoGcScanCtx,
    pub opts: &'a AutoGcOpts<'a>,
    pub out_dir: &'a Path,
    pub outp: &'a OutPaths<'a>,
    pub log_file: &'a Path,
    pub sw: Instant,
    pub op_id: &'a str,
    pub mode_str: &'a str,
    pub watermark_after: &'a str,
    pub c_after: f64,
    pub r_after: Option<f64>,
    pub report: &'a AutoGcReport,
    pub total_reclaimed_mb: f64,
    pub by_drive: BTreeMap<String, f64>,
    pub by_cat: BTreeMap<String, f64>,
    pub ledger_items: Vec<ReclaimLedgerItem>,
}

pub(super) fn emit_markdown_and_ledger(input: AutoGcLedgerEmitInput<'_>) -> Result<()> {
    let AutoGcLedgerEmitInput {
        ctx,
        opts,
        out_dir,
        outp,
        log_file,
        sw,
        op_id,
        mode_str,
        watermark_after,
        c_after,
        r_after,
        report,
        total_reclaimed_mb,
        by_drive,
        by_cat,
        ledger_items,
    } = input;
    let dev_free_display = if ctx.dev_drv_opt.is_some() {
        format!("{} 可用 **{:.2} GiB**", ctx.dev_tag, r_after.unwrap_or(0.0))
    } else {
        "DevDrive 未配置".to_owned()
    };
    let mut md = vec![
        format!(
            "# {} 存储回收报告 (Schema {} · {})",
            ctx.dev_tag, report.schema_version, report.generated_at
        ),
        format!(
            "- 模式：**{}** ｜ 水位：**{}** ｜ {} 可用 **{c_after} GiB** ｜ {dev_free_display} ｜ 本次实收：**{total_reclaimed_mb:.1} MB**",
            report.mode, report.watermark, ctx.sys_drv
        ),
        String::new(),
        "| ID | 类别 | 标题 | 体积(MB) | 可收(MB) | 已执行 | 说明 |".to_owned(),
        "|---|---|---|---:|---:|:---:|---|".to_owned(),
    ];
    for c in &report.candidates {
        md.push(format!(
            "| {} | {} | {} | {:.1} | {:.1} | {} | {} |",
            c.id,
            c.category,
            c.title,
            c.total_mb,
            c.reclaimable_mb,
            if c.executed { "YES" } else { "-" },
            c.reason
        ));
    }
    write_atomic_utf8(&outp.autogc_latest_md(), &format!("{}\n", md.join("\n")))?;

    if !opts.dry_run && total_reclaimed_mb >= 0.1 {
        let log_leaf = log_file
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("storage-reclaim.log");
        let _ = write_reclaim_event(
            out_dir,
            opts.main_dir,
            ReclaimLedgerEvent {
                schema: 2,
                event_id: format!("storage_reclaim|{op_id}"),
                ts: report.generated_at.clone(),
                day: UtcTimestamp::now().to_ymd(),
                source: "storage_reclaim".to_owned(),
                mode: mode_str.to_owned(),
                op_id: op_id.to_owned(),
                log_ref: format!(r"logs\{log_leaf}"),
                realm: "DISK".to_owned(),
                disk_reclaimed_mib: round_n(total_reclaimed_mb, 2),
                by_volume_mib: by_drive,
                by_category_mib: by_cat,
                system_free_before_gib: maint_core::OptF32::from_opt(Some(ctx.c_free)),
                system_free_after_gib: maint_core::OptF32::from_opt(Some(c_after)),
                dev_free_before_gib: maint_core::OptF32::from_opt(ctx.r_free),
                dev_free_after_gib: maint_core::OptF32::from_opt(r_after),
                items: ledger_items,
                ..Default::default()
            },
        );
        let _ = build_maint_storage_reclaim_report(out_dir, opts.main_dir);
        // Outbound CloudEvents HTTP push / DLQ moved out of `maint-observe` into `maint-bus` (Wave 2).
    }

    append_gc_log(
        log_file,
        &format!(
            "[{}] Storage-Reclaim DONE (Mode={mode_str}, Watermark={watermark_after}, WatermarkBefore={}, Reclaimed={total_reclaimed_mb:.1}MB, Duration={:.1}s)",
            UtcTimestamp::now().to_iso_z(),
            ctx.watermark,
            report.duration_sec
        ),
    );
    let msg = format!(
        "mode={mode_str} watermarkAfter={watermark_after} watermarkBefore={} reclaimedMb={total_reclaimed_mb:.1} pendingGb={}",
        ctx.watermark, report.total_reclaimable_gb
    );
    let outcome_str = if opts.dry_run { "dry_run" } else { "success" };
    let dur_ms = sw.elapsed().as_millis() as u64;
    let _ = write_maint_event_meta(
        MaintEvent {
            out_dir: Some(out_dir),
            main_dir: opts.main_dir,
            component: "storage_reclaim",
            event: "storage_reclaim_done",
            message: &msg,
            level: LogLevel::Info,
            op_id,
            data: None,
        },
        MaintEventMeta {
            domain: Some("DISK"),
            outcome: Some(outcome_str),
            duration_ms: Some(dur_ms),
            ..Default::default()
        },
    );
    Ok(())
}
