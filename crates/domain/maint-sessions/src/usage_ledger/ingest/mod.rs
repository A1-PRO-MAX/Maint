mod csv;
mod rollup;

pub use rollup::{
    DDL_SQL, checkpoint_canonical_wal_stores, checkpoint_sqlite_wal_file,
    compact_api_calls_before_days, now_unix_secs, open_ledger, open_ledger_readonly,
    rebuild_daily_strict_rollups, usage_ledger_db_path,
};

use csv::{
    UsageCsvCols, col_slice, next_csv_record, parse_f64_flex, parse_int_flex, parse_iso_ts_fast,
};
use maint_core::error::{MaintError, Result};
use maint_core::{ExecutionContext, StreamFrameKind, StreamSink, sha256_parts_hex_into};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::fmt::Write as _;

/// Pull usage CSV using a host-neutral declarative [`maint_core::config::UsageCsvAdapterSpec`].
#[must_use]
pub fn pull_usage_csv_with_adapter(
    spec: &maint_core::config::UsageCsvAdapterSpec,
    window: &str,
    timeout_sec: f64,
) -> String {
    if spec.command.trim().is_empty() {
        return String::new();
    }
    pull_usage_csv_with_args(spec.command.trim(), &spec.base_args, window, timeout_sec)
}

/// Spawn configured usage CLI cleanly with bounded timeout and UTF-8 capture.
#[must_use]
pub fn pull_usage_csv_with_args(
    gateway_bin: &str,
    base_args: &[String],
    window: &str,
    timeout_sec: f64,
) -> String {
    let mut args: Vec<&str> = if base_args.is_empty() {
        vec!["usage", "--csv"]
    } else {
        base_args
            .iter()
            .map(String::as_str)
            .filter(|s| !s.trim().is_empty())
            .collect()
    };
    if args.is_empty() {
        args.extend(["usage", "--csv"]);
    }
    if window == "recent2d" {
        args.extend(["--days", "2"]);
    } else {
        args.push(window);
    }
    let port = maint_core::kernel_probe_port();
    let timeout_ms = (timeout_sec.max(1.0) * 1000.0).min(f64::from(u32::MAX)) as u32;
    let Some((exited_ok, bytes)) =
        port.run_command_capture_bounded(gateway_bin, &args, timeout_ms, 16 * 1024 * 1024)
    else {
        return String::new();
    };
    if !exited_ok {
        return String::new();
    }
    let text = port.decode_cli_bytes(&bytes);
    let head: String = text.chars().take(500).collect();
    if head.contains("input_tokens") {
        text
    } else {
        String::new()
    }
}

pub fn pull_usage_incremental_with_args(
    con: &Connection,
    usage_bin: &str,
    base_args: &[String],
    full_sync: bool,
) -> (String, String) {
    let now_s = now_unix_secs();
    let row_cnt: i64 = con
        .query_row("SELECT COUNT(*) FROM api_calls", [], |r| r.get(0))
        .unwrap_or(0);
    let last_full: f64 = con
        .query_row(
            "SELECT v FROM ledger_meta WHERE k='last_full_sync_epoch'",
            [],
            |r| r.get::<_, String>(0),
        )
        .ok()
        .and_then(|s| s.parse::<f64>().ok())
        .unwrap_or(0.0);
    let need_full = full_sync || row_cnt == 0 || (now_s - last_full) >= 7.0 * 86_400.0;
    let win = if need_full { "all" } else { "recent2d" };
    let csv_text = pull_usage_csv_with_args(usage_bin, base_args, win, 25.0);
    if !csv_text.is_empty() && need_full {
        let stamp = format!("{now_s:.1}");
        let _ = con.execute(
            "INSERT OR REPLACE INTO ledger_meta (k, v) VALUES ('last_full_sync_epoch', ?1)",
            params![stamp],
        );
    }
    (csv_text, win.to_owned())
}

pub fn pull_usage_incremental(
    con: &Connection,
    usage_bin: &str,
    full_sync: bool,
) -> (String, String) {
    pull_usage_incremental_with_args(con, usage_bin, &[], full_sync)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngestStats {
    #[serde(rename = "totalCsvRows")]
    pub total_csv_rows: usize,
    #[serde(rename = "insertedRows")]
    pub inserted_rows: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub window: Option<String>,
}

/// Idempotently insert generic gateway CSV usage calls into SQLite via SHA-256 call keys.
pub fn ingest_usage_csv(con: &Connection, csv_text: &str) -> Result<IngestStats> {
    ingest_usage_csv_with_sink(con, csv_text, None)
}

/// Ingest usage CSV rows bound to an [`ExecutionContext`], guaranteeing cooperative cancellation rollback.
pub fn ingest_usage_csv_with_ctx(
    con: &Connection,
    csv_text: &str,
    ctx: &mut ExecutionContext<'_>,
) -> Result<IngestStats> {
    ctx.check_cancelled("pre-ingest")?;
    let res = ingest_usage_csv_with_sink(con, csv_text, ctx.sink_mut());
    if res.is_ok() {
        ctx.check_cancelled("post-ingest")?;
    }
    res
}

/// Ingest usage CSV rows using batch-local string interning and optional incremental progress streaming.
pub fn ingest_usage_csv_with_sink(
    con: &Connection,
    csv_text: &str,
    mut sink: Option<&mut dyn StreamSink>,
) -> Result<IngestStats> {
    if csv_text.is_empty() {
        return Ok(IngestStats {
            total_csv_rows: 0,
            inserted_rows: 0,
            window: None,
        });
    }
    let head_end = csv_text
        .char_indices()
        .find(|(idx, _)| *idx >= 512)
        .map_or(csv_text.len(), |(idx, _)| idx);
    if !csv_text[..head_end].contains("input_tokens") {
        return Ok(IngestStats {
            total_csv_rows: 0,
            inserted_rows: 0,
            window: None,
        });
    }
    let stripped = maint_core::strip_utf8_bom(csv_text);
    let mut pos = 0usize;
    let mut row: Vec<Cow<'_, str>> = Vec::with_capacity(24);
    let mut quote_buf = String::with_capacity(64);
    if !next_csv_record(stripped, &mut pos, &mut row, &mut quote_buf) || pos >= stripped.len() {
        return Ok(IngestStats {
            total_csv_rows: 0,
            inserted_rows: 0,
            window: None,
        });
    }
    let cols = UsageCsvCols::from_header(&row);

    let mut inserted_rows = 0usize;
    let mut total_rows = 0usize;
    let mut agent_buf = String::with_capacity(32);
    let mut session_buf = String::with_capacity(64);
    let mut key_buf = String::with_capacity(256);
    let mut key_hex = String::with_capacity(64);
    let mut ymd_buf = [0u8; 10];

    let tx = con.unchecked_transaction()?;
    let mut cancelled_op: Option<String> = None;
    {
        let mut stmt = tx.prepare_cached(
            "INSERT OR IGNORE INTO api_calls (\
             call_key, ts, epoch, day, month, source, agent, model, provider, session, \
             input_tokens, output_tokens, cache_write_tokens, cache_read_tokens, reasoning_tokens, \
             cost_usd, credits, duration_ms, ttft_ms, status, is_error\
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21)",
        )?;

        while next_csv_record(stripped, &mut pos, &mut row, &mut quote_buf) {
            if sink.as_deref().is_some_and(StreamSink::should_cancel) {
                cancelled_op = Some(sink.as_deref().map_or_else(
                    || "usage-ledger-ingest".to_owned(),
                    |s| s.op_id().to_owned(),
                ));
                break;
            }
            let t_raw = col_slice(&row, cols.time);
            if t_raw.is_empty() {
                continue;
            }
            total_rows += 1;
            let src = match col_slice(&row, cols.source) {
                "" => "gateway",
                v => v,
            };
            let agent_raw = col_slice(&row, cols.agent);
            let agent = if agent_raw.is_empty() {
                "unknown"
            } else {
                agent_buf.clear();
                agent_buf.push_str(agent_raw);
                agent_buf.make_ascii_lowercase();
                agent_buf.as_str()
            };
            let model = [
                col_slice(&row, cols.model),
                col_slice(&row, cols.served_model),
                col_slice(&row, cols.requested_model),
            ]
            .into_iter()
            .find(|s| !s.is_empty())
            .unwrap_or("unknown");
            let provider = col_slice(&row, cols.provider);
            let session_raw = col_slice(&row, cols.session);
            session_buf.clear();
            session_buf.push_str(session_raw);
            session_buf.make_ascii_lowercase();
            let session = session_buf.as_str();

            let in_tok = parse_int_flex(col_slice(&row, cols.input_tokens));
            let out_tok = parse_int_flex(col_slice(&row, cols.output_tokens));
            let cw_tok = parse_int_flex(col_slice(&row, cols.cache_write_tokens));
            let cr_tok = parse_int_flex(col_slice(&row, cols.cache_read_tokens));
            let reas_tok = parse_int_flex(col_slice(&row, cols.reasoning_tokens));
            let cost_usd = parse_f64_flex(col_slice(&row, cols.cost_usd));
            let credits = parse_f64_flex(col_slice(&row, cols.credits));
            let dur_ms = parse_int_flex(col_slice(&row, cols.duration_ms));
            let ttft_ms = parse_int_flex(col_slice(&row, cols.ttft_ms));
            let status = col_slice(&row, cols.status);
            let err = col_slice(&row, cols.error);
            let has_err_flag = !(err.is_empty()
                || err == "0"
                || err == "-"
                || err.eq_ignore_ascii_case("false")
                || err.eq_ignore_ascii_case("none")
                || err.eq_ignore_ascii_case("null")
                || err.eq_ignore_ascii_case("nil"));
            let bad_status = !status.is_empty()
                && !(status.starts_with('2')
                    || status == "0"
                    || status.eq_ignore_ascii_case("ok")
                    || status.eq_ignore_ascii_case("done")
                    || status.eq_ignore_ascii_case("completed")
                    || status.eq_ignore_ascii_case("success"));
            let is_err: i64 = i64::from(has_err_flag || bad_status);

            let (epoch, day, month) = parse_iso_ts_fast(t_raw, &mut ymd_buf);
            key_buf.clear();
            let _ = write!(
                key_buf,
                "{src}|{t_raw}|{agent}|{model}|{session}|{in_tok}|{out_tok}|{cw_tok}|{cr_tok}|{reas_tok}|{dur_ms}|{status}"
            );
            let call_key = sha256_parts_hex_into(&[key_buf.as_bytes()], &mut key_hex);

            inserted_rows += stmt.execute(params![
                call_key, t_raw, epoch, day, month, src, agent, model, provider, session, in_tok,
                out_tok, cw_tok, cr_tok, reas_tok, cost_usd, credits, dur_ms, ttft_ms, status,
                is_err,
            ])?;
            if total_rows.is_multiple_of(500)
                && let Some(s) = sink.as_deref_mut()
            {
                let _ = s.emit_frame_value(
                    StreamFrameKind::Progress,
                    &serde_json::json!({
                        "stage": "usage_ledger_ingest",
                        "totalRows": total_rows,
                        "insertedRows": inserted_rows,
                    }),
                );
            }
        }
    }
    if let Some(op_id) = cancelled_op {
        tx.rollback()?;
        return Err(MaintError::Cancelled {
            op_id,
            reason: "cancelled during CSV usage ingestion".to_owned(),
        });
    }
    tx.commit()?;

    Ok(IngestStats {
        total_csv_rows: total_rows,
        inserted_rows,
        window: None,
    })
}
