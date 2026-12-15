pub(crate) use maint_ops::mcp::{
    McpExposureContext, McpExposureProfile, compute_exposure_context, record_startup_exe_sig,
};

use maint_core::{
    ExecutionContext, ExposureTier, MaintError, StreamFrameKind, StreamSink, rpc_err,
};
use maint_ops::mcp::{
    McpRequestSession, drain_async_push_notifications, exposure_policy_from_rpc,
    process_mcp_request_with_role_and_ctx,
};
use maint_protocol::MAX_MCP_STDIO_LINE_BYTES;
use serde_json::Value;
use std::collections::BTreeSet;
use std::io::{self, BufRead, BufWriter, Stdout, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};

fn exe_visibility_key(ctx: &McpExposureContext) -> (bool, bool, bool, bool) {
    (
        ctx.prod_initialized,
        ctx.manual_present,
        ctx.telemetry_enabled,
        ctx.schema_discovery_enabled,
    )
}

fn write_stdio_json_line<T: serde::Serialize>(
    out: &Arc<Mutex<BufWriter<Stdout>>>,
    val: &T,
) -> io::Result<()> {
    let mut guard = out
        .lock()
        .map_err(|_| io::Error::other("stdout lock poisoned"))?;
    let mut line = serde_json::to_vec(val).map_err(io::Error::other)?;
    line.push(b'\n');
    guard.write_all(&line)?;
    Ok(())
}

fn write_stdio_raw_line(out: &Arc<Mutex<BufWriter<Stdout>>>, line: &[u8]) -> io::Result<()> {
    let mut guard = out
        .lock()
        .map_err(|_| io::Error::other("stdout lock poisoned"))?;
    guard.write_all(line)?;
    Ok(())
}

fn flush_stdio(out: &Arc<Mutex<BufWriter<Stdout>>>) -> io::Result<()> {
    let mut guard = out
        .lock()
        .map_err(|_| io::Error::other("stdout lock poisoned"))?;
    guard.flush()
}

fn write_progress_notif(
    out: &Arc<Mutex<BufWriter<Stdout>>>,
    token: &Value,
    progress: u64,
    total: Option<u64>,
    message: &str,
) -> io::Result<()> {
    #[derive(serde::Serialize)]
    struct Params<'a> {
        #[serde(rename = "progressToken")]
        progress_token: &'a Value,
        progress: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        total: Option<u64>,
        message: &'a str,
    }
    #[derive(serde::Serialize)]
    struct Envelope<'a> {
        jsonrpc: &'static str,
        method: &'static str,
        params: Params<'a>,
    }
    write_stdio_json_line(
        out,
        &Envelope {
            jsonrpc: "2.0",
            method: "notifications/progress",
            params: Params {
                progress_token: token,
                progress,
                total,
                message,
            },
        },
    )
}

fn jsonrpc_id_key(id: &Value) -> Option<String> {
    match id {
        Value::String(s) => Some(format!("s:{s}")),
        Value::Number(n) => Some(format!("n:{n}")),
        _ => None,
    }
}

/// Real-time `StreamSink` bridging kernel scan/remediate progress into MCP `notifications/progress` frames.
struct McpStdioProgressSink {
    op_id: String,
    trace_id: String,
    seq: u64,
    emitted_any: bool,
    progress_token: Option<Value>,
    cancel: Arc<AtomicBool>,
    out: Arc<Mutex<BufWriter<Stdout>>>,
}

impl McpStdioProgressSink {
    fn new(
        op_id: String,
        trace_id: String,
        progress_token: Option<Value>,
        cancel: Arc<AtomicBool>,
        out: Arc<Mutex<BufWriter<Stdout>>>,
    ) -> Self {
        Self {
            op_id,
            trace_id,
            seq: 0,
            emitted_any: false,
            progress_token,
            cancel,
            out,
        }
    }
}

impl StreamSink for McpStdioProgressSink {
    fn op_id(&self) -> &str {
        &self.op_id
    }

    fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.saturating_add(1);
        self.seq
    }

    fn should_cancel(&self) -> bool {
        self.cancel.load(Ordering::Acquire) || maint_ops::services::stop_requested()
    }

    fn emit_frame_value(
        &mut self,
        kind: StreamFrameKind,
        payload: &Value,
    ) -> maint_core::Result<()> {
        if self.progress_token.is_none() {
            return Ok(());
        }
        let seq = self.next_seq();
        let Some(ref tok) = self.progress_token else {
            return Ok(());
        };
        let msg_borrowed = payload.get("message").and_then(Value::as_str);
        let msg_owned;
        let msg = if let Some(m) = msg_borrowed {
            m
        } else {
            msg_owned = format!("{kind:?} trace={}", self.trace_id);
            &msg_owned
        };
        let prog = payload
            .get("progress")
            .and_then(Value::as_u64)
            .unwrap_or(seq);
        let total = payload.get("total").and_then(Value::as_u64);
        write_progress_notif(&self.out, tok, prog, total, msg).map_err(|source| {
            MaintError::IoPath {
                path: std::path::PathBuf::from("stdout"),
                source,
            }
        })?;
        self.emitted_any = true;
        let _ = flush_stdio(&self.out);
        Ok(())
    }
}

/// Read a UTF-8 newline-delimited JSON-RPC frame bounded by `max_bytes`.
pub fn read_bounded_stdio_line<R: BufRead>(
    reader: &mut R,
    buf: &mut String,
    max_bytes: usize,
) -> io::Result<Option<bool>> {
    buf.clear();
    let mut overflow = false;
    loop {
        let avail = reader.fill_buf()?;
        if avail.is_empty() {
            return Ok(if buf.is_empty() && !overflow {
                None
            } else {
                Some(!overflow)
            });
        }
        if let Some(nl) = avail.iter().position(|&b| b == b'\n') {
            let chunk = &avail[..=nl];
            if !overflow && buf.len().saturating_add(chunk.len()) <= max_bytes {
                if let Ok(s) = std::str::from_utf8(chunk) {
                    buf.push_str(s);
                } else {
                    buf.push_str(&String::from_utf8_lossy(chunk));
                }
            } else {
                overflow = true;
            }
            reader.consume(nl + 1);
            return Ok(Some(!overflow));
        }
        let n = avail.len();
        if !overflow && buf.len().saturating_add(n) <= max_bytes {
            if let Ok(s) = std::str::from_utf8(avail) {
                buf.push_str(s);
            } else {
                buf.push_str(&String::from_utf8_lossy(avail));
            }
        } else {
            overflow = true;
        }
        reader.consume(n);
    }
}

enum StdinFrame {
    Request {
        req: Value,
        id_key: Option<String>,
        cancel: Arc<AtomicBool>,
    },
    ParseError(String),
    LineOverflow,
}

struct CancelRegistry {
    inner: Mutex<maint_core::FastHashMap<String, Arc<AtomicBool>>>,
}

impl CancelRegistry {
    #[inline(never)]
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(maint_core::FastHashMap::default()),
        })
    }

    #[inline(never)]
    fn insert(&self, key: String, flag: Arc<AtomicBool>) {
        if let Ok(mut map) = self.inner.lock() {
            map.insert(key, flag);
        }
    }

    #[inline(never)]
    fn cancel(&self, key: &str) {
        if let Ok(map) = self.inner.lock()
            && let Some(flag) = map.get(key)
        {
            flag.store(true, Ordering::Release);
        }
    }

    #[inline(never)]
    fn remove(&self, key: &str) {
        if let Ok(mut map) = self.inner.lock() {
            map.remove(key);
        }
    }
}

/// Cold-start concurrent reader + worker stdio JSON-RPC 2.0 MCP loop with explicit role scope override.
pub(crate) fn run_mcp_serve_with_role(
    main_dir: &Path,
    out_dir: &Path,
    profile_override: Option<McpExposureProfile>,
    role_override: Option<maint_core::WorkspaceRoleScope>,
) -> anyhow::Result<i32> {
    record_startup_exe_sig();
    let out = Arc::new(Mutex::new(BufWriter::new(io::stdout())));
    let inflight_cancels = CancelRegistry::new();
    let (tx, rx) = mpsc::channel::<StdinFrame>();

    let reader_cancels = Arc::clone(&inflight_cancels);
    let reader_handle = std::thread::Builder::new()
        .name("maint-mcp-stdin-reader".to_owned())
        .spawn(move || {
            let stdin = io::stdin();
            let mut locked_in = io::BufReader::with_capacity(
                maint_core::config::catalog::DEFAULT_STREAM_BUF_BYTES,
                stdin.lock(),
            );
            let mut req_buf = String::new();
            while let Ok(Some(within_cap)) =
                read_bounded_stdio_line(&mut locked_in, &mut req_buf, MAX_MCP_STDIO_LINE_BYTES)
            {
                if !within_cap {
                    if tx.send(StdinFrame::LineOverflow).is_err() {
                        break;
                    }
                    continue;
                }
                let trimmed = req_buf.trim();
                if trimmed.is_empty() {
                    continue;
                }
                match serde_json::from_str::<Value>(trimmed) {
                    Ok(req) => {
                        if req.get("method").and_then(Value::as_str)
                            == Some("notifications/cancelled")
                        {
                            if let Some(key) =
                                req.pointer("/params/requestId").and_then(jsonrpc_id_key)
                            {
                                reader_cancels.cancel(&key);
                            }
                            continue;
                        }
                        let cancel = Arc::new(AtomicBool::new(false));
                        let id_key = req.get("id").and_then(jsonrpc_id_key);
                        if let Some(ref k) = id_key {
                            reader_cancels.insert(k.clone(), Arc::clone(&cancel));
                        }
                        if tx
                            .send(StdinFrame::Request {
                                req,
                                id_key,
                                cancel,
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(e) => {
                        if tx.send(StdinFrame::ParseError(e.to_string())).is_err() {
                            break;
                        }
                    }
                }
            }
        })?;

    struct SharedStdioSession {
        last_ctx: McpExposureContext,
        subscribed_uris: BTreeSet<String>,
        last_push_seq: u64,
    }
    let shared_session = Arc::new(Mutex::new(SharedStdioSession {
        last_ctx: compute_exposure_context(main_dir, profile_override),
        subscribed_uris: BTreeSet::new(),
        last_push_seq: maint_ops::services::read_latest_push_seq(out_dir),
    }));
    let shared_rx = Arc::new(Mutex::new(rx));
    let stop_async = Arc::new(AtomicBool::new(false));
    let async_wake: Arc<(Mutex<u64>, Condvar)> = Arc::new((Mutex::new(0), Condvar::new()));
    const STDIO_MCP_WORKERS: usize = 4;

    let enabled_async_peers: Vec<maint_core::config::PeerNodeSpec> =
        maint_core::config_plane::global_config_plane_pool()
            .snapshot_for(main_dir)
            .map(|s| {
                s.policy
                    .mcp
                    .peers
                    .iter()
                    .filter(|p| p.enabled && p.async_wake_enabled)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();

    for peer in &enabled_async_peers {
        let stop_p = Arc::clone(&stop_async);
        let wake_p = Arc::clone(&async_wake);
        let p_main = main_dir.to_path_buf();
        let p_out = out_dir.to_path_buf();
        let peer_cloned = peer.clone();
        // Detach blocking Reverse-SSE socket threads cleanly so stdin EOF shuts down stdio MCP in <10ms
        // even when a remote HTTPS peer holds an idle keep-alive SSE stream waiting for the next heartbeat.
        let _ = std::thread::Builder::new()
            .name(format!("mcp-peer-sse-{}", peer.id))
            .stack_size(256 * 1024)
            .spawn(move || {
                maint_ops::services::run_peer_reverse_sse_listener(
                    &p_main,
                    &p_out,
                    &peer_cloned,
                    &stop_p,
                    &|| {
                        if let Ok(mut g) = wake_p.0.lock() {
                            *g = g.wrapping_add(1);
                        }
                        wake_p.1.notify_all();
                    },
                );
            });
    }

    std::thread::scope(|scope| {
        {
            let stop_a = Arc::clone(&stop_async);
            let wake_a = Arc::clone(&async_wake);
            let out_a = Arc::clone(&out);
            let sess_a = Arc::clone(&shared_session);
            let a_out_dir = out_dir.to_path_buf();
            let _ = std::thread::Builder::new()
                .name("mcp-stdio-async-pump".to_owned())
                .stack_size(256 * 1024)
                .spawn_scoped(scope, move || {
                    let mut seen_gen = wake_a.0.lock().map(|g| *g).unwrap_or(0);
                    let wait_slice = std::time::Duration::from_millis(500);
                    while !stop_a.load(Ordering::Acquire) {
                        if let Ok(guard) = wake_a.0.lock()
                            && *guard == seen_gen
                            && !stop_a.load(Ordering::Acquire)
                        {
                            let _ = wake_a.1.wait_timeout(guard, wait_slice);
                        }
                        if let Ok(g) = wake_a.0.lock() {
                            seen_gen = *g;
                        }
                        if stop_a.load(Ordering::Acquire) {
                            break;
                        }
                        let (subs, mut last_seq) = sess_a
                            .lock()
                            .map(|g| (g.subscribed_uris.clone(), g.last_push_seq))
                            .unwrap_or_else(|_| (BTreeSet::new(), 0));
                        let async_notifs =
                            drain_async_push_notifications(&a_out_dir, &subs, &mut last_seq);
                        if !async_notifs.is_empty() {
                            if let Ok(mut g) = sess_a.lock()
                                && last_seq > g.last_push_seq
                            {
                                g.last_push_seq = last_seq;
                            }
                            for n in async_notifs {
                                let _ = write_stdio_json_line(&out_a, &n);
                            }
                            let _ = flush_stdio(&out_a);
                        }
                    }
                });
        }

        let mut worker_handles = Vec::with_capacity(STDIO_MCP_WORKERS);
        for _ in 0..STDIO_MCP_WORKERS {
            let rx_w = Arc::clone(&shared_rx);
            let out_w = Arc::clone(&out);
            let cancels_w = Arc::clone(&inflight_cancels);
            let sess_w = Arc::clone(&shared_session);
            worker_handles.push(scope.spawn(move || {
                loop {
                    let frame = match rx_w.lock() {
                        Ok(guard) => match guard.recv() {
                            Ok(f) => f,
                            Err(_) => break,
                        },
                        Err(_) => break,
                    };
                    match frame {
                        StdinFrame::LineOverflow => {
                            let err_val = rpc_err(
                                Value::Null,
                                -32600,
                                "JSON-RPC request line exceeds 1 MiB stdio ceiling",
                            );
                            let _ = write_stdio_json_line(&out_w, &err_val);
                            let _ = flush_stdio(&out_w);
                        }
                        StdinFrame::ParseError(msg) => {
                            let err_val =
                                rpc_err(Value::Null, -32700, &format!("parse error: {msg}"));
                            let _ = write_stdio_json_line(&out_w, &err_val);
                            let _ = flush_stdio(&out_w);
                        }
                        StdinFrame::Request {
                            req,
                            id_key,
                            cancel,
                        } => {
                            let is_call =
                                req.get("method").and_then(Value::as_str) == Some("tools/call");
                            let progress_tok = is_call
                                .then(|| req.pointer("/params/_meta/progressToken").cloned())
                                .flatten();
                            let progress_tool = is_call
                                .then(|| {
                                    req.pointer("/params/name")
                                        .and_then(Value::as_str)
                                        .map(ToOwned::to_owned)
                                })
                                .flatten();

                            let op_id = maint_core::new_op_id("mcp");
                            let trace_id = req
                                .pointer("/params/_meta/traceId")
                                .and_then(Value::as_str)
                                .map_or_else(|| op_id.clone(), ToOwned::to_owned);
                            let mut sink = McpStdioProgressSink::new(
                                op_id.clone(),
                                trace_id.clone(),
                                progress_tok.clone(),
                                Arc::clone(&cancel),
                                Arc::clone(&out_w),
                            );
                            let mut exec_ctx = ExecutionContext::enter(
                                Some(&trace_id),
                                Some(&op_id),
                                Some(Arc::clone(&cancel)),
                                exposure_policy_from_rpc(&req, ExposureTier::T2Elevated),
                                Some(&mut sink),
                            );

                            let (mut local_subs, mut local_seq) = sess_w
                                .lock()
                                .map(|g| (g.subscribed_uris.clone(), g.last_push_seq))
                                .unwrap_or_else(|_| (BTreeSet::new(), 0));
                            let mut sess = McpRequestSession {
                                main_dir,
                                out_dir,
                                profile_override,
                                cli_schema_fn: Some(&crate::protocol::build_cli_schema),
                                subscribed_uris: &mut local_subs,
                                last_push_seq: &mut local_seq,
                            };
                            let (resp, resource_notifs) =
                                process_mcp_request_with_role_and_ctx(
                                    &req,
                                    &mut sess,
                                    role_override,
                                    &mut exec_ctx,
                                );
                            drop(exec_ctx);
                            let emitted_any = sink.emitted_any;
                            if let Some(k) = id_key {
                                cancels_w.remove(&k);
                            }

                            if let Ok(mut g) = sess_w.lock() {
                                if matches!(
                                    req.get("method").and_then(Value::as_str),
                                    Some("resources/subscribe" | "resources/unsubscribe")
                                ) {
                                    g.subscribed_uris = local_subs;
                                }
                                if local_seq > g.last_push_seq {
                                    g.last_push_seq = local_seq;
                                }
                            }

                            if let Some(tok) = progress_tok
                                && !emitted_any
                            {
                                let msg = format!(
                                    "completed {}",
                                    progress_tool.as_deref().unwrap_or("tool")
                                );
                                let _ = write_progress_notif(&out_w, &tok, 1, Some(1), &msg);
                            }
                            if let Some(val) = resp {
                                if is_call
                                    && val.pointer("/result/isError").and_then(Value::as_bool)
                                        == Some(true)
                                    && maint_ops::mcp::current_mcp_log_rank()
                                        <= maint_core::logging::LogLevel::Warn.rank()
                                {
                                    let log_notif = serde_json::json!({
                                        "jsonrpc": "2.0",
                                        "method": "notifications/message",
                                        "params": {
                                            "level": "warning",
                                            "logger": "maint.mcp",
                                            "data": {
                                                "tool": progress_tool.as_deref().unwrap_or("unknown"),
                                                "errorCode": val.pointer("/result/structuredContent/errorCode"),
                                                "traceId": trace_id,
                                                "opId": op_id,
                                            }
                                        }
                                    });
                                    let _ = write_stdio_json_line(&out_w, &log_notif);
                                }
                                let _ = write_stdio_json_line(&out_w, &val);
                                if is_call {
                                    let cur_ctx =
                                        compute_exposure_context(main_dir, profile_override);
                                    if let Ok(mut g) = sess_w.lock()
                                        && cur_ctx != g.last_ctx
                                    {
                                        let resources_changed = exe_visibility_key(&cur_ctx)
                                            != exe_visibility_key(&g.last_ctx);
                                        g.last_ctx = cur_ctx;
                                        let _ = write_stdio_raw_line(
                                            &out_w,
                                            b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}\n",
                                        );
                                        if resources_changed {
                                            let _ = write_stdio_raw_line(
                                                &out_w,
                                                b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/resources/list_changed\"}\n",
                                            );
                                        }
                                    }
                                }
                                for rn in resource_notifs {
                                    let _ = write_stdio_json_line(&out_w, &rn);
                                }
                                let _ = flush_stdio(&out_w);
                            }
                        }
                    }
                }
            }));
        }
        for wh in worker_handles {
            let _ = wh.join();
        }
        stop_async.store(true, Ordering::Release);
        if let Ok(mut g) = async_wake.0.lock() {
            *g = g.wrapping_add(1);
        }
        async_wake.1.notify_all();
    });
    let _ = reader_handle.join();
    Ok(0)
}
