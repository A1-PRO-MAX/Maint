//! Loopback HTTP/1.1 + WHATWG SSE + Windows Named Pipe telemetry push bus runtime.

#![forbid(unsafe_code)]

use maint_core::config::TelemetryDigestCfg;
use maint_core::sync::write_atomic_utf8;
use maint_core::{FastHashMap, OutPaths, now_iso_utc};
use maint_observe::telemetry_digest::{
    DigestWindowQuery, MaintTelemetryDigestV1, build_telemetry_digest_report,
    emit_lifecycle_cloud_event, emit_telemetry_push_event, read_latest_push_seq,
    read_push_stream_since,
};
use std::collections::VecDeque;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant, UNIX_EPOCH};

mod http_router;
mod mcp_http;
mod sse;

use http_router::handle_http_conn;
pub use http_router::parse_digest_window_query;
pub use maint_observe::telemetry_digest::{
    build_open_bus_discovery_payload, filter_curves_by_domain,
};

/// Request payload forwarded from `maint-bus` HTTP `/mcp` into an external `maint-ops` MCP handler.
pub struct McpBridgeCall<'a> {
    pub req: &'a serde_json::Value,
    pub main_dir: &'a Path,
    pub out_dir: &'a Path,
    pub session_id: &'a str,
    pub trace_id: Option<&'a str>,
    pub op_id: &'a str,
    pub cancel: Arc<AtomicBool>,
}

/// Reply returned by [`McpOpsBridge::handle_mcp_request`].
pub struct McpBridgeReply {
    pub response: Option<serde_json::Value>,
    pub negotiated_version: &'static str,
}

/// Decoupled bridge allowing `maint-ops` / `maint-cli` to serve the full MCP toolset over
/// `maint-bus` Streamable HTTP `/mcp` without introducing upward dependencies in `maint-bus`.
pub trait McpOpsBridge: Send + Sync {
    fn handle_mcp_request(
        &self,
        call: McpBridgeCall<'_>,
        sink: Option<&mut dyn maint_core::StreamSink>,
    ) -> McpBridgeReply;
}

pub(crate) const IDEMPOTENCY_CACHE_CAP: usize = 256;
pub(crate) const IDEMPOTENCY_TTL_SECS: u64 = 300;

#[derive(Clone)]
pub(crate) struct IdempotencyEntry {
    pub req_hash: String,
    pub status: &'static str,
    pub body: Vec<u8>,
    pub created_at: Instant,
}

pub(crate) struct TokenBucketLimiter {
    tokens_milli: u64,
    last_refill: Instant,
}

impl TokenBucketLimiter {
    pub(crate) fn new(rps: u32) -> Self {
        let burst_milli = (u64::from(rps.max(1))).saturating_mul(2_000);
        Self {
            tokens_milli: burst_milli,
            last_refill: Instant::now(),
        }
    }

    pub(crate) fn try_consume(&mut self, rps: u32, now: Instant) -> bool {
        let rate = u64::from(rps.max(1));
        let burst_milli = rate.saturating_mul(2_000);
        let elapsed_ms = u64::try_from(now.saturating_duration_since(self.last_refill).as_millis())
            .unwrap_or(u64::MAX);
        if elapsed_ms > 0 {
            let refill = elapsed_ms.saturating_mul(rate);
            self.tokens_milli = self.tokens_milli.saturating_add(refill).min(burst_milli);
            self.last_refill = now;
        }
        if self.tokens_milli >= 1_000 {
            self.tokens_milli -= 1_000;
            true
        } else {
            false
        }
    }
}

/// Execute a single Open Bus HTTP `POST /mcp` JSON-RPC request in-process without binding sockets.
pub fn dispatch_open_bus_mcp_in_dirs(
    main_dir: PathBuf,
    out_dir: PathBuf,
    cfg: &TelemetryDigestCfg,
    req: &serde_json::Value,
    cancel_flag: Arc<AtomicBool>,
) -> (&'static str, serde_json::Value, Vec<String>) {
    dispatch_open_bus_mcp_with_bridge(main_dir, out_dir, cfg, req, cancel_flag, None)
}

/// Execute a single HTTP `POST /mcp` JSON-RPC request in-process with an optional [`McpOpsBridge`].
pub fn dispatch_open_bus_mcp_with_bridge(
    main_dir: PathBuf,
    out_dir: PathBuf,
    cfg: &TelemetryDigestCfg,
    req: &serde_json::Value,
    cancel_flag: Arc<AtomicBool>,
    ops_bridge: Option<Arc<dyn McpOpsBridge>>,
) -> (&'static str, serde_json::Value, Vec<String>) {
    let shared = PushRuntimeState {
        main_dir,
        out_dir,
        cfg: RwLock::new(cfg.clone()),
        bearer_token: String::new(),
        live_endpoint: RwLock::new(None),
        live_pipe: RwLock::new(None),
        latest_seq: AtomicU64::new(0),
        active_sse_clients: AtomicUsize::new(0),
        active_http_conns: AtomicUsize::new(0),
        active_mcp_requests: AtomicUsize::new(0),
        http_requests_total: AtomicU64::new(0),
        http_rejected_total: AtomicU64::new(0),
        digest_refresh_in_flight: AtomicBool::new(false),
        push_wake: (Mutex::new(0), Condvar::new()),
        snapshot_cache: Mutex::new(None),
        mcp_sessions: Mutex::new(FastHashMap::default()),
        mcp_inflight_cancels: Mutex::new(FastHashMap::default()),
        mcp_sse_replay: Mutex::new(VecDeque::new()),
        mcp_sse_seq: AtomicU64::new(0),
        ops_bridge,
        idempotency_cache: Mutex::new((VecDeque::new(), FastHashMap::default())),
        rate_limiter: Mutex::new(TokenBucketLimiter::new(cfg.push.rate_limit_rps)),
    };
    let bytes = serde_json::to_vec(req).unwrap_or_default();
    let outcome = mcp_http::handle_mcp_http_post(
        &bytes,
        mcp_http::McpHttpPostCtx {
            session_id: maint_core::new_op_id("mcp"),
            negotiated_version: maint_protocol::SUPPORTED_MCP_VERSIONS[0],
            shared: &shared,
            cfg,
            live_ep: None,
            live_pipe: None,
            cancel_flag,
            sse_writer: None,
            force_sse: false,
        },
    );
    let parsed = maint_core::from_json_bytes(&outcome.body).unwrap_or(serde_json::Value::Null);
    (outcome.status, parsed, outcome.progress_events)
}

const MAX_HTTP_CONNS: usize = 32;

pub struct PipeClientSession {
    pub filter_types: Vec<String>,
    pub last_seq: u64,
}

fn pipe_error_frame(code: &str, msg: &str) -> String {
    let clean = maint_core::redact_text_cow(msg);
    serde_json::json!({
        "schema": "maint.pipe.ctrl.v1",
        "op": "error",
        "ok": false,
        "errorCode": code,
        "message": clean.as_ref(),
        "ts": now_iso_utc(),
    })
    .to_string()
}

pub fn handle_pipe_inbound_command(
    raw_line: &str,
    sess: &mut PipeClientSession,
    shared_dirs: Option<(&Path, &Path)>,
    latest_seq: u64,
) -> Vec<String> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw_line) else {
        return vec![pipe_error_frame(
            "E_INVALID_JSON",
            "invalid pipe control JSON",
        )];
    };
    let Some(op) = val.get("op").and_then(serde_json::Value::as_str) else {
        return vec![pipe_error_frame(
            "E_MISSING_OP",
            "missing `op` in pipe control frame",
        )];
    };
    let trace_id = val
        .get("traceId")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| maint_core::new_op_id("pipe"));
    let _scope = maint_core::TraceScope::enter(&trace_id, None);
    match op {
        "ping" => vec![
            serde_json::json!({
                "schema": "maint.pipe.ctrl.v1",
                "op": "pong",
                "ok": true,
                "traceId": trace_id,
                "latestSeq": latest_seq,
                "ts": now_iso_utc(),
            })
            .to_string(),
        ],
        "subscribe" => {
            sess.filter_types.clear();
            if let Some(arr) = val.get("types").and_then(serde_json::Value::as_array) {
                for t in arr.iter().take(32) {
                    if let Some(s) = t.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                        sess.filter_types.push(s.to_owned());
                    }
                }
            }
            if let Some(since) = val.get("since").and_then(serde_json::Value::as_u64) {
                sess.last_seq = since.min(latest_seq);
            }
            vec![
                serde_json::json!({
                    "schema": "maint.pipe.ctrl.v1",
                    "op": "subscribed",
                    "ok": true,
                    "traceId": trace_id,
                    "types": &sess.filter_types,
                    "since": sess.last_seq,
                    "latestSeq": latest_seq,
                    "ts": now_iso_utc(),
                })
                .to_string(),
            ]
        }
        "replay" => {
            let Some((_, out_dir)) = shared_dirs else {
                return vec![pipe_error_frame("E_UNAVAILABLE", "replay dirs unavailable")];
            };
            let since = val
                .get("since")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(sess.last_seq);
            let limit = val
                .get("limit")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(64)
                .clamp(1, 256) as usize;
            let events = read_push_stream_since(out_dir, since, limit);
            let mut out = Vec::with_capacity(events.len() + 1);
            for ev in events {
                if (sess.filter_types.is_empty()
                    || sess.filter_types.iter().any(|t| t == &ev.event_type))
                    && let Ok(line) = serde_json::to_string(&ev)
                {
                    out.push(line);
                }
                sess.last_seq = sess.last_seq.max(ev.maintseq);
            }
            out.push(
                serde_json::json!({
                    "schema": "maint.pipe.ctrl.v1",
                    "op": "replayed",
                    "ok": true,
                    "traceId": trace_id,
                    "lastSeq": sess.last_seq,
                    "latestSeq": latest_seq,
                    "ts": now_iso_utc(),
                })
                .to_string(),
            );
            out
        }
        "query" => {
            let Some((main_dir, out_dir)) = shared_dirs else {
                return vec![pipe_error_frame("E_UNAVAILABLE", "query dirs unavailable")];
            };
            let target = val
                .get("target")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let result_val = match target {
                "daemons" => maint_core::platform_ports()
                    .daemon_control
                    .build_daemon_status_payload(main_dir, out_dir),
                "capabilities" => maint_observe::facade::build_capabilities_payload(
                    &maint_observe::facade::CapabilitiesInput {
                        main_dir,
                        out_dir,
                        home_source: "named_pipe",
                        initialized: true,
                        include_open_bus: false,
                        include_mcp_snippet: false,
                    },
                ),
                "config.domains" => {
                    maint_observe::facade::build_config_domains_payload(main_dir, out_dir)
                }
                "config.get" => {
                    let dom = val.get("domain").and_then(serde_json::Value::as_str);
                    let cfg_target = val.get("configTarget").and_then(serde_json::Value::as_str);
                    let ptr = val.get("pointer").and_then(serde_json::Value::as_str);
                    match maint_observe::facade::read_config_slice_payload(
                        main_dir,
                        out_dir,
                        cfg_target,
                        dom.or(Some("observability_logs")),
                        ptr,
                        maint_observe::facade::ConfigReadView::Effective,
                    ) {
                        Ok(v) => v,
                        Err(e) => {
                            return vec![pipe_error_frame(e.error_code(), &e.to_string())];
                        }
                    }
                }
                "telemetry" => {
                    let kind = val
                        .get("kind")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("digest");
                    let section = val
                        .get("section")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("summary");
                    let req = maint_observe::facade::TelemetryQueryReq {
                        kind,
                        section,
                        hours: val
                            .get("hours")
                            .and_then(serde_json::Value::as_i64)
                            .unwrap_or(24),
                        limit: val
                            .get("limit")
                            .and_then(serde_json::Value::as_u64)
                            .unwrap_or(20) as usize,
                        compact: true,
                        ..Default::default()
                    };
                    let ledger = maint_observe::facade::CachedJsonSessionProvider;
                    match maint_observe::facade::query_telemetry_report(
                        main_dir, out_dir, &req, None, &ledger,
                    ) {
                        Ok((v, _)) => v,
                        Err(e) => {
                            return vec![pipe_error_frame(e.error_code(), &e.to_string())];
                        }
                    }
                }
                other => {
                    return vec![pipe_error_frame(
                        "E_UNKNOWN_QUERY_TARGET",
                        &format!("unsupported pipe T0 query target `{other}`"),
                    )];
                }
            };
            vec![
                serde_json::json!({
                    "schema": "maint.pipe.ctrl.v1",
                    "op": "queryResult",
                    "ok": true,
                    "target": target,
                    "traceId": trace_id,
                    "result": result_val,
                    "ts": now_iso_utc(),
                })
                .to_string(),
            ]
        }
        other => vec![pipe_error_frame(
            "E_UNKNOWN_PIPE_OP",
            &format!("unknown pipe control op `{other}`"),
        )],
    }
}

pub(crate) fn try_acquire_slot(counter: &AtomicUsize, limit: usize) -> bool {
    let mut cur = counter.load(Ordering::Acquire);
    while cur < limit {
        match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(observed) => cur = observed,
        }
    }
    false
}

pub(crate) struct CachedOpenBusDigest {
    pub seq: u64,
    pub query_key: String,
    pub built_at: Instant,
    pub digest: Arc<MaintTelemetryDigestV1>,
}

pub(crate) struct McpSessionEntry {
    pub negotiated_version: &'static str,
    pub last_seen: Instant,
}

pub struct PushRuntimeState {
    pub main_dir: PathBuf,
    pub out_dir: PathBuf,
    pub cfg: RwLock<TelemetryDigestCfg>,
    pub bearer_token: String,
    pub live_endpoint: RwLock<Option<String>>,
    pub live_pipe: RwLock<Option<String>>,
    pub latest_seq: AtomicU64,
    pub active_sse_clients: AtomicUsize,
    pub active_http_conns: AtomicUsize,
    pub active_mcp_requests: AtomicUsize,
    pub http_requests_total: AtomicU64,
    pub http_rejected_total: AtomicU64,
    pub digest_refresh_in_flight: AtomicBool,
    pub push_wake: (Mutex<u64>, Condvar),
    pub(crate) snapshot_cache: Mutex<Option<CachedOpenBusDigest>>,
    pub(crate) mcp_sessions: Mutex<FastHashMap<String, McpSessionEntry>>,
    pub(crate) mcp_inflight_cancels: Mutex<FastHashMap<String, Arc<AtomicBool>>>,
    pub(crate) mcp_sse_replay: Mutex<VecDeque<(u64, String)>>,
    pub(crate) mcp_sse_seq: AtomicU64,
    pub(crate) ops_bridge: Option<Arc<dyn McpOpsBridge>>,
    pub(crate) idempotency_cache: Mutex<(VecDeque<String>, FastHashMap<String, IdempotencyEntry>)>,
    pub(crate) rate_limiter: Mutex<TokenBucketLimiter>,
}

pub(crate) fn read_stream_file_sig(out_dir: &Path) -> Option<(u64, u128)> {
    let stream_p = OutPaths::new(out_dir).telemetry_push_stream_jsonl();
    let meta = std::fs::metadata(&stream_p).ok()?;
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos());
    Some((meta.len(), mtime_ns))
}

fn generate_boot_bearer_token() -> String {
    let mut entropy = [0u8; 32];
    if maint_core::platform_ports()
        .entropy
        .fill_csprng_bytes(&mut entropy)
    {
        return entropy.iter().map(|b| format!("{b:02x}")).collect();
    }
    let seed = format!(
        "{}|{}|{}",
        std::process::id(),
        now_iso_utc(),
        std::thread::current().name().unwrap_or("maintd")
    );
    maint_core::sha256_hex_bytes(seed.as_bytes())
}

pub(crate) fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn ensure_token_persisted_if_needed(out_dir: &Path, cfg: &TelemetryDigestCfg, token: &str) {
    if cfg.enabled && cfg.push.enabled && cfg.push.sse_enabled {
        let token_p = OutPaths::new(out_dir).telemetry_push_token_file();
        let _ = write_atomic_utf8(&token_p, &format!("{token}\n"));
        let _ = maint_core::platform_ports()
            .host_paths
            .restrict_secret_permissions(&token_p);
    }
}

pub struct PushBusRuntime {
    shared: Arc<PushRuntimeState>,
    stop: Arc<AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
    last_cfg: TelemetryDigestCfg,
}

impl PushBusRuntime {
    #[must_use]
    pub fn start(main_dir: PathBuf, out_dir: PathBuf, cfg: TelemetryDigestCfg) -> Self {
        Self::start_with_bridge_and_token(main_dir, out_dir, cfg, None, None)
    }

    #[must_use]
    pub fn start_with_bridge_and_token(
        main_dir: PathBuf,
        out_dir: PathBuf,
        cfg: TelemetryDigestCfg,
        ops_bridge: Option<Arc<dyn McpOpsBridge>>,
        custom_token: Option<String>,
    ) -> Self {
        let token = custom_token
            .filter(|t| !t.trim().is_empty())
            .unwrap_or_else(generate_boot_bearer_token);
        ensure_token_persisted_if_needed(&out_dir, &cfg, &token);

        let initial_seq = if cfg.enabled {
            read_latest_push_seq(&out_dir)
        } else {
            0
        };
        let shared = Arc::new(PushRuntimeState {
            main_dir,
            out_dir,
            cfg: RwLock::new(cfg.clone()),
            bearer_token: token,
            live_endpoint: RwLock::new(None),
            live_pipe: RwLock::new(None),
            latest_seq: AtomicU64::new(initial_seq),
            active_sse_clients: AtomicUsize::new(0),
            active_http_conns: AtomicUsize::new(0),
            active_mcp_requests: AtomicUsize::new(0),
            http_requests_total: AtomicU64::new(0),
            http_rejected_total: AtomicU64::new(0),
            digest_refresh_in_flight: AtomicBool::new(false),
            push_wake: (Mutex::new(0), Condvar::new()),
            snapshot_cache: Mutex::new(None),
            mcp_sessions: Mutex::new(FastHashMap::default()),
            mcp_inflight_cancels: Mutex::new(FastHashMap::default()),
            mcp_sse_replay: Mutex::new(VecDeque::new()),
            mcp_sse_seq: AtomicU64::new(0),
            ops_bridge,
            idempotency_cache: Mutex::new((VecDeque::new(), FastHashMap::default())),
            rate_limiter: Mutex::new(TokenBucketLimiter::new(cfg.push.rate_limit_rps)),
        });
        let stop = Arc::new(AtomicBool::new(false));

        let mut rt = Self {
            shared,
            stop,
            worker: None,
            last_cfg: cfg.clone(),
        };
        if cfg.enabled && cfg.push.enabled && (cfg.push.sse_enabled || cfg.push.named_pipe_enabled)
        {
            rt.spawn_worker();
        }
        rt
    }

    pub fn reconcile(&mut self, cfg: &TelemetryDigestCfg) {
        if cfg == &self.last_cfg {
            return;
        }
        self.last_cfg = cfg.clone();
        self.stop_worker();
        if let Ok(mut w) = self.shared.cfg.write() {
            *w = cfg.clone();
        }
        ensure_token_persisted_if_needed(&self.shared.out_dir, cfg, &self.shared.bearer_token);
        if cfg.enabled && cfg.push.enabled && (cfg.push.sse_enabled || cfg.push.named_pipe_enabled)
        {
            self.stop.store(false, Ordering::Release);
            self.spawn_worker();
        }
    }

    pub fn maybe_refresh_digest(&self, force: bool, reason: &str) {
        let cfg = self
            .shared
            .cfg
            .read()
            .map(|c| c.clone())
            .unwrap_or_default();
        Self::refresh_digest_shared(&self.shared, &cfg, force, reason);
    }

    /// Non-blocking digest refresh for daemon main loops: checks freshness in O(1) stat, then spawns at most one worker thread.
    pub fn maybe_refresh_digest_async(&self, reason: &'static str) {
        let cfg = self
            .shared
            .cfg
            .read()
            .map(|c| c.clone())
            .unwrap_or_default();
        if !cfg.enabled || Self::is_digest_fresh(&self.shared, &cfg) {
            if cfg.enabled {
                self.shared.latest_seq.store(
                    read_latest_push_seq(&self.shared.out_dir),
                    Ordering::Relaxed,
                );
            }
            return;
        }
        if self
            .shared
            .digest_refresh_in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let shared = Arc::clone(&self.shared);
        if std::thread::Builder::new()
            .name("maint-digest-bg".to_owned())
            .stack_size(512 * 1024)
            .spawn(move || {
                Self::refresh_digest_shared(&shared, &cfg, true, reason);
                shared
                    .digest_refresh_in_flight
                    .store(false, Ordering::Release);
            })
            .is_err()
        {
            self.shared
                .digest_refresh_in_flight
                .store(false, Ordering::Release);
        }
    }

    fn is_digest_fresh(shared: &PushRuntimeState, cfg: &TelemetryDigestCfg) -> bool {
        let json_p = OutPaths::new(&shared.out_dir).telemetry_digest_latest_json();
        json_p
            .metadata()
            .and_then(|m| m.modified())
            .and_then(|t| t.elapsed().map_err(std::io::Error::other))
            .is_ok_and(|age| age.as_secs() < cfg.refresh_interval_sec.max(60))
    }

    fn refresh_digest_shared(
        shared: &PushRuntimeState,
        cfg: &TelemetryDigestCfg,
        force: bool,
        reason: &str,
    ) {
        if !cfg.enabled {
            return;
        }
        if !force && Self::is_digest_fresh(shared, cfg) {
            shared
                .latest_seq
                .store(read_latest_push_seq(&shared.out_dir), Ordering::Relaxed);
            return;
        }
        if let Ok(built) = build_telemetry_digest_report(
            &shared.out_dir,
            &shared.main_dir,
            &DigestWindowQuery::default(),
            None,
            true,
        ) && let Ok(outcome) = emit_telemetry_push_event(
            &shared.out_dir,
            &shared.main_dir,
            reason,
            &built.digest,
            cfg,
        ) && outcome.emitted
        {
            shared.latest_seq.store(outcome.seq, Ordering::Relaxed);
            if let Ok(mut wake_gen) = shared.push_wake.0.lock() {
                *wake_gen = wake_gen.wrapping_add(1);
                shared.push_wake.1.notify_all();
            }
        }
    }

    pub fn emit_lifecycle_event(&self, event_type: &str, subject: &str, highlights: Vec<String>) {
        let cfg = self
            .shared
            .cfg
            .read()
            .map(|c| c.clone())
            .unwrap_or_default();
        if let Ok(outcome) = emit_lifecycle_cloud_event(
            &self.shared.out_dir,
            &self.shared.main_dir,
            event_type,
            subject,
            highlights,
            &cfg,
        ) && outcome.emitted
        {
            self.shared.latest_seq.store(outcome.seq, Ordering::Relaxed);
            if let Ok(mut wake_gen) = self.shared.push_wake.0.lock() {
                *wake_gen = wake_gen.wrapping_add(1);
                self.shared.push_wake.1.notify_all();
            }
        }
    }

    #[must_use]
    pub fn snapshot_meta(&self) -> (bool, u64, Option<String>, Option<String>) {
        let enabled = self.shared.cfg.read().is_ok_and(|c| c.enabled);
        let seq = self.shared.latest_seq.load(Ordering::Relaxed);
        let ep = self
            .shared
            .live_endpoint
            .read()
            .ok()
            .and_then(|g| g.clone());
        let pipe = self.shared.live_pipe.read().ok().and_then(|g| g.clone());
        (enabled, seq, ep, pipe)
    }

    /// Prune expired HTTP idempotency entries, stale MCP sessions, and cached digest snapshots during idle daemon ticks.
    pub fn shrink_idle_caches(&self) -> usize {
        let now = Instant::now();
        let mut evicted = 0usize;
        if let Ok(mut guard) = self.shared.snapshot_cache.lock()
            && guard
                .as_ref()
                .is_some_and(|snap| now.duration_since(snap.built_at).as_secs() >= 60)
        {
            *guard = None;
            evicted += 1;
        }
        if let Ok(mut sessions) = self.shared.mcp_sessions.lock() {
            let before = sessions.len();
            sessions.retain(|_, e| now.duration_since(e.last_seen).as_secs() < 1800);
            evicted = evicted.saturating_add(before.saturating_sub(sessions.len()));
            if sessions.is_empty() && sessions.capacity() > 16 {
                sessions.shrink_to(8);
            }
        }
        if let Ok(mut cancels) = self.shared.mcp_inflight_cancels.lock() {
            let before = cancels.len();
            cancels.retain(|_, flag| !flag.load(Ordering::Acquire) && Arc::strong_count(flag) > 1);
            evicted = evicted.saturating_add(before.saturating_sub(cancels.len()));
            if cancels.is_empty() && cancels.capacity() > 16 {
                cancels.shrink_to(8);
            }
        }
        if let Ok(mut g) = self.shared.idempotency_cache.lock() {
            let (queue, map) = &mut *g;
            let before = map.len();
            map.retain(|_, e| now.duration_since(e.created_at).as_secs() < IDEMPOTENCY_TTL_SECS);
            queue.retain(|k| map.contains_key(k));
            evicted = evicted.saturating_add(before.saturating_sub(map.len()));
            if map.is_empty() && map.capacity() > 32 {
                map.shrink_to(16);
                queue.shrink_to(16);
            }
        }
        evicted
    }

    fn spawn_worker(&mut self) {
        let shared = Arc::clone(&self.shared);
        let stop = Arc::clone(&self.stop);
        if let Ok(jh) = std::thread::Builder::new()
            .name("maint-push-bus".to_owned())
            .stack_size(256 * 1024)
            .spawn(move || run_push_bus_loop(shared, stop))
        {
            self.worker = Some(jh);
        }
    }

    fn stop_worker(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Ok(mut wake_gen) = self.shared.push_wake.0.lock() {
            *wake_gen = wake_gen.wrapping_add(1);
            self.shared.push_wake.1.notify_all();
        }
        if let Some(ep) = self
            .shared
            .live_endpoint
            .read()
            .ok()
            .and_then(|g| g.clone())
            && let Some(addr_str) = ep.strip_prefix("http://")
            && let Ok(sa) = addr_str.parse::<std::net::SocketAddr>()
        {
            let _ = TcpStream::connect_timeout(&sa, Duration::from_millis(80));
        }
        if let Some(jh) = self.worker.take() {
            let _ = jh.join();
        }
        if let Ok(mut ep) = self.shared.live_endpoint.write() {
            *ep = None;
        }
        if let Ok(mut pp) = self.shared.live_pipe.write() {
            *pp = None;
        }
    }
}

impl Drop for PushBusRuntime {
    fn drop(&mut self) {
        self.stop_worker();
    }
}

fn run_push_bus_loop(shared: Arc<PushRuntimeState>, stop: Arc<AtomicBool>) {
    let cfg = shared.cfg.read().map(|c| c.clone()).unwrap_or_default();
    let mut accept_thread: Option<std::thread::JoinHandle<()>> = None;
    if cfg.push.sse_enabled {
        let bind_addr = format!("{}:{}", cfg.push.resolved_bind_addr(), cfg.push.sse_port);
        match TcpListener::bind(&bind_addr) {
            Ok(l) => {
                if let Ok(addr) = l.local_addr()
                    && let Ok(mut ep) = shared.live_endpoint.write()
                {
                    *ep = Some(format!("http://{}", addr));
                }
                let sh_acc = Arc::clone(&shared);
                let st_acc = Arc::clone(&stop);
                accept_thread = std::thread::Builder::new()
                    .name("maint-sse-accept".to_owned())
                    .stack_size(256 * 1024)
                    .spawn(move || {
                        while !st_acc.load(Ordering::Acquire) {
                            match l.accept() {
                                Ok((stream, _)) => {
                                    if st_acc.load(Ordering::Acquire) {
                                        drop(stream);
                                        break;
                                    }
                                    if !try_acquire_slot(&sh_acc.active_http_conns, MAX_HTTP_CONNS)
                                    {
                                        drop(stream);
                                        continue;
                                    }
                                    let sh = Arc::clone(&sh_acc);
                                    let st = Arc::clone(&st_acc);
                                    if std::thread::Builder::new()
                                        .name("maint-sse-conn".to_owned())
                                        .stack_size(256 * 1024)
                                        .spawn(move || handle_http_conn(stream, sh, st))
                                        .is_err()
                                    {
                                        sh_acc.active_http_conns.fetch_sub(1, Ordering::AcqRel);
                                    }
                                }
                                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                    std::thread::sleep(Duration::from_millis(50));
                                }
                                Err(_) => break,
                            }
                        }
                    })
                    .ok();
            }
            Err(e) => {
                let msg = format!("SSE TcpListener bind {bind_addr} failed: {e}");
                maint_core::logging::append_rotating_component_lines(
                    &OutPaths::new(&shared.out_dir).maintenance_log(),
                    "telemetry_push",
                    "WARN",
                    [msg.as_str()],
                    2 * 1024 * 1024,
                    3,
                );
            }
        }
    }

    let mut pipe_srv = if cfg.push.named_pipe_enabled {
        let pn = cfg.push.resolved_pipe_name();
        match maint_core::platform_ports().ipc_bus.bind(pn) {
            Ok(srv) => {
                if let Ok(mut p) = shared.live_pipe.write() {
                    *p = Some(pn.to_owned());
                }
                Some(srv)
            }
            Err(e) => {
                let msg = format!("IpcBusListenerPort bind {pn} failed: {e}");
                maint_core::logging::append_rotating_component_lines(
                    &OutPaths::new(&shared.out_dir).maintenance_log(),
                    "telemetry_push",
                    "WARN",
                    [msg.as_str()],
                    2 * 1024 * 1024,
                    3,
                );
                None
            }
        }
    } else {
        None
    };

    let initial_seq = read_latest_push_seq(&shared.out_dir);
    let mut last_stream_sig = read_stream_file_sig(&shared.out_dir);
    let mut pipe_sessions: FastHashMap<u64, PipeClientSession> = FastHashMap::default();
    while !stop.load(Ordering::Acquire) {
        if let Some(ref mut ps) = pipe_srv {
            let latest = shared.latest_seq.load(Ordering::Relaxed).max(initial_seq);
            for cid in ps.poll_accept_all() {
                pipe_sessions.insert(
                    cid,
                    PipeClientSession {
                        filter_types: Vec::new(),
                        last_seq: latest,
                    },
                );
            }
            for (cid, cmd_line) in ps.poll_inbound_client_lines() {
                let sess = pipe_sessions
                    .entry(cid)
                    .or_insert_with(|| PipeClientSession {
                        filter_types: Vec::new(),
                        last_seq: latest,
                    });
                let replies = handle_pipe_inbound_command(
                    &cmd_line,
                    sess,
                    Some((&shared.main_dir, &shared.out_dir)),
                    latest,
                );
                for rep in replies {
                    let _ = ps.try_push_to_client(cid, &rep);
                }
            }
            let live_ids = ps.client_ids();
            pipe_sessions.retain(|cid, _| live_ids.contains(cid));
        }
        let cur_sig = read_stream_file_sig(&shared.out_dir);
        if cur_sig != last_stream_sig {
            last_stream_sig = cur_sig;
            let cur_seq = read_latest_push_seq(&shared.out_dir);
            shared.latest_seq.store(cur_seq, Ordering::Relaxed);
            if let Some(ref mut ps) = pipe_srv {
                let _ = ps.poll_accept_all();
                let cids = ps.client_ids();
                for cid in cids {
                    let Some(sess) = pipe_sessions.get_mut(&cid) else {
                        continue;
                    };
                    if cur_seq > sess.last_seq {
                        let missed = read_push_stream_since(&shared.out_dir, sess.last_seq, 64);
                        if let Some(first_ev) = missed.first()
                            && first_ev.maintseq > sess.last_seq + 1
                        {
                            let overrun_line = serde_json::json!({
                                "specversion": "1.0",
                                "type": "dev.maint.telemetry.overrun.v1",
                                "expectedNextSeq": sess.last_seq + 1,
                                "actualSeq": first_ev.maintseq,
                                "ts": now_iso_utc(),
                            })
                            .to_string();
                            let _ = ps.try_push_to_client(cid, &overrun_line);
                        }
                        for ev in missed {
                            if (sess.filter_types.is_empty()
                                || sess.filter_types.iter().any(|t| t == &ev.event_type))
                                && let Ok(line) = serde_json::to_string(&ev)
                            {
                                let _ = ps.try_push_to_client(cid, &line);
                            }
                            sess.last_seq = sess.last_seq.max(ev.maintseq);
                        }
                    }
                }
            }
            if let Ok(mut wake_gen) = shared.push_wake.0.lock() {
                *wake_gen = wake_gen.wrapping_add(1);
                shared.push_wake.1.notify_all();
            }
        } else if let Some(ref mut ps) = pipe_srv {
            for cid in ps.poll_accept_all() {
                let latest = shared.latest_seq.load(Ordering::Relaxed);
                pipe_sessions.insert(
                    cid,
                    PipeClientSession {
                        filter_types: Vec::new(),
                        last_seq: latest,
                    },
                );
            }
        }
        let has_sse = shared.active_sse_clients.load(Ordering::Relaxed) > 0;
        let has_pipe_client = pipe_srv
            .as_ref()
            .is_some_and(|srv| srv.is_client_connected());
        let wait_dur = if has_pipe_client {
            Duration::from_millis(500)
        } else if has_sse {
            Duration::from_millis(1500)
        } else if pipe_srv.is_some() {
            Duration::from_millis(2000)
        } else {
            Duration::from_secs(5)
        };
        if let Ok(guard) = shared.push_wake.0.lock() {
            let _ = shared.push_wake.1.wait_timeout(guard, wait_dur);
        } else {
            std::thread::sleep(wait_dur);
        }
    }
    if let Some(ah) = accept_thread {
        let _ = ah.join();
    }
}
