//! Zero-SSH OCap-governed peer federation client connecting symmetric Maint HTTP `/mcp` nodes.

use maint_core::config::{HttpClientPolicyCfg, PeerNodeSpec, Policy};
use maint_core::error::{MaintError, Result};
use maint_core::{
    ExecutionContext, ExposureTier, HostHardwareQuick, HttpPortResponse, OsMemoryQuick,
    PeerNodeTelemetrySnapshot, VolumeSpaceInfo, current_trace_context, new_op_id, redact_text_cow,
};
use maint_governance::{
    BlastRadiusBudget, GovernanceKernel, GovernanceRequest, OcapAuthorizationMeta,
    canonical_args_sha256, governance_decisions_path,
};
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::time::{Duration, Instant};

/// Input descriptor for dispatching a governed MCP tool invocation to a remote peer node.
pub struct PeerDispatchReq<'a> {
    pub peer_id: &'a str,
    pub tool: &'a str,
    pub tool_args: Value,
    pub dry_run: bool,
    pub approve: bool,
    pub idempotency_key: Option<&'a str>,
}

fn normalize_peer_mcp_url(endpoint_url: &str) -> String {
    let trimmed = endpoint_url.trim().trim_end_matches('/');
    if trimmed.ends_with("/mcp") {
        trimmed.to_owned()
    } else {
        format!("{trimmed}/mcp")
    }
}

fn read_bearer_from_env(bearer_env: &str) -> Result<Option<String>> {
    let var_name = bearer_env.trim();
    if var_name.is_empty() {
        return Ok(None);
    }
    let val = std::env::var(var_name).map_err(|_| {
        MaintError::InvalidConfig(format!(
            "peer bearer env var `{var_name}` is not set in local environment"
        ))
    })?;
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return Err(MaintError::InvalidConfig(format!(
            "peer bearer env var `{var_name}` is empty"
        )));
    }
    Ok(Some(trimmed.to_owned()))
}

fn build_traceparent_header(trace_id: &str, op_id: &str) -> String {
    let tid_hex: String = trace_id
        .bytes()
        .filter(u8::is_ascii_hexdigit)
        .map(|b| (b as char).to_ascii_lowercase())
        .take(32)
        .collect();
    let tid = if tid_hex.len() == 32 {
        tid_hex
    } else {
        maint_core::sha256_hex_bytes(trace_id.as_bytes())[..32].to_owned()
    };
    let span = &maint_core::sha256_hex_bytes(op_id.as_bytes())[..16];
    format!("00-{tid}-{span}-01")
}

fn build_peer_headers(
    peer: &PeerNodeSpec,
    token_opt: Option<&str>,
    idem_key: &str,
    trace_id: &str,
    op_id: &str,
) -> String {
    let mut hdrs = format!(
        "Content-Type: application/json\r\nAccept: application/json\r\nMcp-Protocol-Version: {}\r\nIdempotency-Key: {idem_key}\r\nX-Trace-Id: {trace_id}\r\nX-Op-Id: {op_id}\r\ntraceparent: {}\r\n",
        maint_protocol::SUPPORTED_MCP_VERSIONS[0],
        build_traceparent_header(trace_id, op_id)
    );
    if !peer.audience.trim().is_empty() {
        hdrs.push_str(&format!("X-Maint-Audience: {}\r\n", peer.audience.trim()));
    }
    if let Some(tok) = token_opt {
        hdrs.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    hdrs
}

fn post_loopback_http_fallback(
    url: &str,
    json_body: &str,
    extra_headers: &str,
    timeout_ms: u64,
) -> Result<HttpPortResponse> {
    let Some(rest) = url.strip_prefix("http://") else {
        return Err(MaintError::InvalidConfig(
            "HTTPS peer transport requires native HttpClientPort".to_owned(),
        ));
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let addr: SocketAddr = if let Ok(sa) = authority.parse() {
        sa
    } else if let Some((h, p_str)) = authority.rsplit_once(':')
        && h.eq_ignore_ascii_case("localhost")
        && let Ok(port) = p_str.parse::<u16>()
    {
        SocketAddr::from(([127, 0, 0, 1], port))
    } else {
        return Err(MaintError::InvalidConfig(format!(
            "loopback HTTP fallback only accepts numeric loopback socket addresses (got `{authority}`)"
        )));
    };
    if !addr.ip().is_loopback() {
        return Err(MaintError::InvalidConfig(format!(
            "plain HTTP peer fallback blocked for non-loopback address `{addr}`"
        )));
    }
    let dur = Duration::from_millis(timeout_ms.clamp(100, 30_000));
    let mut stream = TcpStream::connect_timeout(&addr, dur)?;
    let _ = stream.set_read_timeout(Some(dur));
    let _ = stream.set_write_timeout(Some(dur));
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: {authority}\r\nContent-Length: {}\r\nConnection: close\r\n",
        json_body.len()
    );
    req.push_str(extra_headers);
    if !req.ends_with("\r\n") {
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    req.push_str(json_body);
    stream.write_all(req.as_bytes())?;
    stream.flush()?;

    let mut raw = Vec::new();
    if let Err(e) = stream.read_to_end(&mut raw)
        && raw.is_empty()
    {
        return Err(e.into());
    }
    if raw.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "empty HTTP response from loopback peer",
        )
        .into());
    }
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or(raw.len(), |p| p + 4);
    let head = String::from_utf8_lossy(&raw[..split]);
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(500);
    Ok(HttpPortResponse {
        status,
        body: raw[split..].to_vec(),
    })
}

fn is_transient_peer_transport_error(err: &MaintError) -> bool {
    match err {
        MaintError::Win32 { code, .. } => {
            matches!(*code, 12002 | 12017 | 12030 | 12031 | 12152)
        }
        MaintError::Io(io_e) => matches!(
            io_e.kind(),
            std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::UnexpectedEof
                | std::io::ErrorKind::TimedOut
                | std::io::ErrorKind::BrokenPipe
        ),
        _ => false,
    }
}

fn post_peer_json_rpc_once(
    url: &str,
    rpc_body: &str,
    headers: &str,
    timeout_ms: u64,
    policy: &HttpClientPolicyCfg,
) -> Result<HttpPortResponse> {
    let timeout_i32 = i32::try_from(timeout_ms.clamp(100, 30_000)).unwrap_or(5_000);
    match maint_core::platform_ports().http_client.post_json(
        url,
        None,
        rpc_body,
        Some(headers),
        timeout_i32,
        policy,
    ) {
        Ok(r) => Ok(r),
        Err(MaintError::Io(ref io_e)) if io_e.kind() == std::io::ErrorKind::Unsupported => {
            post_loopback_http_fallback(url, rpc_body, headers, timeout_ms)
        }
        Err(e) => Err(e),
    }
}

fn post_peer_json_rpc(
    peer: &PeerNodeSpec,
    rpc_body: &str,
    idem_key: &str,
    trace_id: &str,
    op_id: &str,
) -> Result<(u32, Value)> {
    let url = normalize_peer_mcp_url(&peer.endpoint_url);
    let token_opt = read_bearer_from_env(&peer.bearer_env)?;
    let headers = build_peer_headers(peer, token_opt.as_deref(), idem_key, trace_id, op_id);
    let policy = HttpClientPolicyCfg::default();

    let resp = match post_peer_json_rpc_once(&url, rpc_body, &headers, peer.timeout_ms, &policy) {
        Ok(r) => r,
        Err(ref e) if is_transient_peer_transport_error(e) => {
            // Bounded single retry with identical Idempotency-Key for edge proxy / WinHTTP 12017 resets.
            std::thread::sleep(Duration::from_millis(120));
            post_peer_json_rpc_once(&url, rpc_body, &headers, peer.timeout_ms, &policy)?
        }
        Err(e) => return Err(e),
    };
    let parsed = maint_core::from_json_bytes::<Value>(&resp.body).unwrap_or(Value::Null);
    Ok((resp.status, parsed))
}

fn extract_structured_content(rpc_val: &Value) -> Option<&Value> {
    if let Some(sc) = rpc_val.pointer("/result/structuredContent") {
        return Some(sc);
    }
    rpc_val.get("result")
}

/// Probe local + all configured enabled Zero-SSH peer nodes and return unified hardware telemetry.
#[must_use]
pub fn probe_all_peers_telemetry(main_dir: &Path, out_dir: &Path) -> Value {
    let local_hw = maint_observe::facade::build_portable_host_hardware_payload(main_dir, out_dir);
    let policy = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .map(|s| s.policy)
        .unwrap_or_else(|_| std::sync::Arc::new(Policy::default()));

    let mut peers_out = Vec::new();
    let rpc_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "maint_observe",
            "arguments": {
                "action": "inspect",
                "target": "telemetry"
            }
        }
    })
    .to_string();

    let tc = current_trace_context();
    let trace_id = tc.trace_id.unwrap_or_else(|| new_op_id("peer-probe"));

    for peer in &policy.mcp.peers {
        if !peer.enabled {
            continue;
        }
        let op_id = new_op_id("peer");
        let idem_key = format!("probe-{}-{}", peer.id, op_id);
        let sw = Instant::now();
        let mut snap = PeerNodeTelemetrySnapshot {
            peer_id: peer.id.clone(),
            endpoint_url: normalize_peer_mcp_url(&peer.endpoint_url),
            ..Default::default()
        };
        match post_peer_json_rpc(peer, &rpc_body, &idem_key, &trace_id, &op_id) {
            Ok((status, val)) => {
                snap.rtt_ms = u64::try_from(sw.elapsed().as_millis()).unwrap_or(u64::MAX);
                if status == 200
                    && val.get("error").is_none()
                    && let Some(sc) = extract_structured_content(&val)
                {
                    snap.reachable = true;
                    snap.platform_id = sc
                        .get("platform")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown")
                        .to_owned();
                    snap.memory = sc.get("memory").and_then(|v| {
                        maint_core::config::parse_json_value::<OsMemoryQuick>(v).ok()
                    });
                    snap.hardware = sc.get("hardware").and_then(|v| {
                        maint_core::config::parse_json_value::<HostHardwareQuick>(v).ok()
                    });
                    snap.volumes = sc
                        .get("volumes")
                        .and_then(|v| {
                            maint_core::config::parse_json_value::<Vec<VolumeSpaceInfo>>(v).ok()
                        })
                        .unwrap_or_default();
                } else {
                    let raw_err = if let Some(rpc_msg) =
                        val.pointer("/error/message").and_then(Value::as_str)
                    {
                        rpc_msg
                    } else {
                        val.get("message")
                            .and_then(Value::as_str)
                            .unwrap_or("peer HTTP MCP probe failed")
                    };
                    snap.error = Some(format!(
                        "HTTP {status}: {}",
                        redact_text_cow(raw_err).as_ref()
                    ));
                }
            }
            Err(e) => {
                snap.rtt_ms = u64::try_from(sw.elapsed().as_millis()).unwrap_or(u64::MAX);
                snap.error = Some(redact_text_cow(&e.to_string()).into_owned());
            }
        }
        peers_out.push(snap);
    }

    let reachable_count = peers_out.iter().filter(|p| p.reachable).count();
    json!({
        "ok": true,
        "local": local_hw,
        "configuredPeersCount": policy.mcp.peers.len(),
        "enabledPeersCount": peers_out.len(),
        "reachablePeersCount": reachable_count,
        "peers": peers_out,
    })
}

fn is_readonly_peer_tool(tool: &str, tool_args: &Value) -> bool {
    match tool {
        "maint_observe" => true,
        "maint_telemetry" => {
            !tool_args
                .get("refresh")
                .and_then(Value::as_bool)
                .unwrap_or(false)
                && !tool_args
                    .get("push")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
        }
        "maint_remediate" => {
            tool_args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("plan")
                == "plan"
        }
        "maint_control_plane" => matches!(
            tool_args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("config.inventory"),
            "config.inventory"
                | "config.domains"
                | "config.get"
                | "config.validate"
                | "config.diff"
                | "config.schema"
                | "net.get"
                | "net.list_presets"
                | "net.get_stacks"
                | "net.compile_diagnostics"
                | "net.lkg_history"
                | "net.diff_stacks"
                | "daemon.status"
                | "tasks.status"
                | "peer.status"
                | "scope.check"
        ),
        _ => false,
    }
}

/// Dispatch a strict OCap-authorized, idempotent Zero-SSH `tools/call` to a configured peer node.
pub fn dispatch_peer_mcp_call(
    main_dir: &Path,
    out_dir: &Path,
    req: &PeerDispatchReq<'_>,
    exec_ctx: &ExecutionContext<'_>,
) -> Result<Value> {
    let policy = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)?
        .policy;
    let peer = policy
        .mcp
        .peers
        .iter()
        .find(|p| p.id == req.peer_id)
        .ok_or_else(|| {
            MaintError::InvalidConfig(format!("unknown federated peerId `{}`", req.peer_id))
        })?;
    if !peer.enabled {
        return Err(MaintError::InvalidConfig(format!(
            "federated peer `{}` is disabled in policy",
            peer.id
        )));
    }

    let is_ro = is_readonly_peer_tool(req.tool, &req.tool_args);
    let required_tier = if is_ro {
        ExposureTier::T0ReadOnly
    } else {
        ExposureTier::T1Reversible
    };
    let op_id = if exec_ctx.op_id.trim().is_empty() {
        new_op_id("peer-op")
    } else {
        exec_ctx.op_id.clone()
    };
    let trace_id = if exec_ctx.trace_id.trim().is_empty() {
        op_id.clone()
    } else {
        exec_ctx.trace_id.clone()
    };
    let action_name = format!("peer.dispatch.{}.{}", peer.id, req.tool);
    let canonical_args = serde_json::to_string(&json!({
        "peerId": peer.id,
        "tool": req.tool,
        "toolArgs": req.tool_args,
    }))
    .unwrap_or_default();
    let args_hash = canonical_args_sha256(&action_name, &canonical_args);
    let idem_key = req
        .idempotency_key
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| format!("peer-{}-{}", peer.id, &args_hash[..16]));

    let target_uris = vec![format!("peer://{}", peer.id)];
    let meta = OcapAuthorizationMeta {
        budget: BlastRadiusBudget {
            max_targets: 1,
            max_bytes: 1_048_576,
            max_deletes: if is_ro { 0 } else { 64 },
            max_subprocesses: 0,
        },
        args_sha256: Some(&args_hash),
        target_uris: &target_uris,
        idempotency_key: Some(&idem_key),
        ..Default::default()
    };
    let gov_req = GovernanceRequest {
        op_id: &op_id,
        action_name: &action_name,
        required_tier,
        dry_run: req.dry_run,
        approve: req.approve,
        target_paths: &[],
        requires_safelist: false,
        requires_delete_tree_guard: false,
    };
    let ledger_p = governance_decisions_path(out_dir);
    let permit = GovernanceKernel::authorize_with_runtime(
        exec_ctx,
        policy.as_ref(),
        Some(&ledger_p),
        &gov_req,
        &meta,
        &policy.governance_runtime,
    )?;
    let receipt = permit.consume_for_execution(&action_name, Some(&args_hash), None)?;

    let rpc_body = json!({
        "jsonrpc": "2.0",
        "id": op_id,
        "method": "tools/call",
        "params": {
            "name": req.tool,
            "arguments": req.tool_args,
        }
    })
    .to_string();
    let sw = Instant::now();
    let (status, remote_val) = post_peer_json_rpc(peer, &rpc_body, &idem_key, &trace_id, &op_id)?;
    let rtt_ms = u64::try_from(sw.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(json!({
        "ok": status == 200 && remote_val.get("error").is_none(),
        "peerId": peer.id,
        "httpStatus": status,
        "rttMs": rtt_ms,
        "idempotencyKey": idem_key,
        "governanceReceipt": receipt,
        "remote": remote_val,
    }))
}

/// Request descriptor for sending a governed asynchronous wakeup signal (`peer.wake`).
pub struct PeerWakeReq<'a> {
    pub peer_id: &'a str,
    pub topic: &'a str,
    pub reason: &'a str,
    pub urgency: &'a str,
    pub dry_run: bool,
    pub approve: bool,
    pub idempotency_key: Option<&'a str>,
}

fn resolve_wake_event_name(main_dir: &Path) -> String {
    maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .ok()
        .map(|s| s.network.profile.resolved_user_wake_event().to_owned())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            maint_core::config::NetworkProfileCfg::default()
                .resolved_user_wake_event()
                .to_owned()
        })
}

/// Emit a local `dev.maint.peer.wake.v1` CloudEvent and signal the resident OS daemon wake handle.
pub fn emit_local_wake_event(
    main_dir: &Path,
    out_dir: &Path,
    source: &str,
    topic: &str,
    reason: &str,
    urgency: &str,
) -> Result<Value> {
    let mut cfg = maint_core::cached_logging_policy(main_dir)
        .telemetry_digest
        .clone();
    cfg.enabled = true;
    cfg.push.enabled = true;
    cfg.push.jsonl_stream_enabled = true;

    let clean_topic = if topic.trim().is_empty() {
        "wake"
    } else {
        topic.trim()
    };
    let clean_reason = if reason.trim().is_empty() {
        "on_demand"
    } else {
        reason.trim()
    };
    let clean_urgency = if urgency.trim().eq_ignore_ascii_case("high") {
        "high"
    } else {
        "normal"
    };
    let highlights = vec![
        format!("source={}", source.trim()),
        format!("topic={clean_topic}"),
        format!("urgency={clean_urgency}"),
        format!("reason={}", redact_text_cow(clean_reason)),
    ];
    let push_res = maint_observe::telemetry_digest::emit_lifecycle_cloud_event(
        out_dir,
        main_dir,
        "dev.maint.peer.wake.v1",
        clean_topic,
        highlights,
        &cfg,
    )?;
    let wake_name = resolve_wake_event_name(main_dir);
    let daemon_signaled = matches!(
        maint_core::platform_ports()
            .daemon_control
            .signal_wake(&wake_name),
        maint_core::PortOutcome::Ok(true)
    );
    Ok(json!({
        "ok": true,
        "woken": true,
        "eventType": "dev.maint.peer.wake.v1",
        "source": source.trim(),
        "topic": clean_topic,
        "reason": clean_reason,
        "urgency": clean_urgency,
        "pushStreamSeq": push_res.seq,
        "pushStreamPath": push_res.stream_path,
        "daemonSignaled": daemon_signaled,
    }))
}

/// Dispatch an OCap-governed `bus.wake` invocation to a remote peer node over Zero-SSH `/mcp`.
pub fn wake_peer_node(
    main_dir: &Path,
    out_dir: &Path,
    req: &PeerWakeReq<'_>,
    exec_ctx: &ExecutionContext<'_>,
) -> Result<Value> {
    let topic = if req.topic.trim().is_empty() {
        "wake"
    } else {
        req.topic.trim()
    };
    let reason = if req.reason.trim().is_empty() {
        "peer_async_wake"
    } else {
        req.reason.trim()
    };
    let urgency = if req.urgency.trim().eq_ignore_ascii_case("high") {
        "high"
    } else {
        "normal"
    };
    if req.dry_run {
        return Ok(json!({
            "ok": true,
            "dryRun": true,
            "wouldWake": true,
            "peerId": req.peer_id,
            "topic": topic,
            "reason": reason,
            "urgency": urgency,
        }));
    }
    dispatch_peer_mcp_call(
        main_dir,
        out_dir,
        &PeerDispatchReq {
            peer_id: req.peer_id,
            tool: "maint_control_plane",
            tool_args: json!({
                "action": "bus.wake",
                "topic": topic,
                "reason": reason,
                "urgency": urgency,
                "dryRun": false,
                "approve": req.approve,
            }),
            dry_run: req.dry_run,
            approve: req.approve,
            idempotency_key: req.idempotency_key,
        },
        exec_ctx,
    )
}

fn peer_sse_stream_url(endpoint_url: &str) -> String {
    let trimmed = endpoint_url.trim().trim_end_matches('/');
    let base = trimmed.strip_suffix("/mcp").unwrap_or(trimmed);
    format!(
        "{base}/v1/telemetry/stream?types=dev.maint.peer.wake.v1,dev.maint.telemetry.log.alert.v1,dev.maint.telemetry.audit.completed.v1&includeSnapshot=false"
    )
}

#[derive(Default)]
struct SseFrameAccumulator {
    buf: Vec<u8>,
    cur_id: Option<u64>,
    cur_event: Option<String>,
    cur_data: Vec<String>,
}

impl SseFrameAccumulator {
    fn feed(&mut self, bytes: &[u8], mut on_event: impl FnMut(Option<u64>, &str, &str)) {
        self.buf.extend_from_slice(bytes);
        while let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
            let mut raw_line = self.buf.drain(..=pos).collect::<Vec<u8>>();
            if raw_line.ends_with(b"\n") {
                raw_line.pop();
            }
            if raw_line.ends_with(b"\r") {
                raw_line.pop();
            }
            let line = String::from_utf8_lossy(&raw_line);
            if line.is_empty() {
                if !self.cur_data.is_empty() {
                    let ev_name = self.cur_event.as_deref().unwrap_or("message");
                    let payload = self.cur_data.join("\n");
                    on_event(self.cur_id, ev_name, &payload);
                }
                self.cur_event = None;
                self.cur_data.clear();
                continue;
            }
            if line.starts_with(':') {
                continue;
            }
            if let Some(rest) = line.strip_prefix("id:") {
                self.cur_id = rest.trim().parse::<u64>().ok();
            } else if let Some(rest) = line.strip_prefix("event:") {
                self.cur_event = Some(rest.trim().to_owned());
            } else if let Some(rest) = line.strip_prefix("data:") {
                self.cur_data.push(rest.trim_start().to_owned());
            }
        }
    }
}

fn stream_loopback_http_sse(
    url: &str,
    extra_headers: &str,
    stop: &std::sync::atomic::AtomicBool,
    on_chunk: &mut dyn FnMut(&[u8]) -> std::io::Result<bool>,
) -> Result<u32> {
    let Some(rest) = url.strip_prefix("http://") else {
        return Err(MaintError::InvalidConfig(
            "HTTPS reverse-SSE requires native HttpClientPort".to_owned(),
        ));
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let addr: SocketAddr = if let Ok(sa) = authority.parse() {
        sa
    } else if let Some((h, p_str)) = authority.rsplit_once(':')
        && h.eq_ignore_ascii_case("localhost")
        && let Ok(port) = p_str.parse::<u16>()
    {
        SocketAddr::from(([127, 0, 0, 1], port))
    } else {
        return Err(MaintError::InvalidConfig(format!(
            "loopback SSE fallback accepts only loopback addresses (got `{authority}`)"
        )));
    };
    if !addr.ip().is_loopback() {
        return Err(MaintError::InvalidConfig(format!(
            "plain HTTP SSE blocked for non-loopback address `{addr}`"
        )));
    }
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3))?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    let mut req = format!("GET {path} HTTP/1.1\r\nHost: {authority}\r\n{extra_headers}");
    if !req.ends_with("\r\n") {
        req.push_str("\r\n");
    }
    req.push_str("Connection: close\r\n\r\n");
    stream.write_all(req.as_bytes())?;
    stream.flush()?;

    let mut hdr_buf = Vec::new();
    let mut tmp = [0u8; 2048];
    let mut header_done = None;
    while !stop.load(std::sync::atomic::Ordering::Acquire) {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                hdr_buf.extend_from_slice(&tmp[..n]);
                if let Some(p) = hdr_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    header_done = Some(p + 4);
                    break;
                }
                if hdr_buf.len() >= 16_384 {
                    break;
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(e) => return Err(e.into()),
        }
    }
    let Some(split) = header_done else {
        return Ok(502);
    };
    let head = String::from_utf8_lossy(&hdr_buf[..split]);
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(500);
    if !(200..300).contains(&status) {
        return Ok(status);
    }
    if split < hdr_buf.len() && !on_chunk(&hdr_buf[split..])? {
        return Ok(status);
    }
    while !stop.load(std::sync::atomic::Ordering::Acquire) {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                if !on_chunk(&tmp[..n])? {
                    break;
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(status)
}

/// Long-lived zero-polling reverse-SSE listener subscribing to a cloud/remote peer's wake & alert stream.
/// Wakes local resident daemon + invokes `on_wake` immediately when a remote event arrives.
pub fn run_peer_reverse_sse_listener(
    main_dir: &Path,
    out_dir: &Path,
    peer: &PeerNodeSpec,
    stop: &std::sync::atomic::AtomicBool,
    on_wake: &(dyn Fn() + Send + Sync),
) {
    let url = peer_sse_stream_url(&peer.endpoint_url);
    let policy = HttpClientPolicyCfg::default();
    let mut last_event_id: Option<u64> = None;
    let mut backoff_ms: u64 = 1_000;

    while !stop.load(std::sync::atomic::Ordering::Acquire) {
        let token_opt = read_bearer_from_env(&peer.bearer_env).ok().flatten();
        let mut hdrs = String::from("Accept: text/event-stream\r\nCache-Control: no-cache\r\n");
        if !peer.audience.trim().is_empty() {
            hdrs.push_str(&format!("X-Maint-Audience: {}\r\n", peer.audience.trim()));
        }
        if let Some(ref tok) = token_opt {
            hdrs.push_str(&format!("Authorization: Bearer {tok}\r\n"));
        }
        if let Some(lid) = last_event_id {
            hdrs.push_str(&format!("Last-Event-ID: {lid}\r\n"));
        }

        let mut acc = SseFrameAccumulator::default();
        let mut got_frame = false;
        let mut handle_chunk = |chunk: &[u8]| -> std::io::Result<bool> {
            acc.feed(chunk, |ev_id, ev_name, payload| {
                if let Some(id) = ev_id {
                    last_event_id = Some(last_event_id.map_or(id, |prev| prev.max(id)));
                }
                if ev_name == "dev.maint.telemetry.connected.v1" {
                    return;
                }
                got_frame = true;
                let source_label = format!("peer:{}", peer.id);
                let _ = emit_local_wake_event(
                    main_dir,
                    out_dir,
                    &source_label,
                    ev_name,
                    payload,
                    "high",
                );
                on_wake();
            });
            Ok(!stop.load(std::sync::atomic::Ordering::Acquire))
        };

        let res = match maint_core::platform_ports().http_client.stream_get(
            &url,
            Some(&hdrs),
            25_000,
            &policy,
            stop,
            &mut handle_chunk,
        ) {
            Ok(s) => Ok(s),
            Err(MaintError::Io(ref io_e)) if io_e.kind() == std::io::ErrorKind::Unsupported => {
                stream_loopback_http_sse(&url, &hdrs, stop, &mut handle_chunk)
            }
            Err(e) => Err(e),
        };
        if stop.load(std::sync::atomic::Ordering::Acquire) {
            break;
        }
        if got_frame || res.is_ok_and(|s| (200..300).contains(&s)) {
            backoff_ms = 1_000;
        } else {
            backoff_ms = (backoff_ms.saturating_mul(2)).min(30_000);
        }
        let mut slept = 0u64;
        while slept < backoff_ms && !stop.load(std::sync::atomic::Ordering::Acquire) {
            let step = (backoff_ms - slept).min(200);
            std::thread::sleep(Duration::from_millis(step));
            slept += step;
        }
    }
}
