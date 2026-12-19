use maint_core::HttpPortResponse;
use maint_core::config::{HttpClientPolicyCfg, PeerNodeSpec};
use maint_core::error::{MaintError, Result};
use serde_json::Value;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

pub(super) fn normalize_peer_mcp_url(endpoint_url: &str) -> String {
    let trimmed = endpoint_url.trim().trim_end_matches('/');
    if trimmed.ends_with("/mcp") {
        trimmed.to_owned()
    } else {
        format!("{trimmed}/mcp")
    }
}

pub(super) fn read_bearer_from_env(bearer_env: &str) -> Result<Option<String>> {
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

pub(super) fn build_peer_headers(
    peer: &PeerNodeSpec,
    token_opt: Option<&str>,
    idem_key: &str,
    trace_id: &str,
    op_id: &str,
    mcp_method: &str,
    mcp_name: Option<&str>,
) -> String {
    let mut hdrs = format!(
        "Content-Type: application/json\r\nAccept: application/json\r\nMCP-Protocol-Version: {}\r\nMcp-Method: {mcp_method}\r\nIdempotency-Key: {idem_key}\r\nX-Trace-Id: {trace_id}\r\nX-Op-Id: {op_id}\r\ntraceparent: {}\r\n",
        maint_protocol::SUPPORTED_MCP_VERSIONS[0],
        build_traceparent_header(trace_id, op_id)
    );
    if let Some(name) = mcp_name.filter(|s| !s.trim().is_empty()) {
        hdrs.push_str(&format!("Mcp-Name: {name}\r\n"));
    }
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

pub(super) fn post_peer_json_rpc(
    peer: &PeerNodeSpec,
    rpc_body: &str,
    idem_key: &str,
    trace_id: &str,
    op_id: &str,
    mcp_method: &str,
    mcp_name: Option<&str>,
) -> Result<(u32, Value)> {
    let url = normalize_peer_mcp_url(&peer.endpoint_url);
    let token_opt = read_bearer_from_env(&peer.bearer_env)?;
    let headers = build_peer_headers(
        peer,
        token_opt.as_deref(),
        idem_key,
        trace_id,
        op_id,
        mcp_method,
        mcp_name,
    );
    let policy = HttpClientPolicyCfg::default();

    let resp = match post_peer_json_rpc_once(&url, rpc_body, &headers, peer.timeout_ms, &policy) {
        Ok(r) => r,
        Err(ref e) if is_transient_peer_transport_error(e) => {
            std::thread::sleep(Duration::from_millis(120));
            post_peer_json_rpc_once(&url, rpc_body, &headers, peer.timeout_ms, &policy)?
        }
        Err(e) => return Err(e),
    };
    let parsed = maint_core::from_json_bytes::<Value>(&resp.body).unwrap_or(Value::Null);
    Ok((resp.status, parsed))
}
