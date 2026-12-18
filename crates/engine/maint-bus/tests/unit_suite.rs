//! Migrated external unit/contract tests for `maint-bus` (zero `#[cfg(test)]` in `src/`).

mod tests {
    use maint_bus::*;
    use maint_core::OutPaths;
    use maint_core::config::TelemetryDigestCfg;
    use maint_observe::telemetry_digest::types::{
        TelemetryCloudEventDataV1, TelemetryCloudEventV1,
    };
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::Duration;

    #[test]
    fn parse_digest_window_query_extracts_bucket_tz_and_week_start() {
        let q = parse_digest_window_query(
            "/v1/telemetry/snapshot?window=rolling_14d&bucket=day&tzOffsetMinutes=540&weekStartDay=Mon",
        );
        assert_eq!(q.preset.as_deref(), Some("rolling_14d"));
        assert_eq!(q.bucket.as_deref(), Some("day"));
        assert_eq!(q.tz_offset_minutes, Some(540));
        assert_eq!(q.week_start_day.as_deref(), Some("Mon"));
    }

    #[test]
    fn sse_stream_drains_backlog_beyond_64_events_and_skips_token_when_disabled() {
        let Ok(main_dir) = tempfile::tempdir() else {
            return;
        };
        let Ok(out_dir) = tempfile::tempdir() else {
            return;
        };
        // Disabled config must not write token file.
        let disabled_cfg = TelemetryDigestCfg {
            enabled: false,
            ..Default::default()
        };
        let _disabled_rt = PushBusRuntime::start(
            main_dir.path().to_path_buf(),
            out_dir.path().to_path_buf(),
            disabled_cfg,
        );
        assert!(
            !OutPaths::new(out_dir.path())
                .telemetry_push_token_file()
                .exists()
        );

        // Seed 75 events in push-stream.jsonl and verify SSE drains seq 1..=75 in one pass.
        let stream_p = OutPaths::new(out_dir.path()).telemetry_push_stream_jsonl();
        if let Some(par) = stream_p.parent() {
            let _ = std::fs::create_dir_all(par);
        }
        let mut lines = String::new();
        for seq in 1..=75u64 {
            let ev = TelemetryCloudEventV1 {
                specversion: "1.0".to_owned(),
                id: format!("ce-{seq:03}"),
                source: "urn:maint:host-kernel".to_owned(),
                event_type: "dev.maint.telemetry.digest.ready.v1".to_owned(),
                subject: "rolling_7d".to_owned(),
                time: "2026-12-06T00:00:00Z".to_owned(),
                datacontenttype: "application/json".to_owned(),
                dataschema: "/v1/telemetry/schema#/$defs/TelemetryCloudEventDataV1".to_owned(),
                maintseq: seq,
                data: TelemetryCloudEventDataV1 {
                    window_kind: "rolling_7d".to_owned(),
                    window_label: "7d".to_owned(),
                    kpis: Default::default(),
                    series_ids: Vec::new(),
                    delta_highlights: Vec::new(),
                },
            };
            if let Ok(js) = serde_json::to_string(&ev) {
                lines.push_str(&js);
                lines.push('\n');
            }
        }
        assert!(std::fs::write(&stream_p, lines).is_ok());

        let mut obs = maint_core::config::LoggingPolicy::default();
        obs.telemetry_digest.enabled = true;
        obs.telemetry_digest.push.enabled = true;
        obs.telemetry_digest.push.sse_enabled = true;
        obs.telemetry_digest.push.sse_port = 0;
        obs.telemetry_digest.push.sse_require_bearer = false;

        let rt = PushBusRuntime::start(
            main_dir.path().to_path_buf(),
            out_dir.path().to_path_buf(),
            obs.telemetry_digest,
        );
        let mut ep_opt = None;
        for _ in 0..40 {
            if let Some(ep) = rt.snapshot_meta().2 {
                ep_opt = Some(ep);
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let Some(ep) = ep_opt else {
            assert!(ep_opt.is_some());
            return;
        };
        let host_port = ep.trim_start_matches("http://");
        if let Ok(mut s) = TcpStream::connect(host_port) {
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = s.write_all(
                b"GET /v1/telemetry/stream?lastEventId=0 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            );
            let mut acc = String::new();
            let mut buf = [0u8; 4096];
            while let Ok(n) = s.read(&mut buf) {
                if n == 0 {
                    break;
                }
                acc.push_str(&String::from_utf8_lossy(&buf[..n]));
                if acc.contains("id: 75\n") {
                    break;
                }
            }
            assert!(acc.contains("id: 1\n"));
            assert!(acc.contains("id: 65\n"));
            assert!(acc.contains("id: 75\n"));
        }
    }

    #[test]
    fn sse_http_endpoint_enforces_bearer_auth_and_streams_events() {
        let Ok(main_dir) = tempfile::tempdir() else {
            return;
        };
        let Ok(out_dir) = tempfile::tempdir() else {
            return;
        };
        let cfg_dir = main_dir.path().join("config");
        assert!(std::fs::create_dir_all(&cfg_dir).is_ok());
        let mut obs = maint_core::config::LoggingPolicy::default();
        obs.telemetry_digest.enabled = true;
        obs.telemetry_digest.push.enabled = true;
        obs.telemetry_digest.push.sse_enabled = true;
        obs.telemetry_digest.push.sse_port = 0;
        obs.telemetry_digest.push.sse_require_bearer = true;
        assert!(
            std::fs::write(
                cfg_dir.join("logging-policy.json"),
                maint_core::to_pretty_json(&obs).unwrap_or_default()
            )
            .is_ok()
        );

        let rt = PushBusRuntime::start(
            main_dir.path().to_path_buf(),
            out_dir.path().to_path_buf(),
            obs.telemetry_digest,
        );
        rt.maybe_refresh_digest(true, "unit_test");

        let mut ep_opt = None;
        for _ in 0..40 {
            if let Some(ep) = rt.snapshot_meta().2 {
                ep_opt = Some(ep);
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let Some(ep) = ep_opt else {
            assert!(ep_opt.is_some());
            return;
        };
        let host_port = ep.trim_start_matches("http://");

        // 1. Unauthorized request must fail with 401
        if let Ok(mut s1) = TcpStream::connect(host_port) {
            let _ = s1.write_all(b"GET /v1/telemetry/health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
            let mut r1 = [0u8; 256];
            let n = s1.read(&mut r1).unwrap_or(0);
            assert!(String::from_utf8_lossy(&r1[..n]).contains("401 Unauthorized"));
        }

        // 2. Authorized request must succeed on digest, metrics, OTLP, and SSE stream
        let tok_path = OutPaths::new(out_dir.path()).telemetry_push_token_file();
        let tok = std::fs::read_to_string(&tok_path).unwrap_or_default();
        let tok = tok.trim();
        if let Ok(mut s2) = TcpStream::connect(host_port) {
            let req = format!(
                "GET /v1/telemetry/snapshot?window=rolling_7d HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {tok}\r\n\r\n"
            );
            let _ = s2.write_all(req.as_bytes());
            let mut r2 = String::new();
            let _ = s2.read_to_string(&mut r2);
            assert!(r2.contains("200 OK"));
            assert!(r2.contains("disk_reclaimed_gb"));
        }

        if let Ok(mut s3) = TcpStream::connect(host_port) {
            let req = format!(
                "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {tok}\r\n\r\n"
            );
            let _ = s3.write_all(req.as_bytes());
            let mut r3 = String::new();
            let _ = s3.read_to_string(&mut r3);
            assert!(r3.contains("application/openmetrics-text"));
            assert!(r3.contains("# EOF"));
        }

        if let Ok(mut s4) = TcpStream::connect(host_port) {
            let req = format!(
                "GET /v1/otlp/metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {tok}\r\n\r\n"
            );
            let _ = s4.write_all(req.as_bytes());
            let mut r4 = String::new();
            let _ = s4.read_to_string(&mut r4);
            assert!(r4.contains("resourceMetrics"));
        }

        if let Ok(mut s5) = TcpStream::connect(host_port) {
            let _ = s5.set_read_timeout(Some(Duration::from_secs(2)));
            let req = format!(
                "GET /v1/telemetry/stream?lastEventId=0 HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {tok}\r\n\r\n"
            );
            let _ = s5.write_all(req.as_bytes());
            let mut acc = String::new();
            let mut buf = [0u8; 4096];
            while let Ok(n) = s5.read(&mut buf) {
                if n == 0 {
                    break;
                }
                acc.push_str(&String::from_utf8_lossy(&buf[..n]));
                if acc.contains("id: 1\n") {
                    break;
                }
            }
            assert!(acc.contains("text/event-stream"));
            assert!(acc.contains("id: 1\n"));
        }
    }

    #[test]
    fn http_bus_exposes_discovery_runtime_and_reports_routes_and_sse_filters() {
        let Ok(main_dir) = tempfile::tempdir() else {
            return;
        };
        let Ok(out_dir) = tempfile::tempdir() else {
            return;
        };
        let cfg_dir = main_dir.path().join("config");
        let rep_dir = OutPaths::new(out_dir.path()).reports_dir();
        assert!(std::fs::create_dir_all(&cfg_dir).is_ok());
        assert!(std::fs::create_dir_all(&rep_dir).is_ok());
        let mut obs = maint_core::config::LoggingPolicy::default();
        obs.telemetry_digest.enabled = true;
        obs.telemetry_digest.push.enabled = true;
        obs.telemetry_digest.push.sse_enabled = true;
        obs.telemetry_digest.push.sse_port = 0;
        obs.telemetry_digest.push.sse_require_bearer = false;
        assert!(
            std::fs::write(
                cfg_dir.join("logging-policy.json"),
                maint_core::to_pretty_json(&obs).unwrap_or_default()
            )
            .is_ok()
        );
        assert!(std::fs::write(
            OutPaths::new(out_dir.path()).history_metrics(),
            "{\"ts\":\"2026-12-07T00:00:00Z\",\"verdict\":\"HEALTHY\",\"conPass\":22,\"conTot\":22}\n"
        )
        .is_ok());
        assert!(
            std::fs::write(
                OutPaths::new(out_dir.path()).audit_latest_json(),
                "{\"ok\":true,\"verdict\":\"HEALTHY\",\"exitCode\":0}\n"
            )
            .is_ok()
        );

        let rt = PushBusRuntime::start(
            main_dir.path().to_path_buf(),
            out_dir.path().to_path_buf(),
            obs.telemetry_digest,
        );
        rt.emit_lifecycle_event(
            "dev.maint.telemetry.audit.completed.v1",
            "Quick",
            vec!["verdict=HEALTHY".to_owned()],
        );
        rt.maybe_refresh_digest(true, "dev.maint.telemetry.digest.ready.v1");

        let mut ep_opt = None;
        for _ in 0..40 {
            if let Some(ep) = rt.snapshot_meta().2 {
                ep_opt = Some(ep);
                break;
            }
            std::thread::sleep(Duration::from_millis(40));
        }
        let Some(ep) = ep_opt else { return };
        let host_port = ep.trim_start_matches("http://");

        for (route, needle) in [
            ("/v1/telemetry/discovery", "cloudEventTypes"),
            ("/v1/runtime/daemons", "sysDaemon"),
            ("/v1/runtime/capabilities", "configsPresent"),
            ("/v1/reports/audit-latest", "HEALTHY"),
            ("/v1/reports/memcache?hours=12", "analytics"),
            ("/v1/reports/gc-trend", "analytics"),
            ("/v1/reports/audit-history?limit=5", "HEALTHY"),
            ("/v1/reports/logs?hours=24", "verdict"),
            ("/v1/logs/health", "logHealth"),
            ("/v1/otlp/logs?hours=24&limit=10", "resourceLogs"),
            ("/v1/telemetry/series?domain=disk_gc", "disk_gc"),
            ("/v1/telemetry/asyncapi", "/v1/runtime/daemons"),
            ("/v1/telemetry/openapi.json", "\"openapi\":\"3.1.0\""),
            ("/v1/streams/logs?hours=24&limit=10", "maint.stream.v1"),
        ] {
            if let Ok(mut sock) = TcpStream::connect(host_port) {
                let req = format!("GET {route} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
                let _ = sock.write_all(req.as_bytes());
                let mut resp = String::new();
                let _ = sock.read_to_string(&mut resp);
                assert!(resp.contains("200 OK"), "route {route} failed: {resp}");
                assert!(resp.contains(needle), "route {route} missing {needle}");
            }
        }

        // Verify DNS-rebinding Host header guard rejects non-loopback Host
        if let Ok(mut sock) = TcpStream::connect(host_port) {
            let req = "GET /v1/telemetry/health HTTP/1.1\r\nHost: evil.attacker.local\r\n\r\n";
            let _ = sock.write_all(req.as_bytes());
            let mut resp = String::new();
            let _ = sock.read_to_string(&mut resp);
            assert!(
                resp.contains("403 Forbidden"),
                "expected 403 for non-loopback Host: {resp}"
            );
        }

        // Verify POST /mcp prompts/list + Streamable HTTP Accept: text/event-stream
        if let Ok(mut sock) = TcpStream::connect(host_port) {
            let body = r#"{"jsonrpc":"2.0","id":3,"method":"prompts/list"}"#;
            let req = format!(
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: text/event-stream\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(req.as_bytes());
            let mut resp = String::new();
            let _ = sock.read_to_string(&mut resp);
            assert!(
                resp.contains("text/event-stream"),
                "expected SSE MCP stream: {resp}"
            );
            assert!(
                resp.contains("Transfer-Encoding: chunked"),
                "expected chunked SSE framing: {resp}"
            );
            assert!(
                resp.contains("event: message\n"),
                "expected SSE message event: {resp}"
            );
            assert!(
                resp.contains("telemetry_health_brief"),
                "missing Open Bus prompt: {resp}"
            );
        }
        if let Ok(mut sock) = TcpStream::connect(host_port) {
            let body = r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"_meta":{"progressToken":"p1"},"name":"maint_telemetry","arguments":{"kind":"logs","section":"health"}}}"#;
            let req = format!(
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: text/event-stream\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(req.as_bytes());
            let mut resp = String::new();
            let _ = sock.read_to_string(&mut resp);
            assert!(resp.contains("Transfer-Encoding: chunked"));
            assert!(resp.contains("id: "));
            assert!(resp.contains("event: message\n"));
            assert!(resp.contains("notifications/progress"));
        }
        // Verify strict Origin DNS-rebinding guard rejects localhost.attacker.tld
        if let Ok(mut sock) = TcpStream::connect(host_port) {
            let req = "GET /v1/telemetry/health HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://localhost.attacker.tld\r\n\r\n";
            let _ = sock.write_all(req.as_bytes());
            let mut resp = String::new();
            let _ = sock.read_to_string(&mut resp);
            assert!(
                resp.contains("403 Forbidden"),
                "expected 403 for spoofed localhost origin: {resp}"
            );
            assert!(
                !resp.contains("Access-Control-Allow-Origin"),
                "must not reflect forbidden origin: {resp}"
            );
        }
        // Verify /.well-known/mcp.json & /.well-known/agent-card.json + server/discover + session 404 lifecycle
        for (wk_route, wk_needle) in [
            ("/.well-known/mcp.json", "2026-07-28"),
            (
                "/.well-known/agent-card.json",
                "maint.well_known.agent_card.v1",
            ),
        ] {
            if let Ok(mut sock) = TcpStream::connect(host_port) {
                let req = format!("GET {wk_route} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
                let _ = sock.write_all(req.as_bytes());
                let mut resp = String::new();
                let _ = sock.read_to_string(&mut resp);
                assert!(resp.contains("200 OK"), "{wk_route} failed: {resp}");
                assert!(resp.contains(wk_needle), "{wk_route} missing {wk_needle}");
            }
        }
        if let Ok(mut sock) = TcpStream::connect(host_port) {
            let body = r#"{"jsonrpc":"2.0","id":21,"method":"server/discover"}"#;
            let req = format!(
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(req.as_bytes());
            let mut resp = String::new();
            let _ = sock.read_to_string(&mut resp);
            assert!(resp.contains("200 OK") && resp.contains("2026-07-28"));
        }
        if let Ok(mut sock) = TcpStream::connect(host_port) {
            let body = r#"{"jsonrpc":"2.0","id":22,"method":"initialize","params":{"protocolVersion":"2026-07-28"}}"#;
            let req = format!(
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(req.as_bytes());
            let mut resp = String::new();
            let _ = sock.read_to_string(&mut resp);
            assert!(resp.contains("Mcp-Protocol-Version: 2026-07-28"), "{resp}");
            let sid = resp
                .lines()
                .find_map(|l| l.strip_prefix("Mcp-Session-Id: "))
                .map(str::trim)
                .unwrap_or("")
                .to_owned();
            assert!(
                !sid.is_empty(),
                "initialize must mint Mcp-Session-Id: {resp}"
            );
            if let Ok(mut del_sock) = TcpStream::connect(host_port) {
                let del_req = format!(
                    "DELETE /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nMcp-Session-Id: {sid}\r\n\r\n"
                );
                let _ = del_sock.write_all(del_req.as_bytes());
                let mut del_resp = String::new();
                let _ = del_sock.read_to_string(&mut del_resp);
                assert!(del_resp.contains("204 No Content"), "{del_resp}");
            }
            if let Ok(mut dead_sock) = TcpStream::connect(host_port) {
                let ping = r#"{"jsonrpc":"2.0","id":23,"method":"ping"}"#;
                let dead_req = format!(
                    "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nMcp-Session-Id: {sid}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{ping}",
                    ping.len()
                );
                let _ = dead_sock.write_all(dead_req.as_bytes());
                let mut dead_resp = String::new();
                let _ = dead_sock.read_to_string(&mut dead_resp);
                assert!(
                    dead_resp.contains("404 Not Found"),
                    "terminated session must return 404: {dead_resp}"
                );
            }
        }
        if let Ok(mut sock) = TcpStream::connect(host_port) {
            let body = r#"{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"maint_observe","arguments":{"action":"audit","cachedOnly":false}}}"#;
            let req = format!(
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(req.as_bytes());
            let mut resp = String::new();
            let _ = sock.read_to_string(&mut resp);
            assert!(
                resp.contains("-32602"),
                "expected cachedOnly=false rejection: {resp}"
            );
        }

        // Verify legacy client protocol version normalizes strictly to MCP 2026-07-28 + non-loopback Origin 403 enforcement
        if let Ok(mut sock) = TcpStream::connect(host_port) {
            let legacy_mcp = format!("{}-11-25", 2025);
            let body = format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"{legacy_mcp}"}}}}"#
            );
            let req = format!(
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(req.as_bytes());
            let mut resp = String::new();
            let _ = sock.read_to_string(&mut resp);
            assert!(resp.contains("200 OK"), "POST /mcp failed: {resp}");
            assert!(
                resp.contains("Mcp-Protocol-Version: 2026-07-28"),
                "legacy protocol version must upgrade strictly to 2026-07-28: {resp}"
            );
            assert!(
                resp.contains("Maint-OpenBus"),
                "POST /mcp missing serverInfo: {resp}"
            );
        }
        if let Ok(mut sock) = TcpStream::connect(host_port) {
            let body = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"maint_telemetry","arguments":{"kind":"sessions","section":"kpis"}}}"#;
            let req = format!(
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://evil.example\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(req.as_bytes());
            let mut resp = String::new();
            let _ = sock.read_to_string(&mut resp);
            assert!(
                resp.contains("403 Forbidden"),
                "expected 403 for foreign origin: {resp}"
            );
        }

        if let Ok(mut sse) = TcpStream::connect(host_port) {
            let _ = sse.set_read_timeout(Some(Duration::from_secs(2)));
            let req = "GET /v1/telemetry/stream?lastEventId=0&types=audit&includeSnapshot=true HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
            let _ = sse.write_all(req.as_bytes());
            let mut acc = String::new();
            let mut buf = [0u8; 4096];
            while let Ok(n) = sse.read(&mut buf) {
                if n == 0 {
                    break;
                }
                acc.push_str(&String::from_utf8_lossy(&buf[..n]));
                if acc.contains("dev.maint.telemetry.audit.completed.v1") {
                    break;
                }
            }
            assert!(acc.contains("dev.maint.telemetry.connected.v1"));
            assert!(acc.contains("dev.maint.telemetry.audit.completed.v1"));
            assert!(!acc.contains("dev.maint.telemetry.digest.ready.v1"));
        }
    }

    #[test]
    fn pipe_inbound_command_updates_filter_and_answers_ping() {
        let mut sess = PipeClientSession {
            filter_types: Vec::new(),
            last_seq: 0,
        };
        let pong = handle_pipe_inbound_command(r#"{"op":"ping"}"#, &mut sess, None, 42);
        assert_eq!(pong.len(), 1);
        assert!(pong[0].contains(r#""op":"pong""#));
        assert!(pong[0].contains(r#""latestSeq":42"#));

        let sub = handle_pipe_inbound_command(
            r#"{"op":"subscribe","types":["dev.maint.telemetry.audit.completed.v1"]}"#,
            &mut sess,
            None,
            42,
        );
        assert_eq!(
            sess.filter_types,
            vec!["dev.maint.telemetry.audit.completed.v1"]
        );
        assert_eq!(sub.len(), 1);
        assert!(sub[0].contains(r#""op":"subscribed""#));

        let bad = handle_pipe_inbound_command("not json", &mut sess, None, 42);
        assert_eq!(bad.len(), 1);
        assert!(bad[0].contains(r#""op":"error""#));
        assert!(bad[0].contains("E_INVALID_JSON"));
    }

    fn raw_http_roundtrip(host_port: &str, raw_req: &str) -> String {
        let Ok(mut sock) = TcpStream::connect(host_port) else {
            return String::new();
        };
        let _ = sock.set_read_timeout(Some(Duration::from_secs(3)));
        let _ = sock.write_all(raw_req.as_bytes());
        let mut resp = String::new();
        let _ = sock.read_to_string(&mut resp);
        resp
    }

    #[test]
    fn trusted_hosts_audience_idempotency_and_ops_bridge_enforced_fail_closed() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingBridge {
            calls: AtomicUsize,
        }
        impl McpOpsBridge for CountingBridge {
            fn handle_mcp_request(
                &self,
                call: McpBridgeCall<'_>,
                _sink: Option<&mut dyn maint_core::StreamSink>,
            ) -> McpBridgeReply {
                let n = self.calls.fetch_add(1, Ordering::AcqRel) + 1;
                let id = call
                    .req
                    .get("id")
                    .cloned()
                    .unwrap_or(serde_json::Value::Null);
                McpBridgeReply {
                    response: Some(serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "bridgeCalls": n, "session": call.session_id }
                    })),
                    negotiated_version: maint_protocol::SUPPORTED_MCP_VERSIONS[0],
                }
            }
        }

        let Ok(main_dir) = tempfile::tempdir() else {
            return;
        };
        let Ok(out_dir) = tempfile::tempdir() else {
            return;
        };
        let cfg = TelemetryDigestCfg {
            enabled: true,
            push: maint_core::config::DigestPushCfg {
                enabled: true,
                sse_enabled: true,
                sse_port: 0,
                sse_require_bearer: true,
                trusted_hosts: vec!["peer.example.test".to_owned()],
                require_audience: Some("maint-cloud-debian".to_owned()),
                rate_limit_rps: 50,
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(cfg.validate().is_ok());

        let bridge = Arc::new(CountingBridge {
            calls: AtomicUsize::new(0),
        });
        let rt = PushBusRuntime::start_with_bridge_and_token(
            main_dir.path().to_path_buf(),
            out_dir.path().to_path_buf(),
            cfg,
            Some(Arc::clone(&bridge) as Arc<dyn McpOpsBridge>),
            Some("test-secret-token".to_owned()),
        );

        let mut ep_opt = None;
        for _ in 0..40 {
            if let Some(ep) = rt.snapshot_meta().2 {
                ep_opt = Some(ep);
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let Some(ep) = ep_opt else {
            return;
        };
        let host_port = ep.trim_start_matches("http://");
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#;

        // 1. Untrusted Host -> 403 E_FORBIDDEN_HOST
        let bad_host = raw_http_roundtrip(
            host_port,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: evil.attacker.test\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        );
        assert!(bad_host.contains("403 Forbidden"));
        assert!(bad_host.contains("E_FORBIDDEN_HOST"));

        // 2. Trusted Host without Bearer -> 401 + WWW-Authenticate
        let no_auth = raw_http_roundtrip(
            host_port,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: peer.example.test:443\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        );
        assert!(no_auth.contains("401 Unauthorized"));
        assert!(no_auth.contains("WWW-Authenticate: Bearer realm=\"maint-mcp\""));

        // 3. Wrong audience -> 403 E_INVALID_AUDIENCE
        let bad_aud = raw_http_roundtrip(
            host_port,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: peer.example.test\r\nAuthorization: Bearer test-secret-token\r\nX-Maint-Audience: wrong-aud\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        );
        assert!(bad_aud.contains("403 Forbidden"));
        assert!(bad_aud.contains("E_INVALID_AUDIENCE"));

        // 4. Valid Host + Bearer + Audience + Idempotency-Key -> bridge invoked once on replay
        let ok_req = format!(
            "POST /mcp HTTP/1.1\r\nHost: peer.example.test:443\r\nAuthorization: Bearer test-secret-token\r\nX-Maint-Audience: maint-cloud-debian\r\nIdempotency-Key: idem-001\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let first = raw_http_roundtrip(host_port, &ok_req);
        assert!(first.contains("200 OK"));
        assert!(first.contains(r#""bridgeCalls":1"#));
        let replay = raw_http_roundtrip(host_port, &ok_req);
        assert!(replay.contains("200 OK"));
        assert!(replay.contains("X-Idempotent-Replay: true"));
        assert!(replay.contains(r#""bridgeCalls":1"#));
        assert_eq!(bridge.calls.load(Ordering::Acquire), 1);

        // 5. Same Idempotency-Key with different payload -> 422 E_IDEMPOTENCY_CONFLICT
        let body2 = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#;
        let conflict = raw_http_roundtrip(
            host_port,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: peer.example.test\r\nAuthorization: Bearer test-secret-token\r\nX-Maint-Audience: maint-cloud-debian\r\nIdempotency-Key: idem-001\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body2}",
                body2.len()
            ),
        );
        assert!(conflict.contains("422 Unprocessable Entity"));
        assert!(conflict.contains("E_IDEMPOTENCY_CONFLICT"));
    }
}
