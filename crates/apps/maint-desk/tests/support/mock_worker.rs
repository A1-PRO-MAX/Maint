//! Standalone MCP stdio mock used by the permanent fault-injection integration tests.
//!
//! The test copies this compiled helper into a temporary directory next to a
//! `mode.txt` file. A per-file `launch_count.txt` makes multi-launch behavior
//! deterministic without mutating the test process environment.

use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

fn increment_counter(path: &Path) -> usize {
    let previous = fs::read_to_string(path)
        .ok()
        .and_then(|text| text.trim().parse::<usize>().ok())
        .unwrap_or(0);
    let next = previous.saturating_add(1);
    let _ = fs::write(path, next.to_string());
    next
}

fn id_from(line: &str) -> Option<&str> {
    let marker = "\"id\":";
    let start = line.find(marker)? + marker.len();
    let rest = line[start..].trim_start();
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    if end == 0 {
        None
    } else {
        Some(&rest[..end])
    }
}

fn method_from(line: &str) -> Option<&str> {
    let marker = "\"method\":\"";
    let start = line.find(marker)? + marker.len();
    let rest = &line[start..];
    let end = rest.find('"')?;
    Some(&rest[..end])
}

fn discover_result(binary_stale: bool) -> String {
    format!(
        "{{\"protocolVersions\":[\"2026-07-28\"],\"defaultProtocolVersion\":\"2026-07-28\",\"serverInfo\":{{\"name\":\"Maint\",\"version\":\"5.1.0\",\"_meta\":{{\"binaryStale\":{binary_stale},\"runningVersion\":\"5.1.0\"}}}},\"capabilities\":{{\"tools\":{{\"listChanged\":true}}}},\"extensions\":[\"io.modelcontextprotocol/tasks\"],\"stateless\":true,\"_meta\":{{\"ttlMs\":60000,\"cacheScope\":\"public\"}}}}"
    )
}

fn tools_result(count: usize) -> String {
    let all = [
        ("alpha", "first mock tool"),
        ("beta", "second mock tool"),
        ("gamma", "third mock tool"),
    ];
    let tools: Vec<String> = all
        .iter()
        .take(count.min(all.len()))
        .map(|(name, description)| {
            format!(
                "{{\"name\":\"{name}\",\"description\":\"{description}\",\"inputSchema\":{{\"type\":\"object\"}}}}"
            )
        })
        .collect();
    format!(
        "{{\"tools\":[{}],\"_meta\":{{\"ttlMs\":60000,\"cacheScope\":\"private\"}}}}",
        tools.join(",")
    )
}

fn notification(out: &mut impl Write, method: &str) {
    let _ = writeln!(out, "{{\"jsonrpc\":\"2.0\",\"method\":\"{method}\"}}");
    let _ = out.flush();
}

fn main() {
    let exe = std::env::current_exe().expect("current exe");
    let dir: PathBuf = exe.parent().expect("exe parent").to_path_buf();
    let mode = fs::read_to_string(dir.join("mode.txt"))
        .unwrap_or_default()
        .trim()
        .to_owned();
    let launch = increment_counter(&dir.join("launch_count.txt"));

    if mode == "startup_crash" && launch <= 3 {
        std::process::exit(1);
    }

    let stdin = io::stdin();
    let mut out = io::stdout();
    let mut first_discover = true;
    let mut local_list_calls = 0usize;
    let mut discover_calls = 0usize;
    let mut out_of_order_first: Option<(String, String)> = None;

    for line in stdin.lock().lines() {
        let Ok(line) = line else {
            break;
        };
        if line.trim().is_empty() {
            continue;
        }
        let Some(id) = id_from(&line) else {
            continue;
        };
        let method = method_from(&line).unwrap_or("");
        if mode == "out_of_order" {
            if out_of_order_first.is_none() {
                out_of_order_first = Some((id.to_owned(), method.to_owned()));
                continue;
            }
            let Some((first_id, first_method)) = out_of_order_first.take() else {
                continue;
            };
            let second_result = match method {
                "server/discover" => discover_result(false),
                "tools/list" => tools_result(1),
                _ => continue,
            };
            let first_result = match first_method.as_str() {
                "server/discover" => discover_result(false),
                "tools/list" => tools_result(1),
                _ => continue,
            };
            let _ = writeln!(
                out,
                "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{second_result}}}"
            );
            let _ = writeln!(
                out,
                "{{\"jsonrpc\":\"2.0\",\"id\":{first_id},\"result\":{first_result}}}"
            );
            let _ = out.flush();
            continue;
        }
        match method {
            "server/discover" => {
                let is_first = first_discover;
                first_discover = false;
                discover_calls += 1;
                if mode == "version_negotiation"
                    && line.contains("\"protocolVersion\":\"2027-01-01\"")
                {
                    let _ = writeln!(
                        out,
                        "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"error\":{{\"code\":-32022,\"message\":\"unsupported MCP protocol version\",\"data\":{{\"errorCode\":\"E_MCP_UNSUPPORTED_VERSION\",\"supportedVersions\":[\"2026-07-28\"]}}}}}}"
                    );
                    let _ = out.flush();
                    continue;
                }
                if mode == "timeout_first" && launch == 1 && is_first {
                    thread::sleep(Duration::from_secs(60));
                    continue;
                }
                if mode == "invalid_first" && launch == 1 && is_first {
                    let _ = writeln!(out, "this-is-not-json");
                    let _ = out.flush();
                    continue;
                }
                if mode == "slow_check" && launch == 1 && discover_calls == 2 {
                    thread::sleep(Duration::from_millis(1500));
                }
                if mode == "delayed_response" {
                    thread::sleep(Duration::from_millis(800));
                }
                if mode == "wrong_id_first" && launch == 1 && is_first {
                    let numeric: u64 = id.parse().unwrap_or(0);
                    let _ = writeln!(
                        out,
                        "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{}}}}",
                        numeric + 1000
                    );
                }
                let stale = mode == "stale_on_eof" && launch == 1;
                let _ = writeln!(
                    out,
                    "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{}}}",
                    discover_result(stale)
                );
                let _ = out.flush();
            }
            "tools/list" => {
                local_list_calls += 1;
                let global_list = increment_counter(&dir.join("list_count.txt"));
                let count = match mode.as_str() {
                    "during_refresh" => {
                        if global_list <= 1 {
                            1
                        } else if global_list == 2 {
                            2
                        } else {
                            3
                        }
                    }
                    "burst" => {
                        if local_list_calls >= 2 {
                            2
                        } else {
                            1
                        }
                    }
                    _ => 1,
                };
                let _ = writeln!(
                    out,
                    "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{}}}",
                    tools_result(count)
                );
                let _ = out.flush();

                if mode == "burst" && local_list_calls == 1 {
                    for _ in 0..5 {
                        notification(&mut out, "notifications/tools/list_changed");
                    }
                }
                if mode == "during_refresh" && local_list_calls <= 2 {
                    notification(&mut out, "notifications/tools/list_changed");
                }
                if mode == "unknown_notification" && local_list_calls == 1 {
                    notification(&mut out, "notifications/unknown_test_event");
                }
                if mode == "close_after_first" && launch == 1 && local_list_calls == 1 {
                    thread::spawn(|| {
                        thread::sleep(Duration::from_millis(800));
                        std::process::exit(2);
                    });
                }
            }
            "tools/call" => {
                let result = if mode == "read_error" {
                    r#"{"resultType":"complete","isError":true,"structuredContent":{"ok":false,"errorCode":"E_IO","message":"simulated uninitialized home"}}"#
                } else if line.contains("maint_observe") {
                    r#"{"resultType":"complete","isError":false,"structuredContent":{"ok":true,"verdict":"HEALTHY","scope":"Quick","durationSec":0.02,"timestamp":"2026-12-23T00:00:00Z","version":"5.0","constraintsPassed":"14/14","commitPct":12.5,"systemFreeGib":100.0,"memUsedGib":4.0,"devFreeGib":0.0,"gpuTempCelsius":40.0,"maxDiskLatencyMs":0.2,"zonesScanned":["os_temp"],"zonesCached":[]}}"#
                } else {
                    r#"{"resultType":"complete","isError":false,"structuredContent":{"ok":true,"generatedAtUtc":"2026-12-23T00:00:00Z","schemaVersion":"5.0","window":{"label":"Rolling 7d"},"kpis":[]}}"#
                };
                let _ = writeln!(
                    out,
                    "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{result}}}"
                );
                let _ = out.flush();
            }
            _ => {}
        }
    }

    if mode == "stale_on_eof" && launch == 1 {
        notification(&mut out, "notifications/tools/list_changed");
    }
    if mode == "stubborn" {
        thread::sleep(Duration::from_secs(60));
    }
}
