//! Zero-SSH OCap-governed peer federation client connecting symmetric Maint HTTP `/mcp` nodes.

mod http;
mod wake;

pub use wake::{PeerWakeReq, emit_local_wake_event, run_peer_reverse_sse_listener, wake_peer_node};

use self::http::{normalize_peer_mcp_url, post_peer_json_rpc};
use maint_core::config::Policy;
use maint_core::error::{MaintError, Result};
use maint_core::json_val::from_json_value;
use maint_core::{
    AccessTier, ExecutionContext, HostHardwareQuick, OsMemoryQuick, PeerNodeTelemetrySnapshot,
    VolumeSpaceInfo, current_trace_context, new_op_id, redact_text_cow,
};
use maint_governance::{
    BlastRadiusBudget, GovernanceKernel, GovernanceRequest, OcapAuthorizationMeta,
    canonical_args_sha256, governance_decisions_path,
};
use serde_json::{Value, json};
use std::path::Path;
use std::time::Instant;

/// Input descriptor for dispatching a governed MCP tool invocation to a remote peer node.
pub struct PeerDispatchReq<'a> {
    pub peer_id: &'a str,
    pub tool: &'a str,
    pub tool_args: Value,
    pub dry_run: bool,
    pub approve: bool,
    pub idempotency_key: Option<&'a str>,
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
        match post_peer_json_rpc(
            peer,
            &rpc_body,
            &idem_key,
            &trace_id,
            &op_id,
            "tools/call",
            Some("maint_observe"),
        ) {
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
                    snap.memory = sc
                        .get("memory")
                        .and_then(|v| from_json_value::<OsMemoryQuick>(v.clone()).ok());
                    snap.hardware = sc
                        .get("hardware")
                        .and_then(|v| from_json_value::<HostHardwareQuick>(v.clone()).ok());
                    snap.volumes = sc
                        .get("volumes")
                        .and_then(|v| from_json_value::<Vec<VolumeSpaceInfo>>(v.clone()).ok())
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
                | "net.last_known_good_history"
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
        AccessTier::ReadOnly
    } else {
        AccessTier::ReversibleLocal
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
    let (status, remote_val) = post_peer_json_rpc(
        peer,
        &rpc_body,
        &idem_key,
        &trace_id,
        &op_id,
        "tools/call",
        Some(req.tool),
    )?;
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
