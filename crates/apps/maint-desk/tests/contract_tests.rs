//! Minimal contract tests against a real `maint.exe mcp-serve --profile full` worker.
//!
//! Build the engine first (`cargo build -p maint-cli --bin maint`) or set `MAINT_EXE`.

use maint_desk::backend::{
    EngineClient, EngineError, EngineSession, LastOperationCache, WorkerConfig,
    load_last_operation, save_last_operation,
};
use serde_json::{Map, Value};
use std::path::{Path, PathBuf};

const EXPECTED_TOOLS: [&str; 6] = [
    "maint_observe",
    "maint_telemetry",
    "maint_remediate",
    "maint_storage_policy",
    "maint_control_plane",
    "maint_extensions",
];

fn find_maint_exe() -> Option<PathBuf> {
    if let Some(explicit) = std::env::var_os("MAINT_EXE") {
        let path = PathBuf::from(explicit);
        if path.is_file() {
            return Some(path);
        }
    }

    let file_name = if cfg!(windows) { "maint.exe" } else { "maint" };
    let mut candidates = Vec::new();

    if let Ok(exe) = std::env::current_exe()
        && let Some(profile_dir) = exe.parent().and_then(Path::parent)
    {
        candidates.push(profile_dir.join(file_name));
    }

    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("..");
    if let Ok(target_dir) = std::env::var("CARGO_TARGET_DIR") {
        let target_dir = PathBuf::from(target_dir);
        let target_dir = if target_dir.is_relative() {
            workspace_root.join(target_dir)
        } else {
            target_dir
        };
        candidates.push(target_dir.join("debug").join(file_name));
        candidates.push(target_dir.join("release").join(file_name));
    }
    candidates.push(workspace_root.join("target").join("debug").join(file_name));
    candidates.push(
        workspace_root
            .join("target")
            .join("release")
            .join(file_name),
    );

    candidates.into_iter().find(|candidate| candidate.is_file())
}

fn contract_config() -> Option<(WorkerConfig, tempfile::TempDir, tempfile::TempDir)> {
    let Some(maint_exe) = find_maint_exe() else {
        eprintln!(
            "SKIP: real-worker contract test needs maint.exe; \
             run `cargo build -p maint-cli --bin maint` or set MAINT_EXE"
        );
        return None;
    };
    let home = tempfile::tempdir();
    let out_dir = tempfile::tempdir();
    assert!(home.is_ok(), "failed to create temp home: {home:?}");
    assert!(
        out_dir.is_ok(),
        "failed to create temp out-dir: {out_dir:?}"
    );
    let Ok(home) = home else {
        return None;
    };
    let Ok(out_dir) = out_dir else {
        return None;
    };
    let config = WorkerConfig::new(maint_exe)
        .with_home(home.path())
        .with_out_dir(out_dir.path());
    Some((config, home, out_dir))
}

#[test]
fn stateless_discover_and_tools_list_round_trip_with_real_worker() {
    let Some((config, _home, _out_dir)) = contract_config() else {
        return;
    };

    let client = EngineClient::connect(&config);
    assert!(client.is_ok(), "worker spawn failed: {client:?}");
    let Ok(mut client) = client else {
        return;
    };

    let discovery_result = client.discover();
    assert!(
        discovery_result.is_ok(),
        "server/discover failed: {discovery_result:?}"
    );
    let Ok(discovery) = discovery_result else {
        return;
    };
    assert_eq!(discovery.server.name, "Maint");
    assert!(
        discovery.server.version.starts_with("5."),
        "expected Maint v5.x, got {}",
        discovery.server.version
    );
    assert_eq!(discovery.default_protocol_version, "2026-07-28");
    assert_eq!(discovery.protocol_versions, vec!["2026-07-28".to_owned()]);
    assert!(
        discovery.stateless,
        "server/discover must declare stateless"
    );
    assert!(discovery.capabilities.get("tools").is_some());

    // The same resident worker answers another stateless request without any handshake.
    let second_discovery = client.discover();
    assert!(
        second_discovery.is_ok(),
        "second server/discover failed: {second_discovery:?}"
    );
    if let Ok(second_discovery) = second_discovery {
        assert_eq!(second_discovery, discovery);
    }

    let tools_result = client.list_tools();
    assert!(tools_result.is_ok(), "tools/list failed: {tools_result:?}");
    let Ok(tools) = tools_result else {
        return;
    };
    assert_eq!(tools.len(), EXPECTED_TOOLS.len());
    for expected in EXPECTED_TOOLS {
        let found = tools.iter().any(|tool| tool.name == expected);
        assert!(found, "tools/list did not include {expected}: {tools:?}");
        let described = tools
            .iter()
            .filter(|tool| tool.name == expected)
            .all(|tool| !tool.description.trim().is_empty());
        assert!(described, "{expected} should have a description");
    }

    // v5.0.0 rejects the retired stateful handshake with -32601 and stays fully usable.
    let initialize = client.send_request("initialize", Map::new());
    assert!(
        matches!(&initialize, Err(EngineError::Rpc(_))),
        "expected JSON-RPC error -32601, got {initialize:?}"
    );
    if let Err(EngineError::Rpc(error)) = initialize {
        assert_eq!(error.method, "initialize");
        assert_eq!(error.code, -32601);
    }

    let after_initialize = client.discover();
    assert!(
        after_initialize.is_ok(),
        "worker lost statelessness after initialize: {after_initialize:?}"
    );
}

#[test]
fn engine_session_collects_version_and_full_tool_catalog() {
    let Some((config, _home, _out_dir)) = contract_config() else {
        return;
    };

    let session = EngineSession::connect(&config);
    assert!(session.is_ok(), "EngineSession failed: {session:?}");
    let Ok(mut session) = session else {
        return;
    };

    assert_eq!(session.discovery().server.name, "Maint");
    assert_eq!(session.discovery().default_protocol_version, "2026-07-28");
    assert_eq!(
        session.tools().len(),
        EXPECTED_TOOLS.len(),
        "full profile tools: {:?}",
        session.tools()
    );
    assert!(
        session.compatibility().is_compatible(),
        "compatibility report must be clean: {}",
        session.compatibility()
    );
    assert_eq!(session.contracts().len(), EXPECTED_TOOLS.len());
    for contract in session.contracts() {
        assert!(
            contract
                .definition
                .get("inputSchema")
                .is_some_and(Value::is_object),
            "{} is missing its full inputSchema definition",
            contract.name
        );
    }
    for expected in EXPECTED_TOOLS {
        assert!(
            session.tools().iter().any(|tool| tool.name == expected),
            "full profile is missing {expected}"
        );
    }

    // Holding the session keeps the resident worker available for later requests.
    let after = session.client_mut().discover();
    assert!(
        after.is_ok(),
        "resident worker stopped responding after discovery: {after:?}"
    );

    // The complete real-worker contract snapshot round-trips through cache schema v2.
    let cache = LastOperationCache::record_now(session.discovery(), session.contracts());
    assert!(
        cache.validate().is_ok(),
        "cache validation failed: {cache:?}"
    );
    let dir = tempfile::tempdir();
    assert!(dir.is_ok(), "tempdir failed: {dir:?}");
    if let Ok(dir) = dir {
        let path = dir.path().join("last-operation.json");
        let saved = save_last_operation(&path, &cache);
        assert!(saved.is_ok(), "cache save failed: {saved:?}");
        assert_eq!(load_last_operation(&path), Some(cache));
    }
}
