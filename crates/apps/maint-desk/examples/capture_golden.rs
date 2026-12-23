//! Regenerate the golden MCP snapshots from a real Maint worker.
//!
//! Usage:
//! `cargo run -p maint-desk --example capture_golden -- --engine <maint.exe> --out <contracts/mcp/v5.0>`

use maint_desk::backend::{
    CompatibilityReport, Discovery, EngineClient, WorkerConfig, contract_fingerprint,
    parse_tool_contract_page,
};
use serde_json::{Map, Value, json};
use std::env;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut engine: Option<PathBuf> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut source_commit: Option<String> = None;
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--engine" => {
                engine = args.next().map(PathBuf::from);
            }
            "--out" => {
                out_dir = args.next().map(PathBuf::from);
            }
            "--source-commit" => {
                source_commit = args.next();
            }
            "--help" | "-h" => {
                print_usage();
                return Ok(());
            }
            other => {
                return Err(std::io::Error::new(
                    ErrorKind::InvalidInput,
                    format!("unknown argument `{other}`"),
                )
                .into());
            }
        }
    }
    let engine = engine
        .or_else(|| env::var_os("MAINT_EXE").map(PathBuf::from))
        .ok_or_else(|| {
            std::io::Error::new(
                ErrorKind::InvalidInput,
                "pass --engine <maint.exe> or set MAINT_EXE",
            )
        })?;
    if !engine.is_file() {
        return Err(std::io::Error::new(
            ErrorKind::NotFound,
            format!("engine not found: {}", engine.display()),
        )
        .into());
    }

    let temp = tempfile::tempdir()?;
    let home = temp.path().join("home");
    let out = temp.path().join("out");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&out)?;
    let config = WorkerConfig::new(engine).with_home(home).with_out_dir(out);
    let mut client = EngineClient::connect(&config)?;
    let discover_value = client.send_request("server/discover", Map::new())?;
    let tools_value = client.send_request("tools/list", Map::new())?;
    drop(client);

    let discovery = Discovery::parse(&discover_value).map_err(|message| {
        std::io::Error::new(
            ErrorKind::InvalidData,
            format!("invalid discovery: {message}"),
        )
    })?;
    let report = CompatibilityReport::assess(&discovery);
    if !report.is_compatible() {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            format!("captured discovery is not compatible: {report}"),
        )
        .into());
    }
    let (contracts, next_cursor) = parse_tool_contract_page(&tools_value).map_err(|message| {
        std::io::Error::new(
            ErrorKind::InvalidData,
            format!("invalid tools page: {message}"),
        )
    })?;
    if next_cursor.is_some() {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            "regeneration expects a single tools/list page; update the capture tool for cursor pages",
        )
        .into());
    }

    let version_parts: Vec<&str> = discovery.server.version.split('.').collect();
    let contract_version = match version_parts.as_slice() {
        [major, minor, ..] => format!("v{major}.{minor}"),
        _ => format!("v{}", discovery.server.version),
    };
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("..");
    let out_dir = out_dir.unwrap_or_else(|| {
        repo_root
            .join("contracts")
            .join("mcp")
            .join(&contract_version)
    });
    let existing_source_commit = fs::read_to_string(out_dir.join("manifest.json"))
        .ok()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .and_then(|value| {
            value
                .get("sourceCommit")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
        });
    let source_commit = source_commit
        .or(existing_source_commit)
        .unwrap_or_else(|| "unknown".to_owned());
    let manifest = json!({
        "contractVersion": contract_version,
        "maintVersion": discovery.server.version,
        "mcpProtocolVersion": discovery.default_protocol_version,
        "sourceCommit": source_commit,
        "toolNames": contracts.iter().map(|tool| tool.name.clone()).collect::<Vec<_>>(),
        "contractFingerprint": contract_fingerprint(&discovery, &contracts),
        "sanitized": [
            "platform capability summary retained as public protocol metadata; no host names, user names, tokens, or local paths captured"
        ]
    });

    fs::create_dir_all(&out_dir)?;
    write_json(&out_dir.join("server_discover.json"), &discover_value)?;
    write_json(&out_dir.join("tools_list.json"), &tools_value)?;
    write_json(&out_dir.join("manifest.json"), &manifest)?;
    println!(
        "captured Maint {} (MCP {}) with {} tools into {}",
        discovery.server.version,
        discovery.default_protocol_version,
        contracts.len(),
        out_dir.display()
    );
    Ok(())
}

fn write_json(path: &Path, value: &Value) -> Result<(), Box<dyn std::error::Error>> {
    let mut text = serde_json::to_string_pretty(value)?;
    text.push('\n');
    fs::write(path, text)?;
    Ok(())
}

fn print_usage() {
    println!(
        "usage: capture_golden --engine <maint.exe> [--out <contracts/mcp/vX.Y>] [--source-commit <hash>]"
    );
}
