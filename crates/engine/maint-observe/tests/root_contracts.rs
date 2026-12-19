//! Migrated root integration contract tests for `maint-observe` (zero `#[cfg(test)]` in `src/`).

#![cfg(all(feature = "sqlite-sessions", feature = "full-scanners"))]

use maint_core::config::WorkspaceAliasCfg;
use maint_core::math::quantile;
use maint_observe::storage_reclaim::{reclaim_clean_category_name, volume_key};
use maint_sessions::core::{
    ExtractArtifactsInput, WorkspaceNormCfg, extract_engineering_artifacts,
    normalize_to_repo_root_with, redact_secret_text, strip_boilerplate,
};
use maint_sessions::usage_ledger::{
    IngestStats, build_token_analytics, ingest_usage_csv, open_ledger,
};
use tempfile::tempdir;

#[test]
fn quantile_behaves_deterministically() {
    assert_eq!(quantile(&[10.0, 20.0, 30.0, 40.0], 0.10), Some(13.0));
    assert_eq!(quantile(&[], 0.5), None);
    assert_eq!(quantile(&[42.0], 0.95), Some(42.0));
}

#[test]
fn session_extract_and_repo_normalization() {
    let dirty = "<system-reminder>ignore</system-reminder><USER_REQUEST>Fix CON-PORT-04 in `scripts/ps1/audit-all.ps1` with token=supersecret123456</USER_REQUEST>";
    let cleaned = strip_boilerplate(dirty);
    assert!(!cleaned.contains("ignore"));
    assert!(cleaned.contains("CON-PORT-04"));
    let redacted = redact_secret_text(&cleaned, 400, true);
    assert!(!redacted.contains("supersecret123456"));
    let norm_cfg = WorkspaceNormCfg {
        aliases: vec![WorkspaceAliasCfg {
            from: "c:/legacy_ws/extensions/webgames".to_owned(),
            to: "R:/Workspaces/extensions/WebGames".to_owned(),
        }],
        code_roots: vec![r"R:\Workspaces".to_owned()],
        extra_roots: Vec::new(),
        ..Default::default()
    };
    assert_eq!(
        normalize_to_repo_root_with(r"C:\legacy_ws\extensions\WebGames\src", &norm_cfg),
        r"r:\Workspaces\extensions\WebGames"
    );
    assert_eq!(
        normalize_to_repo_root_with(r"R:\Workspaces\demo-app\src\main.rs", &norm_cfg),
        r"r:\Workspaces\demo-app"
    );
    let art = extract_engineering_artifacts(&ExtractArtifactsInput {
        aliases: &norm_cfg.aliases,
        user_msgs: &[redacted],
        assistant_msgs: &["## 架构结论\nFixed `WinDivert` bind inside `crates/maint-core/src/lib.rs` and `CON-PORT-04`.".to_owned()],
        commands: &[],
        raw_paths: &[],
        workspace: r"r:\Workspaces\extensions",
        title: "架构设计重构",
        errors: &[],
        noise_keywords: &[],
    });
    assert_eq!(art.kind_hint, "architecture");
    assert!(art.signal_score >= 40);
}

#[test]
fn storage_reclaim_classification_and_volume_key_work() {
    assert_eq!(volume_key(r"R:\cargo-build\foo", ""), "R");
    assert_eq!(volume_key(r"F:\scratch\cache", ""), "F");
    assert_eq!(volume_key(r"\\?\Z:\rustup\tmp", ""), "Z");
    assert_eq!(
        reclaim_clean_category_name("os.user_temp", r"C:\Temp\proc-macro-srv-1"),
        "ProcMacroSrv"
    );
    assert_eq!(
        reclaim_clean_category_name("os.user_temp", r"C:\Temp\old.tmp"),
        "Temp"
    );
}

#[test]
fn usage_ledger_sqlite_ingest_is_idempotent() {
    let dir = tempdir().ok();
    let Some(d) = dir else { return };
    let db_p = d.path().join("analytics").join("usage-ledger.sqlite");
    let Ok(con) = open_ledger(&db_p) else {
        return;
    };
    let csv = "time,source,agent,model,provider,session,input_tokens,output_tokens,cache_write_tokens,cache_read_tokens,reasoning_tokens,cost_usd,credits,duration_ms,ttft_ms,status,error\n\
               2026-11-30T01:00:00Z,gateway,antigravity,claude-sonnet-4,anthropic,sess-1,1000,200,0,4000,0,0.012,0,350,120,200,\n";
    let s1 = ingest_usage_csv(&con, csv).ok();
    let s2 = ingest_usage_csv(&con, csv).ok();
    assert_eq!(s1.map(|s| s.inserted_rows), Some(1));
    assert_eq!(s2.map(|s| s.inserted_rows), Some(0));

    let built = build_token_analytics(
        &con,
        d.path(),
        IngestStats {
            total_csv_rows: 1,
            inserted_rows: 1,
            window: None,
        },
        Some(1796004000.0),
    );
    assert!(built.is_ok());
    assert!(
        d.path()
            .join("analytics")
            .join("sessions")
            .join("token-analytics-latest.json")
            .is_file()
    );
}
