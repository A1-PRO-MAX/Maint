//! Migrated external unit/contract tests for `maint-sessions` (zero `#[cfg(test)]` in `src/`).

#[cfg(feature = "sqlite-sessions")]
mod antigravity_protobuf_db {
    use maint_sessions::protobuf_sessions::protobuf_db::*;
    use std::collections::HashSet;
    use std::path::Path;

    #[test]
    fn gateway_cache_helpers_match_fallback_paths_and_sqlite_session_keys() {
        let tf_path = r"C:\Users\demo\.gemini\antigravity-cli\brain\u1\.system_generated\logs\transcript_full.jsonl";
        let db_path = Path::new(r"C:\Users\demo\.local\share\opencode\opencode.db");
        let mut stems = HashSet::new();
        stems.insert(sha256_hex_str(tf_path));
        stems.insert(sha256_hex_str(&format!("{}#ses_42", db_path.display())));

        assert!(gateway_cache_matches_any(
            &stems,
            [
                r"C:\Users\demo\.gemini\antigravity-cli\conversations\u1.db",
                tf_path
            ]
        ));
        assert!(!gateway_cache_matches_any(&stems, ["", "missing.db"]));
        assert!(gateway_cache_matches_sqlite_session(
            &stems, db_path, "ses_42"
        ));
        assert!(!gateway_cache_matches_sqlite_session(
            &stems,
            db_path,
            "ses_other"
        ));
    }

    #[test]
    fn pb_fuzz_seed_regression_smoke() {
        let seeds: &[&[u8]] = &[
            b"",
            b"\x00",
            b"\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01",
            b"\x08\x96\x01\x12\xff\xff\xff\x0f",
            b"\x0e\x0f\x16\x17",
            b"\x12\x0ahello\x00\xff\xfe",
        ];
        for raw in seeds {
            let _ = parse_agy_step_pb(raw, true);
            let _ = maint_sessions::protobuf_sessions::brain::check_pb_pinned(raw);
        }
    }
}

#[cfg(feature = "sqlite-sessions")]
mod antigravity_transcript_distill {
    use maint_sessions::core::{SubagentDescriptorMeta, WorkspaceNormCfg};
    use maint_sessions::protobuf_sessions::protobuf_db::AgyDbMetrics;
    use maint_sessions::protobuf_sessions::transcript_distill::*;

    #[test]
    fn extract_tool_call_artifacts_unpacks_agy_fast_and_strips_rtk_prefix() {
        let mut paths = Vec::new();
        let mut cmds = Vec::new();

        let apply_args = serde_json::json!({
            "cwd": "D:/src/Maint",
            "edits": [
                { "path": "crates/domain/maint-core/src/lib.rs" },
                { "path": "crates/apps/maint-cli/src/main.rs" }
            ],
            "verify": "rtk err cargo test --workspace"
        });
        extract_tool_call_artifacts(
            "mcp_agy-fast_fast_apply_edits",
            Some(&apply_args),
            &mut paths,
            &mut cmds,
        );

        let check_args = serde_json::json!({
            "commands": [
                { "name": "clippy", "command": "rtk cargo clippy" },
                { "name": "gate", "command": "npm run review:gate" }
            ]
        });
        extract_tool_call_artifacts(
            "mcp_agy-fast_fast_run_checks",
            Some(&check_args),
            &mut paths,
            &mut cmds,
        );

        assert!(paths.iter().any(|p| p.contains("maint-core/src/lib.rs")));
        assert!(paths.iter().any(|p| p.contains("maint-cli/src/main.rs")));
        assert!(cmds.iter().any(|c| c == "cargo test --workspace"));
        assert!(cmds.iter().any(|c| c == "cargo clippy"));
        assert!(cmds.iter().any(|c| c == "npm run review:gate"));
    }

    #[test]
    fn distill_antigravity_db_fallback_extracts_steps_without_transcript() {
        let Ok(td) = tempfile::tempdir() else { return };
        let db_path = td.path().join("db-only.db");
        let distill_gz = td.path().join("distilled").join("db-only.json.gz");
        let Ok(con) = rusqlite::Connection::open(&db_path) else {
            return;
        };
        assert!(con
            .execute_batch(
                "CREATE TABLE steps(idx INTEGER, step_type INTEGER, status INTEGER, metadata BLOB, error_details BLOB, task_details BLOB, step_payload BLOB);"
            )
            .is_ok());
        // Protobuf field 2 (len-delimited string): tag = (2 << 3) | 2 = 0x12
        let msg = b"Fix WAL zero-byte lock blocking WOF in crates/maint-win32/src/wof.rs";
        let mut pb = vec![0x12, msg.len() as u8];
        pb.extend_from_slice(msg);
        assert!(con
            .execute(
                "INSERT INTO steps(idx, step_type, status, metadata, error_details, task_details, step_payload) VALUES (1, 14, 1, NULL, NULL, NULL, ?1)",
                rusqlite::params![pb],
            )
            .is_ok());
        drop(con);

        let db_m = AgyDbMetrics {
            steps: 1,
            ..Default::default()
        };
        let ws_norm = WorkspaceNormCfg::default();
        let sub_meta = SubagentDescriptorMeta {
            type_name: "research".to_owned(),
            role_label: "DB Analyst".to_owned(),
            state: "SUBAGENT_STATE_COMPLETED".to_owned(),
            spawn_step_index: 12,
        };
        let res = distill_antigravity_db_fallback(
            &db_path,
            TranscriptDistillInput {
                agent_name: "antigravity",
                uid: "u-db-only",
                is_sub: true,
                eff_ts: 1_764_800_000.0,
                tr_path: &td.path().join("missing-transcript.jsonl"),
                distill_gz: &distill_gz,
                db_m: &db_m,
                sm_title: "Fix WAL zero-byte lock",
                sm_parent_id: "root-parent-1",
                sm_workspaces: &[r"D:\src\Maint".to_owned()],
                sm_step_count: 1,
                eff_in_tok: 120,
                eff_out_tok: 40,
                eff_cache_tok: 800,
                eff_reqs: 1,
                noise_keywords: &[],
                workspace_norm: &ws_norm,
                subagent_meta: Some(&sub_meta),
                wire_map: None,
            },
        );
        assert!(res.is_some());
        assert!(distill_gz.is_file());
        if let Some(out) = res {
            assert_eq!(out.digest.role, "subagent");
            assert_eq!(out.digest.parent_id, "root-parent-1");
            assert_eq!(out.digest.subagent_meta, Some(sub_meta));
            assert!(!out.digest.dialogue.is_empty());
        }
    }
}

#[cfg(feature = "sqlite-sessions")]
mod archive {
    use maint_core::config::ArchiveVaultCfg;
    use maint_core::sync::sha256_bytes_raw;
    use maint_sessions::archive::*;
    use std::fs;

    #[test]
    fn fastcdc_zstd_seal_and_lossless_restore_roundtrip() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let out_dir = td.path().join("out");
        let sess_dir = td.path().join("raw_session");
        let _ = fs::create_dir_all(&sess_dir);

        // Construct realistic repetitive session payloads (~180 KB) so FastCDC & Zstd dictionary both exercise deduplication.
        let preamble = "{\"role\":\"system\",\"content\":\"UNIVERSAL ENGINEERING GOVERNANCE RULES AND CONTEXT TEMPLATE\"}\n";
        let mut s1 = String::new();
        let mut s2 = String::new();
        for i in 0..400 {
            s1.push_str(preamble);
            s1.push_str(&format!(
                "{{\"role\":\"assistant\",\"step\":{i},\"text\":\"verified step outcome OK\"}}\n"
            ));
            s2.push_str(preamble);
            s2.push_str(&format!(
                "{{\"role\":\"assistant\",\"step\":{i},\"text\":\"verified step outcome OK\"}}\n"
            ));
        }
        let f1 = sess_dir.join("transcript.jsonl");
        let f2 = sess_dir.join("transcript_copy.jsonl");
        assert!(fs::write(&f1, s1.as_bytes()).is_ok());
        assert!(fs::write(&f2, s2.as_bytes()).is_ok());
        let expected_h1 = sha256_bytes_raw(s1.as_bytes());
        let expected_h2 = sha256_bytes_raw(s2.as_bytes());

        let cfg = ArchiveVaultCfg::default();
        let rec = seal_cold_session(
            &SealColdSessionOpts {
                out_dir: &out_dir,
                agent: "agent-alpha",
                session_id: "sess-roundtrip-01",
                sources: &[f1.clone(), f2.clone()],
                cfg: &cfg,
                remove_originals: true,
                verify_after_seal: true,
            },
            |_| false,
        );
        assert!(rec.is_ok(), "seal failed: {rec:?}");
        let Ok(sealed) = rec else { return };
        assert_eq!(sealed.file_count, 2);
        assert!(
            sealed.dedup_saved_bytes > 0,
            "expected FastCDC dedup across duplicate chunks"
        );
        assert!(sealed.packed_bytes < sealed.raw_bytes / 4);
        assert!(sealed.removed_originals);
        assert!(!f1.exists());
        assert!(!f2.exists());

        let rest = restore_cold_session(&out_dir, &sealed.archive_id, false, true, |_| false);
        assert!(rest.is_ok(), "restore failed: {rest:?}");
        let Ok(restored) = rest else { return };
        assert_eq!(restored.files_restored, 2);
        assert!(restored.verified_sha256);
        assert_eq!(
            fs::read(&f1).map(|b| sha256_bytes_raw(&b)).ok(),
            Some(expected_h1)
        );
        assert_eq!(
            fs::read(&f2).map(|b| sha256_bytes_raw(&b)).ok(),
            Some(expected_h2)
        );
    }

    #[test]
    fn maintpk3_rejects_legacy_maintpk2_and_honors_verify_after_seal_flag() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let v2_path = td.path().join("legacy.maintpack");
        assert!(fs::write(&v2_path, b"MAINTPK2{\"legacy\":true}").is_ok());
        let mut f = fs::File::open(&v2_path).ok();
        let err = f.as_mut().map(read_v3_pack_manifest);
        assert!(matches!(err, Some(Err(_))));

        let out_dir = td.path().join("out");
        let src_file = td.path().join("trace.jsonl");
        assert!(fs::write(&src_file, "{\"role\":\"user\",\"text\":\"hi\"}\n").is_ok());
        let cfg = ArchiveVaultCfg::default();
        let unverified = seal_cold_session(
            &SealColdSessionOpts {
                out_dir: &out_dir,
                agent: "agent-alpha",
                session_id: "sess-noverify",
                sources: &[src_file],
                cfg: &cfg,
                remove_originals: false,
                verify_after_seal: false,
            },
            |_| false,
        );
        assert!(unverified.is_ok(), "unverified seal failed: {unverified:?}");
        if let Ok(rec) = unverified {
            assert!(!rec.verified_after_seal);
            assert!(!rec.removed_originals);
            assert_eq!(
                verify_v3_pack_file_streaming(std::path::Path::new(&rec.pack_path))
                    .ok()
                    .map(|m| m.zlib_level),
                Some(9)
            );
        }
    }

    #[test]
    fn collector_collect_subtrees_flag_controls_deep_reclaim_candidates_and_line_reader_unifies() {
        use maint_core::FastHashMap;
        use maint_sessions::core::WorkspaceNormCfg;
        use maint_sessions::line_reader::{ExtractedText, extract_content_text};
        use maint_sessions::protobuf_sessions::{
            AntigravityCollectCtx, collect_antigravity_family,
        };
        use serde::Deserialize;
        use std::collections::HashSet;

        let val =
            serde_json::json!([{"text": "alpha"}, "beta", {"type": "input_text", "text": "gamma"}]);
        let via_helper = extract_content_text(Some(&val));
        let via_visitor = ExtractedText::deserialize(&val)
            .map(|e| e.0)
            .unwrap_or_default();
        assert_eq!(via_helper, via_visitor);
        assert_eq!(via_helper, "alpha\nbeta\ngamma");

        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let base = td.path().join("pb-store");
        let uid = "12345678-1234-1234-1234-1234567890ab";
        let scratch = base.join("brain").join(uid).join("scratch");
        assert!(fs::create_dir_all(&scratch).is_ok());
        let art_file = scratch.join("artifact.bin");
        assert!(fs::write(&art_file, vec![7u8; 4096]).is_ok());
        let ten_days_ago =
            std::time::SystemTime::now() - std::time::Duration::from_secs(10 * 86_400);
        if let Ok(f) = fs::File::options().write(true).open(&art_file) {
            let _ = f.set_modified(ten_days_ago);
        }

        let gob = HashSet::new();
        let mp = HashSet::new();
        let dist = td.path().join("dist");
        let ledger = FastHashMap::default();
        let ws_norm = WorkspaceNormCfg::default();
        let cfg = maint_core::config::AgentStorageGovCfg::default();

        let mut cache_off = FastHashMap::default();
        let mut ctx_off = AntigravityCollectCtx {
            agent_name: "agent-alpha",
            base_dir: &base,
            bin_dir: None,
            mode: "audit",
            hot_days: 3,
            policy_cfg: &cfg,
            noise_keywords: &[],
            gob_stems: &gob,
            mp_distill_ids: &mp,
            distilled_root: &dist,
            db_cache: &mut cache_off,
            active_conv: "",
            ledger_sess_map: &ledger,
            workspace_norm: &ws_norm,
            wire_map: None,
            collect_subtrees: false,
        };
        let (_rows_off, stats_off) = collect_antigravity_family(&mut ctx_off);
        assert!(stats_off.candidates.brain_scratch_dirs.is_empty());

        let mut cache_on = FastHashMap::default();
        let mut ctx_on = AntigravityCollectCtx {
            agent_name: "agent-alpha",
            base_dir: &base,
            bin_dir: None,
            mode: "audit",
            hot_days: 3,
            policy_cfg: &cfg,
            noise_keywords: &[],
            gob_stems: &gob,
            mp_distill_ids: &mp,
            distilled_root: &dist,
            db_cache: &mut cache_on,
            active_conv: "",
            ledger_sess_map: &ledger,
            workspace_norm: &ws_norm,
            wire_map: None,
            collect_subtrees: true,
        };
        let (_rows_on, stats_on) = collect_antigravity_family(&mut ctx_on);
        assert_eq!(stats_on.candidates.brain_scratch_dirs.len(), 1);
    }
}

#[cfg(feature = "sqlite-sessions")]
mod catalog {
    use maint_core::FastHashMap;
    use maint_sessions::catalog::*;
    use maint_sessions::core::DistilledDigest;
    use maint_sessions::core::DistilledTokens;
    use std::collections::BTreeMap;
    use tempfile::tempdir;

    #[test]
    fn catalog_runs_lru_fts5_and_exports_ir() {
        let Ok(td) = tempdir() else { return };
        let out = td.path();
        let Ok(mut con) = open_sessions_catalog(out) else {
            return;
        };
        let mut seed_cache = FastHashMap::default();
        for k in ["k1", "k2", "k3"] {
            seed_cache.insert(
                k.to_owned(),
                DbCacheEntry::Distill(Box::new(DistillCacheEntry {
                    ver: 3,
                    eff_ts: 0.0,
                    signal_score: 0,
                    kind_hint: String::new(),
                    workspace: String::new(),
                    is_sub: None,
                    parent_id: None,
                    subagent_meta: None,
                    steps: None,
                    title: None,
                })),
            );
        }
        assert!(save_parse_cache_lru(&mut con, &seed_cache, 600).is_ok());
        let Ok(mut cache) = load_parse_cache_lru(&con, 100) else {
            return;
        };
        assert_eq!(cache.len(), 3);
        cache.insert(
            "k4".to_owned(),
            DbCacheEntry::Distill(Box::new(DistillCacheEntry {
                ver: 3,
                eff_ts: 0.0,
                signal_score: 0,
                kind_hint: String::new(),
                workspace: String::new(),
                is_sub: None,
                parent_id: None,
                subagent_meta: None,
                steps: None,
                title: None,
            })),
        );
        assert!(save_parse_cache_lru(&mut con, &cache, 600).is_ok());

        let row = maint_sessions::protobuf_sessions::SessionIndexRow {
            agent: "codex".to_owned(),
            id: "sess-fts-01".to_owned(),
            role: "root".to_owned(),
            workspace: r"R:\CODE\demo".to_owned(),
            title: "Fix NTFS WOF WAL thrashing bug".to_owned(),
            logical_mb: 12.5,
            physical_mb: 4.2,
            signal_score: 92,
            ..Default::default()
        };
        let mut extra = BTreeMap::new();
        extra.insert(
            ("codex".to_owned(), "sess-fts-01".to_owned()),
            (
                r"C:\Users\u\.codex\sessions\s.jsonl".to_owned(),
                "Lzx".to_owned(),
            ),
        );
        assert_eq!(
            upsert_session_catalog_rows(&mut con, &[row], &extra).ok(),
            Some(1)
        );
        let digest = DistilledDigest {
            schema: 3,
            agent: "codex".to_owned(),
            id: "sess-fts-01".to_owned(),
            role: "root".to_owned(),
            parent_id: String::new(),
            workspace: r"R:\CODE\demo".to_owned(),
            title: "Fix NTFS WOF WAL thrashing bug".to_owned(),
            last_modified_ts: 1_764_800_000.0,
            step_count: 10,
            transcript_lines: 20,
            requests: 5,
            models: vec![],
            tokens: DistilledTokens {
                in_tok: 1000,
                out_tok: 200,
                cache: 500,
            },
            top_tools: BTreeMap::new(),
            headings: vec!["WAL guard".to_owned()],
            file_paths: vec!["crates/maint-win32/src/wof.rs".to_owned()],
            symbols: vec!["sqlite_has_active_sidecar".to_owned()],
            commands: vec!["cargo test".to_owned()],
            kind_hint: "bugfix".to_owned(),
            signal_score: 92,
            user_head: vec!["Stop WOF from locking active WAL DBs".to_owned()],
            conclusions: vec!["Added FSCTL_GET_EXTERNAL_BACKING and WAL guard".to_owned()],
            dialogue: vec![],
            errors_count: 0,
            errors_sample: vec![],
            ..Default::default()
        };
        assert!(upsert_digest_fts(&con, &digest).is_ok());

        let hits =
            search_sessions_fts(&con, "sqlite_has_active_sidecar", None, 10).unwrap_or_default();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].session_id, "sess-fts-01");
        assert_eq!(hits[0].workspace, r"R:\CODE\demo");

        let ir_path = maint_core::config::OutPaths::new(out).sessions_ir_jsonl();
        assert_eq!(export_normalized_ir_jsonl(&con, &ir_path).ok(), Some(1));
        assert!(ir_path.is_file());

        // Regression test: `last_modified_ts` stored as SQLite REAL must deserialize cleanly.
        let ro_res = open_sessions_catalog_readonly(out);
        assert!(ro_res.is_ok());
        if let Ok(ro_con) = ro_res {
            let cold = list_active_cold_candidates(&ro_con, 10).unwrap_or_default();
            assert_eq!(cold.len(), 1);
            assert_eq!(cold[0].session_id, "sess-fts-01");
            assert!(cold[0].last_modified_ts.parse::<f64>().is_ok());

            // Regression test: WOF skip cache matches exact (mtime_ns, size_bytes).
            let dummy = out.join("high-entropy.bin");
            record_wof_skip(&con, &dummy, 123_456, 8192, "not_beneficial");
            assert!(is_wof_skip_cached(&ro_con, &dummy, 123_456, 8192));
            assert!(!is_wof_skip_cached(&ro_con, &dummy, 123_457, 8192));
        }
    }

    #[test]
    fn backfill_missing_fts_indexes_historical_distilled_gz_and_marks_reclaimed() {
        let Ok(td) = tempdir() else { return };
        let out = td.path();
        let Ok(mut con) = open_sessions_catalog(out) else {
            return;
        };
        let bf_gz = out
            .join("distilled")
            .join("claude")
            .join("backfill-01.json.gz");
        let bf_dig = DistilledDigest {
            schema: 3,
            agent: "claude".to_owned(),
            id: "backfill-01".to_owned(),
            role: "subagent".to_owned(),
            parent_id: "root-01".to_owned(),
            workspace: r"R:\CODE\demo".to_owned(),
            title: "SubAgent orphan cleanup verification".to_owned(),
            conclusions: vec!["Verified unique marker SUBAGENT_BACKFILL_TOKEN_99".to_owned()],
            ..Default::default()
        };
        assert!(maint_sessions::core::write_distilled_gz(&bf_dig, &bf_gz).is_ok());
        let bf_row = maint_sessions::protobuf_sessions::SessionIndexRow {
            agent: "claude".to_owned(),
            id: "backfill-01".to_owned(),
            role: "subagent".to_owned(),
            parent_id: "root-01".to_owned(),
            distilled_path: bf_gz.display().to_string(),
            ..Default::default()
        };
        let extra = BTreeMap::new();
        assert_eq!(
            upsert_session_catalog_rows(&mut con, &[bf_row], &extra).ok(),
            Some(1)
        );
        assert_eq!(fts_coverage_stats(&con).ok(), Some((1, 0)));
        assert_eq!(
            backfill_missing_fts_from_distilled(&mut con, 32).ok(),
            Some(1)
        );
        assert_eq!(fts_coverage_stats(&con).ok(), Some((1, 1)));
        let bf_hits =
            search_sessions_fts(&con, "SUBAGENT_BACKFILL_TOKEN_99", None, 10).unwrap_or_default();
        assert_eq!(bf_hits.len(), 1);
        assert_eq!(bf_hits[0].session_id, "backfill-01");
        assert_eq!(
            mark_sessions_reclaimed(
                &mut con,
                &[("claude".to_owned(), "backfill-01".to_owned())],
                "reclaimed"
            )
            .ok(),
            Some(1)
        );
    }

    #[test]
    fn session_hot_types_respect_compact_layout_budgets() {
        use maint_sessions::core::{CompactTurn, ToolCallSummary};
        use maint_sessions::protobuf_sessions::protobuf_db::SessionIndexRow;
        assert!(
            std::mem::size_of::<DbCacheEntry>() <= 64,
            "DbCacheEntry regressed to {} B",
            std::mem::size_of::<DbCacheEntry>()
        );
        assert!(
            std::mem::size_of::<SessionIndexRow>() <= 296,
            "SessionIndexRow regressed to {} B",
            std::mem::size_of::<SessionIndexRow>()
        );
        assert!(
            std::mem::size_of::<NormalizedSessionIrRow>() <= 280,
            "NormalizedSessionIrRow regressed to {} B",
            std::mem::size_of::<NormalizedSessionIrRow>()
        );
        assert!(
            std::mem::size_of::<ToolCallSummary>() <= 64,
            "ToolCallSummary regressed to {} B",
            std::mem::size_of::<ToolCallSummary>()
        );
        assert!(
            std::mem::size_of::<CompactTurn>() <= 96,
            "CompactTurn regressed to {} B",
            std::mem::size_of::<CompactTurn>()
        );
    }

    #[test]
    fn db_cache_entry_bin_tlv_roundtrips_all_variants_and_rejects_truncation() {
        let cases = [
            DbCacheEntry::Distill(Box::new(DistillCacheEntry {
                ver: 5,
                eff_ts: 1_700_000_000.0,
                signal_score: 42,
                kind_hint: "code".to_owned(),
                workspace: "r:/code".to_owned(),
                is_sub: Some(false),
                parent_id: None,
                subagent_meta: None,
                steps: Some(9),
                title: Some("demo".to_owned()),
            })),
            DbCacheEntry::CodexTokens(CodexTokenCacheEntry {
                size: 4096,
                mtime_sec: 1_700_000_123.5,
                in_tok: 100,
                out: 50,
                cache: 25,
                reqs: 3,
            }),
            DbCacheEntry::StaticDir(StaticDirCacheEntry {
                mtime_ns: 987_654_321,
                ts: 1_700_000_200.0,
                stats: maint_sessions::protobuf_sessions::CachedDirStats::default(),
            }),
            DbCacheEntry::BrainWalk(Box::new(BrainWalkCacheEntry {
                sig: "sig-abc".to_owned(),
                ts: 1_700_000_300.0,
                st: maint_sessions::protobuf_sessions::brain::BrainWalkResult::default(),
            })),
            DbCacheEntry::AgyDb(Box::new(
                maint_sessions::protobuf_sessions::protobuf_db::AgyDbMetrics {
                    mtime_ns: 111_222_333,
                    size: 8192,
                    in_tokens: 500,
                    out_tokens: 200,
                    cache_tokens: 100,
                    steps: 7,
                    ..Default::default()
                },
            )),
            DbCacheEntry::Other(serde_json::json!({"custom": true, "n": 7})),
        ];
        let mut buf = Vec::new();
        for expected in cases {
            expected.encode_bin_v1(&mut buf);
            let parsed = DbCacheEntry::decode_bin_v1(&buf);
            assert_eq!(parsed, Some(expected));
            // Every strict prefix truncation must fail closed with `None` and zero panic.
            for cut in 0..buf.len() {
                assert!(DbCacheEntry::decode_bin_v1(&buf[..cut]).is_none());
            }
        }
    }
}

mod core_redact {
    use maint_sessions::core::redact::*;

    #[test]
    fn compact_dialogue_counts_unicode_chars_not_utf8_bytes() {
        // 200 CJK chars = 600 UTF-8 bytes each; 10 distinct turns = 2,000 chars (< max_total_chars = 2500).
        // Under the legacy byte counter, 10 * 600 = 6000 > 2500 would over-prune CJK turns.
        let tail: String = std::iter::repeat_n('测', 199).collect();
        let distinct_prefix = ['一', '二', '三', '四', '五', '六', '七', '八', '九', '十'];
        let raw: Vec<RawTurn> = (0..10)
            .map(|i| RawTurn {
                role: if i % 2 == 0 { "user" } else { "agent" }.to_owned(),
                text: format!("{}{tail}", distinct_prefix[i]),
                ..Default::default()
            })
            .collect();
        let out = compact_dialogue_turns(&raw, 48, 2500);
        assert_eq!(out.len(), 10);
        assert!(
            out.iter()
                .all(|t| t.text.as_deref().map_or(0, |s| s.chars().count()) == 200)
        );
    }

    #[test]
    fn byte_scanners_preserve_redaction_media_and_artifact_extraction() {
        assert_eq!(
            redact_query_secrets("https://x.test/a?TOKEN=abc123&ok=1"),
            "https://x.test/a?TOKEN=[REDACTED]&ok=1"
        );
        assert_eq!(
            redact_secret_text("https://x.test/a?sig=abc123&ok=1   extra", 120, true),
            "https://x.test/a?sig=[REDACTED]&ok=1 extra"
        );
        assert_eq!(
            strip_media_bloat("pre ![shot](DATA:IMAGE/png;base64,AAAA) <IMG src=\"x\"/> post"),
            "pre [image-omitted] [image-omitted] post"
        );
        let b64 = "A".repeat(40);
        let uri = format!("prefix data:application/octet-stream/raw;base64,{b64} suffix");
        assert_eq!(
            strip_media_bloat(&uri),
            "prefix [base64-media-omitted] suffix"
        );
        assert_eq!(
            strip_boilerplate("<foo>skip</foo><USER_REQUEST>\n  hello\n</USER_REQUEST>"),
            "hello"
        );
        assert_eq!(strip_boilerplate("a\n\n\n\nb <tag>mid</tag>"), "a\n\nb");

        let mut wps = Vec::new();
        for_each_win_path("file:///R:/CODE/repo/a.rs and C:\\Temp\\b.txt)", |p| {
            wps.push(p.to_owned())
        });
        assert_eq!(wps, vec!["R:/CODE/repo/a.rs", "C:\\Temp\\b.txt"]);

        let mut hdrs = Vec::new();
        for_each_md_heading("## Architecture  \n#### Details\n# Ignore\n", |h| {
            hdrs.push(h.to_owned())
        });
        assert_eq!(hdrs, vec!["Architecture", "Details"]);

        let mut files = Vec::new();
        for_each_rel_file("crates/maint-core/src/lib.rs and https://x/y.rs", |f| {
            files.push(f.to_owned())
        });
        assert_eq!(files, vec!["crates/maint-core/src/lib.rs", "x/y.rs"]);

        let mut syms = Vec::new();
        for_each_symbol_err("CON-SEC-01 E0308 AuthService run-gate.ps1", |s| {
            syms.push(s.to_owned())
        });
        assert_eq!(
            syms,
            vec!["CON-SEC-01", "E0308", "AuthService", "run-gate.ps1"]
        );
    }
}

#[cfg(feature = "sqlite-sessions")]
mod other_desktop_agents {
    use maint_sessions::desktop_agents::*;
    use maint_sessions::protobuf_sessions::sha256_hex_str;
    use std::collections::HashSet;

    #[test]
    fn misc_light_agent_counts_magpie_gob_in_session_subdirs_ignoring_plugins() {
        let Ok(td) = tempfile::tempdir() else { return };
        let base = td.path().join(".claude");
        let sess_dir = base.join("projects").join("demo");
        let plug_dir = base.join("plugins").join("cache");
        assert!(std::fs::create_dir_all(&sess_dir).is_ok());
        assert!(std::fs::create_dir_all(&plug_dir).is_ok());

        let sess_file = sess_dir.join("s1.jsonl");
        let plug_file = plug_dir.join("manifest.jsonl");
        assert!(std::fs::write(&sess_file, "{}\n").is_ok());
        assert!(std::fs::write(&plug_file, "{}\n").is_ok());

        let mut stems = HashSet::new();
        stems.insert(sha256_hex_str(&sess_file.display().to_string()));
        stems.insert(sha256_hex_str(&plug_file.display().to_string()));

        let (rows, stats) = collect_misc_light_agent("claude", &base, 3, &stems);
        assert_eq!(stats.gateway_cache_matched, 1);
        assert!(rows.first().is_some_and(|r| r.gateway_cache));
    }
}

#[cfg(feature = "sqlite-sessions")]
mod other_sqlite_agents {
    use maint_core::FastHashMap;
    use maint_sessions::core::WorkspaceNormCfg;
    use maint_sessions::protobuf_sessions::sha256_hex_str;
    use maint_sessions::sqlite_agents::*;
    use std::collections::HashSet;

    #[test]
    fn sqlite_collector_matches_magpie_calls_v15_composite_key() {
        let Ok(td) = tempfile::tempdir() else { return };
        let base = td.path().join("zcode");
        let db_dir = base.join("cli").join("db");
        assert!(std::fs::create_dir_all(&db_dir).is_ok());
        let dbp = db_dir.join("db.sqlite");
        let Ok(con) = rusqlite::Connection::open(&dbp) else {
            return;
        };
        assert!(con
            .execute_batch(
                "CREATE TABLE session (id TEXT PRIMARY KEY, directory TEXT, title TEXT, parent_id TEXT, time_updated INTEGER, time_archived INTEGER);
                 INSERT INTO session VALUES ('ses_hit', 'R:/CODE/app', 'matched session', '', 1796000000000, NULL);
                 INSERT INTO session VALUES ('ses_miss', 'R:/CODE/app', 'unmatched session', '', 1796000000000, NULL);",
            )
            .is_ok());
        drop(con);

        let mut gob_stems = HashSet::new();
        gob_stems.insert(sha256_hex_str(&format!("{}#ses_hit", dbp.display())));
        let mut mp_ids = HashSet::new();
        mp_ids.insert("ses_hit".to_owned());

        let mut db_cache = FastHashMap::default();
        let ledger = FastHashMap::default();
        let ws_norm = WorkspaceNormCfg::default();
        let dist = td.path().join("distilled");
        let mut ctx = SqliteAgentCtx {
            agent_name: "zcode",
            base_dir: &base,
            db_rel: "cli/db/db.sqlite",
            extra_cache_dirs: &[],
            rollout_dir: None,
            mode: "audit",
            hot_days: 3,
            comp_days: 3,
            noise_keywords: &[],
            gob_stems: &gob_stems,
            mp_distill_ids: &mp_ids,
            distilled_root: &dist,
            db_cache: &mut db_cache,
            ledger_sess_map: &ledger,
            workspace_norm: &ws_norm,
        };

        let (rows, stats) = collect_sqlite_opencode_or_zcode(&mut ctx);
        assert_eq!(stats.sessions, 2);
        assert_eq!(stats.gateway_cache_matched, 1);
        let hit_row = rows.iter().find(|r| r.id == "ses_hit");
        let miss_row = rows.iter().find(|r| r.id == "ses_miss");
        assert!(hit_row.is_some_and(|r| r.gateway_cache && r.gateway_distilled));
        assert!(miss_row.is_some_and(|r| !r.gateway_cache && !r.gateway_distilled));
    }
}

#[cfg(feature = "sqlite-sessions")]
mod sqlite_maint {
    use maint_sessions::sqlite_maint::*;
    use rusqlite::Connection;

    #[test]
    fn sqlite_maint_inspects_fragmentation_and_vacuums_when_approved() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let db_path = td.path().join("ledger.sqlite");
        {
            let con = Connection::open(&db_path);
            assert!(con.is_ok());
            if let Ok(c) = con {
                assert!(c
                    .execute_batch(
                        "PRAGMA journal_mode=WAL; CREATE TABLE items(id INTEGER PRIMARY KEY, body TEXT);"
                    )
                    .is_ok());
                for i in 0..800 {
                    assert!(
                        c.execute(
                            "INSERT INTO items(id, body) VALUES (?1, ?2)",
                            rusqlite::params![i, "x".repeat(512)]
                        )
                        .is_ok()
                    );
                }
                assert!(c.execute("DELETE FROM items WHERE id >= 80", []).is_ok());
            }
        }

        let dry = inspect_and_vacuum_sqlite(&SqliteMaintOpts {
            db_path: db_path.clone(),
            min_freelist_pct: 20.0,
            min_wal_bytes: 4 * 1024 * 1024,
            dry_run: true,
        });
        assert!(dry.is_ok());
        if let Ok(d) = dry {
            assert!(!d.vacuumed);
            assert!(
                d.before_freelist_pct >= 20.0,
                "expected high fragmentation, got {}",
                d.before_freelist_pct
            );
        }

        let live = inspect_and_vacuum_sqlite(&SqliteMaintOpts {
            db_path,
            min_freelist_pct: 20.0,
            min_wal_bytes: 4 * 1024 * 1024,
            dry_run: false,
        });
        assert!(live.is_ok(), "vacuum failed: {live:?}");
        if let Ok(l) = live {
            assert!(l.vacuumed);
            assert!(
                l.reclaimed_bytes > 0,
                "expected reclaimed bytes > 0 (before={}, after={}, wal={})",
                l.before_bytes,
                l.after_bytes,
                l.wal_bytes
            );
            assert_eq!(l.after_freelist_pct, 0.0);
        }
    }

    #[test]
    fn prune_sqlite_event_table_deletes_only_events_and_keeps_sessions() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let dbp = td.path().join("opencode.db");
        let Ok(con) = rusqlite::Connection::open(&dbp) else {
            return;
        };
        assert!(
            con.execute_batch(
                "CREATE TABLE session (id TEXT PRIMARY KEY, title TEXT);
                 CREATE TABLE event (id INTEGER PRIMARY KEY, payload TEXT);
                 INSERT INTO session VALUES ('ses_1', 'keep me');
                 INSERT INTO event (payload) VALUES ('evt_a'), ('evt_b');",
            )
            .is_ok()
        );
        drop(con);

        let dry = prune_sqlite_event_table(&dbp, true);
        assert!(dry.is_ok());
        if let Ok((cnt, _, _, ok)) = dry {
            assert_eq!(cnt, 2);
            assert!(ok);
        }

        let exec = prune_sqlite_event_table(&dbp, false);
        assert!(exec.is_ok());
        if let Ok((cnt, _, _, ok)) = exec {
            assert_eq!(cnt, 2);
            assert!(ok);
        }

        let Ok(verify_con) = rusqlite::Connection::open(&dbp) else {
            return;
        };
        let ev_left: i64 = verify_con
            .query_row("SELECT COUNT(*) FROM event", [], |r| r.get(0))
            .unwrap_or(-1);
        let sess_left: i64 = verify_con
            .query_row("SELECT COUNT(*) FROM session", [], |r| r.get(0))
            .unwrap_or(-1);
        assert_eq!(ev_left, 0);
        assert_eq!(sess_left, 1);
    }
}

#[cfg(feature = "sqlite-sessions")]
mod usage_ledger_ingest {
    use maint_sessions::usage_ledger::ingest::*;
    use rusqlite::Connection;

    #[test]
    fn ingest_usage_csv_preserves_call_key_and_parses_fast_and_offset_ts() {
        let Ok(con) = Connection::open_in_memory() else {
            return;
        };
        assert!(con.execute_batch(DDL_SQL).is_ok());
        let csv = "\u{FEFF}time,source,agent,model,provider,session,input_tokens,output_tokens,cache_write_tokens,cache_read_tokens,reasoning_tokens,cost_usd,credits,duration_ms,ttft_ms,status,error\n\
    2026-12-07T12:34:56.25Z,gateway,Codex,\"gpt-5.4\",openai,S1,100,20,0,50,5,0.01,0,320,80,200,false\n\
    2026-02-28T23:59:59+09:00,proxy,Gemini,gemini-2.5,\"google,vertex\",\"sess \"\"q\"\"\",10,20,1,2,3,0.0,0,100,10,ok,\n";
        let stats = ingest_usage_csv(&con, csv).ok();
        assert_eq!(stats.as_ref().map(|s| s.total_csv_rows), Some(2));
        assert_eq!(stats.as_ref().map(|s| s.inserted_rows), Some(2));
        let re = ingest_usage_csv(&con, csv).ok();
        assert_eq!(re.as_ref().map(|s| s.inserted_rows), Some(0));

        let expected_key = maint_core::sha256_hex_bytes(
            b"gateway|2026-12-07T12:34:56.25Z|codex|gpt-5.4|s1|100|20|0|50|5|320|200",
        );
        let row1: std::result::Result<(String, String, String, f64, i64), _> = con.query_row(
            "SELECT call_key, day, month, epoch, is_error FROM api_calls WHERE session='s1'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        );
        assert!(row1.is_ok());
        if let Ok((ck, day, month, ep, err)) = row1 {
            assert_eq!(ck, expected_key);
            assert_eq!(day, "2026-12-07");
            assert_eq!(month, "2026-12");
            assert!((ep - 1796646896.25).abs() < 1e-4);
            assert_eq!(err, 0);
        }
    }

    #[test]
    fn compact_api_calls_preserves_all_time_and_model_totals() {
        let Ok(con) = Connection::open_in_memory() else {
            return;
        };
        assert!(con.execute_batch(DDL_SQL).is_ok());
        assert!(con
            .execute(
                "INSERT INTO api_calls(call_key,ts,epoch,day,month,source,agent,model,provider,session,input_tokens,output_tokens,cost_usd) VALUES ('old1','2026-01-01T00:00:00Z',1000.0,'2026-01-01','2026-01','magpie','codex','gpt-5','openai','s1',100,50,1.5)",
                [],
            )
            .is_ok());
        assert!(con
            .execute(
                "INSERT INTO api_calls(call_key,ts,epoch,day,month,source,agent,model,provider,session,input_tokens,output_tokens,cost_usd) VALUES ('new1','2026-12-08T00:00:00Z',1796688000.0,'2026-12-08','2026-12','magpie','codex','gpt-5','openai','s2',200,80,2.5)",
                [],
            )
            .is_ok());
        let deleted = compact_api_calls_before_days(&con, 30, Some(1796688000.0)).ok();
        assert_eq!(deleted, Some(1));
        let all_reqs: i64 = con
            .query_row(
                "SELECT (SELECT COUNT(*) FROM api_calls) + COALESCE((SELECT SUM(requests) FROM api_calls_rollups), 0)",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        assert_eq!(all_reqs, 2);

        // STRICT, WITHOUT ROWID daily projection must match combined totals and enforce column types.
        let strict_rows: i64 = con
            .query_row(
                "SELECT COALESCE(SUM(requests), 0) FROM ledger_daily_strict_rollups WHERE agent='codex'",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        assert_eq!(strict_rows, 2);
        let bad_type = con.execute(
            "INSERT INTO ledger_daily_strict_rollups(day, agent, requests, error_requests, total_tokens, cost_usd) VALUES ('2026-12-09', 'codex', 'not-an-int', 0, 0, 0.0)",
            [],
        );
        assert!(
            bad_type.is_err(),
            "STRICT table must reject non-INTEGER text in requests column"
        );
    }
}

#[cfg(feature = "sqlite-sessions")]
mod usage_ledger_queries {
    use maint_sessions::usage_ledger::ingest::open_ledger;
    use maint_sessions::usage_ledger::queries::query_all_window_stats;
    use rusqlite::{Connection, params};

    struct RefWinStats {
        requests: i64,
        error_requests: i64,
        in_tokens: i64,
        cost_usd: f64,
    }

    fn query_window_stats(con: &Connection, min_epoch: f64) -> rusqlite::Result<RefWinStats> {
        con.query_row(
            "SELECT COUNT(*), COALESCE(SUM(CASE WHEN is_error=1 THEN 1 ELSE 0 END),0), \
             COALESCE(SUM(input_tokens),0), COALESCE(SUM(cost_usd),0.0) \
             FROM api_calls WHERE epoch >= ?1",
            params![min_epoch],
            |r| {
                Ok(RefWinStats {
                    requests: r.get(0)?,
                    error_requests: r.get(1)?,
                    in_tokens: r.get(2)?,
                    cost_usd: r.get(3)?,
                })
            },
        )
    }

    #[test]
    fn single_pass_window_query_matches_individual_window_queries() {
        let Ok(td) = tempfile::tempdir() else { return };
        let Ok(con) = open_ledger(&td.path().join("ledger.sqlite")) else {
            return;
        };
        let now = 1_800_000_000.0_f64;
        let samples = [
            (
                "k1",
                now - 3600.0,
                "2026-11-30",
                "2026-11",
                100i64,
                20i64,
                300i64,
                0.01,
                0i64,
            ),
            (
                "k2",
                now - 3.0 * 86_400.0,
                "2026-11-27",
                "2026-11",
                200,
                40,
                500,
                0.02,
                1,
            ),
            (
                "k3",
                now - 15.0 * 86_400.0,
                "2026-11-15",
                "2026-11",
                400,
                80,
                900,
                0.04,
                0,
            ),
            (
                "k4",
                now - 45.0 * 86_400.0,
                "2026-10-16",
                "2026-10",
                800,
                160,
                1000,
                0.08,
                0,
            ),
        ];
        for (k, ep, day, mo, it, ot, cr, cost, err) in samples {
            assert!(con
                .execute(
                    "INSERT INTO api_calls (call_key, ts, epoch, day, month, source, agent, model, provider, session, input_tokens, output_tokens, cache_read_tokens, cost_usd, is_error) \
                     VALUES (?1, 't', ?2, ?3, ?4, 'gw', 'agy', 'm', 'p', 's1', ?5, ?6, ?7, ?8, ?9)",
                    params![k, ep, day, mo, it, ot, cr, cost, err],
                )
                .is_ok());
        }
        let Ok(all_res) = query_all_window_stats(
            &con,
            now - 30.0 * 86_400.0,
            now - 7.0 * 86_400.0,
            now - 86_400.0,
        ) else {
            return;
        };
        let ref_all = query_window_stats(&con, 0.0).ok();
        let ref_30d = query_window_stats(&con, now - 30.0 * 86_400.0).ok();
        let ref_7d = query_window_stats(&con, now - 7.0 * 86_400.0).ok();
        let ref_24h = query_window_stats(&con, now - 86_400.0).ok();
        assert_eq!(
            all_res.all_time.requests,
            ref_all.as_ref().map_or(-1, |x| x.requests)
        );
        assert_eq!(
            all_res.all_time.in_tokens,
            ref_all.as_ref().map_or(-1, |x| x.in_tokens)
        );
        assert_eq!(
            all_res.last30d.requests,
            ref_30d.as_ref().map_or(-1, |x| x.requests)
        );
        assert_eq!(
            all_res.last7d.error_requests,
            ref_7d.as_ref().map_or(-1, |x| x.error_requests)
        );
        assert_eq!(
            all_res.last24h.in_tokens,
            ref_24h.as_ref().map_or(-1, |x| x.in_tokens)
        );
        assert!(
            (all_res.last30d.cost_usd - ref_30d.as_ref().map_or(0.0, |x| x.cost_usd)).abs() < 1e-6
        );
    }
}
