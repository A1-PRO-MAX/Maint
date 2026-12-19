use super::TranscriptDistillInput;
use super::TranscriptDistillResult;
use crate::core::{
    DISTILL_SCHEMA_VERSION, DistilledDigest, DistilledTokens, ExtractArtifactsInput, RawTurn,
    compact_dialogue_turns, extract_engineering_artifacts, infer_workspace_from_texts_with,
    open_readonly_sqlite, redact_secret_text, strip_boilerplate, strip_media_bloat,
    summarize_tool_call, write_distilled_gz,
};
use crate::protobuf_sessions::protobuf_db::{
    PbFieldIter, PbWireValue, parse_agy_step_pb, parse_agy_step_pb_with_spec,
};
use serde_json::Value;
use std::path::Path;

fn collect_pb_utf8_snippets(blob: &[u8], out: &mut Vec<String>, depth: usize) {
    if depth > 4 || blob.is_empty() || out.len() >= 12 {
        return;
    }
    for (_fnum, val) in PbFieldIter::new(blob) {
        let PbWireValue::Bytes(sb) = val else {
            continue;
        };
        if sb.len() >= 20
            && sb.len() <= 8192
            && let Ok(s) = std::str::from_utf8(sb)
        {
            let ctrl_cnt = s
                .chars()
                .take(128)
                .filter(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
                .count();
            let trimmed = s.trim();
            let is_id_only = trimmed.len() <= 40
                && (maint_core::is_ascii_uuid(trimmed)
                    || trimmed
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() || b == b'-' || b == b'_'));
            if ctrl_cnt == 0 && !trimmed.is_empty() && !is_id_only {
                out.push(trimmed.to_owned());
                if out.len() >= 12 {
                    return;
                }
                continue;
            }
        }
        collect_pb_utf8_snippets(sb, out, depth + 1);
    }
}

/// Fallback Dialogue-V3 distiller reading SQLite `steps` when `transcript.jsonl` / `transcript_full.jsonl` are absent.
pub fn distill_antigravity_db_fallback(
    db_path: &Path,
    inp: TranscriptDistillInput<'_>,
) -> Option<TranscriptDistillResult> {
    let con = open_readonly_sqlite(
        db_path,
        maint_core::config::catalog::DEFAULT_SQLITE_READONLY_TIMEOUT_MS,
    )
    .ok()?;
    let mut user_msgs = Vec::new();
    let mut assistant_msgs = Vec::new();
    let mut errors = Vec::new();
    let mut tool_paths: Vec<String> = Vec::new();
    let mut tool_cmds: Vec<String> = Vec::new();
    let mut raw_turns: Vec<RawTurn> = Vec::new();
    let mut step_rows_cnt = 0usize;

    let mut stmt = con
        .prepare("SELECT step_type, status, metadata, error_details, task_details, step_payload FROM steps ORDER BY idx ASC")
        .ok()?;
    let mut rows = stmt.query([]).ok()?;
    while let Ok(Some(r)) = rows.next() {
        step_rows_cnt += 1;
        let step_type = r.get::<_, i64>(0).unwrap_or(0);
        let status_i = r.get::<_, i64>(1).unwrap_or(0);
        let meta_blob = r.get_ref(2).ok().and_then(|v| v.as_blob().ok());
        let err_blob = r.get_ref(3).ok().and_then(|v| v.as_blob().ok());
        let task_blob = r.get_ref(4).ok().and_then(|v| v.as_blob().ok());
        let payload_blob = r.get_ref(5).ok().and_then(|v| v.as_blob().ok());

        let mut pb_texts = Vec::new();
        if let Some(pb) = payload_blob {
            collect_pb_utf8_snippets(pb, &mut pb_texts, 0);
        }
        if let Some(tb) = task_blob {
            collect_pb_utf8_snippets(tb, &mut pb_texts, 0);
        }
        let mut err_texts = Vec::new();
        if let Some(eb) = err_blob {
            collect_pb_utf8_snippets(eb, &mut err_texts, 0);
        }
        let combined_pb = pb_texts.join("\n");
        let clean_txt = strip_boilerplate(&combined_pb);

        let mut t_sums = Vec::new();
        if let Some(mb) = meta_blob {
            let (_it, _ot, _ct, tool_name, cmd_str) = match inp.wire_map {
                Some(spec) => parse_agy_step_pb_with_spec(mb, true, spec),
                None => parse_agy_step_pb(mb, true),
            };
            if !cmd_str.is_empty() {
                if cmd_str.contains('\\') || cmd_str.contains('/') {
                    tool_paths.push(cmd_str.clone());
                } else {
                    tool_cmds.push(strip_cli_wrapper_prefixes(&cmd_str, &[]));
                }
            }
            if !tool_name.is_empty() {
                let arg_val = (!cmd_str.is_empty()).then_some(Value::String(cmd_str));
                t_sums.push(summarize_tool_call(&tool_name, arg_val.as_ref(), "", ""));
            }
        }
        let is_err = !err_texts.is_empty() || status_i == 4;
        if !err_texts.is_empty() {
            errors.push(strip_media_bloat(&err_texts.join(" | ")));
        }

        if step_type == 14 {
            if !clean_txt.is_empty() {
                user_msgs.push(redact_secret_text(&clean_txt, 450, true));
                raw_turns.push(RawTurn {
                    role: "user".to_owned(),
                    text: clean_txt,
                    ..Default::default()
                });
            }
        } else {
            if !clean_txt.is_empty() {
                assistant_msgs.push(clean_txt.clone());
            }
            if !clean_txt.is_empty() || !t_sums.is_empty() {
                raw_turns.push(RawTurn {
                    role: "agent".to_owned(),
                    text: clean_txt,
                    tools: t_sums,
                    has_error: is_err,
                    ..Default::default()
                });
            }
        }
    }

    if step_rows_cnt == 0 && inp.sm_title.trim().is_empty() {
        return None;
    }

    let mut texts_for_ws = user_msgs.clone();
    let a_tail = assistant_msgs.len().saturating_sub(6);
    texts_for_ws.extend(assistant_msgs[a_tail..].iter().cloned());
    texts_for_ws.extend(inp.db_m.cmds.iter().cloned());
    texts_for_ws.extend(tool_cmds.iter().cloned());
    let mut explicit_ws = inp.sm_workspaces.to_vec();
    explicit_ws.extend(tool_paths.iter().take(24).cloned());
    let (ws_can, mut raw_p) =
        infer_workspace_from_texts_with(&texts_for_ws, &explicit_ws, inp.workspace_norm);
    raw_p.extend(tool_paths);
    let mut merged_cmds = inp.db_m.cmds.clone();
    for tc in tool_cmds {
        if !merged_cmds.contains(&tc) {
            merged_cmds.push(tc);
        }
    }
    let art = extract_engineering_artifacts(&ExtractArtifactsInput {
        aliases: &inp.workspace_norm.aliases,
        user_msgs: &user_msgs,
        assistant_msgs: &assistant_msgs,
        commands: &merged_cmds,
        raw_paths: &raw_p,
        workspace: &ws_can,
        title: inp.sm_title,
        errors: &errors,
        noise_keywords: inp.noise_keywords,
    });
    let title_eff = {
        let t = redact_secret_text(inp.sm_title, 160, true);
        if !t.is_empty() {
            t
        } else if let Some(u0) = user_msgs.first() {
            redact_secret_text(u0, 110, true)
        } else {
            inp.uid.chars().take(12).collect()
        }
    };
    let digest = DistilledDigest {
        schema: DISTILL_SCHEMA_VERSION,
        agent: inp.agent_name.to_owned(),
        id: inp.uid.to_owned(),
        title: title_eff,
        role: if inp.is_sub { "subagent" } else { "root" }.to_owned(),
        parent_id: inp.sm_parent_id.to_owned(),
        workspace: ws_can.clone(),
        last_modified_ts: inp.eff_ts,
        step_count: if inp.db_m.steps > 0 {
            inp.db_m.steps
        } else {
            step_rows_cnt.max(inp.sm_step_count)
        },
        transcript_lines: step_rows_cnt,
        requests: inp.eff_reqs,
        models: Vec::new(),
        tokens: DistilledTokens {
            in_tok: inp.eff_in_tok,
            out_tok: inp.eff_out_tok,
            cache: inp.eff_cache_tok,
        },
        top_tools: inp.db_m.top_tools.clone(),
        headings: art.headings,
        file_paths: art.file_paths,
        symbols: art.symbols,
        commands: art.commands,
        kind_hint: art.kind_hint.clone(),
        signal_score: art.signal_score,
        user_head: user_msgs.into_iter().take(4).collect(),
        conclusions: art.conclusions,
        dialogue: compact_dialogue_turns(&raw_turns, 48, 24_000),
        errors_count: art.errors_count,
        errors_sample: art.errors_sample,
        subagent_meta: inp.subagent_meta.cloned(),
        subagent_rollups: Vec::new(),
    };
    write_distilled_gz(&digest, inp.distill_gz).ok()?;
    Some(TranscriptDistillResult {
        signal_score: art.signal_score,
        kind_hint: art.kind_hint,
        ws_canonical: ws_can,
        digest,
    })
}

fn strip_cli_wrapper_prefixes(cmd: &str, prefixes: &[&str]) -> String {
    let t = cmd.trim();
    let defaults = ["rtk err ", "rtk test ", "rtk bypass ", "rtk "];
    let list = if prefixes.is_empty() {
        &defaults[..]
    } else {
        prefixes
    };
    for pfx in list {
        if let Some(rest) = t.strip_prefix(pfx) {
            return rest.trim().to_owned();
        }
    }
    t.to_owned()
}

pub fn extract_tool_call_artifacts(
    name: &str,
    args_opt: Option<&Value>,
    paths_out: &mut Vec<String>,
    cmds_out: &mut Vec<String>,
) {
    let Some(obj) = args_opt.and_then(Value::as_object) else {
        return;
    };
    let push_path = |raw: &str, out: &mut Vec<String>| {
        let tr = raw.trim();
        if !tr.is_empty() && tr != "." && out.len() < 120 {
            out.push(tr.to_owned());
        }
    };
    let push_cmd = |raw: &str, out: &mut Vec<String>| {
        let clean = strip_cli_wrapper_prefixes(raw, &[]);
        if !clean.is_empty() && out.len() < 60 {
            out.push(clean);
        }
    };
    if let Some(cwd) = obj.get("cwd").and_then(Value::as_str) {
        push_path(cwd, paths_out);
    }
    for k in [
        "Path",
        "AbsolutePath",
        "TargetFile",
        "SearchPath",
        "path",
        "file",
    ] {
        if let Some(s) = obj.get(k).and_then(Value::as_str) {
            push_path(s, paths_out);
        }
    }
    for k in ["CommandLine", "command", "verify"] {
        if let Some(s) = obj.get(k).and_then(Value::as_str) {
            push_cmd(s, cmds_out);
        }
    }
    if name.contains("apply_edits") {
        if let Some(edits) = obj.get("edits").and_then(Value::as_array) {
            for ed in edits {
                // INTEROP_EXTERNAL: external assistant tool call edits vary between `path` and `Path`.
                if let Some(p) = ed
                    .get("path")
                    .or_else(|| ed.get("Path"))
                    .and_then(Value::as_str)
                {
                    push_path(p, paths_out);
                }
            }
        }
    } else if name.contains("batch_search") {
        if let Some(qs) = obj.get("queries").and_then(Value::as_array) {
            for q in qs {
                if let Some(p) = q.get("path").and_then(Value::as_str) {
                    push_path(p, paths_out);
                }
            }
        }
    } else if name.contains("run_checks") {
        if let Some(cmds) = obj.get("commands").and_then(Value::as_array) {
            for c in cmds {
                if let Some(s) = c
                    .get("command")
                    .or_else(|| c.as_str().map(|_| c))
                    .and_then(Value::as_str)
                {
                    push_cmd(s, cmds_out);
                }
            }
        }
    } else if name.contains("quick_outline") || name.contains("read_slices") {
        for key in ["paths", "outlines", "lineRanges"] {
            if let Some(arr) = obj.get(key).and_then(Value::as_array) {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        let p = if key == "lineRanges" {
                            if let Some(idx) = s.rfind(':') {
                                if idx > 2 { &s[..idx] } else { s }
                            } else {
                                s
                            }
                        } else {
                            s
                        };
                        push_path(p, paths_out);
                    }
                }
            }
        }
    }
}
