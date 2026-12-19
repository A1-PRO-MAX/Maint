use super::super::redact::{
    for_each_md_heading, for_each_rel_file, for_each_symbol_err, redact_secret_text,
};
use super::workspace::decode_uri_or_path;
use maint_core::config::WorkspaceAliasCfg;
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

fn kind_header_ac() -> Option<&'static maint_core::AcPatternMatcher<u8>> {
    static AC: OnceLock<Option<maint_core::AcPatternMatcher<u8>>> = OnceLock::new();
    AC.get_or_init(|| {
        let items: &[(&str, u8)] = &[
            ("重构", 1 << 0),
            ("架构", 1 << 0),
            ("拆解", 1 << 0),
            ("管线", 1 << 0),
            ("设计", 1 << 0),
            ("schema", 1 << 0),
            ("architecture", 1 << 0),
            ("pipeline", 1 << 0),
            ("topology", 1 << 0),
            ("design", 1 << 0),
            ("规范", 1 << 1),
            ("契约", 1 << 1),
            ("红线", 1 << 1),
            ("治理", 1 << 1),
            ("convention", 1 << 1),
            ("contract", 1 << 1),
            ("governance", 1 << 1),
            ("rule", 1 << 1),
            ("陷阱", 1 << 2),
            ("误报", 1 << 2),
            ("绕过", 1 << 2),
            ("pitfall", 1 << 2),
            ("trap", 1 << 2),
            ("workaround", 1 << 2),
            ("防", 1 << 2),
            ("fix", 1 << 3),
            ("bug", 1 << 3),
            ("error", 1 << 3),
            ("traceback", 1 << 3),
            ("failed", 1 << 3),
            ("修复", 1 << 3),
            ("报错", 1 << 3),
            ("排查", 1 << 3),
            ("故障", 1 << 3),
            ("卡死", 1 << 3),
            ("方案", 1 << 4),
            ("选型", 1 << 4),
            ("决策", 1 << 4),
            ("plan", 1 << 4),
            ("decision", 1 << 4),
            ("strategy", 1 << 4),
        ];
        maint_core::AcPatternMatcher::build_ascii_ci(items.iter().copied())
    })
    .as_ref()
}

fn kind_body_ac() -> Option<&'static maint_core::AcPatternMatcher<u8>> {
    static AC: OnceLock<Option<maint_core::AcPatternMatcher<u8>>> = OnceLock::new();
    AC.get_or_init(|| {
        let items: &[(&str, u8)] = &[
            ("build", 1 << 0),
            ("cargo", 1 << 0),
            ("npm test", 1 << 0),
            ("traceback", 1 << 0),
            ("fix", 1 << 1),
            ("修复", 1 << 1),
            ("resolved", 1 << 1),
        ];
        maint_core::AcPatternMatcher::build_ascii_ci(items.iter().copied())
    })
    .as_ref()
}

#[derive(Debug, Clone)]
pub struct EngineeringArtifacts {
    pub headings: Vec<String>,
    pub file_paths: Vec<String>,
    pub symbols: Vec<String>,
    pub commands: Vec<String>,
    pub kind_hint: String,
    pub signal_score: u32,
    pub conclusions: Vec<String>,
    pub errors_count: usize,
    pub errors_sample: Vec<String>,
}

#[derive(Debug, Clone, Copy)]
pub struct ExtractArtifactsInput<'a> {
    pub aliases: &'a [WorkspaceAliasCfg],
    pub user_msgs: &'a [String],
    pub assistant_msgs: &'a [String],
    pub commands: &'a [String],
    pub raw_paths: &'a [String],
    pub workspace: &'a str,
    pub title: &'a str,
    pub errors: &'a [String],
    pub noise_keywords: &'a [String],
}

/// Extract headings, workspace-relative paths, domain symbols, signal score (0..100) and conclusions.
#[must_use]
pub fn extract_engineering_artifacts(inp: &ExtractArtifactsInput<'_>) -> EngineeringArtifacts {
    let &ExtractArtifactsInput {
        aliases,
        user_msgs,
        assistant_msgs,
        commands,
        raw_paths,
        workspace,
        title,
        errors,
        noise_keywords,
    } = inp;
    let mut all_parts: Vec<&str> = Vec::with_capacity(2 + user_msgs.len() + 6 + commands.len());
    all_parts.push(title);
    for u in user_msgs {
        all_parts.push(u);
    }
    let a_tail = assistant_msgs.len().saturating_sub(6);
    for a in &assistant_msgs[a_tail..] {
        all_parts.push(a);
    }
    for c in commands {
        all_parts.push(c);
    }
    let mut headings = Vec::new();
    let mut seen_h: HashSet<String> = HashSet::new();
    let h_start = assistant_msgs.len().saturating_sub(8);
    for am in &assistant_msgs[h_start..] {
        for_each_md_heading(am, |raw_h| {
            let h = redact_secret_text(raw_h, 100, true);
            if !h.is_empty() && seen_h.insert(h.to_ascii_lowercase()) && headings.len() < 12 {
                headings.push(h);
            }
        });
    }

    let mut fp_counts: HashMap<String, usize> = HashMap::new();
    let ws_low = workspace.replace('\\', "/").to_ascii_lowercase();
    let ws_trim = ws_low.trim_end_matches('/').to_owned();
    let mut strip_prefixes: Vec<String> = if !ws_trim.is_empty() && ws_trim != "(no-workspace)" {
        vec![ws_trim.clone()]
    } else {
        Vec::new()
    };
    for WorkspaceAliasCfg { from, to } in aliases {
        let to_norm = decode_uri_or_path(to).replace('\\', "/");
        if to_norm.trim_end_matches('/').eq_ignore_ascii_case(&ws_trim) {
            let from_norm = decode_uri_or_path(from)
                .replace('\\', "/")
                .trim_end_matches('/')
                .to_ascii_lowercase();
            if !from_norm.is_empty() {
                strip_prefixes.push(from_norm);
            }
        }
    }
    strip_prefixes.sort_by_key(|p| std::cmp::Reverse(p.len()));

    for rp in raw_paths {
        let mut n = decode_uri_or_path(rp).replace('\\', "/");
        let low_n = n.to_ascii_lowercase();
        if n.is_empty()
            || n.len() > 180
            || low_n.contains(".system_generated")
            || low_n.contains("/temp/")
            || low_n.ends_with("/brain")
        {
            continue;
        }
        for spfx in &strip_prefixes {
            if low_n == *spfx {
                n.clear();
                break;
            }
            if low_n.starts_with(spfx.as_str()) && low_n.as_bytes().get(spfx.len()) == Some(&b'/') {
                n = n[spfx.len() + 1..].to_owned();
                break;
            }
        }
        if !n.is_empty() && (n.contains('/') || n.contains('.')) {
            *fp_counts.entry(n).or_insert(0) += 1;
        }
    }
    for part in &all_parts {
        for_each_rel_file(part, |fp| {
            if !fp.starts_with("http") && !fp.to_ascii_lowercase().contains("brain/") {
                *fp_counts.entry(fp.to_owned()).or_insert(0) += 1;
            }
        });
    }
    let file_paths: Vec<String> = maint_core::select_top_k_unstable_by(fp_counts, 12, |a, b| {
        b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0))
    })
    .into_iter()
    .map(|(k, _)| k)
    .collect();

    let mut sym_counts: HashMap<String, usize> = HashMap::new();
    for part in &all_parts {
        for_each_symbol_err(part, |sym| {
            *sym_counts.entry(sym.to_owned()).or_insert(0) += 1;
        });
    }
    let symbols: Vec<String> = maint_core::select_top_k_unstable_by(sym_counts, 12, |a, b| {
        b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0))
    })
    .into_iter()
    .map(|(k, _)| k)
    .collect();

    let mut kind_mask = 0u8;
    if let Some(hdr_ac) = kind_header_ac() {
        kind_mask = hdr_ac.fold_overlapping(title.as_bytes(), kind_mask, |acc, bit| acc | bit);
        for h in headings.iter().take(6) {
            kind_mask = hdr_ac.fold_overlapping(h.as_bytes(), kind_mask, |acc, bit| acc | bit);
        }
        for u in user_msgs.iter().take(2) {
            kind_mask = hdr_ac.fold_overlapping(u.as_bytes(), kind_mask, |acc, bit| acc | bit);
        }
    }
    let kind_hint = if (kind_mask & (1 << 0)) != 0 {
        "architecture"
    } else if (kind_mask & (1 << 1)) != 0 {
        "convention"
    } else if (kind_mask & (1 << 2)) != 0 {
        "pitfall"
    } else if (kind_mask & (1 << 3)) != 0 {
        "build_fix"
    } else if (kind_mask & (1 << 4)) != 0 {
        "decision"
    } else {
        let body_mask = kind_body_ac().map_or(0u8, |b_ac| {
            all_parts.iter().fold(0u8, |acc, part| {
                b_ac.fold_overlapping(part.as_bytes(), acc, |m, bit| m | bit)
            })
        });
        if (body_mask & 0b11) == 0b11 {
            "build_fix"
        } else {
            "note"
        }
    }
    .to_owned();

    let mut conclusions: Vec<String> = Vec::new();
    let c_start = assistant_msgs.len().saturating_sub(5);
    let mut used_chars = 0usize;
    for am in assistant_msgs[c_start..].iter().rev() {
        let cleaned = redact_secret_text(am, 1400, false);
        let clen = cleaned.chars().count();
        if clen < 40 {
            continue;
        }
        if used_chars + clen > 2400 && !conclusions.is_empty() {
            break;
        }
        used_chars += clen;
        conclusions.push(cleaned);
    }
    conclusions.reverse();

    let mut score: i32 = 0;
    let ws_low_s = workspace.to_ascii_lowercase();
    let has_code_ws = !workspace.is_empty()
        && workspace != "(no-workspace)"
        && !ws_low_s.starts_with("(worktree:")
        && workspace.len() > 3
        && (workspace.contains('\\') || workspace.contains('/'));
    if has_code_ws {
        score += 25;
    }
    if user_msgs.len() >= 3 {
        score += 10;
    } else if !user_msgs.is_empty() {
        score += 5;
    }
    if used_chars >= 600 {
        score += 20;
    } else if used_chars >= 220 {
        score += 12;
    }
    let repo_files_cnt = file_paths
        .iter()
        .filter(|f| !f.to_ascii_lowercase().starts_with("users/"))
        .count();
    if repo_files_cnt >= 3 {
        score += 20;
    } else if repo_files_cnt >= 1 {
        score += 10;
    }
    if symbols.len() >= 2 {
        score += 15;
    } else if !symbols.is_empty() || commands.len() >= 2 {
        score += 8;
    }
    if headings.len() >= 2 {
        score += 10;
    } else if !headings.is_empty() {
        score += 5;
    }
    let hit_noise = if noise_keywords.is_empty() {
        static DEFAULT_NOISE_MATCHER: OnceLock<Option<maint_core::AcPatternMatcher<()>>> =
            OnceLock::new();
        DEFAULT_NOISE_MATCHER
            .get_or_init(|| {
                let kws: Vec<&str> = maint_core::config::default_agent_catalog_doc()
                    .default_noise_keywords
                    .iter()
                    .map(|k| k.trim())
                    .filter(|k| !k.is_empty())
                    .collect();
                if kws.is_empty() {
                    None
                } else {
                    maint_core::AcPatternMatcher::build_ascii_ci(kws.into_iter().map(|k| (k, ())))
                }
            })
            .as_ref()
            .is_some_and(|ac| all_parts.iter().any(|p| ac.is_match(p.as_bytes())))
    } else {
        maint_core::AcPatternMatcher::build_ascii_ci(
            noise_keywords
                .iter()
                .map(|k| k.trim())
                .filter(|k| !k.is_empty())
                .map(|k| (k, ())),
        )
        .is_some_and(|ac| all_parts.iter().any(|p| ac.is_match(p.as_bytes())))
    };
    if hit_noise {
        score = (score - 60).max(0);
    }

    EngineeringArtifacts {
        headings,
        file_paths,
        symbols,
        commands: commands
            .iter()
            .take(8)
            .map(|c| redact_secret_text(c, 160, true))
            .collect(),
        kind_hint,
        signal_score: score.min(100) as u32,
        conclusions,
        errors_count: errors.len(),
        errors_sample: errors
            .iter()
            .take(3)
            .map(|e| redact_secret_text(e, 200, true))
            .collect(),
    }
}
