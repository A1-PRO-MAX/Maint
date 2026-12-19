use super::probes::extract_frontmatter_desc_len;
use maint_core::math::round_n;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize)]
pub struct WorkspaceSkillItem {
    pub name: String,
    #[serde(rename = "mdBytes")]
    pub md_bytes: u64,
    #[serde(rename = "descChars")]
    pub desc_chars: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct DupPluginEntry {
    pub plugin: String,
    #[serde(rename = "dupRules")]
    pub dup_rules: bool,
    #[serde(rename = "dupSkills")]
    pub dup_skills: bool,
}

#[derive(Debug, Clone)]
pub struct WorkspaceContextFull {
    pub exists: bool,
    pub path: String,
    pub agents_md_bytes: u64,
    pub agents_md_kb: f64,
    pub skills_count: usize,
    pub skills_md_bytes: u64,
    pub skills_frontmatter_chars: usize,
    pub skills: Vec<WorkspaceSkillItem>,
    pub subagent_presets_count: usize,
    pub subagent_presets: Vec<String>,
    pub subagent_md_bytes: u64,
    pub duplicate_runtime_plugins: Vec<DupPluginEntry>,
    pub mcp_servers: Vec<String>,
}

#[must_use]
pub fn audit_workspace_context(ws_root: &Path) -> WorkspaceContextFull {
    let path_str = ws_root.display().to_string();
    if !ws_root.exists() {
        return WorkspaceContextFull {
            exists: false,
            path: path_str,
            agents_md_bytes: 0,
            agents_md_kb: 0.0,
            skills_count: 0,
            skills_md_bytes: 0,
            skills_frontmatter_chars: 0,
            skills: Vec::new(),
            subagent_presets_count: 0,
            subagent_presets: Vec::new(),
            subagent_md_bytes: 0,
            duplicate_runtime_plugins: Vec::new(),
            mcp_servers: Vec::new(),
        };
    }

    let agents_bytes = std::fs::metadata(ws_root.join("AGENTS.md"))
        .map(|m| m.len())
        .unwrap_or(0);
    let skills_dir = ws_root.join(".agents").join("skills");
    let mut skills = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&skills_dir) {
        let mut sdirs: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        sdirs.sort();
        for sdir in sdirs {
            let sk_md = sdir.join("SKILL.md");
            if let Ok(meta) = std::fs::metadata(&sk_md)
                && meta.is_file()
            {
                let name = sdir
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_owned();
                let md_bytes = meta.len();
                let desc_chars = extract_frontmatter_desc_len(&sk_md);
                skills.push(WorkspaceSkillItem {
                    name,
                    md_bytes,
                    desc_chars,
                });
            }
        }
    }

    let sub_dir = ws_root.join(".agents").join("subagents");
    let mut preset_names = Vec::new();
    if let Ok(cat) =
        maint_core::sync::read_json_no_bom::<Value>(&sub_dir.join("subagent-catalog.json"))
        && let Some(presets) = cat.get("presets").and_then(Value::as_object)
    {
        preset_names = presets.keys().cloned().collect();
        preset_names.sort();
    }
    let mut agent_md_bytes = 0u64;
    if let Ok(rd) = std::fs::read_dir(sub_dir.join("agents")) {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("md") {
                agent_md_bytes =
                    agent_md_bytes.saturating_add(ent.metadata().map(|m| m.len()).unwrap_or(0));
            }
        }
    }

    let mut dup_injections = Vec::new();
    let mut ws_mcp_set: BTreeSet<String> = BTreeSet::new();
    let plugins_dir = ws_root.join(".agents").join("plugins");
    if let Ok(rd) = std::fs::read_dir(&plugins_dir) {
        let mut pdirs: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        pdirs.sort();
        for pdir in pdirs {
            let dup_rules = pdir.join("rules").join("AGENTS.md").is_file();
            let dup_skills = pdir.join("skills").is_dir();
            let pname = pdir
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_owned();
            if dup_rules || dup_skills {
                dup_injections.push(DupPluginEntry {
                    plugin: pname,
                    dup_rules,
                    dup_skills,
                });
            }
            if let Ok(mc) =
                maint_core::sync::read_json_no_bom::<Value>(&pdir.join("mcp_config.json"))
                && let Some(m) = mc.get("mcpServers").and_then(Value::as_object)
            {
                for k in m.keys() {
                    ws_mcp_set.insert(k.clone());
                }
            }
        }
    }

    let skills_md_bytes = skills.iter().map(|s| s.md_bytes).sum();
    let skills_fm_chars = skills
        .iter()
        .map(|s| s.desc_chars + s.name.len() + 60)
        .sum();
    WorkspaceContextFull {
        exists: true,
        path: path_str,
        agents_md_bytes: agents_bytes,
        agents_md_kb: round_n(agents_bytes as f64 / 1024.0, 2),
        skills_count: skills.len(),
        skills_md_bytes,
        skills_frontmatter_chars: skills_fm_chars,
        skills,
        subagent_presets_count: preset_names.len(),
        subagent_presets: preset_names,
        subagent_md_bytes: agent_md_bytes,
        duplicate_runtime_plugins: dup_injections,
        mcp_servers: ws_mcp_set.into_iter().collect(),
    }
}
