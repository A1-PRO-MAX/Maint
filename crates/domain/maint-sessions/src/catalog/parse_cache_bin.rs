//! Compact versioned binary TLV codec (`MCB1`) and pure-`BLOB` SQLite LRU store for
//! `session_parse_cache` (eliminating per-row JSON parsing and intermediate AST allocations).

use super::parse_cache_wire::{
    BinReader, MAX_BIN_SLICE_ITEMS, push_opt_str, push_opt_tr, push_str, push_str_u64_u64_vec,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// Binary TLV header magic for compact `session_parse_cache` BLOB rows.
pub const PARSE_CACHE_BIN_MAGIC: [u8; 4] = *b"MCB1";

const TAG_DISTILL: u8 = 1;
const TAG_CODEX_TOKENS: u8 = 2;
const TAG_STATIC_DIR: u8 = 3;
const TAG_BRAIN_WALK: u8 = 4;
const TAG_AGY_DB: u8 = 5;
const TAG_OTHER_JSON: u8 = 6;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DistillCacheEntry {
    pub ver: u32,
    #[serde(default)]
    pub eff_ts: f64,
    #[serde(default)]
    pub signal_score: u32,
    #[serde(default)]
    pub kind_hint: String,
    #[serde(default)]
    pub workspace: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_sub: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subagent_meta: Option<crate::core::SubagentDescriptorMeta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub steps: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CodexTokenCacheEntry {
    pub size: u64,
    #[serde(rename = "mtimeSec")]
    pub mtime_sec: f64,
    #[serde(rename = "in")]
    pub in_tok: i64,
    pub out: i64,
    pub cache: i64,
    pub reqs: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StaticDirCacheEntry {
    #[serde(rename = "mtimeNs")]
    pub mtime_ns: u64,
    pub ts: f64,
    pub stats: crate::protobuf_sessions::CachedDirStats,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BrainWalkCacheEntry {
    pub sig: String,
    pub ts: f64,
    pub st: crate::protobuf_sessions::brain::BrainWalkResult,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(untagged)]
pub enum DbCacheEntry {
    Distill(Box<DistillCacheEntry>),
    CodexTokens(CodexTokenCacheEntry),
    StaticDir(StaticDirCacheEntry),
    BrainWalk(Box<BrainWalkCacheEntry>),
    AgyDb(Box<crate::protobuf_sessions::protobuf_db::AgyDbMetrics>),
    Other(Value),
}

impl DbCacheEntry {
    /// Encode into compact versioned binary TLV (`MCB1`) appending directly into reusable `out`.
    pub fn encode_bin_v1(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(&PARSE_CACHE_BIN_MAGIC);
        match self {
            Self::Distill(d) => {
                out.push(TAG_DISTILL);
                out.extend_from_slice(&d.ver.to_le_bytes());
                out.extend_from_slice(&d.eff_ts.to_bits().to_le_bytes());
                out.extend_from_slice(&d.signal_score.to_le_bytes());
                push_str(out, &d.kind_hint);
                push_str(out, &d.workspace);
                match d.is_sub {
                    None => out.push(0),
                    Some(false) => out.push(1),
                    Some(true) => out.push(2),
                }
                push_opt_str(out, d.parent_id.as_deref());
                match d.subagent_meta.as_ref() {
                    None => out.push(0),
                    Some(sm) => {
                        out.push(1);
                        push_str(out, &sm.type_name);
                        push_str(out, &sm.role_label);
                        push_str(out, &sm.state);
                        out.extend_from_slice(&(sm.spawn_step_index as u64).to_le_bytes());
                    }
                }
                match d.steps {
                    None => out.push(0),
                    Some(st) => {
                        out.push(1);
                        out.extend_from_slice(&(st as u64).to_le_bytes());
                    }
                }
                push_opt_str(out, d.title.as_deref());
            }
            Self::CodexTokens(c) => {
                out.push(TAG_CODEX_TOKENS);
                out.extend_from_slice(&c.size.to_le_bytes());
                out.extend_from_slice(&c.mtime_sec.to_bits().to_le_bytes());
                out.extend_from_slice(&c.in_tok.to_le_bytes());
                out.extend_from_slice(&c.out.to_le_bytes());
                out.extend_from_slice(&c.cache.to_le_bytes());
                out.extend_from_slice(&c.reqs.to_le_bytes());
            }
            Self::StaticDir(s) => {
                out.push(TAG_STATIC_DIR);
                out.extend_from_slice(&s.mtime_ns.to_le_bytes());
                out.extend_from_slice(&s.ts.to_bits().to_le_bytes());
                out.extend_from_slice(&s.stats.logical.to_le_bytes());
                out.extend_from_slice(&s.stats.physical.to_le_bytes());
                out.extend_from_slice(&s.stats.files.to_le_bytes());
                out.extend_from_slice(&s.stats.compressed_files.to_le_bytes());
                out.extend_from_slice(&s.stats.latest_mtime.to_bits().to_le_bytes());
            }
            Self::BrainWalk(b) => {
                out.push(TAG_BRAIN_WALK);
                push_str(out, &b.sig);
                out.extend_from_slice(&b.ts.to_bits().to_le_bytes());
                out.extend_from_slice(&b.st.logical.to_le_bytes());
                out.extend_from_slice(&b.st.physical.to_le_bytes());
                out.extend_from_slice(&b.st.files.to_le_bytes());
                out.extend_from_slice(&b.st.compressed_files.to_le_bytes());
                out.extend_from_slice(&b.st.latest_mtime.to_bits().to_le_bytes());
                push_str_u64_u64_vec(out, &b.st.scratch_targets);
                push_str_u64_u64_vec(out, &b.st.brain_scratch_dirs);
                push_str_u64_u64_vec(out, &b.st.shard_dirs);
                let cn = u32::try_from(b.st.chunks_dirs.len()).unwrap_or(u32::MAX);
                out.extend_from_slice(&cn.to_le_bytes());
                for (s, a, c, m) in b.st.chunks_dirs.iter().take(cn as usize) {
                    push_str(out, s);
                    out.extend_from_slice(&a.to_le_bytes());
                    out.extend_from_slice(&c.to_le_bytes());
                    out.extend_from_slice(&m.to_bits().to_le_bytes());
                }
                let mn = u32::try_from(b.st.media_files.len()).unwrap_or(u32::MAX);
                out.extend_from_slice(&mn.to_le_bytes());
                for (s, a, m) in b.st.media_files.iter().take(mn as usize) {
                    push_str(out, s);
                    out.extend_from_slice(&a.to_le_bytes());
                    out.extend_from_slice(&m.to_bits().to_le_bytes());
                }
                push_opt_tr(out, b.st.tr_json.as_ref());
                push_opt_tr(out, b.st.tr_full.as_ref());
                if b.st.subagent_descriptors.is_empty() {
                    out.push(0);
                } else {
                    out.push(1);
                    let json_b = serde_json::to_vec(&b.st.subagent_descriptors).unwrap_or_default();
                    let len = u32::try_from(json_b.len()).unwrap_or(u32::MAX);
                    out.extend_from_slice(&len.to_le_bytes());
                    out.extend_from_slice(&json_b[..len as usize]);
                }
            }
            Self::AgyDb(a) => {
                out.push(TAG_AGY_DB);
                out.extend_from_slice(&a.mtime_ns.to_le_bytes());
                out.extend_from_slice(&a.size.to_le_bytes());
                out.extend_from_slice(&a.in_tokens.to_le_bytes());
                out.extend_from_slice(&a.out_tokens.to_le_bytes());
                out.extend_from_slice(&a.cache_tokens.to_le_bytes());
                out.extend_from_slice(&(a.steps as u64).to_le_bytes());
                out.extend_from_slice(&a.exec_meta_bytes.to_le_bytes());
                let tn = u32::try_from(a.top_tools.len()).unwrap_or(u32::MAX);
                out.extend_from_slice(&tn.to_le_bytes());
                for (k, &v) in a.top_tools.iter().take(tn as usize) {
                    push_str(out, k);
                    out.extend_from_slice(&(v as u64).to_le_bytes());
                }
                let cn = u32::try_from(a.cmds.len()).unwrap_or(u32::MAX);
                out.extend_from_slice(&cn.to_le_bytes());
                for c in a.cmds.iter().take(cn as usize) {
                    push_str(out, c);
                }
            }
            Self::Other(val) => {
                out.push(TAG_OTHER_JSON);
                let json_b = serde_json::to_vec(val).unwrap_or_default();
                let len = u32::try_from(json_b.len()).unwrap_or(u32::MAX);
                out.extend_from_slice(&len.to_le_bytes());
                out.extend_from_slice(&json_b[..len as usize]);
            }
        }
    }

    /// Fail-closed, panic-free decoder for compact `MCB1` binary TLV slices.
    #[must_use]
    pub fn decode_bin_v1(bytes: &[u8]) -> Option<Self> {
        let mut r = BinReader::new(bytes);
        if r.take(4)? != PARSE_CACHE_BIN_MAGIC {
            return None;
        }
        let tag = r.read_u8()?;
        let entry = match tag {
            TAG_DISTILL => {
                let ver = r.read_u32()?;
                let eff_ts = r.read_f64()?;
                let signal_score = r.read_u32()?;
                let kind_hint = r.read_str()?;
                let workspace = r.read_str()?;
                let is_sub = match r.read_u8()? {
                    0 => None,
                    1 => Some(false),
                    2 => Some(true),
                    _ => return None,
                };
                let parent_id = r.read_opt_str()?;
                let subagent_meta = match r.read_u8()? {
                    0 => None,
                    1 => Some(crate::core::SubagentDescriptorMeta {
                        type_name: r.read_str()?,
                        role_label: r.read_str()?,
                        state: r.read_str()?,
                        spawn_step_index: usize::try_from(r.read_u64()?).ok()?,
                    }),
                    _ => return None,
                };
                let steps = match r.read_u8()? {
                    0 => None,
                    1 => Some(usize::try_from(r.read_u64()?).ok()?),
                    _ => return None,
                };
                let title = r.read_opt_str()?;
                Self::Distill(Box::new(DistillCacheEntry {
                    ver,
                    eff_ts,
                    signal_score,
                    kind_hint,
                    workspace,
                    is_sub,
                    parent_id,
                    subagent_meta,
                    steps,
                    title,
                }))
            }
            TAG_CODEX_TOKENS => Self::CodexTokens(CodexTokenCacheEntry {
                size: r.read_u64()?,
                mtime_sec: r.read_f64()?,
                in_tok: r.read_i64()?,
                out: r.read_i64()?,
                cache: r.read_i64()?,
                reqs: r.read_i64()?,
            }),
            TAG_STATIC_DIR => Self::StaticDir(StaticDirCacheEntry {
                mtime_ns: r.read_u64()?,
                ts: r.read_f64()?,
                stats: crate::protobuf_sessions::CachedDirStats {
                    logical: r.read_u64()?,
                    physical: r.read_u64()?,
                    files: r.read_u64()?,
                    compressed_files: r.read_u64()?,
                    latest_mtime: r.read_f64()?,
                },
            }),
            TAG_BRAIN_WALK => {
                let sig = r.read_str()?;
                let ts = r.read_f64()?;
                let logical = r.read_u64()?;
                let physical = r.read_u64()?;
                let files = r.read_u64()?;
                let compressed_files = r.read_u64()?;
                let latest_mtime = r.read_f64()?;
                let scratch_targets = r.read_str_u64_u64_vec()?;
                let brain_scratch_dirs = r.read_str_u64_u64_vec()?;
                let shard_dirs = r.read_str_u64_u64_vec()?;
                let cn = r.read_u32()? as usize;
                if cn > MAX_BIN_SLICE_ITEMS {
                    return None;
                }
                let mut chunks_dirs = Vec::with_capacity(cn);
                for _ in 0..cn {
                    chunks_dirs.push((r.read_str()?, r.read_u64()?, r.read_u64()?, r.read_f64()?));
                }
                let mn = r.read_u32()? as usize;
                if mn > MAX_BIN_SLICE_ITEMS {
                    return None;
                }
                let mut media_files = Vec::with_capacity(mn);
                for _ in 0..mn {
                    media_files.push((r.read_str()?, r.read_u64()?, r.read_f64()?));
                }
                let tr_json = r.read_opt_tr()?;
                let tr_full = r.read_opt_tr()?;
                let subagent_descriptors = match r.read_u8()? {
                    0 => Vec::new(),
                    1 => {
                        let len = r.read_u32()? as usize;
                        let jb = r.take(len)?;
                        maint_core::from_json_bytes(jb).ok()?
                    }
                    _ => return None,
                };
                Self::BrainWalk(Box::new(BrainWalkCacheEntry {
                    sig,
                    ts,
                    st: crate::protobuf_sessions::brain::BrainWalkResult {
                        logical,
                        physical,
                        files,
                        compressed_files,
                        latest_mtime,
                        scratch_targets,
                        brain_scratch_dirs,
                        shard_dirs,
                        chunks_dirs,
                        media_files,
                        tr_json,
                        tr_full,
                        subagent_descriptors,
                    },
                }))
            }
            TAG_AGY_DB => {
                let mtime_ns = r.read_u64()?;
                let size = r.read_u64()?;
                let in_tokens = r.read_i64()?;
                let out_tokens = r.read_i64()?;
                let cache_tokens = r.read_i64()?;
                let steps = usize::try_from(r.read_u64()?).ok()?;
                let exec_meta_bytes = r.read_u64()?;
                let tn = r.read_u32()? as usize;
                if tn > MAX_BIN_SLICE_ITEMS {
                    return None;
                }
                let mut top_tools = BTreeMap::new();
                for _ in 0..tn {
                    let k = r.read_str()?;
                    let v = usize::try_from(r.read_u64()?).ok()?;
                    top_tools.insert(k, v);
                }
                let cn = r.read_u32()? as usize;
                if cn > MAX_BIN_SLICE_ITEMS {
                    return None;
                }
                let mut cmds = Vec::with_capacity(cn);
                for _ in 0..cn {
                    cmds.push(r.read_str()?);
                }
                Self::AgyDb(Box::new(
                    crate::protobuf_sessions::protobuf_db::AgyDbMetrics {
                        mtime_ns,
                        size,
                        in_tokens,
                        out_tokens,
                        cache_tokens,
                        steps,
                        top_tools,
                        exec_meta_bytes,
                        cmds,
                    },
                ))
            }
            TAG_OTHER_JSON => {
                let len = r.read_u32()? as usize;
                let jb = r.take(len)?;
                Self::Other(maint_core::from_json_bytes(jb).ok()?)
            }
            _ => return None,
        };
        if r.pos() != bytes.len() {
            return None;
        }
        Some(entry)
    }

    #[inline]
    #[must_use]
    pub fn as_distill(&self) -> Option<&DistillCacheEntry> {
        match self {
            Self::Distill(d) => Some(d.as_ref()),
            _ => None,
        }
    }

    #[inline]
    #[must_use]
    pub fn as_codex_tokens(&self) -> Option<&CodexTokenCacheEntry> {
        match self {
            Self::CodexTokens(c) => Some(c),
            _ => None,
        }
    }

    #[inline]
    #[must_use]
    pub fn as_brain_walk(&self) -> Option<&BrainWalkCacheEntry> {
        match self {
            Self::BrainWalk(b) => Some(b.as_ref()),
            _ => None,
        }
    }

    #[inline]
    #[must_use]
    pub fn as_agy_db(&self) -> Option<&crate::protobuf_sessions::protobuf_db::AgyDbMetrics> {
        match self {
            Self::AgyDb(a) => Some(a.as_ref()),
            _ => None,
        }
    }
}
