//! Bare-metal `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` ART-inspired flat-arena
//! compressed segment radix trie (`CompactUriRadixTrie`) and Kleene 3-valued prefix policy
//! (`KleenePrefixPolicy`) for O(L) URI/path longest-prefix dispatch and subtree pruning.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Ordering;

use crate::arena::{PathStyle, StringInterner, SymId};

/// Kleene 3-valued verdict returned by [`KleenePrefixPolicy::evaluate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KleeneVerdict {
    Allow,
    Deny,
    Unmatched,
}

#[derive(Debug, Clone, Copy)]
struct RadixEdge {
    seg: SymId,
    child_node: u32,
}

#[derive(Debug, Clone)]
struct RadixNode<V> {
    edge_start: u32,
    edge_len: u32,
    value: Option<V>,
}

/// Contiguous flat-arena compressed segment prefix trie (`O(L)` longest-prefix match,
/// zero pointer chasing, cache-friendly sorted child edge slices).
#[derive(Debug, Clone)]
pub struct CompactUriRadixTrie<V> {
    interner: StringInterner,
    nodes: Vec<RadixNode<V>>,
    edges: Vec<RadixEdge>,
    case_sensitive: bool,
}

impl<V: Clone> Default for CompactUriRadixTrie<V> {
    fn default() -> Self {
        Self::new(true)
    }
}

struct BuildNode<V> {
    value: Option<V>,
    children: Vec<(SymId, usize)>,
}

/// Mutable builder compiling a set of `(prefix, value)` entries into a flat [`CompactUriRadixTrie`].
pub struct CompactUriRadixBuilder<V> {
    interner: StringInterner,
    nodes: Vec<BuildNode<V>>,
    style: PathStyle,
}

impl<V: Clone> CompactUriRadixBuilder<V> {
    #[must_use]
    pub fn new(style: PathStyle) -> Self {
        Self {
            interner: StringInterner::with_capacity(256, 32),
            nodes: vec![BuildNode {
                value: None,
                children: Vec::new(),
            }],
            style,
        }
    }

    /// Insert or update a prefix entry using `merge` when an identical prefix already exists.
    pub fn insert_with(&mut self, prefix: &str, val: V, merge: impl FnOnce(&mut V, V)) {
        let mut cur = 0usize;
        let mut scratch = String::new();
        for_each_normalized_segment(prefix, self.style, &mut scratch, |seg| {
            let sym = self.interner.intern(seg);
            if let Some(&(_, next_idx)) = self.nodes[cur].children.iter().find(|&&(s, _)| s == sym)
            {
                cur = next_idx;
            } else {
                let next_idx = self.nodes.len();
                self.nodes.push(BuildNode {
                    value: None,
                    children: Vec::new(),
                });
                self.nodes[cur].children.push((sym, next_idx));
                cur = next_idx;
            }
        });
        if let Some(existing) = self.nodes[cur].value.as_mut() {
            merge(existing, val);
        } else {
            self.nodes[cur].value = Some(val);
        }
    }

    /// Insert a prefix entry, overwriting any previous value at the exact same prefix.
    pub fn insert(&mut self, prefix: &str, val: V) {
        self.insert_with(prefix, val, |dst, src| *dst = src);
    }

    /// Freeze into a contiguous, cache-friendly immutable [`CompactUriRadixTrie`].
    #[must_use]
    pub fn build(mut self) -> CompactUriRadixTrie<V> {
        let total_edges: usize = self.nodes.iter().map(|n| n.children.len()).sum();
        let mut flat_nodes = Vec::with_capacity(self.nodes.len());
        let mut flat_edges = Vec::with_capacity(total_edges);
        for node in &mut self.nodes {
            node.children.sort_unstable_by_key(|&(sym, _)| sym);
            let edge_start = u32::try_from(flat_edges.len()).unwrap_or(u32::MAX);
            let edge_len = u32::try_from(node.children.len()).unwrap_or(u32::MAX);
            for &(seg, child_idx) in &node.children {
                flat_edges.push(RadixEdge {
                    seg,
                    child_node: u32::try_from(child_idx).unwrap_or(u32::MAX),
                });
            }
            flat_nodes.push(RadixNode {
                edge_start,
                edge_len,
                value: node.value.take(),
            });
        }
        CompactUriRadixTrie {
            interner: self.interner,
            nodes: flat_nodes,
            edges: flat_edges,
            case_sensitive: self.style.case_sensitive,
        }
    }
}

impl<V: Clone> CompactUriRadixTrie<V> {
    #[must_use]
    pub fn new(case_sensitive: bool) -> Self {
        Self {
            interner: StringInterner::default(),
            nodes: vec![RadixNode {
                edge_start: 0,
                edge_len: 0,
                value: None,
            }],
            edges: Vec::new(),
            case_sensitive,
        }
    }

    #[must_use]
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    #[must_use]
    pub fn edge_count(&self) -> usize {
        self.edges.len()
    }

    #[inline]
    fn find_child(&self, node_idx: usize, sym: SymId) -> Option<usize> {
        let node = self.nodes.get(node_idx)?;
        let start = node.edge_start as usize;
        let len = node.edge_len as usize;
        let slice = self.edges.get(start..start.saturating_add(len))?;
        if len <= 8 {
            for e in slice {
                if e.seg == sym {
                    return Some(e.child_node as usize);
                }
            }
            None
        } else {
            slice
                .binary_search_by(|e| e.seg.cmp(&sym))
                .ok()
                .map(|pos| slice[pos].child_node as usize)
        }
    }

    /// Return the value of the longest matching segment prefix of `input` in `O(L)` time.
    #[must_use]
    pub fn longest_prefix_match(&self, input: &str, style: PathStyle) -> Option<&V> {
        let eff_style = PathStyle {
            case_sensitive: self.case_sensitive,
            ..style
        };
        let mut cur = 0usize;
        let mut best: Option<&V> = self.nodes.first().and_then(|n| n.value.as_ref());
        let mut scratch = String::new();
        let mut stopped = false;
        for_each_normalized_segment(input, eff_style, &mut scratch, |seg| {
            if stopped {
                return;
            }
            let Some(sym) = self.interner.get(seg) else {
                stopped = true;
                return;
            };
            let Some(next) = self.find_child(cur, sym) else {
                stopped = true;
                return;
            };
            cur = next;
            if let Some(v) = self.nodes.get(cur).and_then(|n| n.value.as_ref()) {
                best = Some(v);
            }
        });
        best
    }

    /// Visit every matched prefix value along `input` from shallowest to deepest in `O(L)` time.
    pub fn visit_matching_prefixes(&self, input: &str, style: PathStyle, mut f: impl FnMut(&V)) {
        let eff_style = PathStyle {
            case_sensitive: self.case_sensitive,
            ..style
        };
        let mut cur = 0usize;
        if let Some(v) = self.nodes.first().and_then(|n| n.value.as_ref()) {
            f(v);
        }
        let mut scratch = String::new();
        let mut stopped = false;
        for_each_normalized_segment(input, eff_style, &mut scratch, |seg| {
            if stopped {
                return;
            }
            let Some(sym) = self.interner.get(seg) else {
                stopped = true;
                return;
            };
            let Some(next) = self.find_child(cur, sym) else {
                stopped = true;
                return;
            };
            cur = next;
            if let Some(v) = self.nodes.get(cur).and_then(|n| n.value.as_ref()) {
                f(v);
            }
        });
    }

    /// Return `true` when `input` matches any inserted prefix (or is strictly contained beneath one).
    #[must_use]
    pub fn has_any_prefix_match(&self, input: &str, style: PathStyle) -> bool {
        self.longest_prefix_match(input, style).is_some()
    }

    /// Return `true` when `prefix` matches either an inserted rule OR is an ancestor of at least
    /// one inserted rule (enabling branch-and-bound early subtree pruning during directory walks).
    #[must_use]
    pub fn subtree_may_contain_match(&self, dir_prefix: &str, style: PathStyle) -> bool {
        let eff_style = PathStyle {
            case_sensitive: self.case_sensitive,
            ..style
        };
        let mut cur = 0usize;
        if self.nodes.first().and_then(|n| n.value.as_ref()).is_some() {
            return true;
        }
        let mut scratch = String::new();
        let mut matched_rule = false;
        let mut diverged = false;
        for_each_normalized_segment(dir_prefix, eff_style, &mut scratch, |seg| {
            if matched_rule || diverged {
                return;
            }
            let Some(sym) = self.interner.get(seg) else {
                diverged = true;
                return;
            };
            let Some(next) = self.find_child(cur, sym) else {
                diverged = true;
                return;
            };
            cur = next;
            if self.nodes.get(cur).and_then(|n| n.value.as_ref()).is_some() {
                matched_rule = true;
            }
        });
        if matched_rule {
            return true;
        }
        if diverged {
            return false;
        }
        self.nodes
            .get(cur)
            .is_some_and(|n| n.value.is_some() || n.edge_len > 0)
    }
}

const FLAG_ALLOW: u8 = 1 << 0;
const FLAG_DENY: u8 = 1 << 1;

/// Compiled O(L) Kleene prefix policy where any `Deny` (protected) prefix strictly dominates
/// any `Allow` prefix along the entire ancestor chain (Forbid-Overrides-Permit).
#[derive(Debug, Clone)]
pub struct KleenePrefixPolicy {
    trie: CompactUriRadixTrie<u8>,
    style: PathStyle,
    protected_count: usize,
    allowed_count: usize,
}

impl KleenePrefixPolicy {
    /// Compile protected (`Deny`) and allowed (`Allow`) URI/path prefixes into a flat radix trie.
    #[must_use]
    pub fn compile<S: AsRef<str>>(
        protected_prefixes: &[S],
        allowed_prefixes: &[S],
        style: PathStyle,
    ) -> Self {
        let mut builder = CompactUriRadixBuilder::<u8>::new(style);
        let mut protected_count = 0usize;
        for p in protected_prefixes {
            let trimmed = p.as_ref().trim();
            if !trimmed.is_empty() {
                builder.insert_with(trimmed, FLAG_DENY, |dst, src| *dst |= src);
                protected_count += 1;
            }
        }
        let mut allowed_count = 0usize;
        for a in allowed_prefixes {
            let trimmed = a.as_ref().trim();
            if !trimmed.is_empty() {
                builder.insert_with(trimmed, FLAG_ALLOW, |dst, src| *dst |= src);
                allowed_count += 1;
            }
        }
        Self {
            trie: builder.build(),
            style,
            protected_count,
            allowed_count,
        }
    }

    #[must_use]
    pub const fn protected_count(&self) -> usize {
        self.protected_count
    }

    #[must_use]
    pub const fn allowed_count(&self) -> usize {
        self.allowed_count
    }

    /// Evaluate `target` in O(L) time under Forbid-Overrides-Permit semantics.
    #[must_use]
    pub fn evaluate(&self, target: &str) -> KleeneVerdict {
        let mut combined = 0u8;
        self.trie
            .visit_matching_prefixes(target, self.style, |&flags| {
                combined |= flags;
            });
        if (combined & FLAG_DENY) != 0 {
            KleeneVerdict::Deny
        } else if (combined & FLAG_ALLOW) != 0 {
            KleeneVerdict::Allow
        } else {
            KleeneVerdict::Unmatched
        }
    }

    /// Return `true` iff any ancestor prefix of `target` is marked protected (`Deny`).
    #[must_use]
    pub fn is_protected(&self, target: &str) -> bool {
        self.evaluate(target) == KleeneVerdict::Deny
    }
}

/// Deterministic segment normalizer supporting scheme URIs (`kern.vfs://a/b`), POSIX roots (`/etc`),
/// and platform paths honoring `style.sep`, `style.alt_sep`, and `style.case_sensitive`.
fn for_each_normalized_segment(
    raw: &str,
    style: PathStyle,
    scratch: &mut String,
    mut emit: impl FnMut(&str),
) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return;
    }
    let body = if let Some(delim) = find_scheme_delim(trimmed.as_bytes()) {
        let scheme = &trimmed[..delim];
        emit_case_folded(scheme, "://", style.case_sensitive, scratch, &mut emit);
        &trimmed[delim + 3..]
    } else if let Some(rest) = trimmed.strip_prefix('/') {
        emit("/");
        rest
    } else {
        trimmed
    };

    let bytes = body.as_bytes();
    let sep_b = style.sep as u8;
    let alt_b = style.alt_sep.map(|c| c as u8);
    let mut start = 0usize;
    let mut i = 0usize;
    while i <= bytes.len() {
        let is_sep = if i == bytes.len() {
            true
        } else {
            let b = bytes[i];
            b == sep_b || alt_b.is_some_and(|a| b == a) || b == b'/'
        };
        if is_sep {
            if i > start {
                let seg = &body[start..i];
                emit_case_folded(seg, "", style.case_sensitive, scratch, &mut emit);
            }
            start = i + 1;
        }
        i += 1;
    }
}

#[inline]
fn emit_case_folded(
    seg: &str,
    suffix: &str,
    case_sensitive: bool,
    scratch: &mut String,
    emit: &mut impl FnMut(&str),
) {
    if case_sensitive && suffix.is_empty() {
        emit(seg);
        return;
    }
    scratch.clear();
    if case_sensitive {
        scratch.push_str(seg);
    } else {
        for c in seg.chars() {
            scratch.push(c.to_ascii_lowercase());
        }
    }
    if !suffix.is_empty() {
        scratch.push_str(suffix);
    }
    emit(scratch.as_str());
}

#[inline]
const fn find_scheme_delim(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 3 {
        return None;
    }
    let mut i = 0usize;
    let limit = bytes.len() - 2;
    while i < limit {
        if bytes[i] == b':' && bytes[i + 1] == b'/' && bytes[i + 2] == b'/' {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Compare two URI/path strings lexicographically under `style` without heap allocation.
#[must_use]
pub fn cmp_path_style_str(a: &str, b: &str, style: PathStyle) -> Ordering {
    if style.case_sensitive {
        a.cmp(b)
    } else {
        a.bytes()
            .map(|x| x.to_ascii_lowercase())
            .cmp(b.bytes().map(|y| y.to_ascii_lowercase()))
    }
}
