#[cfg(not(feature = "std"))]
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
#[cfg(feature = "std")]
use std::collections::HashMap;
#[cfg(feature = "std")]
use std::path::{Path, PathBuf};

#[cfg(feature = "std")]
use super::interner::U64PassBuild;
use super::interner::{StringInterner, SymId};

/// Compact handle identifying a node inside [`PathTrieArena`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PathNodeId(pub u32);

#[derive(Debug, Clone, Copy)]
struct PathNode {
    parent: u32,
    seg: SymId,
}

/// Open, OS-neutral path formatting & matching semantics (Windows, POSIX, or custom Rust-OS schemes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathStyle {
    pub sep: char,
    pub alt_sep: Option<char>,
    pub case_sensitive: bool,
    pub scheme_aware: bool,
}

impl PathStyle {
    pub const WINDOWS: Self = Self {
        sep: '\\',
        alt_sep: Some('/'),
        case_sensitive: false,
        scheme_aware: false,
    };
    pub const POSIX: Self = Self {
        sep: '/',
        alt_sep: None,
        case_sensitive: true,
        scheme_aware: false,
    };

    #[must_use]
    pub const fn custom_scheme(sep: char, case_sensitive: bool) -> Self {
        Self {
            sep,
            alt_sep: None,
            case_sensitive,
            scheme_aware: true,
        }
    }

    /// Derive an OS-neutral [`PathStyle`] from the active host separator character without OS `#[cfg]` branches.
    #[must_use]
    pub const fn for_separator(sep: char) -> Self {
        if sep == '\\' {
            Self::WINDOWS
        } else {
            Self::POSIX
        }
    }

    /// Derive an OS-neutral [`PathStyle`] from `host_sep`, upgrading to [`Self::WINDOWS`] when a
    /// path sample explicitly uses Windows backslash, extended-length (`\\?\`), or drive-letter (`C:`) syntax.
    #[must_use]
    pub fn for_path_hint(raw: &str, host_sep: char) -> Self {
        if host_sep == '\\' {
            return Self::WINDOWS;
        }
        let trimmed = raw.trim();
        let view = trimmed
            .strip_prefix(r"\\?\")
            .or_else(|| trimmed.strip_prefix("//?/"))
            .unwrap_or(trimmed);
        let b = view.as_bytes();
        if view.contains('\\') || (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':') {
            Self::WINDOWS
        } else {
            Self::POSIX
        }
    }

    /// Default bare-metal OS-neutral path style (`POSIX` `'/'` separator, case-sensitive).
    /// Host `std` callers derive their runtime style via [`Self::for_separator`].
    #[must_use]
    pub const fn native() -> Self {
        Self::POSIX
    }
}

#[cfg(feature = "std")]
type TrieChildrenMap = HashMap<(u32, u32), PathNodeId, U64PassBuild>;
#[cfg(not(feature = "std"))]
type TrieChildrenMap = BTreeMap<(u32, u32), PathNodeId>;

/// Prefix-compressed file path arena (`8 B` per path node + deduplicated directory segments).
#[derive(Debug, Default)]
pub struct PathTrieArena {
    interner: StringInterner,
    nodes: Vec<PathNode>,
    children: TrieChildrenMap,
}

impl PathTrieArena {
    #[must_use]
    pub fn with_capacity(paths_hint: usize) -> Self {
        #[cfg(feature = "std")]
        let children = HashMap::with_capacity_and_hasher(paths_hint, U64PassBuild::default());
        #[cfg(not(feature = "std"))]
        let children = BTreeMap::new();
        Self {
            interner: StringInterner::with_capacity(paths_hint.saturating_mul(16), paths_hint),
            nodes: Vec::with_capacity(paths_hint),
            children,
        }
    }

    pub fn push_child(&mut self, parent: Option<PathNodeId>, segment: &str) -> PathNodeId {
        let parent_raw = parent.map_or(u32::MAX, |p| p.0);
        let sym = self.interner.intern(segment);
        if let Some(&existing) = self.children.get(&(parent_raw, sym.0)) {
            return existing;
        }
        let Ok(raw_id) = u32::try_from(self.nodes.len()) else {
            return PathNodeId(u32::MAX - 1);
        };
        if raw_id == u32::MAX {
            return PathNodeId(u32::MAX - 1);
        }
        let id = PathNodeId(raw_id);
        self.nodes.push(PathNode {
            parent: parent_raw,
            seg: sym,
        });
        self.children.insert((parent_raw, sym.0), id);
        id
    }

    /// Insert a full or relative path under optional `base`, splitting cleanly on Windows/POSIX separators.
    #[cfg(feature = "std")]
    pub fn push_path(&mut self, base: Option<PathNodeId>, path: &Path) -> PathNodeId {
        let raw = path.to_string_lossy();
        self.push_path_str(base, &raw)
    }

    /// Zero-`PathBuf` string-slice path insertion honoring explicit [`PathStyle`] separators
    /// (preserves POSIX/Ring 0 literal backslashes when `style.alt_sep` is `None`).
    pub fn push_path_str_with_style(
        &mut self,
        base: Option<PathNodeId>,
        raw: &str,
        style: PathStyle,
    ) -> PathNodeId {
        let is_sep = |c: char| c == style.sep || style.alt_sep == Some(c);
        let trimmed = if style.sep == '\\' {
            raw.strip_prefix(r"\\?\").unwrap_or(raw)
        } else {
            raw
        };
        let mut cur = base;
        if style.sep == '\\'
            && let Some(unc) = trimmed.strip_prefix(r"\\")
        {
            let mut first = true;
            for part in unc.split(is_sep).filter(|p| !p.is_empty()) {
                cur = if first {
                    first = false;
                    Some(self.push_child(cur, &format!(r"\\{part}")))
                } else {
                    Some(self.push_child(cur, part))
                };
            }
        } else if let Some((scheme, rest)) = trimmed.split_once("://")
            && !scheme.is_empty()
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        {
            cur = Some(self.push_child(cur, &format!("{scheme}://")));
            for part in rest.split(is_sep).filter(|p| !p.is_empty()) {
                cur = Some(self.push_child(cur, part));
            }
        } else if let Some(posix_rest) = trimmed.strip_prefix('/') {
            cur = Some(self.push_child(cur, "/"));
            for part in posix_rest.split(is_sep).filter(|p| !p.is_empty()) {
                cur = Some(self.push_child(cur, part));
            }
        } else {
            for part in trimmed.split(is_sep).filter(|p| !p.is_empty()) {
                cur = Some(self.push_child(cur, part));
            }
        }
        cur.unwrap_or_else(|| self.push_child(base, ""))
    }

    /// Zero-`PathBuf` string-slice path insertion under optional `base`, preserving Windows drives,
    /// UNC roots (`\\server`), POSIX leading `/`, and custom OS scheme roots (`sys://`, `cap://`).
    pub fn push_path_str(&mut self, base: Option<PathNodeId>, raw: &str) -> PathNodeId {
        let style = if raw.starts_with('/') || raw.contains("://") {
            PathStyle::POSIX
        } else {
            PathStyle::WINDOWS
        };
        self.push_path_str_with_style(base, raw, style)
    }

    /// Materialize the reconstructed path string using an explicit [`PathStyle`] (`out` cleared first).
    pub fn materialize_into_with_style(
        &self,
        id: PathNodeId,
        style: PathStyle,
        out: &mut String,
        scratch: &mut Vec<SymId>,
    ) {
        out.clear();
        scratch.clear();
        let mut cur = id.0;
        let mut hops = 0usize;
        while cur != u32::MAX && hops < 512 {
            let Some(node) = self.nodes.get(cur as usize) else {
                break;
            };
            scratch.push(node.seg);
            cur = node.parent;
            hops += 1;
        }
        let first_seg = scratch
            .last()
            .map(|sym| self.interner.resolve(*sym))
            .unwrap_or("");
        let is_scheme = first_seg.ends_with("://");
        let is_posix_root = first_seg == "/";
        let is_windows_root = first_seg.starts_with(r"\\")
            || (first_seg.len() == 2
                && first_seg.as_bytes()[0].is_ascii_alphabetic()
                && first_seg.as_bytes()[1] == b':');
        let sep = if is_scheme || is_posix_root {
            '/'
        } else if is_windows_root {
            '\\'
        } else {
            style.sep
        };
        for (i, sym) in scratch.iter().rev().enumerate() {
            let seg = self.interner.resolve(*sym);
            if i > 0 && !(i == 1 && (is_posix_root || is_scheme)) {
                out.push(sep);
            }
            out.push_str(seg);
        }
        if scratch.len() == 1 && out.ends_with(':') && !is_scheme {
            out.push(sep);
        }
    }

    /// Materialize the reconstructed path string into caller-owned `out` (`out` cleared first).
    pub fn materialize_into(&self, id: PathNodeId, out: &mut String, scratch: &mut Vec<SymId>) {
        #[cfg(feature = "std")]
        let sep = std::path::MAIN_SEPARATOR;
        #[cfg(not(feature = "std"))]
        let sep = '/';
        self.materialize_into_with_style(id, PathStyle::for_separator(sep), out, scratch);
    }

    #[cfg(feature = "std")]
    #[must_use]
    pub fn materialize_pathbuf(&self, id: PathNodeId) -> PathBuf {
        let mut s = String::with_capacity(96);
        let mut scratch = Vec::with_capacity(16);
        self.materialize_into(id, &mut s, &mut scratch);
        PathBuf::from(s)
    }

    #[must_use]
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    #[must_use]
    pub fn symbol_count(&self) -> usize {
        self.interner.len()
    }

    /// Return `(parent_id, segment_str)` for `id`, enabling zero-allocation parent inspection.
    #[inline]
    #[must_use]
    pub fn node_info(&self, id: PathNodeId) -> Option<(Option<PathNodeId>, &str)> {
        let node = self.nodes.get(id.0 as usize)?;
        let parent = (node.parent != u32::MAX).then_some(PathNodeId(node.parent));
        Some((parent, self.interner.resolve(node.seg)))
    }
}
