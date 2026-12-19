use super::PoolStats;
use crate::FastHashMap;
use crate::error::Result;
#[cfg(feature = "regex-rules")]
use regex::Regex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, RwLock};

#[cfg(feature = "regex-rules")]
pub type CompiledRegex = Arc<Regex>;

/// Lightweight zero-dep pre-compiled fallback matcher when building daemon targets without `regex`.
#[cfg(not(feature = "regex-rules"))]
#[derive(Debug, Clone)]
enum BranchMatcher {
    PrefixSuffix {
        pre: String,
        suf: String,
        optional_gz: bool,
    },
    Literal {
        lit: String,
        optional_gz: bool,
    },
}

#[cfg(not(feature = "regex-rules"))]
#[derive(Debug, Clone)]
struct CompiledBranch {
    anch_start: bool,
    anch_end: bool,
    matcher: BranchMatcher,
}

#[cfg(not(feature = "regex-rules"))]
#[derive(Debug, Clone)]
pub struct CompiledRegex {
    ci: bool,
    branches: Arc<[CompiledBranch]>,
}

#[cfg(not(feature = "regex-rules"))]
impl CompiledRegex {
    fn unescape_simple(p: &str) -> String {
        let mut out = String::with_capacity(p.len());
        let mut it = p.chars();
        while let Some(c) = it.next() {
            if c == '\\' {
                if let Some(n) = it.next() {
                    out.push(n);
                }
            } else {
                out.push(c);
            }
        }
        out
    }

    #[inline]
    fn starts_with_pat(hay: &str, pat: &str, ci: bool) -> bool {
        if ci {
            hay.len() >= pat.len()
                && hay.as_bytes()[..pat.len()].eq_ignore_ascii_case(pat.as_bytes())
        } else {
            hay.starts_with(pat)
        }
    }

    #[inline]
    fn ends_with_pat(hay: &str, pat: &str, ci: bool) -> bool {
        if ci {
            hay.len() >= pat.len()
                && hay.as_bytes()[hay.len() - pat.len()..].eq_ignore_ascii_case(pat.as_bytes())
        } else {
            hay.ends_with(pat)
        }
    }

    #[inline]
    fn find_pat(hay: &str, pat: &str, ci: bool) -> Option<usize> {
        if pat.is_empty() {
            Some(0)
        } else if ci {
            hay.as_bytes()
                .windows(pat.len())
                .position(|w| w.eq_ignore_ascii_case(pat.as_bytes()))
        } else {
            hay.find(pat)
        }
    }

    #[inline]
    fn ends_with_opt_gz(hay: &str, suf: &str, ci: bool, optional_gz: bool) -> bool {
        Self::ends_with_pat(hay, suf, ci)
            || (optional_gz
                && Self::ends_with_pat(hay, ".gz", ci)
                && Self::ends_with_pat(&hay[..hay.len() - 3], suf, ci))
    }

    fn compile(pattern: &str) -> Result<Self> {
        use crate::error::MaintError;
        let mut depth = 0i32;
        let mut in_bracket = false;
        let mut escaped = false;
        for b in pattern.bytes() {
            if escaped {
                escaped = false;
                continue;
            }
            if b == b'\\' {
                escaped = true;
                continue;
            }
            match b {
                b'[' if !in_bracket => in_bracket = true,
                b']' if in_bracket => in_bracket = false,
                b'(' if !in_bracket => depth += 1,
                b')' if !in_bracket => {
                    depth -= 1;
                    if depth < 0 {
                        return Err(MaintError::InvalidConfig(format!(
                            "invalid pattern `{pattern}`: unmatched `)`"
                        )));
                    }
                }
                _ => {}
            }
        }
        if escaped || in_bracket || depth != 0 {
            return Err(MaintError::InvalidConfig(format!(
                "invalid pattern `{pattern}`: unclosed group/class"
            )));
        }
        let mut pat = pattern.trim();
        let ci = if let Some(rest) = pat.strip_prefix("(?i)") {
            pat = rest.trim();
            true
        } else {
            false
        };
        let (anch_start, core0) = match pat.strip_prefix('^') {
            Some(r) => (true, r),
            None => (false, pat),
        };
        let (anch_end, core1) = match core0.strip_suffix('$') {
            Some(r) => (true, r),
            None => (false, core0),
        };
        let inner = core1
            .strip_prefix("(?:")
            .or_else(|| core1.strip_prefix('('))
            .and_then(|s| s.strip_suffix(')'))
            .unwrap_or(core1);
        let mut branches = Vec::new();
        for br in inner.split('|') {
            let mut b = br.trim();
            let b_start = if let Some(rest) = b.strip_prefix('^') {
                b = rest;
                true
            } else {
                anch_start
            };
            let b_end = if let Some(rest) = b.strip_suffix('$') {
                b = rest;
                true
            } else {
                anch_end
            };
            let optional_gz = b.contains(r"(?:\.gz)?");
            let b_clean = if optional_gz {
                b.replace(r"(?:\.gz)?", "")
            } else {
                b.to_owned()
            };
            let matcher = if let Some((pre, suf)) = b_clean.split_once(".*") {
                let mut pre_u = Self::unescape_simple(pre);
                let mut suf_u = Self::unescape_simple(suf);
                if ci {
                    pre_u.make_ascii_lowercase();
                    suf_u.make_ascii_lowercase();
                }
                BranchMatcher::PrefixSuffix {
                    pre: pre_u,
                    suf: suf_u,
                    optional_gz,
                }
            } else {
                let mut lit = Self::unescape_simple(&b_clean);
                if ci {
                    lit.make_ascii_lowercase();
                }
                BranchMatcher::Literal { lit, optional_gz }
            };
            branches.push(CompiledBranch {
                anch_start: b_start,
                anch_end: b_end,
                matcher,
            });
        }
        Ok(Self {
            ci,
            branches: Arc::from(branches),
        })
    }

    #[must_use]
    pub fn is_match(&self, text: &str) -> bool {
        let ci = self.ci;
        self.branches.iter().any(|br| match &br.matcher {
            BranchMatcher::PrefixSuffix {
                pre,
                suf,
                optional_gz,
            } => {
                let rest_opt = if br.anch_start {
                    Self::starts_with_pat(text, pre, ci).then(|| &text[pre.len()..])
                } else {
                    Self::find_pat(text, pre, ci).map(|pos| &text[pos + pre.len()..])
                };
                rest_opt.is_some_and(|rest| {
                    if br.anch_end {
                        Self::ends_with_opt_gz(rest, suf, ci, *optional_gz)
                    } else {
                        Self::find_pat(rest, suf, ci).is_some()
                    }
                })
            }
            BranchMatcher::Literal { lit, optional_gz } => {
                if lit.is_empty() && !*optional_gz {
                    return true;
                }
                match (br.anch_start, br.anch_end) {
                    (true, true) => {
                        (text.len() == lit.len() && Self::starts_with_pat(text, lit, ci))
                            || (*optional_gz
                                && Self::ends_with_pat(text, ".gz", ci)
                                && text.len() - 3 == lit.len()
                                && Self::starts_with_pat(&text[..text.len() - 3], lit, ci))
                    }
                    (true, false) => Self::starts_with_pat(text, lit, ci),
                    (false, true) => Self::ends_with_opt_gz(text, lit, ci, *optional_gz),
                    (false, false) => Self::find_pat(text, lit, ci).is_some(),
                }
            }
        })
    }

    #[must_use]
    pub fn versioned_captures<'a>(&self, name: &'a str) -> Option<(&'a str, &'a str)> {
        let _ = self;
        let (pre, ver) = name.rsplit_once('-')?;
        if !ver.is_empty() && ver.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
            Some((pre, ver))
        } else {
            None
        }
    }
}

/// Thread-safe bounded cache of compiled `Regex` instances keyed by raw pattern.
pub struct RegexPool {
    cache: RwLock<FastHashMap<String, CompiledRegex>>,
    max_entries: AtomicUsize,
    hits: AtomicU64,
    misses: AtomicU64,
    evictions: AtomicU64,
}

impl RegexPool {
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            cache: RwLock::new(FastHashMap::default()),
            max_entries: AtomicUsize::new(max_entries.max(8)),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
        }
    }

    pub fn set_max_entries(&self, cap: usize) {
        self.max_entries.store(cap.max(8), Ordering::Relaxed);
    }

    pub fn get_or_compile(&self, pattern: &str) -> Result<CompiledRegex> {
        if let Ok(guard) = self.cache.read()
            && let Some(hit) = guard.get(pattern)
        {
            self.hits.fetch_add(1, Ordering::Relaxed);
            return Ok(hit.clone());
        }
        self.misses.fetch_add(1, Ordering::Relaxed);
        #[cfg(feature = "regex-rules")]
        let compiled = Arc::new(Regex::new(pattern)?);
        #[cfg(not(feature = "regex-rules"))]
        let compiled = CompiledRegex::compile(pattern)?;
        let cap = self.max_entries.load(Ordering::Relaxed);
        if let Ok(mut guard) = self.cache.write() {
            if let Some(existing) = guard.get(pattern) {
                return Ok(existing.clone());
            }
            if guard.len() >= cap {
                let drop_n = (cap / 2).max(1);
                let victim_keys: Vec<String> = guard.keys().take(drop_n).cloned().collect();
                let removed = victim_keys.len() as u64;
                for k in victim_keys {
                    guard.remove(&k);
                }
                self.evictions.fetch_add(removed, Ordering::Relaxed);
            }
            guard.insert(pattern.to_owned(), compiled.clone());
        }
        Ok(compiled)
    }

    #[must_use]
    pub fn stats(&self) -> PoolStats {
        let entries = self.cache.read().map_or(0, |g| g.len());
        PoolStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
            entries,
        }
    }
}

static GLOBAL_REGEX_POOL: OnceLock<RegexPool> = OnceLock::new();

#[must_use]
pub fn global_regex_pool() -> &'static RegexPool {
    GLOBAL_REGEX_POOL.get_or_init(|| RegexPool::new(128))
}
