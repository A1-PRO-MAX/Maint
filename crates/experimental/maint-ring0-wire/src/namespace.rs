//! Plan 9 per-session private namespace mount table (`MBEFORE`/`MAFTER`/`MREPL`) and
//! monotonic `rfork` attenuation for Zero-PTY Global-MCP OS kernels.
//!
//! Eliminates ambient authority: when restricted, domains and resource URIs not mounted
//! into a session's [`NamespaceMountTable`] are neither enumerable nor callable.

use alloc::borrow::ToOwned;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use serde::{Deserialize, Serialize};

/// Union mount precedence mirroring Plan 9 `MBEFORE`, `MAFTER`, and `MREPL`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MountOrder {
    Before,
    After,
    Replace,
}

/// Bitmask controlling permitted operations through a mounted namespace binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MountFlags(pub u32);

impl MountFlags {
    pub const NONE: Self = Self(0);
    pub const READ: Self = Self(1 << 0);
    pub const WRITE_CTL: Self = Self(1 << 1);
    pub const CREATE: Self = Self(1 << 2);
    pub const EVENT_WATCH: Self = Self(1 << 3);
    pub const EXEC_TOOL: Self = Self(1 << 4);
    pub const ALL: Self = Self(
        Self::READ.0 | Self::WRITE_CTL.0 | Self::CREATE.0 | Self::EVENT_WATCH.0 | Self::EXEC_TOOL.0,
    );

    #[inline]
    #[must_use]
    pub const fn from_bits_truncate(bits: u32) -> Self {
        Self(bits & Self::ALL.0)
    }

    #[inline]
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    #[inline]
    #[must_use]
    pub const fn contains(self, required: Self) -> bool {
        (self.0 & required.0) == required.0
    }

    /// Monotonic attenuation: never grants bits absent from `self`.
    #[inline]
    #[must_use]
    pub const fn intersect(self, mask: Self) -> Self {
        Self(self.0 & mask.0 & Self::ALL.0)
    }

    #[inline]
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self((self.0 | other.0) & Self::ALL.0)
    }
}

/// A single mount binding in a session's private namespace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MountBinding {
    /// Canonical URI prefix (`"kern.vfs://workspace"` or `"kern.proc://"`).
    pub mount_prefix: String,
    /// Target [`crate::McpDomainProvider::domain_id`] (`"kern.vfs"`, `"kern.proc"`, etc.).
    pub provider_domain: String,
    /// Provider-relative root mapped underneath `mount_prefix`.
    pub target_root: String,
    pub order: MountOrder,
    pub flags: MountFlags,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cap_id: Option<u64>,
}

/// Mode controlling how a child session inherits a parent's namespace (`rfork`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum ForkNamespaceMode {
    /// Zero ambient authority: child starts with an empty restricted namespace.
    CloneEmpty,
    /// Monotonically attenuated clone: only bindings matching `allowed_prefixes` survive,
    /// and their flags are bitwise-ANDed with `max_flags`.
    CloneAttenuated {
        allowed_prefixes: Vec<String>,
        max_flags: MountFlags,
    },
}

/// Errors produced during canonical URI validation or namespace resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NamespaceError {
    InvalidUri(String),
    NotMounted(String),
    InsufficientMountFlags {
        uri: String,
        required: u32,
        actual: u32,
    },
    TableFull {
        capacity: usize,
    },
}

impl fmt::Display for NamespaceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUri(u) => write!(f, "invalid kernel namespace URI `{u}`"),
            Self::NotMounted(u) => {
                write!(f, "URI or domain not mounted in session namespace: `{u}`")
            }
            Self::InsufficientMountFlags {
                uri,
                required,
                actual,
            } => write!(
                f,
                "mount flags insufficient for `{uri}` (required=0x{required:x}, actual=0x{actual:x})"
            ),
            Self::TableFull { capacity } => {
                write!(f, "session namespace mount table full (cap={capacity})")
            }
        }
    }
}

/// Strictly validate and canonicalize a kernel MCP URI (`<scheme>://<path>`).
///
/// Fail-closed rejects:
/// - empty string or missing `://` scheme delimiter
/// - non-ASCII control characters, NUL (`\0`), or backslashes (`\\`)
/// - invalid scheme characters (must be `[a-z0-9._-]`, starting with ASCII lowercase letter)
/// - path traversal segments `.` or `..`
/// - empty path segments (`//`) inside the path body
pub fn canonicalize_kernel_uri(raw: &str) -> Result<String, NamespaceError> {
    if raw.is_empty() || raw.len() > 512 {
        return Err(NamespaceError::InvalidUri(raw.to_owned()));
    }
    if raw
        .bytes()
        .any(|b| b == 0 || b == b'\\' || b < 0x20 || b == 0x7F)
    {
        return Err(NamespaceError::InvalidUri(raw.to_owned()));
    }
    let Some(delim_idx) = find_scheme_delim(raw.as_bytes()) else {
        return Err(NamespaceError::InvalidUri(raw.to_owned()));
    };
    let scheme = &raw[..delim_idx];
    let rest = &raw[delim_idx + 3..];
    if scheme.is_empty()
        || !scheme.as_bytes()[0].is_ascii_lowercase()
        || !scheme.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_')
        })
    {
        return Err(NamespaceError::InvalidUri(raw.to_owned()));
    }
    if find_scheme_delim(rest.as_bytes()).is_some() {
        return Err(NamespaceError::InvalidUri(raw.to_owned()));
    }
    let mut end = rest.len();
    let rest_bytes = rest.as_bytes();
    while end > 0 && rest_bytes[end - 1] == b'/' {
        end -= 1;
    }
    let trimmed_rest = &rest[..end];
    if trimmed_rest.is_empty() {
        return Ok(alloc::format!("{scheme}://"));
    }
    let mut out = String::with_capacity(scheme.len() + 3 + trimmed_rest.len());
    out.push_str(scheme);
    out.push_str("://");
    let tbytes = trimmed_rest.as_bytes();
    let mut seg_start = 0usize;
    let mut i = 0usize;
    let mut first = true;
    while i <= tbytes.len() {
        if i == tbytes.len() || tbytes[i] == b'/' {
            let seg = &trimmed_rest[seg_start..i];
            if seg.is_empty() || seg == "." || seg == ".." {
                return Err(NamespaceError::InvalidUri(raw.to_owned()));
            }
            if !first {
                out.push('/');
            }
            out.push_str(seg);
            first = false;
            seg_start = i + 1;
        }
        i += 1;
    }
    Ok(out)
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

#[inline]
fn uri_matches_prefix(uri: &str, prefix: &str) -> bool {
    if uri == prefix {
        return true;
    }
    if prefix.ends_with("://") {
        return uri.starts_with(prefix);
    }
    uri.strip_prefix(prefix)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Maximum mount entries per session namespace to guarantee bounded memory.
pub const MAX_NAMESPACE_MOUNTS: usize = 64;

/// Per-session Plan 9 private namespace mount table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NamespaceMountTable {
    /// When `false`, ONLY explicitly mounted domains/URIs are visible or accessible (zero ambient authority).
    pub unrestricted: bool,
    pub bindings: Vec<MountBinding>,
}

impl Default for NamespaceMountTable {
    fn default() -> Self {
        Self::unrestricted_default()
    }
}

impl NamespaceMountTable {
    /// Default unrestricted view for legacy single-tenant kernel sessions.
    #[must_use]
    pub const fn unrestricted_default() -> Self {
        Self {
            unrestricted: true,
            bindings: Vec::new(),
        }
    }

    /// Strictly empty private namespace with zero ambient authority (Plan 9 `RFNAMEG`).
    #[must_use]
    pub const fn new_restricted() -> Self {
        Self {
            unrestricted: false,
            bindings: Vec::new(),
        }
    }

    /// Mount or rebind a prefix according to Plan 9 [`MountOrder`] semantics.
    pub fn bind(&mut self, mut binding: MountBinding) -> Result<(), NamespaceError> {
        binding.mount_prefix = canonicalize_kernel_uri(&binding.mount_prefix)?;
        binding.flags = MountFlags::from_bits_truncate(binding.flags.bits());
        self.unrestricted = false;
        match binding.order {
            MountOrder::Replace => {
                self.bindings
                    .retain(|b| b.mount_prefix != binding.mount_prefix);
                if self.bindings.len() >= MAX_NAMESPACE_MOUNTS {
                    return Err(NamespaceError::TableFull {
                        capacity: MAX_NAMESPACE_MOUNTS,
                    });
                }
                self.bindings.push(binding);
            }
            MountOrder::Before => {
                if self.bindings.len() >= MAX_NAMESPACE_MOUNTS {
                    return Err(NamespaceError::TableFull {
                        capacity: MAX_NAMESPACE_MOUNTS,
                    });
                }
                self.bindings.insert(0, binding);
            }
            MountOrder::After => {
                if self.bindings.len() >= MAX_NAMESPACE_MOUNTS {
                    return Err(NamespaceError::TableFull {
                        capacity: MAX_NAMESPACE_MOUNTS,
                    });
                }
                self.bindings.push(binding);
            }
        }
        Ok(())
    }

    /// Unmount all bindings matching `mount_prefix`. Returns number of bindings removed.
    pub fn unmount(&mut self, mount_prefix: &str) -> Result<usize, NamespaceError> {
        let canon = canonicalize_kernel_uri(mount_prefix)?;
        let before = self.bindings.len();
        self.bindings.retain(|b| b.mount_prefix != canon);
        Ok(before - self.bindings.len())
    }

    /// Resolve a canonical URI against mounted bindings, selecting the longest-prefix match
    /// (breaking ties by union order, i.e., earlier `Before` entries win over `After`).
    pub fn resolve(
        &self,
        raw_uri: &str,
        required_flags: MountFlags,
    ) -> Result<Option<&MountBinding>, NamespaceError> {
        let canon = canonicalize_kernel_uri(raw_uri)?;
        if self.unrestricted {
            return Ok(None);
        }
        let mut best: Option<&MountBinding> = None;
        for b in &self.bindings {
            if uri_matches_prefix(&canon, &b.mount_prefix) {
                let replace_best = match best {
                    None => true,
                    Some(cur) => b.mount_prefix.len() > cur.mount_prefix.len(),
                };
                if replace_best {
                    best = Some(b);
                }
            }
        }
        let Some(matched) = best else {
            return Err(NamespaceError::NotMounted(canon));
        };
        if !matched.flags.contains(required_flags) {
            return Err(NamespaceError::InsufficientMountFlags {
                uri: canon,
                required: required_flags.bits(),
                actual: matched.flags.bits(),
            });
        }
        Ok(Some(matched))
    }

    /// Check whether a provider domain (`"kern.proc"`, `"kern.vfs"`, ...) is visible and holds
    /// `required_flags` in this session namespace.
    #[must_use]
    pub fn allows_domain(&self, domain_id: &str, required_flags: MountFlags) -> bool {
        if self.unrestricted {
            return true;
        }
        self.bindings
            .iter()
            .any(|b| b.provider_domain == domain_id && b.flags.contains(required_flags))
    }

    /// Plan 9 `rfork` namespace derivation: strictly monotonic, NEVER amplifies privileges.
    #[must_use]
    pub fn rfork(&self, mode: &ForkNamespaceMode) -> Self {
        match mode {
            ForkNamespaceMode::CloneEmpty => Self::new_restricted(),
            ForkNamespaceMode::CloneAttenuated {
                allowed_prefixes,
                max_flags,
            } => {
                let mask = MountFlags::from_bits_truncate(max_flags.bits());
                let canon_allowed: Vec<String> = allowed_prefixes
                    .iter()
                    .filter_map(|p| canonicalize_kernel_uri(p).ok())
                    .collect();
                let mut child = Self::new_restricted();
                for b in &self.bindings {
                    for allow_p in &canon_allowed {
                        // Intersect parent mount with allowed child prefix:
                        // either parent covers allow_p (narrow mount_prefix -> allow_p),
                        // or allow_p covers parent (keep narrower parent mount_prefix).
                        let effective_prefix = if uri_matches_prefix(allow_p, &b.mount_prefix) {
                            Some(allow_p.clone())
                        } else if uri_matches_prefix(&b.mount_prefix, allow_p) {
                            Some(b.mount_prefix.clone())
                        } else {
                            None
                        };
                        if let Some(prefix) = effective_prefix {
                            let new_flags = b.flags.intersect(mask);
                            if new_flags.bits() != 0 && child.bindings.len() < MAX_NAMESPACE_MOUNTS
                            {
                                child.bindings.push(MountBinding {
                                    mount_prefix: prefix,
                                    provider_domain: b.provider_domain.clone(),
                                    target_root: b.target_root.clone(),
                                    order: b.order,
                                    flags: new_flags,
                                    cap_id: b.cap_id,
                                });
                            }
                            break;
                        }
                    }
                }
                child
            }
        }
    }
}
