//! Plan 9 per-session private namespace mount table (`MBEFORE`/`MAFTER`/`MREPL`) and
//! monotonic `rfork` attenuation for Zero-PTY Global-MCP OS kernels.

mod uri;

pub use uri::{
    ForkNamespaceMode, MountBinding, MountFlags, MountOrder, NamespaceError,
    canonicalize_kernel_uri,
};

use alloc::borrow::ToOwned;
use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};
use uri::{find_scheme_delim, uri_matches_prefix};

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
        Self::new_restricted()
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

    /// Check whether a candidate `(mount_prefix, flags)` is monotonically subsumed by an existing
    /// parent binding (used to prevent restricted sessions from escalating via `ns.bind`).
    #[must_use]
    pub fn subsumes_binding(&self, raw_prefix: &str, requested_flags: MountFlags) -> bool {
        if self.unrestricted {
            return true;
        }
        let Ok(canon) = canonicalize_kernel_uri(raw_prefix) else {
            return false;
        };
        let req = MountFlags::from_bits_truncate(requested_flags.bits());
        self.resolve(&canon, req).is_ok()
    }

    /// Rewrite an external canonical URI against `binding.target_root` when `target_root` is non-trivial.
    #[must_use]
    pub fn rewrite_uri_for_binding(canon_uri: &str, binding: &MountBinding) -> String {
        let target_root = binding.target_root.trim_matches('/');
        if target_root.is_empty() || binding.mount_prefix.ends_with("://") {
            return canon_uri.to_owned();
        }
        let scheme = find_scheme_delim(binding.mount_prefix.as_bytes())
            .map(|i| &binding.mount_prefix[..i])
            .unwrap_or(&binding.provider_domain);
        let tail = canon_uri
            .strip_prefix(&binding.mount_prefix)
            .unwrap_or("")
            .trim_start_matches('/');
        if tail.is_empty() {
            alloc::format!("{scheme}://{target_root}")
        } else {
            alloc::format!("{scheme}://{target_root}/{tail}")
        }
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
                if mask.bits() == 0 {
                    return child;
                }
                if self.unrestricted && self.bindings.is_empty() {
                    for allow_p in &canon_allowed {
                        if child.bindings.len() >= MAX_NAMESPACE_MOUNTS {
                            break;
                        }
                        let domain = find_scheme_delim(allow_p.as_bytes())
                            .map(|i| &allow_p[..i])
                            .unwrap_or("")
                            .to_owned();
                        if !domain.is_empty() {
                            child.bindings.push(MountBinding {
                                mount_prefix: allow_p.clone(),
                                provider_domain: domain,
                                target_root: "/".to_owned(),
                                order: MountOrder::Replace,
                                flags: mask,
                                cap_id: None,
                            });
                        }
                    }
                    return child;
                }
                for b in &self.bindings {
                    for allow_p in &canon_allowed {
                        let effective_prefix = if uri_matches_prefix(allow_p, &b.mount_prefix) {
                            Some(allow_p.clone())
                        } else if uri_matches_prefix(&b.mount_prefix, allow_p) {
                            Some(b.mount_prefix.clone())
                        } else {
                            None
                        };
                        if let Some(prefix) = effective_prefix {
                            let new_flags = b.flags.intersect(mask);
                            let duplicate = child.bindings.iter().any(|existing| {
                                existing.mount_prefix == prefix
                                    && existing.provider_domain == b.provider_domain
                            });
                            if new_flags.bits() != 0
                                && !duplicate
                                && child.bindings.len() < MAX_NAMESPACE_MOUNTS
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
                        }
                    }
                }
                child
            }
        }
    }
}
