//! Static operation/tool manifest table and kernel-side metadata helpers.
//!
//! All manifest flag bit positions are unified directly onto `maint_ring0_abi::constants::RING0_MANIFEST_*`
//! (single source of truth — zero divergence between ABI wire bits and TCB enforcement).

use maint_ring0_abi::constants::{
    RING0_CAP_RIGHT_CONFIGURE, RING0_CAP_RIGHT_DELETE, RING0_CAP_RIGHT_READ, RING0_CAP_RIGHT_WRITE,
    RING0_MANIFEST_ALLOW_SUBPROCESSES, RING0_MANIFEST_ALLOWS_EMPTY_TARGETS,
    RING0_MANIFEST_DESTRUCTIVE, RING0_MANIFEST_FLAG_ALL, RING0_MANIFEST_READ_ONLY,
    RING0_MANIFEST_REQUIRES_ELICITATION, RING0_MANIFEST_REQUIRES_GOV_ADMIN,
    RING0_TIER_T0_READ_ONLY, RING0_TIER_T2_ELEVATED,
};
use maint_ring0_abi::error::KernelErrorCode;
use maint_ring0_abi::mcp_bus::McpToolManifestV2;

/// Manifest flag bits (SSOT aliases of `RING0_MANIFEST_*` in `maint-ring0-abi`).
pub const MF_READ_ONLY: u16 = RING0_MANIFEST_READ_ONLY;
pub const MF_DESTRUCTIVE: u16 = RING0_MANIFEST_DESTRUCTIVE;
pub const MF_REQUIRES_ELICITATION: u16 = RING0_MANIFEST_REQUIRES_ELICITATION;
pub const MF_REQUIRES_GOV_ADMIN: u16 = RING0_MANIFEST_REQUIRES_GOV_ADMIN;
pub const MF_ALLOWS_EMPTY_TARGETS: u16 = RING0_MANIFEST_ALLOWS_EMPTY_TARGETS;
pub const MF_ALLOW_SUBPROCESSES: u16 = RING0_MANIFEST_ALLOW_SUBPROCESSES;

#[must_use]
pub const fn manifest_is_read_only(manifest: &McpToolManifestV2) -> bool {
    (manifest.manifest_flags & MF_READ_ONLY) != 0
        || manifest.required_tier == RING0_TIER_T0_READ_ONLY
}

#[must_use]
pub const fn manifest_is_destructive(manifest: &McpToolManifestV2) -> bool {
    (manifest.manifest_flags & MF_DESTRUCTIVE) != 0
}

#[must_use]
pub const fn manifest_requires_elicitation(manifest: &McpToolManifestV2) -> bool {
    (manifest.manifest_flags & MF_REQUIRES_ELICITATION) != 0
}

#[must_use]
pub const fn manifest_requires_gov_admin(manifest: &McpToolManifestV2) -> bool {
    (manifest.manifest_flags & MF_REQUIRES_GOV_ADMIN) != 0
}

#[must_use]
pub const fn manifest_allows_empty_targets(manifest: &McpToolManifestV2) -> bool {
    (manifest.manifest_flags & MF_ALLOWS_EMPTY_TARGETS) != 0
}

/// Authoritative minimum capability rights required by the operation manifest (caller masks
/// can only narrow rights, never relax this minimum).
#[must_use]
pub const fn manifest_required_cap_rights(manifest: &McpToolManifestV2) -> u32 {
    if manifest.required_tier == RING0_TIER_T0_READ_ONLY {
        return RING0_CAP_RIGHT_READ;
    }
    let mut rights = RING0_CAP_RIGHT_WRITE;
    if manifest_is_destructive(manifest) {
        rights |= RING0_CAP_RIGHT_DELETE;
    }
    if manifest.required_tier >= RING0_TIER_T2_ELEVATED || manifest_requires_gov_admin(manifest) {
        rights |= RING0_CAP_RIGHT_CONFIGURE;
    }
    rights
}

/// Static manifest lookup table bound at boot (no heap, linear bounded scan).
#[derive(Debug, Clone, Copy)]
pub struct ManifestTable<'a> {
    entries: &'a [McpToolManifestV2],
}

impl<'a> ManifestTable<'a> {
    /// Validate every manifest at boot; any invalid, contradictory, subprocess-allowing, or
    /// duplicate `(domain_id, tool_id)` entry fails closed.
    pub fn new(entries: &'a [McpToolManifestV2]) -> Result<Self, KernelErrorCode> {
        for (idx, manifest) in entries.iter().enumerate() {
            manifest.validate()?;
            if (manifest.manifest_flags & !RING0_MANIFEST_FLAG_ALL) != 0 {
                return Err(KernelErrorCode::UnknownFlag);
            }
            // Zero-PTY / No-Shell hard invariant: subprocess execution is forbidden in Ring 0.
            if (manifest.manifest_flags & MF_ALLOW_SUBPROCESSES) != 0 {
                return Err(KernelErrorCode::PermissionDenied);
            }
            // Reject contradictory read-only / destructive / tier / admin flag combinations.
            let is_ro_flag = (manifest.manifest_flags & MF_READ_ONLY) != 0;
            let is_destr = (manifest.manifest_flags & MF_DESTRUCTIVE) != 0;
            let is_gov_admin = (manifest.manifest_flags & MF_REQUIRES_GOV_ADMIN) != 0;
            let is_elicit = (manifest.manifest_flags & MF_REQUIRES_ELICITATION) != 0;
            if is_ro_flag && (is_destr || is_gov_admin) {
                return Err(KernelErrorCode::InvalidField);
            }
            if is_ro_flag && manifest.required_tier != RING0_TIER_T0_READ_ONLY {
                return Err(KernelErrorCode::InvalidField);
            }
            if manifest.required_tier == RING0_TIER_T0_READ_ONLY
                && (is_destr || is_gov_admin || is_elicit)
            {
                return Err(KernelErrorCode::InvalidField);
            }
            if manifest.max_args_bytes == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            for prior in &entries[..idx] {
                if prior.domain_id == manifest.domain_id && prior.tool_id == manifest.tool_id {
                    return Err(KernelErrorCode::ProviderConflict);
                }
            }
        }
        Ok(Self { entries })
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Lookup by `(domain_id, tool_id)`; missing manifest => `UnknownOpcode`.
    /// Uniqueness is proven at boot in `ManifestTable::new`, enabling early return on first hit.
    pub fn lookup(
        &self,
        domain_id: u16,
        tool_id: u32,
    ) -> Result<&'a McpToolManifestV2, KernelErrorCode> {
        for manifest in self.entries {
            if manifest.domain_id == domain_id && manifest.tool_id == tool_id {
                return Ok(manifest);
            }
        }
        Err(KernelErrorCode::UnknownOpcode)
    }
}
