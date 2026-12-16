//! Zero-allocation static policy descriptor (`StaticPolicyDescV2`) for TCB governance.

use crate::codec::write_bytes;
use crate::constants::{RING0_POLICY_URI_BYTES, RING0_PRINCIPAL_MAX, RING0_TIER_MAX};
use crate::error::KernelErrorCode;
use crate::uri::CanonicalUriV2;

/// Fixed-capacity canonical URI prefix (max 64 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaticUriPrefixV2 {
    pub len: u16,
    pub bytes: [u8; RING0_POLICY_URI_BYTES],
}

const _: () = {
    assert!(RING0_POLICY_URI_BYTES == 64);
    assert!(core::mem::size_of::<StaticUriPrefixV2>() == 66);
    assert!(core::mem::align_of::<StaticUriPrefixV2>() == 2);
};

/// Verify `buf[len..64]` are all zero via 8 unrolled constant-offset word checks
/// (zero loops, zero `memcmp`, zero dynamic array indexing).
#[inline]
#[must_use]
pub(crate) fn tail_all_zero_64(buf: &[u8; 64], len: usize) -> bool {
    macro_rules! check_word {
        ($base:literal) => {{
            if $base >= len {
                let word = u64::from_ne_bytes([
                    buf[$base],
                    buf[$base + 1],
                    buf[$base + 2],
                    buf[$base + 3],
                    buf[$base + 4],
                    buf[$base + 5],
                    buf[$base + 6],
                    buf[$base + 7],
                ]);
                if word != 0 {
                    return false;
                }
            } else if $base + 8 > len {
                let skip = len - $base;
                let word = u64::from_le_bytes([
                    buf[$base],
                    buf[$base + 1],
                    buf[$base + 2],
                    buf[$base + 3],
                    buf[$base + 4],
                    buf[$base + 5],
                    buf[$base + 6],
                    buf[$base + 7],
                ]);
                if (word >> (skip * 8)) != 0 {
                    return false;
                }
            }
        }};
    }
    check_word!(0);
    check_word!(8);
    check_word!(16);
    check_word!(24);
    check_word!(32);
    check_word!(40);
    check_word!(48);
    check_word!(56);
    true
}

impl StaticUriPrefixV2 {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            len: 0,
            bytes: [0u8; RING0_POLICY_URI_BYTES],
        }
    }

    pub fn from_canonical(uri: &CanonicalUriV2) -> Result<Self, KernelErrorCode> {
        let raw = uri.as_bytes();
        if raw.is_empty() || raw.len() > RING0_POLICY_URI_BYTES {
            return Err(KernelErrorCode::UriTooLong);
        }
        let Ok(len) = u16::try_from(raw.len()) else {
            return Err(KernelErrorCode::UriTooLong);
        };
        let mut out = Self::empty();
        out.len = len;
        out.bytes
            .get_mut(..raw.len())
            .ok_or(KernelErrorCode::UriTooLong)?
            .copy_from_slice(raw);
        Ok(out)
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        let len = usize::from(self.len).min(self.bytes.len());
        self.bytes.get(..len).unwrap_or(&[])
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(self.as_bytes()).unwrap_or("")
    }

    pub fn as_canonical(&self) -> Result<CanonicalUriV2, KernelErrorCode> {
        let len = usize::from(self.len);
        if len == 0 || len > self.bytes.len() || self.len > RING0_POLICY_URI_BYTES as u16 {
            return Err(KernelErrorCode::InvalidUri);
        }
        CanonicalUriV2::from_canonical_bytes(self.as_bytes())
    }

    pub fn copy_to(&self, dst: &mut [u8]) -> Result<usize, KernelErrorCode> {
        let raw = self.as_bytes();
        if raw.is_empty() || dst.len() < raw.len() {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        if !write_bytes(dst, 0, raw) {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        Ok(raw.len())
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        let len = usize::from(self.len);
        if len == 0 || len > RING0_POLICY_URI_BYTES {
            return Err(KernelErrorCode::InvalidUri);
        }
        if !tail_all_zero_64(&self.bytes, len) {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        let _ = self.as_canonical()?;
        Ok(())
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0 && self.bytes[0] == 0
    }
}

/// Fixed-capacity principal authorization ceiling.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrincipalCeilingV2 {
    pub kind: u8,
    pub max_tier: u8,
    pub require_elicitation_for_t2: u8,
    pub allow_subprocesses: u8,
    pub max_targets: u64,
    pub max_bytes: u64,
    pub max_deletes: u64,
    pub max_subprocesses: u32,
    pub reserved: u32,
}

const _: () = {
    assert!(core::mem::size_of::<PrincipalCeilingV2>() == 40);
    assert!(core::mem::align_of::<PrincipalCeilingV2>() == 8);
};

impl PrincipalCeilingV2 {
    #[must_use]
    pub const fn zeroed() -> Self {
        Self {
            kind: 0,
            max_tier: 0,
            require_elicitation_for_t2: 1,
            allow_subprocesses: 0,
            max_targets: 0,
            max_bytes: 0,
            max_deletes: 0,
            max_subprocesses: 0,
            reserved: 0,
        }
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.kind > RING0_PRINCIPAL_MAX || self.max_tier > RING0_TIER_MAX {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.require_elicitation_for_t2 > 1 || self.allow_subprocesses > 1 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.reserved != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        Ok(())
    }

    #[must_use]
    pub const fn is_fit_for_parent(&self, parent: &Self) -> bool {
        self.kind == parent.kind
            && self.max_tier <= parent.max_tier
            && self.max_targets <= parent.max_targets
            && self.max_bytes <= parent.max_bytes
            && self.max_deletes <= parent.max_deletes
            && self.max_subprocesses <= parent.max_subprocesses
            && self.allow_subprocesses <= parent.allow_subprocesses
            && self.require_elicitation_for_t2 >= parent.require_elicitation_for_t2
    }
}

/// Default namespace mount binding inside a static policy.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaticNamespaceBindingV2 {
    pub mount_prefix: StaticUriPrefixV2,
    pub provider_scheme: StaticUriPrefixV2,
    pub target_root: StaticUriPrefixV2,
    pub read_only: u8,
    pub flags: u8,
    pub reserved: u16,
}

const _: () = {
    assert!(core::mem::size_of::<StaticNamespaceBindingV2>() == 202);
    assert!(core::mem::align_of::<StaticNamespaceBindingV2>() == 2);
};

impl StaticNamespaceBindingV2 {
    #[must_use]
    pub const fn zeroed() -> Self {
        Self {
            mount_prefix: StaticUriPrefixV2::empty(),
            provider_scheme: StaticUriPrefixV2::empty(),
            target_root: StaticUriPrefixV2::empty(),
            read_only: 0,
            flags: 0,
            reserved: 0,
        }
    }

    #[must_use]
    pub fn is_zeroed(&self) -> bool {
        self.mount_prefix.len == 0
            && self.provider_scheme.len == 0
            && self.target_root.len == 0
            && self.read_only == 0
            && self.flags == 0
            && self.reserved == 0
            && tail_all_zero_64(&self.mount_prefix.bytes, 0)
            && tail_all_zero_64(&self.provider_scheme.bytes, 0)
            && tail_all_zero_64(&self.target_root.bytes, 0)
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        self.mount_prefix.validate()?;
        self.provider_scheme.validate()?;
        let ps = self.provider_scheme.as_bytes();
        if ps.len() < 3
            || ps[ps.len() - 3] != b':'
            || ps[ps.len() - 2] != b'/'
            || ps[ps.len() - 1] != b'/'
        {
            return Err(KernelErrorCode::InvalidUri);
        }
        if !self.target_root.is_empty() {
            self.target_root.validate()?;
        }
        if self.read_only > 1 || self.flags != 0 || self.reserved != 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(())
    }
}
