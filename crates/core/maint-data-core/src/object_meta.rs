//! Write-time asymmetric `R1`/`R2` content-addressed object ledger metadata for NVMe `ZNS`/`FDP`
//! and future native Rust OS kernels (replacing post-hoc tree crawling & quarantine cleanup).

use serde::{Deserialize, Serialize};

/// Asymmetric replication tier matching Clean-Slate storage economics:
/// - `R1Single`: ephemeral/rebuildable caches, compiler artifacts, KV-cache spills (`WAF ~ 1.0`).
/// - `R2Dual`: user data, source code, governance ledgers, immutable snapshots with `gen_epoch` delta resync.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
#[serde(rename_all = "snake_case")]
pub enum ReplicaTier {
    R1Single = 1,
    R2Dual = 2,
}

impl ReplicaTier {
    #[inline]
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    #[inline]
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::R1Single),
            2 => Some(Self::R2Dual),
            _ => None,
        }
    }
}

/// Write-time mutability contract enabling zero-amplification ZNS zone packing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
#[serde(rename_all = "snake_case")]
pub enum ObjectMutability {
    ImmutableCas = 0,
    AppendOnlyLog = 1,
    EphemeralScratch = 2,
}

impl ObjectMutability {
    #[inline]
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    #[inline]
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::ImmutableCas),
            1 => Some(Self::AppendOnlyLog),
            2 => Some(Self::EphemeralScratch),
            _ => None,
        }
    }
}

/// NVMe Flexible Data Placement (FDP) / Zoned Namespaces (ZNS) zone stream hint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ZnsPlacementHint {
    pub placement_handle: u16,
    pub replica_tier: ReplicaTier,
    pub mutability: ObjectMutability,
}

/// Write-time content-addressed object descriptor carrying explicit `Owner`, `Schema`, `TTL`,
/// `gen_epoch`, and `R1`/`R2` placement metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObjectMetaV1 {
    pub blake3_oid: [u8; 32],
    pub owner_principal_hash: u64,
    pub schema_id: u32,
    pub byte_len: u64,
    pub created_epoch_secs: u64,
    /// `0` denotes non-expiring; positive values allow whole-zone ZNS reclamation after expiry.
    pub ttl_epoch_secs: u64,
    /// Monotonic generation epoch for `R2Dual` delta resync after node reconnect.
    pub gen_epoch: u64,
    pub placement: ZnsPlacementHint,
}

impl ObjectMetaV1 {
    /// Returns `true` when `ttl_epoch_secs` is positive and `now_epoch_secs >= ttl_epoch_secs`.
    #[inline]
    #[must_use]
    pub const fn is_expired_at(&self, now_epoch_secs: u64) -> bool {
        self.ttl_epoch_secs > 0 && now_epoch_secs >= self.ttl_epoch_secs
    }

    /// Returns `true` when invariants hold (`schema_id != 0`, `owner_principal_hash != 0`,
    /// and if `ttl_epoch_secs > 0` then `ttl_epoch_secs >= created_epoch_secs`).
    #[inline]
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.schema_id != 0
            && self.owner_principal_hash != 0
            && (self.ttl_epoch_secs == 0 || self.ttl_epoch_secs >= self.created_epoch_secs)
    }

    /// Deterministic NVMe FDP reclaim-unit bucket derived from `(replica_tier, mutability, ttl_class)`.
    #[inline]
    #[must_use]
    pub const fn recommended_placement_handle(
        tier: ReplicaTier,
        mutability: ObjectMutability,
        has_ttl: bool,
    ) -> u16 {
        let base = match tier {
            ReplicaTier::R1Single => 0x0100,
            ReplicaTier::R2Dual => 0x0200,
        };
        let mut_off = (mutability.as_u8() as u16) << 4;
        let ttl_bit = if has_ttl { 1 } else { 0 };
        base | mut_off | ttl_bit
    }

    /// Project placement metadata into the zero-dependency `#![repr(C)]` kernel ABI v2 zone hint (`32 B`).
    #[cfg(feature = "experimental-ring0")]
    #[doc(hidden)]
    #[inline]
    #[must_use]
    pub fn to_zns_zone_hint(&self) -> maint_ring0_abi::ZnsObjectZoneHintV2 {
        let object_id_hash_prefix = u64::from_le_bytes([
            self.blake3_oid[0],
            self.blake3_oid[1],
            self.blake3_oid[2],
            self.blake3_oid[3],
            self.blake3_oid[4],
            self.blake3_oid[5],
            self.blake3_oid[6],
            self.blake3_oid[7],
        ]);
        let mut hint = maint_ring0_abi::ZnsObjectZoneHintV2 {
            magic: maint_ring0_abi::RING0_NVME_FDP_MAGIC,
            abi_version: maint_ring0_abi::RING0_ABI_VERSION,
            mutability: self.placement.mutability.as_u8(),
            replica_tier: self.placement.replica_tier.as_u8(),
            object_id_hash_prefix,
            zone_hint: self.schema_id,
            placement_handle: self.placement.placement_handle,
            flags: 0,
            crc32c: 0,
            reserved0: 0,
        };
        let bytes = hint.to_le_bytes();
        hint.crc32c = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        hint
    }

    /// Reconstruct placement metadata from a validated kernel ABI v2 `ZnsObjectZoneHintV2`.
    #[cfg(feature = "experimental-ring0")]
    #[doc(hidden)]
    #[inline]
    #[must_use]
    pub fn from_zns_zone_hint(
        hint: &maint_ring0_abi::ZnsObjectZoneHintV2,
        blake3_oid: [u8; 32],
        byte_len: u64,
        created_epoch_secs: u64,
    ) -> Option<Self> {
        if hint.validate().is_err() {
            return None;
        }
        let replica_tier = ReplicaTier::from_u8(hint.replica_tier)?;
        let mutability = ObjectMutability::from_u8(hint.mutability)?;
        let meta = Self {
            blake3_oid,
            owner_principal_hash: hint.object_id_hash_prefix,
            schema_id: hint.zone_hint,
            byte_len,
            created_epoch_secs,
            ttl_epoch_secs: 0,
            gen_epoch: 0,
            placement: ZnsPlacementHint {
                placement_handle: hint.placement_handle,
                replica_tier,
                mutability,
            },
        };
        if meta.is_valid() { Some(meta) } else { None }
    }
}
