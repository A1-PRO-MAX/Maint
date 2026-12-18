//! Ring 1 Native OS IDL Schema Registry (`IdlSchemaRegistry`, `#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
//!
//! Stores complete [`IdlOpContractV2`] contracts (never reducing schemas to raw hashes alone),
//! provides capability-scoped discovery & prefix completion, and enforces wire parameter bounds.

use os_abi::constants::{RING0_IDL_PARAM_HAS_BOUNDS, RING0_IDL_PARAM_REQUIRED};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{IdlFieldValue, IdlMessageHeaderV2, IdlOpContractV2, IdlWireReader};
use os_abi::native_bus::NativeCapRef;

use crate::builtin_contracts::{BUILTIN_IDL_COUNT, build_builtin_idl_contract_at};

/// Fixed-capacity Ring 1 Dynamic Command & IDL Schema Registry (`CAP <= 64`, zero heap).
///
/// Uses a hot/cold SoA split (`hot_first_byte`, `hot_tier`, `hot_rights`, `hot_domain`, `hot_op_id`)
/// plus a 128-bucket open-addressing FNV-1a index so both static built-in and dynamically
/// registered verbs resolve in O(1), with atomic `upgrade_contract` and `unregister_domain`.
#[derive(Debug, Clone)]
pub struct IdlSchemaRegistry<const CAP: usize = 32> {
    hot_first_byte: [u8; CAP],
    hot_tier: [u8; CAP],
    hot_rights: [u32; CAP],
    hot_domain: [u16; CAP],
    hot_op_id: [u32; CAP],
    occupied: [bool; CAP],
    name_buckets: [u8; 128],
    count: usize,
    high_water: usize,
    registry_epoch: u64,
    slots: [IdlOpContractV2; CAP],
}

const BUCKET_EMPTY: u8 = u8::MAX;

#[inline(always)]
const fn fnv1a_bucket(bytes: &[u8]) -> usize {
    let mut h = 0x811C_9DC5u32;
    let mut i = 0usize;
    while i < bytes.len() {
        h ^= bytes[i] as u32;
        h = h.wrapping_mul(0x0100_0193);
        i += 1;
    }
    ((h ^ (h >> 7)) as usize) & 127
}

impl<const CAP: usize> Default for IdlSchemaRegistry<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> IdlSchemaRegistry<CAP> {
    #[must_use]
    pub const fn new() -> Self {
        assert!(CAP > 0 && CAP <= 64);
        Self {
            hot_first_byte: [0; CAP],
            hot_tier: [u8::MAX; CAP],
            hot_rights: [0; CAP],
            hot_domain: [0; CAP],
            hot_op_id: [0; CAP],
            occupied: [false; CAP],
            name_buckets: [BUCKET_EMPTY; 128],
            count: 0,
            high_water: 0,
            registry_epoch: 1,
            slots: [const { IdlOpContractV2::empty() }; CAP],
        }
    }

    fn index_insert_name(&mut self, slot: usize, name: &[u8]) {
        let mut b = fnv1a_bucket(name);
        let mut probes = 0usize;
        while probes < 128 {
            if self.name_buckets[b] == BUCKET_EMPTY || usize::from(self.name_buckets[b]) == slot {
                self.name_buckets[b] = slot as u8;
                return;
            }
            b = (b + 1) & 127;
            probes += 1;
        }
    }

    fn rebuild_name_index(&mut self) {
        self.name_buckets = [BUCKET_EMPTY; 128];
        let mut max_hi = 0usize;
        for i in 0..CAP {
            if self.occupied[i] {
                let len = usize::from(self.slots[i].name_len).min(self.slots[i].name.len());
                let name_copy = self.slots[i].name;
                self.index_insert_name(i, &name_copy[..len]);
                max_hi = i + 1;
            }
        }
        self.high_water = max_hi;
    }

    /// Populate all canonical built-in OS IDL contracts in place (O(1) stack footprint).
    pub fn populate_builtins(&mut self) -> Result<(), KernelErrorCode> {
        let mut i = 0usize;
        while i < BUILTIN_IDL_COUNT {
            if let Some(c) = build_builtin_idl_contract_at(i) {
                self.register(c)?;
            }
            i += 1;
        }
        Ok(())
    }

    /// Construct a registry preloaded with all canonical built-in OS IDL contracts.
    pub fn with_builtins() -> Result<Self, KernelErrorCode> {
        let mut reg = Self::new();
        reg.populate_builtins()?;
        Ok(reg)
    }

    #[must_use]
    pub const fn count(&self) -> usize {
        self.count
    }

    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.registry_epoch
    }

    /// Register a validated [`IdlOpContractV2`] (rejects unknown effects, duplicate IDs or names).
    pub fn register(&mut self, contract: IdlOpContractV2) -> Result<usize, KernelErrorCode> {
        contract.validate()?;
        let new_name = contract.name_str();
        let first_byte = new_name.as_bytes().first().copied().unwrap_or(0);
        for i in 0..self.high_water {
            if !self.occupied[i] {
                continue;
            }
            if (self.hot_domain[i] == contract.domain_id
                && self.hot_op_id[i] == contract.operation_id)
                || (self.hot_first_byte[i] == first_byte && self.slots[i].name_str() == new_name)
            {
                return Err(KernelErrorCode::ProviderConflict);
            }
        }
        let Some(free) = self.occupied.iter().position(|o| !*o) else {
            return Err(KernelErrorCode::QuotaExceeded);
        };
        self.hot_first_byte[free] = first_byte;
        self.hot_tier[free] = contract.required_tier;
        self.hot_rights[free] = contract.required_cap_rights;
        self.hot_domain[free] = contract.domain_id;
        self.hot_op_id[free] = contract.operation_id;
        self.slots[free] = contract;
        self.occupied[free] = true;
        let name_len = usize::from(contract.name_len).min(contract.name.len());
        self.index_insert_name(free, &contract.name[..name_len]);
        self.count += 1;
        if free + 1 > self.high_water {
            self.high_water = free + 1;
        }
        self.registry_epoch = self.registry_epoch.saturating_add(1);
        Ok(free)
    }

    /// Pure monotonic-upgrade invariant check shared by `upgrade_contract` and bounded Kani proofs:
    /// requires strictly greater `contract_version`, never lowers `required_tier`, and never widens
    /// `effect_mask` bits.
    pub const fn verify_upgrade_monotonic(
        old: &IdlOpContractV2,
        next: &IdlOpContractV2,
    ) -> Result<(), KernelErrorCode> {
        if next.contract_version <= old.contract_version {
            return Err(KernelErrorCode::StalePolicyEpoch);
        }
        if next.required_tier < old.required_tier || (next.effect_mask.0 & !old.effect_mask.0) != 0
        {
            return Err(KernelErrorCode::PolicyDowngradeDenied);
        }
        Ok(())
    }

    /// Dynamically upgrade an existing contract (`contract_version` strictly monotonic; forbids
    /// silent privilege escalation: cannot lower `required_tier` or widen `effect_mask` bits).
    pub fn upgrade_contract(
        &mut self,
        contract: IdlOpContractV2,
    ) -> Result<usize, KernelErrorCode> {
        contract.validate()?;
        for i in 0..self.high_water {
            if self.occupied[i]
                && self.hot_domain[i] == contract.domain_id
                && self.hot_op_id[i] == contract.operation_id
            {
                let old = &self.slots[i];
                Self::verify_upgrade_monotonic(old, &contract)?;
                let name_changed = old.name_str() != contract.name_str();
                if name_changed && self.lookup_by_name(contract.name_str()).is_some() {
                    return Err(KernelErrorCode::ProviderConflict);
                }
                let first_byte = contract.name_str().as_bytes().first().copied().unwrap_or(0);
                self.hot_first_byte[i] = first_byte;
                self.hot_tier[i] = contract.required_tier;
                self.hot_rights[i] = contract.required_cap_rights;
                self.slots[i] = contract;
                if name_changed {
                    self.rebuild_name_index();
                }
                self.registry_epoch = self.registry_epoch.saturating_add(1);
                return Ok(i);
            }
        }
        Err(KernelErrorCode::ToolNotFound)
    }

    /// Cascade-unregister all dynamic/service commands belonging to `domain_id` (on crash/unplug).
    pub fn unregister_domain(&mut self, domain_id: u16) -> usize {
        let mut removed = 0usize;
        for i in 0..self.high_water {
            if self.occupied[i] && self.hot_domain[i] == domain_id {
                self.occupied[i] = false;
                self.hot_first_byte[i] = 0;
                self.hot_tier[i] = u8::MAX;
                self.hot_rights[i] = 0;
                self.hot_domain[i] = 0;
                self.hot_op_id[i] = 0;
                self.slots[i] = IdlOpContractV2::empty();
                self.count = self.count.saturating_sub(1);
                removed += 1;
            }
        }
        if removed > 0 {
            self.rebuild_name_index();
            self.registry_epoch = self.registry_epoch.saturating_add(1);
        }
        removed
    }

    /// Format canonical Plan 9 service namespace mount URI: `kern.svc://<domain_id>/<verb>`.
    #[must_use]
    pub fn format_plan9_mount_path(contract: &IdlOpContractV2, out: &mut [u8]) -> usize {
        const PREFIX: &[u8] = b"kern.svc://";
        let mut pos = 0usize;
        let pn = PREFIX.len().min(out.len());
        out[..pn].copy_from_slice(&PREFIX[..pn]);
        pos += pn;
        let mut digits = [0u8; 6];
        let mut dlen = 0usize;
        let mut v = contract.domain_id;
        if v == 0 {
            digits[0] = b'0';
            dlen = 1;
        } else {
            while v > 0 && dlen < 6 {
                digits[dlen] = b'0' + (v % 10) as u8;
                v /= 10;
                dlen += 1;
            }
        }
        while dlen > 0 && pos < out.len() {
            dlen -= 1;
            out[pos] = digits[dlen];
            pos += 1;
        }
        if pos < out.len() {
            out[pos] = b'/';
            pos += 1;
        }
        let nb = contract.name_str().as_bytes();
        let nn = nb.len().min(out.len().saturating_sub(pos));
        out[pos..pos + nn].copy_from_slice(&nb[..nn]);
        pos + nn
    }

    #[must_use]
    pub fn lookup_by_name(&self, name: &str) -> Option<&IdlOpContractV2> {
        let nb = name.as_bytes();
        if nb.is_empty() {
            return None;
        }
        let mut b = fnv1a_bucket(nb);
        let mut probes = 0usize;
        while probes < 128 {
            let slot_u8 = self.name_buckets[b];
            if slot_u8 == BUCKET_EMPTY {
                return None;
            }
            let idx = usize::from(slot_u8);
            if idx < CAP && self.occupied[idx] && self.slots[idx].name_str() == name {
                return Some(&self.slots[idx]);
            }
            b = (b + 1) & 127;
            probes += 1;
        }
        None
    }

    #[must_use]
    pub fn lookup_by_id(&self, domain_id: u16, operation_id: u32) -> Option<&IdlOpContractV2> {
        for i in 0..self.high_water {
            if self.occupied[i]
                && self.hot_domain[i] == domain_id
                && self.hot_op_id[i] == operation_id
            {
                return Some(&self.slots[i]);
            }
        }
        None
    }

    /// Zero-copy visitor over capability-scoped contracts matching `prefix` (0 stack buffer).
    pub fn for_each_scoped<F>(
        &self,
        principal_max_tier: u8,
        held_rights_mask: u32,
        prefix: &str,
        mut f: F,
    ) where
        F: FnMut(&IdlOpContractV2) -> bool,
    {
        let first_filter = prefix.as_bytes().first().copied();
        for i in 0..self.high_water {
            if !self.occupied[i] {
                continue;
            }
            if let Some(fb) = first_filter
                && self.hot_first_byte[i] != fb
            {
                continue;
            }
            if self.hot_tier[i] > principal_max_tier
                || (held_rights_mask & self.hot_rights[i]) != self.hot_rights[i]
            {
                continue;
            }
            let c = &self.slots[i];
            if c.name_str().starts_with(prefix) && !f(c) {
                break;
            }
        }
    }

    /// Capability-scoped contract discovery & prefix completion (identical filter for human & AI).
    pub fn discover_scoped(
        &self,
        principal_max_tier: u8,
        held_rights_mask: u32,
        prefix: &str,
        out: &mut [IdlOpContractV2],
    ) -> usize {
        let mut matched = 0usize;
        let first_filter = prefix.as_bytes().first().copied();
        for i in 0..self.high_water {
            if !self.occupied[i] {
                continue;
            }
            if let Some(fb) = first_filter
                && self.hot_first_byte[i] != fb
            {
                continue;
            }
            if self.hot_tier[i] > principal_max_tier
                || (held_rights_mask & self.hot_rights[i]) != self.hot_rights[i]
            {
                continue;
            }
            let c = &self.slots[i];
            if c.name_str().starts_with(prefix) {
                if matched >= out.len() {
                    break;
                }
                out[matched] = *c;
                matched += 1;
            }
        }
        matched
    }

    /// Validate an incoming binary IDL wire call against its registered [`IdlOpContractV2`]:
    /// checks schema fingerprint, unknown fields, duplicate fields, type match, bounds, and required params.
    pub fn validate_wire_call(
        &self,
        header: &IdlMessageHeaderV2,
        payload: &[u8],
        handles: &[NativeCapRef],
    ) -> Result<&IdlOpContractV2, KernelErrorCode> {
        let contract = self
            .lookup_by_id(header.domain_id, header.operation_id)
            .ok_or(KernelErrorCode::ToolNotFound)?;
        if header.schema_fingerprint != contract.schema_fingerprint() {
            return Err(KernelErrorCode::StalePolicyEpoch);
        }
        let mut reader = IdlWireReader::new(header, payload, handles)?;
        let params = contract.active_params();
        let mut seen_mask = 0u16;
        while let Some(field) = reader.next_field()? {
            let Some((p_idx, spec)) = params
                .iter()
                .enumerate()
                .find(|(_, p)| p.field_id == field.field_id)
            else {
                return Err(KernelErrorCode::InvalidField);
            };
            let bit = 1u16 << p_idx;
            if (seen_mask & bit) != 0 {
                return Err(KernelErrorCode::InvalidRequest);
            }
            seen_mask |= bit;
            if field.prim_type != spec.prim_type {
                return Err(KernelErrorCode::InvalidField);
            }
            if (spec.param_flags & RING0_IDL_PARAM_HAS_BOUNDS) != 0 {
                let numeric = match field.value {
                    IdlFieldValue::U64(v)
                    | IdlFieldValue::DurationSecs(v)
                    | IdlFieldValue::ByteSize(v) => Some(v),
                    _ => None,
                };
                if let Some(v) = numeric
                    && (v < spec.min_val || (spec.max_val != 0 && v > spec.max_val))
                {
                    return Err(KernelErrorCode::Overrun);
                }
            }
            if let IdlFieldValue::Utf8(s) = field.value
                && s.len() > usize::from(spec.max_inline_len)
            {
                return Err(KernelErrorCode::InvalidLength);
            }
        }
        for (p_idx, spec) in params.iter().enumerate() {
            if (spec.param_flags & RING0_IDL_PARAM_REQUIRED) != 0
                && (seen_mask & (1u16 << p_idx)) == 0
            {
                return Err(KernelErrorCode::InvalidField);
            }
        }
        Ok(contract)
    }
}
