//! Ring 1 Native OS IDL Schema Registry (`IdlSchemaRegistry`, `#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
//!
//! Stores complete [`IdlOpContractV2`] contracts (never reducing schemas to raw hashes alone),
//! provides capability-scoped discovery & prefix completion, and enforces wire parameter bounds.

use os_abi::constants::{RING0_IDL_PARAM_HAS_BOUNDS, RING0_IDL_PARAM_REQUIRED};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{IdlFieldValue, IdlMessageHeaderV2, IdlOpContractV2, IdlWireReader};
use os_abi::native_bus::NativeCapRef;

use crate::builtin_contracts::{BUILTIN_IDL_COUNT, build_builtin_idl_contract_at};

/// Fixed-capacity Ring 1 IDL Schema Registry (`CAP <= 64`, zero heap).
///
/// Uses a hot/cold SoA split (`hot_first_byte`, `hot_tier`, `hot_rights`, `hot_domain`, `hot_op_id`)
/// so `discover_scoped`, `for_each_scoped`, `lookup_by_name`, and `lookup_by_id` reject non-matching
/// slots inside <= 6 cache lines without loading cold `IdlOpContractV2` entries.
#[derive(Debug, Clone)]
pub struct IdlSchemaRegistry<const CAP: usize = 32> {
    hot_first_byte: [u8; CAP],
    hot_tier: [u8; CAP],
    hot_rights: [u32; CAP],
    hot_domain: [u16; CAP],
    hot_op_id: [u32; CAP],
    occupied: [bool; CAP],
    count: usize,
    high_water: usize,
    registry_epoch: u64,
    slots: [IdlOpContractV2; CAP],
}

impl<const CAP: usize> Default for IdlSchemaRegistry<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> IdlSchemaRegistry<CAP> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            hot_first_byte: [0; CAP],
            hot_tier: [u8::MAX; CAP],
            hot_rights: [0; CAP],
            hot_domain: [0; CAP],
            hot_op_id: [0; CAP],
            occupied: [false; CAP],
            count: 0,
            high_water: 0,
            registry_epoch: 1,
            slots: [const { IdlOpContractV2::empty() }; CAP],
        }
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
        self.count += 1;
        if free + 1 > self.high_water {
            self.high_water = free + 1;
        }
        self.registry_epoch = self.registry_epoch.saturating_add(1);
        Ok(free)
    }

    #[must_use]
    pub fn lookup_by_name(&self, name: &str) -> Option<&IdlOpContractV2> {
        let first = name.as_bytes().first().copied()?;
        for i in 0..self.high_water {
            if self.occupied[i]
                && self.hot_first_byte[i] == first
                && self.slots[i].name_str() == name
            {
                return Some(&self.slots[i]);
            }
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
