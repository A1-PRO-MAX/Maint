//! Ring 1 Native OS IDL Schema Registry (`IdlSchemaRegistry`, `#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
//!
//! Stores complete [`IdlOpContractV2`] contracts (never reducing schemas to raw hashes alone),
//! provides capability-scoped discovery & prefix completion, and enforces wire parameter bounds.

use os_abi::constants::{RING0_IDL_PARAM_HAS_BOUNDS, RING0_IDL_PARAM_REQUIRED};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{IdlFieldValue, IdlMessageHeaderV2, IdlOpContractV2, IdlWireReader};
use os_abi::native_bus::NativeCapRef;

use crate::builtin_contracts::{BUILTIN_IDL_COUNT, build_builtin_idl_contracts};

/// Fixed-capacity Ring 1 IDL Schema Registry (`CAP <= 64`, zero heap).
#[derive(Debug, Clone)]
pub struct IdlSchemaRegistry<const CAP: usize = 32> {
    slots: [IdlOpContractV2; CAP],
    occupied: [bool; CAP],
    count: usize,
    registry_epoch: u64,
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
            slots: [const { IdlOpContractV2::empty() }; CAP],
            occupied: [false; CAP],
            count: 0,
            registry_epoch: 1,
        }
    }

    /// Construct a registry preloaded with all canonical built-in OS IDL contracts.
    pub fn with_builtins() -> Result<Self, KernelErrorCode> {
        let mut reg = Self::new();
        let builtins = build_builtin_idl_contracts();
        let mut i = 0usize;
        while i < BUILTIN_IDL_COUNT {
            reg.register(builtins[i])?;
            i += 1;
        }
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
        for i in 0..CAP {
            if self.occupied[i] {
                let s = &self.slots[i];
                if (s.domain_id == contract.domain_id && s.operation_id == contract.operation_id)
                    || s.name_str() == contract.name_str()
                {
                    return Err(KernelErrorCode::ProviderConflict);
                }
            }
        }
        let Some(free) = self.occupied.iter().position(|o| !*o) else {
            return Err(KernelErrorCode::QuotaExceeded);
        };
        self.slots[free] = contract;
        self.occupied[free] = true;
        self.count += 1;
        self.registry_epoch = self.registry_epoch.saturating_add(1);
        Ok(free)
    }

    #[must_use]
    pub fn lookup_by_name(&self, name: &str) -> Option<&IdlOpContractV2> {
        for i in 0..CAP {
            if self.occupied[i] && self.slots[i].name_str() == name {
                return Some(&self.slots[i]);
            }
        }
        None
    }

    #[must_use]
    pub fn lookup_by_id(&self, domain_id: u16, operation_id: u32) -> Option<&IdlOpContractV2> {
        for i in 0..CAP {
            if self.occupied[i]
                && self.slots[i].domain_id == domain_id
                && self.slots[i].operation_id == operation_id
            {
                return Some(&self.slots[i]);
            }
        }
        None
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
        for i in 0..CAP {
            if !self.occupied[i] {
                continue;
            }
            let c = &self.slots[i];
            if c.required_tier > principal_max_tier
                || (held_rights_mask & c.required_cap_rights) != c.required_cap_rights
            {
                continue;
            }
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
