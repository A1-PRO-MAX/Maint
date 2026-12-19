//! Bare-metal `#![no_std]` on-read deterministic schema evolution (`CoreUpcasterChain`).

use alloc::borrow::ToOwned;
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::DataCoreError;

/// Hard hop guard preventing cycles or runaway migration chains.
pub const MAX_UPCAST_HOPS: usize = 64;

/// Pure fail-closed transition invariant verified by Kani (`cur < next <= target` and `steps < MAX_UPCAST_HOPS`).
#[inline]
pub const fn validate_upcast_transition(
    cur_ver: u32,
    next_ver: u32,
    target_ver: u32,
    steps_applied: usize,
) -> Result<(), &'static str> {
    if cur_ver > target_ver {
        return Err("downgrade disallowed");
    }
    if steps_applied >= MAX_UPCAST_HOPS {
        return Err("max hops exceeded");
    }
    if next_ver <= cur_ver {
        return Err("non-monotonic upcast step");
    }
    if next_ver > target_ver {
        return Err("upcast overshoots target");
    }
    Ok(())
}

/// Versioned JSON envelope carrying a dataset kind, integer schema version, and payload.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VersionedEnvelope {
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    pub kind: String,
    pub payload: Value,
}

impl VersionedEnvelope {
    #[must_use]
    pub fn new(schema_version: u32, kind: impl Into<String>, payload: Value) -> Self {
        Self {
            schema_version,
            kind: kind.into(),
            payload,
        }
    }
}

/// Outcome returned by upcaster chains.
#[derive(Debug, Clone, PartialEq)]
pub struct UpcastOutcome {
    pub envelope: VersionedEnvelope,
    pub original_version: u32,
    pub steps_applied: usize,
}

/// Deterministic single-step `#![no_std]` schema upcaster.
pub trait CoreSchemaUpcaster: Send + Sync {
    fn kind(&self) -> &str;
    fn source_version(&self) -> u32;
    fn target_version(&self) -> u32;
    fn upcast(&self, payload: Value) -> Result<Value, DataCoreError>;
}

/// Closure-backed [`CoreSchemaUpcaster`].
pub struct CoreFnUpcaster<F>
where
    F: Fn(Value) -> Result<Value, DataCoreError> + Send + Sync,
{
    kind: String,
    source_version: u32,
    target_version: u32,
    func: F,
}

impl<F> CoreFnUpcaster<F>
where
    F: Fn(Value) -> Result<Value, DataCoreError> + Send + Sync,
{
    #[must_use]
    pub fn new(kind: impl Into<String>, source_version: u32, target_version: u32, func: F) -> Self {
        Self {
            kind: kind.into(),
            source_version,
            target_version,
            func,
        }
    }
}

impl<F> CoreSchemaUpcaster for CoreFnUpcaster<F>
where
    F: Fn(Value) -> Result<Value, DataCoreError> + Send + Sync,
{
    fn kind(&self) -> &str {
        &self.kind
    }

    fn source_version(&self) -> u32 {
        self.source_version
    }

    fn target_version(&self) -> u32 {
        self.target_version
    }

    fn upcast(&self, payload: Value) -> Result<Value, DataCoreError> {
        (self.func)(payload)
    }
}

/// Bare-metal registry of strictly monotonic on-read schema upcasters.
#[derive(Default)]
pub struct CoreUpcasterChain {
    steps: BTreeMap<(String, u32), Box<dyn CoreSchemaUpcaster>>,
}

impl CoreUpcasterChain {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register<U: CoreSchemaUpcaster + 'static>(
        &mut self,
        upcaster: U,
    ) -> Result<(), DataCoreError> {
        if upcaster.kind().trim().is_empty() {
            return Err(DataCoreError::InvalidConfig(
                "upcaster kind cannot be empty".to_owned(),
            ));
        }
        if upcaster.target_version() <= upcaster.source_version() {
            return Err(DataCoreError::InvalidConfig(format!(
                "upcaster must advance version strictly ({} -> {})",
                upcaster.source_version(),
                upcaster.target_version()
            )));
        }
        let key = (upcaster.kind().to_owned(), upcaster.source_version());
        if self.steps.contains_key(&key) {
            return Err(DataCoreError::InvalidConfig(format!(
                "duplicate upcaster registered for kind '{}' from v{}",
                key.0, key.1
            )));
        }
        self.steps.insert(key, Box::new(upcaster));
        Ok(())
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.steps.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }

    pub fn upcast_to(
        &self,
        mut envelope: VersionedEnvelope,
        target_version: u32,
    ) -> Result<UpcastOutcome, DataCoreError> {
        let original_version = envelope.schema_version;
        if original_version > target_version {
            return Err(DataCoreError::InvalidConfig(format!(
                "cannot downgrade '{}' from v{} to v{}",
                envelope.kind, original_version, target_version
            )));
        }
        let mut steps_applied = 0usize;
        while envelope.schema_version < target_version {
            let key = (envelope.kind.clone(), envelope.schema_version);
            let Some(step) = self.steps.get(&key) else {
                return Err(DataCoreError::InvalidConfig(format!(
                    "missing schema upcaster for '{}' from v{} toward v{}",
                    envelope.kind, envelope.schema_version, target_version
                )));
            };
            if let Err(reason) = validate_upcast_transition(
                envelope.schema_version,
                step.target_version(),
                target_version,
                steps_applied,
            ) {
                return Err(DataCoreError::InvalidConfig(format!(
                    "upcaster for '{}' rejected ({reason}: v{} -> v{}, target v{})",
                    envelope.kind,
                    envelope.schema_version,
                    step.target_version(),
                    target_version
                )));
            }
            envelope.payload = step.upcast(envelope.payload)?;
            envelope.schema_version = step.target_version();
            steps_applied += 1;
        }
        Ok(UpcastOutcome {
            envelope,
            original_version,
            steps_applied,
        })
    }

    /// Upcast `envelope` forward through all registered consecutive transitions for its `kind`.
    pub fn upcast_latest(
        &self,
        mut envelope: VersionedEnvelope,
    ) -> Result<UpcastOutcome, DataCoreError> {
        let original_version = envelope.schema_version;
        let mut steps_applied = 0usize;
        while let Some(step) = self
            .steps
            .get(&(envelope.kind.clone(), envelope.schema_version))
        {
            if steps_applied >= MAX_UPCAST_HOPS {
                return Err(DataCoreError::InvalidConfig(format!(
                    "upcaster chain exceeded max hops ({MAX_UPCAST_HOPS})"
                )));
            }
            if step.target_version() <= envelope.schema_version {
                return Err(DataCoreError::InvalidConfig(format!(
                    "non-monotonic upcast step for '{}' (v{} -> v{})",
                    envelope.kind,
                    envelope.schema_version,
                    step.target_version()
                )));
            }
            envelope.payload = step.upcast(envelope.payload)?;
            envelope.schema_version = step.target_version();
            steps_applied += 1;
        }
        Ok(UpcastOutcome {
            envelope,
            original_version,
            steps_applied,
        })
    }
}
