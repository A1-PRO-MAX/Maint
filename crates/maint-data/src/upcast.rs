//! On-read deterministic schema evolution pipeline (`UpcasterChain`).
//!
//! Enables append-only ledgers and persisted JSON snapshots to evolve (`v1 -> v2 -> v3`) lazily
//! on read without rewriting immutable historical records.

use maint_core::error::{MaintError, Result};
pub use maint_data_core::upcast::{
    MAX_UPCAST_HOPS, UpcastOutcome, VersionedEnvelope, validate_upcast_transition,
};
use serde_json::Value;
use std::collections::BTreeMap;

/// Deterministic single-step schema upcaster transforming `(kind, source_version) -> target_version`.
pub trait SchemaUpcaster: Send + Sync {
    fn kind(&self) -> &str;
    fn source_version(&self) -> u32;
    fn target_version(&self) -> u32;
    fn upcast(&self, payload: Value) -> Result<Value>;
}

/// Closure/function-backed [`SchemaUpcaster`] adapter for concise registration.
pub struct FnUpcaster<F>
where
    F: Fn(Value) -> Result<Value> + Send + Sync,
{
    kind: String,
    source_version: u32,
    target_version: u32,
    func: F,
}

impl<F> FnUpcaster<F>
where
    F: Fn(Value) -> Result<Value> + Send + Sync,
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

impl<F> SchemaUpcaster for FnUpcaster<F>
where
    F: Fn(Value) -> Result<Value> + Send + Sync,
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

    fn upcast(&self, payload: Value) -> Result<Value> {
        (self.func)(payload)
    }
}

/// Registry of strictly monotonic on-read schema upcasters indexed by `(kind, from_version)`.
#[derive(Default)]
pub struct UpcasterChain {
    steps: BTreeMap<(String, u32), Box<dyn SchemaUpcaster>>,
}

impl UpcasterChain {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a single strictly forward schema transition (`target_version > source_version`).
    pub fn register<U: SchemaUpcaster + 'static>(&mut self, upcaster: U) -> Result<()> {
        if upcaster.kind().trim().is_empty() {
            return Err(MaintError::InvalidConfig(
                "upcaster kind cannot be empty".to_owned(),
            ));
        }
        if upcaster.target_version() <= upcaster.source_version() {
            return Err(MaintError::InvalidConfig(format!(
                "upcaster must advance version strictly ({} -> {})",
                upcaster.source_version(),
                upcaster.target_version()
            )));
        }
        let key = (upcaster.kind().to_owned(), upcaster.source_version());
        if self.steps.contains_key(&key) {
            return Err(MaintError::InvalidConfig(format!(
                "duplicate upcaster registered for kind '{}' from v{}",
                key.0, key.1
            )));
        }
        self.steps.insert(key, Box::new(upcaster));
        Ok(())
    }

    /// Number of registered upcast transitions.
    #[must_use]
    pub fn len(&self) -> usize {
        self.steps.len()
    }

    /// Whether no upcasters are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }

    /// Upcast `envelope` step-by-step until it reaches exact `target_version`.
    ///
    /// Fails closed if `envelope.schema_version > target_version` (downgrades are disallowed) or
    /// if a required intermediate hop is missing.
    pub fn upcast_to(
        &self,
        mut envelope: VersionedEnvelope,
        target_version: u32,
    ) -> Result<UpcastOutcome> {
        let original_version = envelope.schema_version;
        if original_version > target_version {
            return Err(MaintError::InvalidConfig(format!(
                "cannot downgrade '{}' from v{} to v{}",
                envelope.kind, original_version, target_version
            )));
        }
        let mut steps_applied = 0usize;
        while envelope.schema_version < target_version {
            if steps_applied >= MAX_UPCAST_HOPS {
                return Err(MaintError::InvalidConfig(format!(
                    "upcaster chain exceeded max hops ({MAX_UPCAST_HOPS})"
                )));
            }
            let key = (envelope.kind.clone(), envelope.schema_version);
            let Some(step) = self.steps.get(&key) else {
                return Err(MaintError::InvalidConfig(format!(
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
                return Err(MaintError::InvalidConfig(format!(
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
    pub fn upcast_latest(&self, mut envelope: VersionedEnvelope) -> Result<UpcastOutcome> {
        let original_version = envelope.schema_version;
        let mut steps_applied = 0usize;
        while let Some(step) = self
            .steps
            .get(&(envelope.kind.clone(), envelope.schema_version))
        {
            if steps_applied >= MAX_UPCAST_HOPS {
                return Err(MaintError::InvalidConfig(format!(
                    "upcaster chain exceeded max hops ({MAX_UPCAST_HOPS})"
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
