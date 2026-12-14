//! On-read deterministic schema evolution pipeline (`UpcasterChain`).
//!
//! Enables append-only ledgers and persisted JSON snapshots to evolve (`v1 -> v2 -> v3`) lazily
//! on read without rewriting immutable historical records.

use maint_core::error::{MaintError, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// Pure fail-closed transition invariant verified by Kani (`cur < next <= target` and `steps < MAX_UPCAST_HOPS`).
#[inline]
pub(crate) const fn validate_upcast_transition(
    cur_ver: u32,
    next_ver: u32,
    target_ver: u32,
    steps_applied: usize,
) -> std::result::Result<(), &'static str> {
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

/// Hard hop guard preventing cycles or runaway migration chains.
pub const MAX_UPCAST_HOPS: usize = 64;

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

/// Outcome returned by [`UpcasterChain::upcast_to`] or [`UpcasterChain::upcast_latest`].
#[derive(Debug, Clone, PartialEq)]
pub struct UpcastOutcome {
    pub envelope: VersionedEnvelope,
    pub original_version: u32,
    pub steps_applied: usize,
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn upcaster_chain_evolves_v1_to_v3_deterministically_on_read() {
        let mut chain = UpcasterChain::new();
        assert!(
            chain
                .register(FnUpcaster::new("audit_record", 1, 2, |mut v| {
                    if let Some(obj) = v.as_object_mut() {
                        let legacy = obj
                            .remove("drive")
                            .unwrap_or_else(|| Value::String("C:".to_owned()));
                        obj.insert("volume".to_owned(), legacy);
                    }
                    Ok(v)
                }))
                .is_ok()
        );
        assert!(
            chain
                .register(FnUpcaster::new("audit_record", 2, 3, |mut v| {
                    if let Some(obj) = v.as_object_mut() {
                        obj.insert("schemaTag".to_owned(), Value::String("v3".to_owned()));
                    }
                    Ok(v)
                }))
                .is_ok()
        );

        let v1 = VersionedEnvelope::new(1, "audit_record", json!({"drive": "R:", "ok": true}));
        let out = chain.upcast_to(v1, 3);
        assert!(out.is_ok());
        if let Ok(res) = out {
            assert_eq!(res.original_version, 1);
            assert_eq!(res.steps_applied, 2);
            assert_eq!(res.envelope.schema_version, 3);
            assert_eq!(res.envelope.payload["volume"], "R:");
            assert_eq!(res.envelope.payload["schemaTag"], "v3");
            assert!(res.envelope.payload.get("drive").is_none());
        }

        // Already at v3 -> idempotent 0-hop pass.
        let v3 = VersionedEnvelope::new(3, "audit_record", json!({"volume": "C:"}));
        let noop = chain.upcast_latest(v3);
        assert_eq!(noop.ok().map(|r| r.steps_applied), Some(0));
    }

    #[test]
    fn upcaster_chain_rejects_downgrades_gaps_and_duplicates() {
        let mut chain = UpcasterChain::new();
        assert!(chain.register(FnUpcaster::new("x", 2, 2, Ok)).is_err());
        assert!(chain.register(FnUpcaster::new("x", 1, 2, Ok)).is_ok());
        assert!(chain.register(FnUpcaster::new("x", 1, 3, Ok)).is_err());

        // Downgrade rejected.
        assert!(
            chain
                .upcast_to(VersionedEnvelope::new(3, "x", json!({})), 2)
                .is_err()
        );
        // Missing hop v2 -> v3 rejected.
        assert!(
            chain
                .upcast_to(VersionedEnvelope::new(1, "x", json!({})), 3)
                .is_err()
        );
    }
}
