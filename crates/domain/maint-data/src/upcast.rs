//! On-read deterministic schema evolution pipeline (`UpcasterChain`), backed directly by
//! [`maint_data_core::upcast::CoreUpcasterChain`].

use maint_core::error::{MaintError, Result};
use maint_data_core::DataCoreError;
use maint_data_core::upcast::{CoreSchemaUpcaster, CoreUpcasterChain};
pub use maint_data_core::upcast::{
    MAX_UPCAST_HOPS, UpcastOutcome, VersionedEnvelope, validate_upcast_transition,
};
use serde_json::Value;

#[inline]
fn map_core_err(err: DataCoreError) -> MaintError {
    MaintError::InvalidConfig(err.to_string())
}

/// Deterministic single-step schema upcaster transforming `(kind, source_version) -> target_version`.
pub trait SchemaUpcaster: Send + Sync {
    fn kind(&self) -> &str;
    fn source_version(&self) -> u32;
    fn target_version(&self) -> u32;
    fn upcast(&self, payload: Value) -> Result<Value>;
}

struct CoreUpcasterAdapter<U: SchemaUpcaster>(U);

impl<U: SchemaUpcaster> CoreSchemaUpcaster for CoreUpcasterAdapter<U> {
    fn kind(&self) -> &str {
        self.0.kind()
    }

    fn source_version(&self) -> u32 {
        self.0.source_version()
    }

    fn target_version(&self) -> u32 {
        self.0.target_version()
    }

    fn upcast(&self, payload: Value) -> std::result::Result<Value, DataCoreError> {
        self.0
            .upcast(payload)
            .map_err(|e| DataCoreError::InvalidConfig(e.to_string()))
    }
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

/// Host error-mapping wrapper delegating all evolution logic to [`CoreUpcasterChain`].
#[derive(Default)]
pub struct UpcasterChain {
    inner: CoreUpcasterChain,
}

impl UpcasterChain {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register<U: SchemaUpcaster + 'static>(&mut self, upcaster: U) -> Result<()> {
        self.inner
            .register(CoreUpcasterAdapter(upcaster))
            .map_err(map_core_err)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    pub fn upcast_to(
        &self,
        envelope: VersionedEnvelope,
        target_version: u32,
    ) -> Result<UpcastOutcome> {
        self.inner
            .upcast_to(envelope, target_version)
            .map_err(map_core_err)
    }

    pub fn upcast_latest(&self, envelope: VersionedEnvelope) -> Result<UpcastOutcome> {
        self.inner.upcast_latest(envelope).map_err(map_core_err)
    }
}
