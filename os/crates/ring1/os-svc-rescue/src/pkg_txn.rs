//! Phase 4 immutable multi-version package transaction store (`ImmutablePkgStore`) and
//! L0 model-free 72-hour disk-growth attribution ledger (`DiskGrowthAttributionLedger`).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use os_abi::error::KernelErrorCode;

/// Immutable content-addressed package installation request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PkgInstallSpec {
    pub pkg_name: String,
    pub version: String,
    pub content_digest: [u8; 32],
    pub blob_hashes: Vec<([u8; 32], u64)>,
    pub runtime_deps: Vec<(String, String)>,
}

/// Verifiable uninstall report proving zero orphaned blobs and zero broken dependents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PkgUninstallReport {
    pub reclaimed_blobs: usize,
    pub reclaimed_physical_bytes: u64,
    pub retained_shared_blobs: usize,
}

#[derive(Debug, Clone)]
struct InstalledPkg {
    content_digest: [u8; 32],
    blob_hashes: Vec<[u8; 32]>,
    runtime_deps: Vec<(String, String)>,
}

#[derive(Debug, Clone, Copy)]
struct SharedBlob {
    bytes: u64,
    refcount: u32,
}

/// Immutable multi-version package store with atomic activation and shared-ref verifiable uninstall.
#[derive(Debug, Clone, Default)]
pub struct ImmutablePkgStore {
    blobs: BTreeMap<[u8; 32], SharedBlob>,
    installed: BTreeMap<(String, String), InstalledPkg>,
    active_version: BTreeMap<String, String>,
    generation: u64,
}

impl ImmutablePkgStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    #[must_use]
    pub fn active_version(&self, pkg_name: &str) -> Option<&str> {
        self.active_version.get(pkg_name).map(String::as_str)
    }

    /// Transactionally install an immutable package version and optionally activate it.
    pub fn install_version(
        &mut self,
        spec: &PkgInstallSpec,
        activate: bool,
    ) -> Result<u64, KernelErrorCode> {
        if spec.pkg_name.is_empty() || spec.version.is_empty() || spec.blob_hashes.is_empty() {
            return Err(KernelErrorCode::InvalidField);
        }
        let key = (spec.pkg_name.clone(), spec.version.clone());
        if self.installed.contains_key(&key) {
            return Err(KernelErrorCode::ProviderConflict);
        }
        // Pre-validate all runtime dependencies exist BEFORE mutating any blob refcounts.
        for dep in &spec.runtime_deps {
            if !self.installed.contains_key(dep) {
                return Err(KernelErrorCode::ResourceNotFound);
            }
        }
        let mut hashes = Vec::with_capacity(spec.blob_hashes.len());
        for &(digest, bytes) in &spec.blob_hashes {
            if bytes == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            self.blobs
                .entry(digest)
                .and_modify(|b| b.refcount = b.refcount.saturating_add(1))
                .or_insert(SharedBlob { bytes, refcount: 1 });
            hashes.push(digest);
        }
        self.installed.insert(
            key,
            InstalledPkg {
                content_digest: spec.content_digest,
                blob_hashes: hashes,
                runtime_deps: spec.runtime_deps.clone(),
            },
        );
        if activate {
            self.active_version
                .insert(spec.pkg_name.clone(), spec.version.clone());
        }
        self.generation = self.generation.saturating_add(1);
        Ok(self.generation)
    }

    /// Atomically switch active version (e.g. rollback to a prior coexisting immutable version).
    pub fn switch_active(&mut self, pkg_name: &str, version: &str) -> Result<u64, KernelErrorCode> {
        let key = (String::from(pkg_name), String::from(version));
        if !self.installed.contains_key(&key) {
            return Err(KernelErrorCode::ResourceNotFound);
        }
        self.active_version
            .insert(String::from(pkg_name), String::from(version));
        self.generation = self.generation.saturating_add(1);
        Ok(self.generation)
    }

    /// Verifiable shared-ref uninstall: refuses to break live dependents and only reclaims
    /// physical blobs whose refcount reaches zero.
    pub fn uninstall_version(
        &mut self,
        pkg_name: &str,
        version: &str,
    ) -> Result<PkgUninstallReport, KernelErrorCode> {
        let key = (String::from(pkg_name), String::from(version));
        if !self.installed.contains_key(&key) {
            return Err(KernelErrorCode::ResourceNotFound);
        }
        if self.active_version.get(pkg_name).map(String::as_str) == Some(version) {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let referenced_by_other = self
            .installed
            .iter()
            .any(|(k, pkg)| k != &key && pkg.runtime_deps.iter().any(|d| d == &key));
        if referenced_by_other {
            return Err(KernelErrorCode::ProviderConflict);
        }
        let Some(removed) = self.installed.remove(&key) else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        let _ = removed.content_digest;
        let mut reclaimed_blobs = 0usize;
        let mut reclaimed_physical_bytes = 0u64;
        let mut retained_shared_blobs = 0usize;
        for digest in removed.blob_hashes {
            let mut drop_blob = false;
            if let Some(blob) = self.blobs.get_mut(&digest) {
                blob.refcount = blob.refcount.saturating_sub(1);
                if blob.refcount == 0 {
                    reclaimed_blobs += 1;
                    reclaimed_physical_bytes = reclaimed_physical_bytes.saturating_add(blob.bytes);
                    drop_blob = true;
                } else {
                    retained_shared_blobs += 1;
                }
            }
            if drop_blob {
                self.blobs.remove(&digest);
            }
        }
        self.generation = self.generation.saturating_add(1);
        Ok(PkgUninstallReport {
            reclaimed_blobs,
            reclaimed_physical_bytes,
            retained_shared_blobs,
        })
    }
}

/// One time-stamped domain growth record for L0 model-free 72h disk-growth attribution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrowthSample {
    pub epoch_secs: u64,
    pub domain_id: u16,
    pub delta_bytes: i64,
}

/// Deterministic L0 model-free 72-hour disk-growth attribution ledger (zero AI/LLM dependency).
#[derive(Debug, Clone, Default)]
pub struct DiskGrowthAttributionLedger {
    samples: Vec<GrowthSample>,
}

impl DiskGrowthAttributionLedger {
    pub const WINDOW_72H_SECS: u64 = 72 * 3600;

    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(&mut self, sample: GrowthSample) {
        self.samples.push(sample);
    }

    /// Return net growth per `domain_id` over `[now_epoch_secs - 72h, now_epoch_secs]`, sorted desc.
    #[must_use]
    pub fn top_growers_72h(&self, now_epoch_secs: u64) -> Vec<(u16, i64)> {
        let cutoff = now_epoch_secs.saturating_sub(Self::WINDOW_72H_SECS);
        let mut totals: BTreeMap<u16, i64> = BTreeMap::new();
        for s in &self.samples {
            if s.epoch_secs >= cutoff && s.epoch_secs <= now_epoch_secs {
                *totals.entry(s.domain_id).or_insert(0) += s.delta_bytes;
            }
        }
        let mut ranked: Vec<(u16, i64)> = totals.into_iter().collect();
        ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        ranked
    }
}
