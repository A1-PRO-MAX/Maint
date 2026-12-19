use super::{
    CONFIG_DOMAIN_SPECS, ConfigDomainFingerprints, ConfigDomainId, ConfigPlaneSnapshot,
    DomainGenerationSet,
};
use crate::config::HomePaths;
use crate::config::catalog_overrides::CatalogOverridesDoc;
use crate::config::logging_cfg::LoggingPolicy;
use crate::config::network_cfg::NetworkConfig;
use crate::config::policy::Policy;
use crate::error::Result;
use crate::pool::{ConfigSnapshotCache, PoolStats};
use crate::sync::sha256_hex_file;
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Unified per-domain hot-reload snapshot pool replacing scattered global config caches.
pub struct ConfigPlanePool {
    policy: ConfigSnapshotCache<Policy>,
    network: ConfigSnapshotCache<NetworkConfig>,
    observability: ConfigSnapshotCache<LoggingPolicy>,
    catalog_overrides: ConfigSnapshotCache<CatalogOverridesDoc>,
}

impl ConfigPlanePool {
    #[must_use]
    pub fn new() -> Self {
        Self {
            policy: ConfigSnapshotCache::new(16),
            network: ConfigSnapshotCache::new(16),
            observability: ConfigSnapshotCache::new(16),
            catalog_overrides: ConfigSnapshotCache::new(8),
        }
    }

    pub fn snapshot_for(&self, main_dir: &Path) -> Result<ConfigPlaneSnapshot> {
        self.load_impl(main_dir, false)
    }

    pub fn force_reload(&self, main_dir: &Path) -> Result<ConfigPlaneSnapshot> {
        self.load_impl(main_dir, true)
    }

    fn load_impl(&self, main_dir: &Path, bypass_stat: bool) -> Result<ConfigPlaneSnapshot> {
        let hp = HomePaths::new(main_dir);
        let pol_base = hp.policy();
        let pol_local = hp.policy_local();
        let net_base = hp.network();
        let net_local = hp.network_local();
        let obs_base = hp.logging_policy();
        let obs_local = hp.logging_policy_local();
        let cat_ov = hp.catalog_overrides_local();

        let pol_snap = self.policy.get_or_load_with(
            main_dir,
            &[pol_base.as_path(), pol_local.as_path()],
            bypass_stat,
            || Policy::load_from_main_dir(main_dir),
        )?;

        let net_snap = self.network.get_or_load_with(
            main_dir,
            &[net_base.as_path(), net_local.as_path()],
            bypass_stat,
            || NetworkConfig::load_from_main_dir(main_dir),
        )?;

        let obs_snap = self.observability.get_or_load_with(
            main_dir,
            &[obs_base.as_path(), obs_local.as_path()],
            bypass_stat,
            || LoggingPolicy::load_layers(&obs_base, &obs_local),
        )?;

        let cat_snap = self.catalog_overrides.get_or_load_with(
            main_dir,
            &[cat_ov.as_path()],
            bypass_stat,
            || CatalogOverridesDoc::load_from_main_dir(main_dir),
        )?;

        let mut errs = Vec::new();
        for e in [
            &pol_snap.last_error,
            &net_snap.last_error,
            &obs_snap.last_error,
            &cat_snap.last_error,
        ]
        .into_iter()
        .flatten()
        {
            errs.push(e.as_ref());
        }

        Ok(ConfigPlaneSnapshot {
            policy: pol_snap.value,
            network: net_snap.value,
            observability: obs_snap.value,
            catalog_overrides: cat_snap.value,
            generations: DomainGenerationSet {
                core: pol_snap.generation,
                network: net_snap.generation,
                observability: obs_snap.generation,
                catalog_overrides: cat_snap.generation,
            },
            fingerprints: ConfigDomainFingerprints {
                core: pol_snap.fingerprint,
                network: net_snap.fingerprint,
                observability: obs_snap.fingerprint,
                catalog_overrides: cat_snap.fingerprint,
            },
            loaded_from_lkg: pol_snap.loaded_from_lkg
                || net_snap.loaded_from_lkg
                || obs_snap.loaded_from_lkg
                || cat_snap.loaded_from_lkg,
            last_error: (!errs.is_empty()).then(|| errs.join(" | ")),
        })
    }

    pub fn invalidate(&self, main_dir: &Path) {
        self.policy.invalidate(main_dir);
        self.network.invalidate(main_dir);
        self.observability.invalidate(main_dir);
        self.catalog_overrides.invalidate(main_dir);
    }

    pub fn invalidate_target(&self, main_dir: &Path, domain: ConfigDomainId) {
        match domain {
            ConfigDomainId::CoreHost
            | ConfigDomainId::StorageGc
            | ConfigDomainId::DaemonRuntime
            | ConfigDomainId::SessionsMemory => self.policy.invalidate(main_dir),
            ConfigDomainId::Network => self.network.invalidate(main_dir),
            ConfigDomainId::ObservabilityLogs => self.observability.invalidate(main_dir),
            ConfigDomainId::GovernanceSsot => self.catalog_overrides.invalidate(main_dir),
            ConfigDomainId::UserExtensions => {}
        }
    }

    #[must_use]
    pub fn stats(&self) -> BTreeMap<&'static str, PoolStats> {
        BTreeMap::from([
            ("policy", self.policy.stats()),
            ("network", self.network.stats()),
            ("observability", self.observability.stats()),
            ("catalog_overrides", self.catalog_overrides.stats()),
        ])
    }
}

impl Default for ConfigPlanePool {
    fn default() -> Self {
        Self::new()
    }
}

static GLOBAL_CONFIG_PLANE: OnceLock<ConfigPlanePool> = OnceLock::new();

#[must_use]
pub fn global_config_plane_pool() -> &'static ConfigPlanePool {
    GLOBAL_CONFIG_PLANE.get_or_init(ConfigPlanePool::new)
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigDomainStatusRow {
    pub id: &'static str,
    pub title: &'static str,
    pub physical_target: &'static str,
    pub base_path: String,
    pub base_exists: bool,
    pub overlay_path: String,
    pub overlay_exists: bool,
    pub base_sha256: Option<String>,
    pub overlay_sha256: Option<String>,
    pub generation: u64,
    pub il_boundary: &'static str,
    pub sys_daemon_readable: bool,
    pub consumer_crates: &'static [&'static str],
    pub hot_reload_group: &'static str,
    pub key_sections: &'static [&'static str],
}

fn push_portable_rel(base: &Path, rel: &str) -> PathBuf {
    let mut out = base.to_path_buf();
    for seg in rel.split(['\\', '/']).filter(|s| !s.is_empty()) {
        out.push(seg);
    }
    out
}

fn domain_path(main_dir: &Path, out_dir: Option<&Path>, file: &str) -> PathBuf {
    if file.is_empty() {
        return PathBuf::new();
    }
    if let Some(relative) = file
        .strip_prefix(r"<out_dir>\")
        .or_else(|| file.strip_prefix("<out_dir>/"))
    {
        return out_dir.map_or_else(
            || {
                push_portable_rel(
                    &crate::discovery::resolve_out_dir_from_home(main_dir, None),
                    relative,
                )
            },
            |out| push_portable_rel(out, relative),
        );
    }
    push_portable_rel(main_dir, file)
}

/// Build the complete live status inventory across all 8 configuration domains.
#[must_use]
pub fn build_domain_inventory(
    main_dir: &Path,
    out_dir: Option<&Path>,
) -> Vec<ConfigDomainStatusRow> {
    let gens = global_config_plane_pool()
        .snapshot_for(main_dir)
        .map(|s| s.generations)
        .unwrap_or_default();
    inventory_rows(main_dir, out_dir, gens, |path| {
        sha256_hex_file(path).ok().map(|(h, _)| h)
    })
}

#[doc(hidden)]
pub fn inventory_rows(
    main_dir: &Path,
    out_dir: Option<&Path>,
    gens: DomainGenerationSet,
    mut hash: impl FnMut(&Path) -> Option<String>,
) -> Vec<ConfigDomainStatusRow> {
    let mut rows: Vec<ConfigDomainStatusRow> = Vec::with_capacity(CONFIG_DOMAIN_SPECS.len());
    for spec in CONFIG_DOMAIN_SPECS {
        let base_p = domain_path(main_dir, out_dir, spec.base_file);
        let ov_p = domain_path(main_dir, out_dir, spec.overlay_file);
        let prior = rows
            .iter()
            .find(|row| row.physical_target == spec.physical_target);
        let (base_exists, overlay_exists, base_sha256, overlay_sha256) = if let Some(row) = prior {
            (
                row.base_exists,
                row.overlay_exists,
                row.base_sha256.clone(),
                row.overlay_sha256.clone(),
            )
        } else {
            let base = !base_p.as_os_str().is_empty() && base_p.is_file();
            let local = !ov_p.as_os_str().is_empty() && ov_p.is_file();
            (
                base,
                local,
                if base { hash(&base_p) } else { None },
                if local { hash(&ov_p) } else { None },
            )
        };
        let generation = match spec.hot_reload_group {
            "core" => gens.core,
            "network" => gens.network,
            "observability" => gens.observability,
            "catalog_overrides" => gens.catalog_overrides,
            _ => 0,
        };
        rows.push(ConfigDomainStatusRow {
            id: spec.id,
            title: spec.title,
            physical_target: spec.physical_target,
            base_path: if base_p.as_os_str().is_empty() {
                "compiled-in://ssot".to_owned()
            } else {
                base_p.display().to_string()
            },
            base_exists,
            overlay_path: if ov_p.as_os_str().is_empty() {
                String::new()
            } else {
                ov_p.display().to_string()
            },
            overlay_exists,
            base_sha256,
            overlay_sha256,
            generation,
            il_boundary: spec.il_boundary,
            sys_daemon_readable: spec.sys_daemon_readable,
            consumer_crates: spec.consumer_crates,
            hot_reload_group: spec.hot_reload_group,
            key_sections: spec.key_sections,
        });
    }
    rows
}
