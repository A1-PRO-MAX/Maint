use crate::Args;
use maint_core::config::catalog::DIR_ARCHIVE;
use maint_core::config::{LoggingPolicy, NetworkConfig, Policy, ProxySetupPaths, expand_env_vars};
use maint_core::config_plane::{
    ConfigPlaneSnapshot, DomainGenerationSet, global_config_plane_pool,
};
use maint_win32::network_win::set_winhttp_session_pool_max_entries;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub struct DaemonBootstrapConfig {
    pub policy: Arc<Policy>,
    pub network: Arc<NetworkConfig>,
    pub observability: Arc<LoggingPolicy>,
    pub catalog_overrides: Arc<maint_core::config::CatalogOverridesDoc>,
    pub generations: DomainGenerationSet,
    pub cfg_generation: u64,
    pub setup_dir: PathBuf,
    pub archive_dir: PathBuf,
    pub root_dir_override: bool,
    pub tz_log: PathBuf,
    pub aux_sig: u128,
    pub upstream_port: u16,
    pub bridge_port: u16,
    pub sup_mutex_name: String,
    pub tz_mutex_name: String,
    pub user_mutex_name: String,
    pub wake_ev_name: String,
    pub stop_ev_name: String,
    pub reload_ev_name: String,
}

impl DaemonBootstrapConfig {
    pub fn load(args: &Args, main_dir: &Path) -> Self {
        let initial_snap: Option<ConfigPlaneSnapshot> =
            global_config_plane_pool().snapshot_for(main_dir).ok();
        let (policy, network, observability, catalog_overrides, generations) =
            initial_snap.as_ref().map_or_else(
                || {
                    (
                        Arc::new(Policy::default()),
                        Arc::new(NetworkConfig::default()),
                        Arc::new(LoggingPolicy::default()),
                        Arc::new(maint_core::config::CatalogOverridesDoc::default()),
                        DomainGenerationSet::default(),
                    )
                },
                |s| {
                    (
                        Arc::clone(&s.policy),
                        Arc::clone(&s.network),
                        Arc::clone(&s.observability),
                        Arc::clone(&s.catalog_overrides),
                        s.generations,
                    )
                },
            );
        let cfg_generation = generations.core;
        let root = args
            .root_dir
            .clone()
            .unwrap_or_else(|| PathBuf::from(expand_env_vars(&network.profile.proxy_root)));
        let proxy_paths = ProxySetupPaths::new(&root);
        let root_dir_override = args.root_dir.is_some();
        let setup_dir = if root_dir_override {
            proxy_paths.setup_dir()
        } else {
            network.resolved_proxy_setup_dir_in(main_dir)
        };
        let archive_dir = setup_dir.join(DIR_ARCHIVE);
        let tz_log = if root_dir_override {
            proxy_paths.timezone_cascade_log()
        } else {
            ProxySetupPaths::new(&setup_dir).timezone_cascade_log()
        };
        let aux_sig = maint_core::aux_configs_sig(main_dir);
        let (upstream_port, bridge_port) = if network.is_ports_configured() {
            network
                .ports
                .resolve_proxy_ports(&network.profile.upstream_role, &network.profile.bridge_role)
        } else {
            (0, 0)
        };
        let sup_mutex_name = network.profile.resolved_supervisor_mutex().to_owned();
        let tz_mutex_name = network.profile.resolved_tz_mutex().to_owned();
        let user_mutex_name = network.profile.resolved_user_daemon_mutex().to_owned();
        let wake_ev_name = network.profile.resolved_user_wake_event().to_owned();
        let stop_ev_name = network.profile.resolved_user_stop_event().to_owned();
        let reload_ev_name = policy.hot_reload.resolved_user_reload_event().to_owned();
        set_winhttp_session_pool_max_entries(policy.runtime_pools.http_session_pool_max_entries);
        maint_core::global_io_buffer_pool()
            .set_max_slots(policy.runtime_pools.io_buffer_pool_max_slots);

        Self {
            policy,
            network,
            observability,
            catalog_overrides,
            generations,
            cfg_generation,
            setup_dir,
            archive_dir,
            root_dir_override,
            tz_log,
            aux_sig,
            upstream_port,
            bridge_port,
            sup_mutex_name,
            tz_mutex_name,
            user_mutex_name,
            wake_ev_name,
            stop_ev_name,
            reload_ev_name,
        }
    }
}

fn path_mtime_sig(p: &Path) -> u64 {
    let Ok(meta) = std::fs::metadata(p) else {
        return 0;
    };
    let len = meta.len();
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0_u128, |d| d.as_nanos());
    let mixed = len ^ (mtime_ns as u64) ^ ((mtime_ns >> 64) as u64).rotate_left(17);
    mixed.max(1)
}

pub(crate) fn third_party_extensions_sig(out_dir: &Path) -> u64 {
    path_mtime_sig(&maint_core::OutPaths::new(out_dir).third_party_extensions())
}

pub(crate) fn merge_user_extensions_into(
    policy: &mut Policy,
    admin_stacks: &maint_core::NetworkStacksDoc,
    out_dir: &Path,
) -> maint_core::NetworkStacksDoc {
    let ext_doc = maint_core::third_party::load_third_party_extensions(out_dir);
    let _ = maint_core::third_party::merge_user_extensions_into_policy(policy, &ext_doc);
    let (merged, _) = maint_core::merge_network_stacks(admin_stacks, &ext_doc.network_stacks);
    merged
}
