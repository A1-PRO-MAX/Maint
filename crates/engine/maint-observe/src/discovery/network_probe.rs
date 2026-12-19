use maint_core::FastHashMap;
#[cfg(feature = "full-scanners")]
use maint_core::capabilities::NetworkManagementDisclosure;
use maint_win32::memory_pdh::{ProcessTableSoA, snapshot_processes_soa};
use maint_win32::network_win::query_tcp_table;
use std::collections::BTreeSet;

/// Collect unique `(port, process_name, exposure_policy)` listeners from `(pid, process_name)` pairs.
pub(super) fn collect_observed_listeners_pairs<'a>(
    procs: impl Iterator<Item = (u32, &'a str)>,
    tcp_rows: &[maint_win32::network_win::TcpRow],
) -> Vec<(u16, String, String)> {
    let proc_by_pid: FastHashMap<u32, &'a str> = procs.collect();
    let mut seen: BTreeSet<(u16, String)> = BTreeSet::new();
    let mut out = Vec::new();
    for r in tcp_rows
        .iter()
        .filter(|r| r.state == maint_win32::constants::TCP_STATE_LISTEN && r.local_port > 0)
    {
        let pname = proc_by_pid
            .get(&r.pid)
            .copied()
            .unwrap_or("system")
            .to_owned();
        if !seen.insert((r.local_port, pname.clone())) {
            continue;
        }
        let exposure = if r.local_addr == maint_core::config::catalog::LOOPBACK_IPV4
            || r.local_addr == "::1"
        {
            "LoopbackOnly".to_owned()
        } else {
            "LocalOrLan".to_owned()
        };
        out.push((r.local_port, pname, exposure));
    }
    out
}

/// Collect unique `(port, process_name, exposure_policy)` listeners from live process + TCP snapshots.
#[must_use]
pub fn collect_observed_listeners(
    procs: &ProcessTableSoA,
    tcp_rows: &[maint_win32::network_win::TcpRow],
) -> Vec<(u16, String, String)> {
    collect_observed_listeners_pairs(
        procs
            .pids
            .iter()
            .copied()
            .zip(procs.names.iter().map(|n| n.as_str())),
        tcp_rows,
    )
}

/// Build an internal O(1) [`maint_core::NormalizedPortMap`] from optional `ports.json` + live listeners.
#[must_use]
pub fn build_live_normalized_port_map(
    ports_cfg: Option<&maint_core::PortsConfig>,
    procs: Option<&ProcessTableSoA>,
    tcp_rows: Option<&[maint_win32::network_win::TcpRow]>,
) -> maint_core::NormalizedPortMap {
    build_live_normalized_port_map_with_overrides(ports_cfg, procs, tcp_rows, None)
}

/// Build an internal O(1) [`maint_core::NormalizedPortMap`] honoring `CatalogOverridesDoc`.
#[must_use]
pub fn build_live_normalized_port_map_with_overrides(
    ports_cfg: Option<&maint_core::PortsConfig>,
    procs: Option<&ProcessTableSoA>,
    tcp_rows: Option<&[maint_win32::network_win::TcpRow]>,
    overrides: Option<&maint_core::config::CatalogOverridesDoc>,
) -> maint_core::NormalizedPortMap {
    let owned_tcp;
    let tcp_ref = match tcp_rows {
        Some(t) => t,
        None => {
            owned_tcp = query_tcp_table().0;
            &owned_tcp
        }
    };
    let owned_soa;
    let soa_ref = match procs {
        Some(p) => p,
        None => {
            owned_soa = snapshot_processes_soa();
            &owned_soa
        }
    };
    let observed = collect_observed_listeners(soa_ref, tcp_ref);
    maint_core::NormalizedPortMap::from_ports_and_observed_with_overrides(
        ports_cfg, &observed, overrides,
    )
}

#[cfg(feature = "full-scanners")]
pub(super) fn build_network_disclosure(
    net_cfg_opt: Option<&maint_core::config::NetworkConfig>,
    ports_present: bool,
    proxy_enabled: bool,
    discovered_listeners: Vec<(u16, String, String)>,
) -> NetworkManagementDisclosure {
    let ports_cfg_opt = net_cfg_opt
        .filter(|nc| nc.is_ports_configured())
        .map(|nc| &nc.ports);
    let port_map = maint_core::NormalizedPortMap::from_ports_and_observed(
        ports_cfg_opt,
        &discovered_listeners,
    );
    let port_summary = port_map.summary();
    let mut detected_proxy_apps = Vec::new();
    for ep in &port_summary.detected_proxy_endpoints {
        let tag = format!("{} ({}/{})", ep.label, ep.port, ep.protocol);
        if !detected_proxy_apps.contains(&tag) {
            detected_proxy_apps.push(tag);
        }
    }
    let listening_ports_sample: Vec<String> = discovered_listeners
        .iter()
        .take(16)
        .map(|(port, pname, exp)| format!("{port}({pname}/{exp})"))
        .collect();
    let listener_cnt = discovered_listeners.len();
    let disclosure_needed =
        !proxy_enabled && net_cfg_opt.is_none_or(|nc| nc.profile.managed_by_user.is_none());
    let active_preset = net_cfg_opt.map_or_else(
        || "neutral".to_owned(),
        |nc| {
            let pr = nc.profile.preset.trim();
            if pr.is_empty() {
                "neutral".to_owned()
            } else {
                pr.to_owned()
            }
        },
    );
    NetworkManagementDisclosure {
        disclosure_needed,
        currently_managed: proxy_enabled,
        ports_config_present: ports_present,
        active_preset,
        detected_listeners_count: listener_cnt,
        listening_ports_sample,
        available_presets: vec![
            "neutral".to_owned(),
            "auto_proxy".to_owned(),
            "local_ports".to_owned(),
            "relay_doh".to_owned(),
        ],
        detected_proxy_apps,
        normalized_categories: port_summary.categories,
        recommended_protocols: vec![
            "http".to_owned(),
            "socks5".to_owned(),
            "mixed".to_owned(),
            "dns".to_owned(),
            "tcp".to_owned(),
            "udp".to_owned(),
        ],
        prompt_summary: format!(
            "Initial setup notice: detected {listener_cnt} active listening port(s) and normalized them internally. Default remains neutral with zero vendor proxy assumptions; choose managed auto-detection + timezone sync or custom port bands via `maint init --network-mode managed|skip|preset` (--network-preset auto_proxy|local_ports|relay_doh) or MCP `maint_control_plane(action='net.set_profile')`."
        ),
        discovered_listeners,
    }
}
