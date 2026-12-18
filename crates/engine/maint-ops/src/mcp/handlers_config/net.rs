use super::super::*;
use super::signal_hot_reload;

#[derive(Default)]
struct NetConfigArgs {
    dry_run: Option<bool>,
    approve: Option<bool>,
    preset: Option<String>,
    network_profile: Option<Value>,
    process_families: Option<Value>,
    ports_config: Option<Value>,
    dns_doh_config: Option<Value>,
    network_stack: Option<Value>,
    stack_id: Option<String>,
    generation: Option<u64>,
    user_scope: Option<bool>,
}

impl FromJsonArgs for NetConfigArgs {
    fn from_json_args(a: &JsonArgs<'_>) -> std::result::Result<Self, DispatchErr> {
        Ok(Self {
            dry_run: a.opt_bool("dryRun")?,
            approve: a.opt_bool("approve")?,
            preset: a.opt_str("preset")?,
            network_profile: a.opt_val("networkProfile"),
            process_families: a.opt_val("processFamilies"),
            ports_config: a.opt_val("portsConfig"),
            dns_doh_config: a.opt_val("dnsDohConfig"),
            network_stack: a.opt_val("networkStack"),
            stack_id: a.opt_str("stackId")?,
            generation: a.opt_u64("generation")?,
            user_scope: a.opt_bool("userScope")?,
        })
    }
}

pub(crate) fn handle_net_control_action(
    action: &str,
    args: &Value,
    main_dir: &Path,
    out_dir: &Path,
    default_dry_run: bool,
) -> std::result::Result<Value, DispatchErr> {
    let parsed: NetConfigArgs = parse_typed_args(args)?;
    let cfg_snap = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .ok();
    let current_policy = cfg_snap
        .as_ref()
        .map(|s| std::sync::Arc::clone(&s.policy))
        .unwrap_or_else(|| std::sync::Arc::new(Policy::default()));
    let current_network = cfg_snap
        .as_ref()
        .map(|s| std::sync::Arc::clone(&s.network))
        .unwrap_or_else(|| std::sync::Arc::new(maint_core::config::NetworkConfig::default()));

    match action {
        "list_presets" => Ok(json!({
            "ok": true,
            "presets": [
                {
                    "id": "neutral",
                    "description": "Minimal neutral default with network management disabled (zero third-party proxy assumptions).",
                    "networkProfile": NetworkProfileCfg::default()
                },
                {
                    "id": "auto_proxy",
                    "description": "Vendor-agnostic automatic proxy/TUN discovery + stabilized GeoIP OS/WSL/toolchain timezone cascade with strict baseline restore on exit.",
                    "networkProfile": NetworkProfileCfg::preset_auto_proxy()
                },
                {
                    "id": "local_ports",
                    "description": "Normalized host local port inventory and LoopbackOnly verification template without third-party proxy vendor software.",
                    "networkProfile": NetworkProfileCfg::preset_local_ports()
                },
                {
                    "id": "relay_doh",
                    "description": "Dual-role local upstream + relay bridge + DoH Guard + browser policy hardening preset.",
                    "networkProfile": NetworkProfileCfg::preset_relay_doh()
                }
            ]
        })),
        "get" => {
            #[cfg(windows)]
            let (cap, normalized_port_map) = (
                probe_capabilities(Some(main_dir), Some(out_dir)),
                maint_observe::discovery::build_live_normalized_port_map(
                    current_network
                        .is_ports_configured()
                        .then_some(&current_network.ports),
                    None,
                    None,
                )
                .summary(),
            );
            #[cfg(not(windows))]
            let (cap, normalized_port_map) = (
                maint_core::capabilities::build_capability_registry(
                    maint_core::capabilities::ProbeSnapshot {
                        maint_home: main_dir.to_path_buf(),
                        out_dir: out_dir.to_path_buf(),
                        ..Default::default()
                    },
                ),
                json!({ "supported": false, "platform": maint_core::platform_ports().identity.id }),
            );
            let sdir = current_network.resolved_proxy_setup_dir_in(main_dir);
            let net_path = maint_core::HomePaths::new(main_dir).network();
            Ok(json!({
                "ok": true,
                "networkConfigPath": net_path.display().to_string(),
                "setupDir": sdir.display().to_string(),
                "networkProfile": current_network.profile,
                "portsConfig": current_network.ports,
                "dnsDohConfig": current_network.doh,
                "networkStacks": current_network.stacks,
                "normalizedPortMap": normalized_port_map,
                "networkDisclosure": cap.network_disclosure,
                "poolStats": maint_core::all_core_pool_stats(),
            }))
        }
        "apply_preset" | "set_config" => handle_mutate_net_config(
            action,
            &parsed,
            &current_policy,
            &current_network,
            main_dir,
            out_dir,
            default_dry_run,
        ),
        "get_stacks" => {
            let rep = crate::net_stacks::run_net_stacks_status(main_dir, out_dir, &current_network)
                .map_err(|e| DispatchErr::Protocol(-32000, e.to_string()))?;
            maint_core::to_json_value(rep).map_err(|e| DispatchErr::Protocol(-32000, e.to_string()))
        }
        "compile_diagnostics" => {
            let rep = crate::net_stacks::run_net_stacks_status(main_dir, out_dir, &current_network)
                .map_err(|e| DispatchErr::Protocol(-32000, e.to_string()))?;
            let (merged, _, _) = crate::net_stacks::load_merged_network_stacks(main_dir, out_dir);
            let upstream = crate::net_stacks::resolve_policy_upstream_port(&current_network);
            let envs =
                maint_core::network_stacks::resolve_all_companion_network_envs(upstream, &merged);
            Ok(json!({
                "ok": rep.ok,
                "action": "compile_diagnostics",
                "inSync": rep.in_sync,
                "activeSha256": rep.active_sha256,
                "compiledSha256": rep.compiled_sha256,
                "conflicts": rep.conflicts,
                "provenance": rep.provenance,
                "mergeWarnings": rep.merge_warnings,
                "resolvedEnvs": envs,
            }))
        }
        "lkg_history" => {
            let ring_dir = maint_core::OutPaths::new(out_dir).network_lkg_ring_dir();
            let entries = maint_core::network_stacks::LkgCompileRing::list_entries(&ring_dir);
            Ok(json!({
                "ok": true,
                "action": "lkg_history",
                "ringDir": ring_dir.display().to_string(),
                "count": entries.len(),
                "entries": entries,
            }))
        }
        "diff_stacks" => {
            let rep = crate::net_stacks::run_net_stacks_diff(main_dir, out_dir, &current_network)
                .map_err(|e| DispatchErr::Protocol(-32000, e.to_string()))?;
            maint_core::to_json_value(rep).map_err(|e| DispatchErr::Protocol(-32000, e.to_string()))
        }
        "rollback_lkg_gen" => {
            let dry_run = parsed.dry_run.unwrap_or(default_dry_run);
            let approve = parsed.approve.unwrap_or(false);
            let rep = crate::net_stacks::run_net_stacks_rollback_gen(
                main_dir,
                out_dir,
                &current_policy,
                &current_network,
                parsed.generation,
                dry_run,
                approve,
            )
            .map_err(|e| DispatchErr::Protocol(-32000, e.to_string()))?;
            maint_core::to_json_value(rep).map_err(|e| DispatchErr::Protocol(-32000, e.to_string()))
        }
        "sync_stacks" | "rollback_stacks" => {
            let dry_run = parsed.dry_run.unwrap_or(default_dry_run);
            let approve = parsed.approve.unwrap_or(false);
            let rollback = action == "rollback_stacks";
            let rep = crate::net_stacks::run_net_stacks_sync(
                main_dir,
                out_dir,
                &current_policy,
                &current_network,
                dry_run,
                approve,
                rollback,
            )
            .map_err(|e| DispatchErr::Protocol(-32000, e.to_string()))?;
            maint_core::to_json_value(rep).map_err(|e| DispatchErr::Protocol(-32000, e.to_string()))
        }
        "register_stack" => {
            let dry_run = parsed.dry_run.unwrap_or(default_dry_run);
            let approve = parsed.approve.unwrap_or(false);
            let Some(val) = parsed.network_stack else {
                return Err(DispatchErr::Protocol(
                    -32602,
                    "`networkStack` object is required for register_stack".to_owned(),
                ));
            };
            let spec: maint_core::NetworkStackSpec = maint_core::config::parse_json_value(&val)?;
            let rep = crate::net_stacks::upsert_network_stack_spec(
                main_dir,
                out_dir,
                &current_policy,
                &current_network,
                spec,
                parsed.user_scope.unwrap_or(false),
                dry_run || !approve,
            )
            .map_err(|e| DispatchErr::Protocol(-32000, e.to_string()))?;
            maint_core::to_json_value(rep).map_err(|e| DispatchErr::Protocol(-32000, e.to_string()))
        }
        "remove_stack" => {
            let dry_run = parsed.dry_run.unwrap_or(default_dry_run);
            let approve = parsed.approve.unwrap_or(false);
            let sid = parsed.stack_id.as_deref().unwrap_or("").trim();
            if sid.is_empty() {
                return Err(DispatchErr::Protocol(
                    -32602,
                    "`stackId` is required for remove_stack".to_owned(),
                ));
            }
            let rep = crate::net_stacks::remove_network_stack_spec(
                main_dir,
                out_dir,
                &current_policy,
                &current_network,
                sid,
                parsed.user_scope.unwrap_or(false),
                dry_run || !approve,
            )
            .map_err(|e| DispatchErr::Protocol(-32000, e.to_string()))?;
            maint_core::to_json_value(rep).map_err(|e| DispatchErr::Protocol(-32000, e.to_string()))
        }
        _ => Err(DispatchErr::Protocol(
            -32602,
            format!("unknown net control-plane action `{action}`"),
        )),
    }
}

fn handle_mutate_net_config(
    action: &str,
    parsed: &NetConfigArgs,
    current_policy: &Policy,
    current_network: &maint_core::config::NetworkConfig,
    main_dir: &Path,
    out_dir: &Path,
    default_dry_run: bool,
) -> std::result::Result<Value, DispatchErr> {
    let dry_run = parsed.dry_run.unwrap_or(default_dry_run);
    let approve = parsed.approve.unwrap_or(false);
    let mutated = !dry_run && approve;

    let hp = maint_core::HomePaths::new(main_dir);
    let net_base_p = hp.network();
    let net_local_p = hp.network_local();
    let mut simulated_pol = current_policy.clone();
    let mut simulated_net = current_network.clone();
    let mut ports_changed = false;
    let mut doh_changed = false;

    if action == "apply_preset" {
        let preset = parsed
            .preset
            .as_deref()
            .unwrap_or("local_ports")
            .trim()
            .to_ascii_lowercase();
        match preset.as_str() {
            "neutral" => {
                simulated_net.profile = NetworkProfileCfg::default();
                simulated_net.profile.managed_by_user = Some(false);
            }
            "auto_proxy" | "auto" => {
                simulated_net.profile = NetworkProfileCfg::preset_auto_proxy();
                simulated_net.profile.managed_by_user = Some(true);
            }
            "local_ports" | "local" => {
                #[cfg(windows)]
                let cap = probe_capabilities(Some(main_dir), Some(out_dir));
                #[cfg(not(windows))]
                let cap = maint_core::capabilities::build_capability_registry(
                    maint_core::capabilities::ProbeSnapshot {
                        maint_home: main_dir.to_path_buf(),
                        out_dir: out_dir.to_path_buf(),
                        ..Default::default()
                    },
                );
                simulated_net.profile = NetworkProfileCfg::preset_local_ports();
                simulated_net.ports = PortsConfig::build_neutral_managed_template(
                    &cap.network_disclosure.discovered_ports(),
                );
                ports_changed = true;
            }
            "relay_doh" => {
                simulated_net.profile = NetworkProfileCfg::preset_relay_doh();
                if !simulated_net.is_ports_configured() {
                    simulated_net.ports = PortsConfig::preset_relay_doh();
                    ports_changed = true;
                }
            }
            other => {
                return Err(DispatchErr::Protocol(
                    -32602,
                    format!("unknown network preset `{other}`"),
                ));
            }
        }
        simulated_net.profile.https_probe = current_network.profile.https_probe.clone();
    } else {
        if let Some(np_val) = parsed.network_profile.as_ref() {
            let merged_np = if let Ok(mut cur_v) = maint_core::to_json_value(&simulated_net.profile)
            {
                maint_core::config::merge_json_overlay(&mut cur_v, np_val.clone());
                cur_v
            } else {
                np_val.clone()
            };
            simulated_net.profile = maint_core::config::parse_json_value(&merged_np)?;
            simulated_net.profile.managed_by_user = Some(true);
        }
        if let Some(pf_val) = parsed.process_families.as_ref() {
            simulated_pol.process_families = maint_core::config::parse_json_value(pf_val)?;
        }
        if let Some(pc_val) = parsed.ports_config.as_ref() {
            simulated_net.ports = maint_core::config::parse_json_value(pc_val)?;
            ports_changed = true;
        }
        if let Some(dc_val) = parsed.dns_doh_config.as_ref() {
            simulated_net.doh = maint_core::config::parse_json_value(dc_val)?;
            doh_changed = true;
        }
    }

    simulated_net.validate()?;
    simulated_pol.validate()?;

    if mutated {
        let _receipt = crate::governance_gate::authorize_ops_mutation_with_policy(
            None,
            current_policy,
            Some(out_dir),
            if action == "apply_preset" {
                "net.apply_preset"
            } else {
                "net.set_config"
            },
            maint_core::ExposureTier::T2Elevated,
            true,
            std::slice::from_ref(&net_local_p),
            false,
        )?;
        persist_network_mutation(NetworkMutationSave {
            action,
            parsed,
            simulated_pol: &simulated_pol,
            simulated_net: &simulated_net,
            main_dir,
            net_base_p: &net_base_p,
            ports_changed,
            doh_changed,
        })?;
        let _ = maint_core::config_plane::global_config_plane_pool().force_reload(main_dir);
    }

    let (proxy_cleanup_val, port_proxy_cleanup_val, tz_baseline_restored) =
        if mutated && !simulated_net.profile.enabled {
            cleanup_disabled_network_artifacts(&simulated_net, out_dir)
        } else {
            (Value::Null, Value::Null, false)
        };

    let hot_reload = if mutated {
        signal_hot_reload(main_dir)
    } else {
        json!({ "user": false, "sys": false })
    };
    Ok(json!({
        "ok": true,
        "action": action,
        "dryRun": !mutated,
        "persisted": mutated,
        "networkLocalPath": net_local_p.display().to_string(),
        "networkProfile": simulated_net.profile,
        "portsConfigWritten": mutated && ports_changed,
        "dohConfigWritten": mutated && doh_changed,
        "proxyCleanup": proxy_cleanup_val,
        "portProxyCleanup": port_proxy_cleanup_val,
        "tzBaselineRestored": tz_baseline_restored,
        "hotReloadSignaled": hot_reload,
    }))
}

struct NetworkMutationSave<'a> {
    action: &'a str,
    parsed: &'a NetConfigArgs,
    simulated_pol: &'a Policy,
    simulated_net: &'a maint_core::config::NetworkConfig,
    main_dir: &'a Path,
    net_base_p: &'a Path,
    ports_changed: bool,
    doh_changed: bool,
}

fn persist_network_mutation(save: NetworkMutationSave<'_>) -> std::result::Result<(), DispatchErr> {
    let NetworkMutationSave {
        action,
        parsed,
        simulated_pol,
        simulated_net,
        main_dir,
        net_base_p,
        ports_changed,
        doh_changed,
    } = save;
    let mut net_patches: Vec<(String, Value)> = Vec::new();
    if let Value::Object(mut fields) =
        maint_core::to_json_value(&simulated_net.profile).map_err(MaintError::from)?
    {
        if action == "apply_preset"
            || parsed
                .network_profile
                .as_ref()
                .and_then(|v| v.get("https_probe"))
                .is_none()
        {
            fields.remove("https_probe");
        }
        net_patches.extend(
            fields
                .into_iter()
                .map(|(key, value)| (format!("/profile/{key}"), value)),
        );
    }
    if ports_changed {
        net_patches.push((
            "/ports".to_owned(),
            maint_core::to_json_value(&simulated_net.ports).map_err(MaintError::from)?,
        ));
    }
    if doh_changed {
        net_patches.push((
            "/doh".to_owned(),
            maint_core::to_json_value(&simulated_net.doh).map_err(MaintError::from)?,
        ));
    }
    let refs: Vec<(&str, Value)> = net_patches
        .iter()
        .map(|(k, v)| (k.as_str(), v.clone()))
        .collect();
    if !refs.is_empty() {
        let _ = maint_core::pool::update_config_local_overlay(net_base_p, &refs, true)?;
    }
    if parsed.process_families.is_some() {
        let pf_val =
            maint_core::to_json_value(&simulated_pol.process_families).map_err(MaintError::from)?;
        let _ = maint_core::pool::update_policy_local_overlay(
            main_dir,
            &[("process_families", pf_val)],
        )?;
    }
    Ok(())
}

fn cleanup_disabled_network_artifacts(
    simulated: &maint_core::config::NetworkConfig,
    out_dir: &Path,
) -> (Value, Value, bool) {
    crate::services::cleanup_disabled_network_artifacts(simulated, out_dir)
}
