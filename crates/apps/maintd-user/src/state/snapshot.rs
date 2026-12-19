use super::DaemonRuntimeState;
use crate::companion_loop::{CompanionWatchSnap, collect_companion_snaps};
use crate::task_watch::MonitoredTaskWatchSnap;
use maint_core::now_iso_utc;
use maint_win32::daemon_rt::write_daemon_state_json;
use maint_win32::network_win::HttpsProbeTargetState;
use maint_win32::tz_lookup::query_current_windows_tz;
use serde::Serialize;
use std::path::Path;

pub struct UserStateSnap<'a> {
    pub uptime_sec: u64,
    pub status: &'a str,
    pub proxy_active: bool,
    pub proxy_online: Option<bool>,
    pub last_exit_ip: &'a str,
    pub target_win_tz: Option<&'a str>,
    pub boot_time_utc: &'a str,
    pub clean_shutdown: bool,
    pub last_clean_shutdown_utc: Option<&'a str>,
    pub last_wake_utc: Option<&'a str>,
    pub unclean_restart_detected: bool,
    pub config_generation: u64,
    pub ports_generation: u64,
    pub aux_generation: u64,
    pub hot_reload_lkg: bool,
    pub last_reload_error: Option<&'a str>,
    pub telemetry_digest_enabled: bool,
    pub telemetry_push_seq: u64,
    pub telemetry_push_endpoint: Option<&'a str>,
    pub telemetry_pipe_name: Option<&'a str>,
    pub https_probe: Option<&'a [HttpsProbeTargetState]>,
    pub monitored_tasks: &'a [MonitoredTaskWatchSnap],
    pub companions: &'a [CompanionWatchSnap],
}

fn slice_is_empty<T>(s: &[T]) -> bool {
    s.is_empty()
}

#[derive(Serialize)]
struct UserStateRecord<'a> {
    #[serde(flatten)]
    header: maint_win32::daemon_rt::DaemonStateHeader<'a>,
    #[serde(rename = "proxyActive")]
    proxy_active: bool,
    #[serde(rename = "proxyOnline")]
    proxy_online: Option<bool>,
    #[serde(rename = "lastExitIp")]
    last_exit_ip: &'a str,
    #[serde(rename = "targetWinTz")]
    target_win_tz: Option<&'a str>,
    #[serde(rename = "currentWinTz")]
    current_win_tz: String,
    #[serde(rename = "uncleanRestartDetected")]
    unclean_restart_detected: bool,
    #[serde(rename = "telemetryDigestEnabled")]
    telemetry_digest_enabled: bool,
    #[serde(rename = "telemetryPushSeq")]
    telemetry_push_seq: u64,
    #[serde(rename = "telemetryPushEndpoint")]
    telemetry_push_endpoint: Option<&'a str>,
    #[serde(rename = "telemetryPipeName")]
    telemetry_pipe_name: Option<&'a str>,
    #[serde(rename = "httpsProbe", skip_serializing_if = "Option::is_none")]
    https_probe: Option<&'a [HttpsProbeTargetState]>,
    #[serde(rename = "monitoredTasks", skip_serializing_if = "slice_is_empty")]
    monitored_tasks: &'a [MonitoredTaskWatchSnap],
    #[serde(rename = "companions", skip_serializing_if = "slice_is_empty")]
    companions: &'a [CompanionWatchSnap],
}

pub fn write_user_state_snapshot(path: &Path, snap: &UserStateSnap<'_>) {
    let rec = UserStateRecord {
        header: maint_win32::daemon_rt::DaemonStateHeader {
            schema: 2,
            daemon: "maintd-user",
            version: env!("CARGO_PKG_VERSION"),
            il: "Medium",
            pid: std::process::id(),
            ts: now_iso_utc(),
            uptime_sec: snap.uptime_sec,
            status: snap.status,
            boot_time_utc: snap.boot_time_utc,
            clean_shutdown: snap.clean_shutdown,
            last_clean_shutdown_utc: snap.last_clean_shutdown_utc,
            last_wake_utc: snap.last_wake_utc,
            config_generation: snap.config_generation,
            ports_generation: snap.ports_generation,
            aux_generation: snap.aux_generation,
            hot_reload_lkg: snap.hot_reload_lkg,
            last_reload_error: snap.last_reload_error,
            log_metrics: Some(maint_core::logging::log_metrics_snapshot()),
        },
        proxy_active: snap.proxy_active,
        proxy_online: snap.proxy_online,
        last_exit_ip: snap.last_exit_ip,
        target_win_tz: snap.target_win_tz,
        current_win_tz: query_current_windows_tz(),
        unclean_restart_detected: snap.unclean_restart_detected,
        telemetry_digest_enabled: snap.telemetry_digest_enabled,
        telemetry_push_seq: snap.telemetry_push_seq,
        telemetry_push_endpoint: snap.telemetry_push_endpoint,
        telemetry_pipe_name: snap.telemetry_pipe_name,
        https_probe: snap.https_probe,
        monitored_tasks: snap.monitored_tasks,
        companions: snap.companions,
    };
    write_daemon_state_json(path, &rec);
}

impl DaemonRuntimeState {
    pub fn emit_snapshot(
        &self,
        status: &str,
        proxy_online: Option<bool>,
        clean_shutdown: bool,
        clean_ts: Option<&str>,
    ) {
        #[cfg(feature = "telemetry-digest")]
        let (td_enabled, td_seq, td_ep, td_pipe) = self.push_bus.snapshot_meta();
        #[cfg(not(feature = "telemetry-digest"))]
        let (td_enabled, td_seq, td_ep, td_pipe): (
            bool,
            u64,
            Option<String>,
            Option<String>,
        ) = (false, 0, None, None);

        let clean_ref = if clean_shutdown {
            clean_ts
        } else {
            self.last_clean_shutdown_utc.as_deref()
        };
        let companions = collect_companion_snaps(&self.policy, &self.companion_slots);
        write_user_state_snapshot(
            &self.state_path,
            &UserStateSnap {
                uptime_sec: self.started_at.elapsed().as_secs(),
                status,
                proxy_active: self.proxy_active,
                proxy_online,
                last_exit_ip: &self.last_exit_ip,
                target_win_tz: self.target_win_tz.as_deref(),
                boot_time_utc: &self.boot_time_utc,
                clean_shutdown,
                last_clean_shutdown_utc: clean_ref,
                last_wake_utc: self.last_wake_utc.as_deref(),
                unclean_restart_detected: self.unclean_restart_detected,
                config_generation: self.cfg_generation,
                ports_generation: self.ports_generation,
                aux_generation: self.aux_generation,
                hot_reload_lkg: self.hot_reload_lkg,
                last_reload_error: self.last_reload_err.as_deref(),
                telemetry_digest_enabled: td_enabled,
                telemetry_push_seq: td_seq,
                telemetry_push_endpoint: td_ep.as_deref(),
                telemetry_pipe_name: td_pipe.as_deref(),
                https_probe: self.https_probe.snapshot(),
                monitored_tasks: &self.monitored_task_snaps,
                companions: &companions,
            },
        );
    }
}
