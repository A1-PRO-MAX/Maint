use super::{DynamicZoneSelection, ZoneMetaView, ZoneProbeInput};
use maint_core::capabilities::CapabilityRegistry;
use maint_core::rules::{
    RecognitionZoneSpec, ZONE_AI_AGENTS, ZONE_CACHES_BLINDSPOT, ZONE_DEV_DRIVE, ZONE_OS_TEMP,
    capability_satisfied,
};
use maint_win32::usn_journal::UsnJournalHead;
use std::borrow::Cow;
use std::collections::BTreeMap;

const ZONE_BIT_OS_TEMP: u32 = 1 << 0;
const ZONE_BIT_DEV_DRIVE: u32 = 1 << 1;
const ZONE_BIT_AI_AGENTS: u32 = 1 << 2;
#[doc(hidden)]
pub const ZONE_BIT_CACHES_BLINDSPOT: u32 = 1 << 3;

#[inline]
fn zone_id_dirty_bit(zone_id: &str) -> u32 {
    let t = zone_id.trim();
    if t.eq_ignore_ascii_case(ZONE_OS_TEMP) {
        ZONE_BIT_OS_TEMP
    } else if t.eq_ignore_ascii_case(ZONE_DEV_DRIVE) {
        ZONE_BIT_DEV_DRIVE
    } else if t.eq_ignore_ascii_case(ZONE_AI_AGENTS) {
        ZONE_BIT_AI_AGENTS
    } else if t.eq_ignore_ascii_case(ZONE_CACHES_BLINDSPOT) {
        ZONE_BIT_CACHES_BLINDSPOT
    } else {
        0
    }
}

/// Neutral OS and build-toolchain path patterns mapped onto recognition zone bitflags.
/// Vendor/application/agent prefixes are supplied declaratively via `policy.registered_zones[*].usnWatchPrefixes`.
const USN_DIRTY_NEEDLE_RULES: &[(&str, u32)] = &[
    // OS / Temp zone
    (r"\windows\temp", ZONE_BIT_OS_TEMP),
    (r"\appdata\local\temp", ZONE_BIT_OS_TEMP),
    (r"\crashdumps", ZONE_BIT_OS_TEMP),
    (r"\wer\", ZONE_BIT_OS_TEMP),
    (r"\logs\cbs", ZONE_BIT_OS_TEMP),
    (r"\softwaredistribution", ZONE_BIT_OS_TEMP),
    ("$recycle.bin", ZONE_BIT_OS_TEMP),
    // Dev Drive / Toolchain zone
    (r"\.cargo", ZONE_BIT_DEV_DRIVE),
    (r"\sccache", ZONE_BIT_DEV_DRIVE),
    (r"\cargo_target", ZONE_BIT_DEV_DRIVE),
    (r"\target", ZONE_BIT_DEV_DRIVE),
    (r"\node_modules", ZONE_BIT_DEV_DRIVE),
    (r"\.turbo", ZONE_BIT_DEV_DRIVE),
    (r"\.vite", ZONE_BIT_DEV_DRIVE),
    (r"\.gradle", ZONE_BIT_DEV_DRIVE),
    (r"\vcpkg", ZONE_BIT_DEV_DRIVE),
    (r"\.nuget", ZONE_BIT_DEV_DRIVE),
    (r"\.bun", ZONE_BIT_DEV_DRIVE),
    (r"\go-build", ZONE_BIT_DEV_DRIVE),
    // Caches & Blindspots zone (generic system/container/package caches)
    (r"\d3dscache", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\crashpad", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\npm-cache", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\pip\", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\uv\cache", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\pnpm", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\yarn", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\.m2", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\.conda", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\docker", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\wsl", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\_bazel_", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\deriveddatacache", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\winget", ZONE_BIT_CACHES_BLINDSPOT),
];

fn usn_dirty_zone_matcher() -> Option<&'static maint_core::AcPatternMatcher<u32>> {
    static MATCHER: std::sync::OnceLock<Option<maint_core::AcPatternMatcher<u32>>> =
        std::sync::OnceLock::new();
    MATCHER
        .get_or_init(|| {
            maint_core::AcPatternMatcher::build_ascii_ci(USN_DIRTY_NEEDLE_RULES.iter().copied())
        })
        .as_ref()
}

/// Map `maintd-sys` USN dirty directory prefixes onto recognition zone bitflags using a cached Aho-Corasick automaton
/// combined with configured `policy.scan_zones` and `policy.registered_zones` `usn_watch_prefixes`.
#[must_use]
pub fn build_usn_dirty_zone_mask(
    dirty_prefixes: &[String],
    policy: &maint_core::config::Policy,
) -> u32 {
    if dirty_prefixes.is_empty() {
        return 0;
    }
    let dev_prefix: Option<String> = policy.resolved_dev_drive_prefix().map(|s| {
        if s.contains('/') {
            s.replace('/', "\\")
        } else {
            s
        }
    });
    let matcher = usn_dirty_zone_matcher();
    let mut env_prefixes: Option<Vec<String>> = None;
    let mut mask = 0u32;
    for raw in dirty_prefixes {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let p_norm: Cow<'_, str> = if trimmed.contains('/') {
            Cow::Owned(trimmed.replace('/', "\\"))
        } else {
            Cow::Borrowed(trimmed)
        };
        if (mask & ZONE_BIT_DEV_DRIVE) == 0
            && let Some(dp) = dev_prefix.as_deref()
            && !dp.is_empty()
            && p_norm
                .get(..dp.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(dp))
        {
            mask |= ZONE_BIT_DEV_DRIVE;
        }
        if let Some(ac) = matcher {
            mask = ac.fold_overlapping(p_norm.as_bytes(), mask, |acc, bit| acc | bit);
        }
        let p_low = p_norm.to_ascii_lowercase();
        for z in policy.registered_zones.iter() {
            let bit = zone_id_dirty_bit(&z.id);
            if bit != 0
                && (mask & bit) == 0
                && z.usn_watch_prefixes.iter().any(|wp| {
                    let wp_clean = wp.trim().replace('/', "\\").to_ascii_lowercase();
                    !wp_clean.is_empty() && p_low.contains(&wp_clean)
                })
            {
                mask |= bit;
            }
        }
        if (mask & ZONE_BIT_DEV_DRIVE) == 0 {
            let prefixes = env_prefixes.get_or_insert_with(|| {
                maint_core::config::catalog::TOOLCHAIN_CACHE_ENV_KEYS
                    .iter()
                    .filter_map(|spec| {
                        let val = std::env::var(spec.env_var).ok()?;
                        let t = val.trim();
                        if t.is_empty() {
                            return None;
                        }
                        Some(if t.contains('/') {
                            t.replace('/', "\\")
                        } else {
                            t.to_owned()
                        })
                    })
                    .collect()
            });
            for norm_env in prefixes.iter() {
                if p_norm.len() >= norm_env.len()
                    && p_norm
                        .get(..norm_env.len())
                        .is_some_and(|h| h.eq_ignore_ascii_case(norm_env))
                {
                    mask |= ZONE_BIT_DEV_DRIVE;
                    break;
                }
            }
        }
    }
    mask
}

/// USN dirty-zone and per-volume journal hints for [`select_dynamic_zones_with_dirty_prefixes_and_volumes`].
#[derive(Debug, Clone, Copy, Default)]
pub struct DynamicZoneSignals<'a> {
    pub dirty_zone_mask: u32,
    pub dirty_prefixes: &'a [String],
    pub volume_usn_heads: Option<&'a BTreeMap<String, UsnJournalHead>>,
}

/// Select dynamic recognition zones using bitmask hits, custom [`RecognitionZoneSpec::usn_watch_prefixes`],
/// and per-volume NTFS USN heads across all mounted fixed volumes.
#[must_use]
pub fn select_dynamic_zones_with_dirty_prefixes_and_volumes<T: ZoneMetaView>(
    cache: &BTreeMap<String, T>,
    cursor: &mut usize,
    zones: &[RecognitionZoneSpec],
    caps: Option<&CapabilityRegistry>,
    input: &ZoneProbeInput<'_>,
    signals: &DynamicZoneSignals<'_>,
) -> DynamicZoneSelection {
    let mut eligible: Vec<&RecognitionZoneSpec> = Vec::with_capacity(zones.len());
    let mut skipped_by_cap: Vec<String> = Vec::new();
    for z in zones.iter().filter(|z| z.enabled) {
        if z.uses_dev_drive && !input.has_dev_drive {
            skipped_by_cap.push(format!("{}:missing_dev_drive", z.id));
            continue;
        }
        if let Some(c) = caps
            && let Some(missing) = z
                .requires_capabilities
                .iter()
                .find(|req| !capability_satisfied(req, c))
        {
            skipped_by_cap.push(format!("{}:{missing}", z.id));
            continue;
        }
        eligible.push(z);
    }
    if eligible.is_empty() {
        return DynamicZoneSelection {
            skipped_by_cap,
            ..Default::default()
        };
    }

    if input.force_all || !input.cfg.interleaved_enabled {
        return DynamicZoneSelection {
            scan_zone_ids: eligible.into_iter().map(|z| z.id.clone()).collect(),
            cached_zone_ids: Vec::new(),
            deferred_zone_ids: Vec::new(),
            skipped_by_cap,
        };
    }

    let delta_thresh = if input.cfg.volume_delta_reprobe_gb > 0.0 {
        input.cfg.volume_delta_reprobe_gb
    } else {
        0.5
    };
    let len = eligible.len();
    let max_pick = if input.emergency {
        len
    } else {
        input.cfg.interleaved_max_zones_per_run.max(1)
    };
    const EMERGENCY_CACHE_FLOOR_H: f64 =
        maint_core::config::catalog::DEFAULT_EMERGENCY_CACHE_FLOOR_H;
    let start = *cursor % len;

    let mut scan_zone_ids = Vec::new();
    let mut cached_zone_ids = Vec::new();
    let mut deferred_zone_ids = Vec::new();
    let mut last_picked_offset: Option<usize> = None;

    for offset in 0..len {
        let idx = (start + offset) % len;
        let zone = eligible[idx];
        let ttl = if zone.ttl_hours > 0.0 {
            zone.ttl_hours
        } else {
            maint_core::config::catalog::DEFAULT_ZONE_TTL_HOURS
        };
        let entry = cache.get(&zone.id);

        let (age_h, vol_changed, usn_quiet, usn_churned) = match entry {
            Some(ent) => evaluate_dynamic_zone_entry(
                zone,
                ent,
                ttl,
                delta_thresh,
                EMERGENCY_CACHE_FLOOR_H,
                input,
                signals,
            ),
            None => (ttl + 1.0, false, false, false),
        };

        let effective_ttl = if input.emergency {
            EMERGENCY_CACHE_FLOOR_H
        } else if usn_quiet && !vol_changed {
            ttl * 2.0
        } else {
            ttl
        };
        let is_due = entry.is_none() || age_h >= effective_ttl || vol_changed || usn_churned;
        if is_due && scan_zone_ids.len() < max_pick {
            if !input.emergency
                && input.defer_heavy
                && zone.heavy
                && entry.is_some()
                && age_h < ttl * 2.0
            {
                deferred_zone_ids.push(zone.id.clone());
                cached_zone_ids.push(zone.id.clone());
            } else {
                scan_zone_ids.push(zone.id.clone());
                last_picked_offset = Some(offset);
            }
        } else if entry.is_some() {
            cached_zone_ids.push(zone.id.clone());
        } else {
            deferred_zone_ids.push(zone.id.clone());
        }
    }

    if let Some(off) = last_picked_offset {
        *cursor = (start + off + 1) % len;
    }

    DynamicZoneSelection {
        scan_zone_ids,
        cached_zone_ids,
        deferred_zone_ids,
        skipped_by_cap,
    }
}

fn evaluate_dynamic_zone_entry<T: ZoneMetaView>(
    zone: &RecognitionZoneSpec,
    ent: &T,
    ttl: f64,
    delta_thresh: f64,
    emergency_floor_h: f64,
    input: &ZoneProbeInput<'_>,
    signals: &DynamicZoneSignals<'_>,
) -> (f64, bool, bool, bool) {
    let elapsed = maint_core::parse_rfc3339(ent.scanned_utc())
        .map(|dt| (input.now_utc - dt).num_seconds() as f64 / 3600.0)
        .unwrap_or(ttl + 1.0);
    let prev_vol = if zone.uses_dev_drive {
        ent.prev_dev_free()
    } else {
        ent.prev_system_free()
    };
    let cur_vol = if zone.uses_dev_drive {
        input.dev_free_gb
    } else {
        Some(input.system_free_gb)
    };
    let d_vol = match (prev_vol, cur_vol) {
        (Some(a), Some(b)) => (a - b).abs() >= delta_thresh,
        _ => false,
    };
    let custom_prefix_hit = !zone.usn_watch_prefixes.is_empty()
        && signals.dirty_prefixes.iter().any(|dp| {
            let dp_low = dp.replace('/', "\\").to_ascii_lowercase();
            zone.usn_watch_prefixes.iter().any(|wp| {
                let wp_clean = wp.trim().replace('/', "\\").to_ascii_lowercase();
                !wp_clean.is_empty() && dp_low.contains(&wp_clean)
            })
        });
    let zone_dirty_hit =
        ((signals.dirty_zone_mask & zone_id_dirty_bit(&zone.id)) != 0) || custom_prefix_hit;
    let (mut usn_advanced, mut quiet, mut usn_byte_churn) = if !zone.uses_dev_drive {
        match (
            input.system_usn_head,
            ent.prev_usn_journal_id(),
            ent.prev_usn_next(),
        ) {
            (Some(cur), Some(pid), Some(pnext))
                if cur.journal_id == pid
                    && cur.next_usn >= pnext
                    && cur.lowest_valid_usn <= pnext =>
            {
                let delta = cur.next_usn.saturating_sub(pnext);
                (
                    delta > 0,
                    !zone_dirty_hit && delta < maint_core::config::catalog::DEFAULT_USN_QUIET_DELTA,
                    zone.id == ZONE_OS_TEMP
                        && delta >= maint_core::config::catalog::DEFAULT_USN_SYSTEM_CHURN_BYTES,
                )
            }
            (Some(_), Some(_), Some(_)) => (true, false, true),
            _ => (true, false, false),
        }
    } else if let (Some(cur_vols), Some(prev_vols)) =
        (signals.volume_usn_heads, ent.prev_volume_usn_heads())
    {
        evaluate_dev_drive_usn_vols(
            cur_vols,
            prev_vols,
            ent.prev_usn_journal_id(),
            zone_dirty_hit,
            custom_prefix_hit,
            d_vol,
        )
    } else {
        (custom_prefix_hit || zone_dirty_hit, false, false)
    };
    if !zone.uses_dev_drive
        && let (Some(cur_vols), Some(prev_vols)) =
            (signals.volume_usn_heads, ent.prev_volume_usn_heads())
    {
        for (drv, prev_head) in prev_vols {
            if let Some(cur_head) = cur_vols.get(drv)
                && (cur_head.journal_id != prev_head.journal_id
                    || cur_head.next_usn < prev_head.next_usn
                    || cur_head.lowest_valid_usn > prev_head.next_usn)
            {
                usn_advanced = true;
                quiet = false;
                usn_byte_churn = true;
            }
        }
    }
    let dirty_wake = zone_dirty_hit && elapsed >= emergency_floor_h && usn_advanced;
    (elapsed, d_vol, quiet, usn_byte_churn || dirty_wake)
}

fn evaluate_dev_drive_usn_vols(
    cur_vols: &BTreeMap<String, UsnJournalHead>,
    prev_vols: &BTreeMap<String, UsnJournalHead>,
    sys_jid: Option<u64>,
    zone_dirty_hit: bool,
    custom_prefix_hit: bool,
    d_vol: bool,
) -> (bool, bool, bool) {
    let mut adv = custom_prefix_hit || zone_dirty_hit;
    let mut all_quiet = !zone_dirty_hit && !d_vol;
    let mut churn = false;
    let mut matched_non_sys = false;
    for (drv, prev_head) in prev_vols {
        if sys_jid.is_some_and(|id| id == prev_head.journal_id) {
            continue;
        }
        if let Some(cur_head) = cur_vols.get(drv) {
            matched_non_sys = true;
            if cur_head.journal_id != prev_head.journal_id
                || cur_head.next_usn < prev_head.next_usn
                || cur_head.lowest_valid_usn > prev_head.next_usn
            {
                adv = true;
                all_quiet = false;
                churn = true;
            } else {
                let delta = cur_head.next_usn.saturating_sub(prev_head.next_usn);
                if delta >= maint_core::config::catalog::DEFAULT_USN_QUIET_DELTA {
                    adv = true;
                    all_quiet = false;
                }
                if delta >= maint_core::config::catalog::DEFAULT_USN_DEV_CHURN_BYTES {
                    churn = true;
                }
            }
        }
    }
    if matched_non_sys {
        (adv, all_quiet, churn)
    } else {
        (custom_prefix_hit || zone_dirty_hit, false, false)
    }
}
