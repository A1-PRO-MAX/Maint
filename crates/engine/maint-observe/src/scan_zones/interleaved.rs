use super::{ScanZone, ZoneMetaView, ZoneProbeInput, ZoneSelection};
use std::collections::BTreeMap;

const ZONE_BIT_OS_TEMP: u32 = 1 << 0;
const ZONE_BIT_DEV_DRIVE: u32 = 1 << 1;
const ZONE_BIT_AI_AGENTS: u32 = 1 << 2;
const ZONE_BIT_CACHES_BLINDSPOT: u32 = 1 << 3;

#[must_use]
pub fn select_interleaved_zones<T: ZoneMetaView>(
    cache: &BTreeMap<String, T>,
    cursor: &mut usize,
    input: &ZoneProbeInput<'_>,
) -> ZoneSelection {
    select_interleaved_zones_with_dirty(cache, cursor, input, 0)
}

#[must_use]
pub fn select_interleaved_zones_with_dirty<T: ZoneMetaView>(
    cache: &BTreeMap<String, T>,
    cursor: &mut usize,
    input: &ZoneProbeInput<'_>,
    dirty_zone_mask: u32,
) -> ZoneSelection {
    let mut eligible = [ScanZone::OsTemp; 4];
    let mut len = 0usize;
    for zone in ScanZone::all() {
        if zone.uses_dev_drive() && !input.has_dev_drive {
            continue;
        }
        eligible[len] = zone;
        len += 1;
    }
    if len == 0 {
        return ZoneSelection::default();
    }
    if input.force_all || !input.cfg.interleaved_enabled {
        return ZoneSelection {
            scan_zones: eligible[..len].to_vec(),
            cached_zones: Vec::new(),
            deferred_zones: Vec::new(),
        };
    }

    let delta_thresh = if input.cfg.volume_delta_reprobe_gb > 0.0 {
        input.cfg.volume_delta_reprobe_gb
    } else {
        0.5
    };
    let max_pick = if input.emergency {
        len
    } else {
        input.cfg.interleaved_max_zones_per_run.max(1)
    };
    const EMERGENCY_CACHE_FLOOR_H: f64 =
        maint_core::config::catalog::DEFAULT_EMERGENCY_CACHE_FLOOR_H;
    let start = *cursor % len;

    let mut scan_zones = Vec::with_capacity(max_pick.min(len));
    let mut cached_zones = Vec::with_capacity(len);
    let mut deferred_zones = Vec::new();
    let mut last_picked_offset: Option<usize> = None;

    for offset in 0..len {
        let idx = (start + offset) % len;
        let zone = eligible[idx];
        let ttl = zone.ttl_hours(input.cfg);
        let entry = cache.get(zone.as_str());

        let (age_h, vol_changed, usn_quiet, usn_churned) = match entry {
            Some(ent) => {
                let elapsed = maint_core::parse_rfc3339(ent.scanned_utc())
                    .map(|dt| (input.now_utc - dt).num_seconds() as f64 / 3600.0)
                    .unwrap_or(ttl + 1.0);
                let prev_vol = if zone.uses_dev_drive() {
                    ent.prev_dev_free()
                } else {
                    ent.prev_system_free()
                };
                let cur_vol = if zone.uses_dev_drive() {
                    input.dev_free_gb
                } else {
                    Some(input.system_free_gb)
                };
                let d_vol = match (prev_vol, cur_vol) {
                    (Some(a), Some(b)) => (a - b).abs() >= delta_thresh,
                    _ => false,
                };
                let zone_dirty_bit = match zone {
                    ScanZone::OsTemp => ZONE_BIT_OS_TEMP,
                    ScanZone::DevDrive => ZONE_BIT_DEV_DRIVE,
                    ScanZone::AiAgents => ZONE_BIT_AI_AGENTS,
                    ScanZone::CachesBlindspot => ZONE_BIT_CACHES_BLINDSPOT,
                };
                let zone_dirty_hit = (dirty_zone_mask & zone_dirty_bit) != 0;
                let (usn_advanced, quiet, usn_byte_churn) = if !zone.uses_dev_drive() {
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
                                !zone_dirty_hit
                                    && delta < maint_core::config::catalog::DEFAULT_USN_QUIET_DELTA,
                                matches!(zone, ScanZone::OsTemp)
                                    && delta
                                        >= maint_core::config::catalog::DEFAULT_USN_SYSTEM_CHURN_BYTES,
                            )
                        }
                        (Some(_), Some(_), Some(_)) => (true, false, true),
                        _ => (true, false, false),
                    }
                } else {
                    (zone_dirty_hit, false, false)
                };
                let dirty_wake =
                    zone_dirty_hit && elapsed >= EMERGENCY_CACHE_FLOOR_H && usn_advanced;
                (elapsed, d_vol, quiet, usn_byte_churn || dirty_wake)
            }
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
        if is_due && scan_zones.len() < max_pick {
            if !input.emergency
                && input.defer_heavy
                && zone.is_heavy()
                && entry.is_some()
                && age_h < ttl * 2.0
            {
                deferred_zones.push(zone);
                cached_zones.push(zone);
            } else {
                scan_zones.push(zone);
                last_picked_offset = Some(offset);
            }
        } else if entry.is_some() {
            cached_zones.push(zone);
        } else {
            deferred_zones.push(zone);
        }
    }

    if let Some(off) = last_picked_offset {
        *cursor = (start + off + 1) % len;
    }

    ZoneSelection {
        scan_zones,
        cached_zones,
        deferred_zones,
    }
}
