use maint_core::UtcTimestamp;
#[cfg(any(feature = "telemetry-digest", feature = "memcache-report"))]
use maint_core::config::Policy;
#[cfg(feature = "memcache-report")]
use serde::Deserialize;
use serde::Serialize;
use serde_json::Value;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize)]
pub struct TrendSaveResult {
    pub saved: bool,
    pub deduped: bool,
    pub rows: usize,
}

pub(crate) use maint_core::OptF32;

/// 1-byte bitfield packing `TrendPt` classification flags and tri-state `copy_active`.
// ALLOW_REASON: flag accessors used across memcache-report and telemetry-digest profiles.
#[cfg_attr(not(feature = "memcache-report"), allow(dead_code))]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct TrendFlags(u8);

// ALLOW_REASON: flag accessors used across memcache-report and telemetry-digest profiles.
#[cfg_attr(not(feature = "memcache-report"), allow(dead_code))]
impl TrendFlags {
    const COLD_EMPTY: u8 = 1 << 0;
    const SB_SQUEEZED: u8 = 1 << 1;
    const LIKELY_ACTIVE_COPY: u8 = 1 << 2;
    const HIGH_OPS_COPY: u8 = 1 << 3;
    const COPY_ACTIVE_SOME: u8 = 1 << 4;
    const COPY_ACTIVE_TRUE: u8 = 1 << 5;

    #[inline]
    pub(crate) fn from_standby(
        is_cold_empty: bool,
        is_sb_squeezed: bool,
        copy_active: Option<bool>,
    ) -> Self {
        let mut bits = 0u8;
        if is_cold_empty {
            bits |= Self::COLD_EMPTY;
        }
        if is_sb_squeezed {
            bits |= Self::SB_SQUEEZED;
        }
        if let Some(ca) = copy_active {
            bits |= Self::COPY_ACTIVE_SOME;
            if ca {
                bits |= Self::COPY_ACTIVE_TRUE;
            }
        }
        Self(bits)
    }

    #[inline]
    pub(crate) fn with_copy_heuristics(
        mut self,
        likely_active_copy: bool,
        high_ops_copy: bool,
    ) -> Self {
        if likely_active_copy {
            self.0 |= Self::LIKELY_ACTIVE_COPY;
        }
        if high_ops_copy {
            self.0 |= Self::HIGH_OPS_COPY;
        }
        self
    }

    #[inline]
    pub(crate) fn is_cold_empty(self) -> bool {
        (self.0 & Self::COLD_EMPTY) != 0
    }
    #[inline]
    pub(crate) fn is_sb_squeezed(self) -> bool {
        (self.0 & Self::SB_SQUEEZED) != 0
    }
    #[inline]
    pub(crate) fn likely_active_copy(self) -> bool {
        (self.0 & Self::LIKELY_ACTIVE_COPY) != 0
    }
    #[inline]
    pub(crate) fn high_ops_copy(self) -> bool {
        (self.0 & Self::HIGH_OPS_COPY) != 0
    }
    #[inline]
    pub(crate) fn copy_active(self) -> Option<bool> {
        if (self.0 & Self::COPY_ACTIVE_SOME) == 0 {
            None
        } else {
            Some((self.0 & Self::COPY_ACTIVE_TRUE) != 0)
        }
    }
    #[inline]
    pub(crate) fn set_live_copy_override(&mut self, high_ops: bool) {
        self.0 |= Self::COPY_ACTIVE_SOME | Self::COPY_ACTIVE_TRUE | Self::LIKELY_ACTIVE_COPY;
        if high_ops {
            self.0 |= Self::HIGH_OPS_COPY;
        } else {
            self.0 &= !Self::HIGH_OPS_COPY;
        }
    }
}

/// Zero-heap 13-byte inline UTC hour key (`YYYY-MM-DDTHH`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct IsoHour13([u8; 13]);

impl IsoHour13 {
    #[cfg(any(feature = "telemetry-digest", feature = "memcache-report"))]
    #[inline]
    pub(crate) fn from_iso_z(s: &str) -> Self {
        let mut buf = *b"1970-01-01T00";
        let bytes = s.as_bytes();
        let n = bytes.len().min(13);
        buf[..n].copy_from_slice(&bytes[..n]);
        Self(buf)
    }

    #[cfg(feature = "memcache-report")]
    #[inline]
    pub(crate) fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or("1970-01-01T00")
    }
}

/// Compact interned string pool for recurring process/family driver names in `runtime-trend.jsonl`.
#[cfg(any(feature = "telemetry-digest", feature = "memcache-report"))]
// ALLOW_REASON: interner methods are exercised under memcache-report while telemetry-digest shares TrendPt.
#[cfg_attr(not(feature = "memcache-report"), allow(dead_code))]
#[derive(Debug, Default)]
pub(crate) struct DriverNameInterner {
    names: Vec<Box<str>>,
    index: maint_core::FastHashMap<Box<str>, u16>,
}

#[cfg(any(feature = "telemetry-digest", feature = "memcache-report"))]
// ALLOW_REASON: interner methods are exercised under memcache-report while telemetry-digest shares TrendPt.
#[cfg_attr(not(feature = "memcache-report"), allow(dead_code))]
impl DriverNameInterner {
    pub(crate) fn intern(&mut self, name: &str) -> u16 {
        if let Some(&id) = self.index.get(name) {
            return id;
        }
        let id = u16::try_from(self.names.len()).unwrap_or(u16::MAX);
        if id == u16::MAX {
            return u16::MAX;
        }
        let owned: Box<str> = Box::from(name);
        self.names.push(owned.clone());
        self.index.insert(owned, id);
        id
    }

    #[inline]
    pub(crate) fn resolve(&self, id: u16) -> Option<&str> {
        self.names.get(usize::from(id)).map(Box::as_ref)
    }
}

// ALLOW_REASON: shared runtime-trend fields populated by trend_io even when memcache-report formatting is disabled in minimal daemons.
#[cfg_attr(not(feature = "memcache-report"), allow(dead_code))]
#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct TrendPt {
    pub(crate) regime: std::borrow::Cow<'static, str>,
    pub(crate) dt: UtcTimestamp,
    pub(crate) used_gb: f32,
    pub(crate) commit_pct: f32,
    pub(crate) comp_mb: f32,
    pub(crate) pages_in_sec: f32,
    pub(crate) standby_gb: OptF32,
    pub(crate) free_zero_gb: OptF32,
    pub(crate) sys_cache_mb: OptF32,
    pub(crate) repurposed_sec: OptF32,
    pub(crate) copy_hit_pct: OptF32,
    pub(crate) copy_boot_pct: OptF32,
    pub(crate) soft_hit_pct: OptF32,
    pub(crate) soft_boot_pct: OptF32,
    pub(crate) top3_mb: [f32; 3],
    pub(crate) top_fam3_mb: [f32; 3],
    pub(crate) top3_ids: [u16; 3],
    pub(crate) top_fam3_ids: [u16; 3],
    pub(crate) ts: IsoHour13,
    pub(crate) top3_len: u8,
    pub(crate) top_fam3_len: u8,
    pub(crate) flags: TrendFlags,
}

#[cfg(feature = "memcache-report")]
const HOUR_LABELS: [&str; 24] = [
    "00h", "01h", "02h", "03h", "04h", "05h", "06h", "07h", "08h", "09h", "10h", "11h", "12h",
    "13h", "14h", "15h", "16h", "17h", "18h", "19h", "20h", "21h", "22h", "23h",
];

#[cfg(feature = "memcache-report")]
impl TrendPt {
    #[inline]
    pub(crate) fn day_slice(&self) -> &str {
        let s = self.ts.as_str();
        s.get(..10).unwrap_or(s)
    }

    #[inline]
    pub(crate) fn hour_key_slice(&self) -> &str {
        let s = self.ts.as_str();
        s.get(..13).unwrap_or(s)
    }

    #[inline]
    pub(crate) fn hour_label_str(&self) -> &'static str {
        let b = self.ts.as_str().as_bytes();
        if b.len() >= 13 {
            let hi = b[11].wrapping_sub(b'0');
            let lo = b[12].wrapping_sub(b'0');
            if hi < 10 && lo < 10 {
                let hr = (hi as usize) * 10 + (lo as usize);
                if let Some(&lbl) = HOUR_LABELS.get(hr) {
                    return lbl;
                }
            }
        }
        "00h"
    }
}

// ALLOW_REASON: shared threshold knobs parsed from Policy for trend classification even when memcache-report is disabled.
#[cfg_attr(not(feature = "memcache-report"), allow(dead_code))]
pub(crate) struct McThresholds {
    pub(crate) copy_warn_pct: f64,
    pub(crate) copy_min_ops: f64,
    pub(crate) soft_warn_pct: f64,
    pub(crate) sb_warn_gb: f64,
    pub(crate) sb_max_fz_gb: f64,
    pub(crate) sb_max_av_gb: f64,
    pub(crate) cm_pages_warn: f64,
    pub(crate) rep_thrash_lim: f64,
    pub(crate) cold_sb_min_gb: f64,
    pub(crate) commit_warn_pct: f64,
    pub(crate) creep_slope_lim: f64,
}

#[cfg(any(feature = "telemetry-digest", feature = "memcache-report"))]
impl McThresholds {
    pub(crate) fn from_policy(pol: &Policy) -> Self {
        let m = &pol.runtime_monitoring;
        let t = &pol.thresholds;
        let or = |v: f64, def: f64| if v != 0.0 { v } else { def };
        Self {
            copy_warn_pct: or(m.copy_hit_warn_pct, 70.0),
            copy_min_ops: or(m.copy_active_min_ops_per_sec, 20.0),
            soft_warn_pct: or(m.soft_fault_warn_pct, 80.0),
            sb_warn_gb: or(m.standby_warn_gb, 4.0),
            sb_max_fz_gb: or(m.standby_squeeze_max_free_zero_gb, 2.0),
            sb_max_av_gb: or(m.standby_squeeze_max_avail_gb, 8.0),
            cm_pages_warn: or(m.cache_miss_pages_warn, 5000.0),
            rep_thrash_lim: or(m.repurpose_thrash_per_sec, 5000.0),
            cold_sb_min_gb: or(m.cold_media_standby_min_gb, 8.0),
            commit_warn_pct: or(t.m6_commit_warn_pct, 80.0),
            creep_slope_lim: or(m.mem_creep_warn_slope_gb_h, 0.4),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct HourlyMcPoint {
    pub hour: String,
    pub label: String,
    pub samples: usize,
    #[serde(rename = "activeCopyCnt")]
    pub active_copy_cnt: usize,
    #[serde(rename = "avgCopyHitPct")]
    pub avg_copy_hit_pct: Option<f64>,
    #[serde(rename = "p10CopyHitPct")]
    pub p10_copy_hit_pct: Option<f64>,
    #[serde(rename = "avgSoftHitPct")]
    pub avg_soft_hit_pct: Option<f64>,
    #[serde(rename = "avgUsedGb")]
    pub avg_used_gb: f64,
    #[serde(rename = "maxUsedGb")]
    pub max_used_gb: f64,
    #[serde(rename = "avgCommitPct")]
    pub avg_commit_pct: f64,
    #[serde(rename = "avgStandbyGb")]
    pub avg_standby_gb: Option<f64>,
    #[serde(rename = "minStandbyGb")]
    pub min_standby_gb: Option<f64>,
    #[serde(rename = "minFreeZeroGb")]
    pub min_free_zero_gb: Option<f64>,
    #[serde(rename = "maxPagesInSec")]
    pub max_pages_in_sec: f64,
    #[serde(rename = "avgCompMb")]
    pub avg_comp_mb: f64,
    #[serde(rename = "spikeCnt")]
    pub spike_cnt: usize,
    #[serde(rename = "dominantRegime")]
    pub dominant_regime: String,
    #[serde(rename = "topDriver")]
    pub top_driver: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DailyMcPoint {
    pub day: String,
    pub samples: usize,
    #[serde(rename = "trendSamples")]
    pub trend_samples: usize,
    #[serde(rename = "activeCopyCnt")]
    pub active_copy_cnt: usize,
    #[serde(rename = "avgCopyHitPct")]
    pub avg_copy_hit_pct: Option<f64>,
    #[serde(rename = "avgSoftHitPct")]
    pub avg_soft_hit_pct: Option<f64>,
    #[serde(rename = "lowHitCnt")]
    pub low_hit_cnt: usize,
    #[serde(rename = "hardFaultCnt")]
    pub hard_fault_cnt: usize,
    #[serde(rename = "avgUsedGb")]
    pub avg_used_gb: f64,
    #[serde(rename = "maxUsedGb")]
    pub max_used_gb: f64,
    #[serde(rename = "avgCommitPct")]
    pub avg_commit_pct: f64,
    #[serde(rename = "minStandbyGb")]
    pub min_standby_gb: Option<f64>,
    #[serde(rename = "maxPagesInSec")]
    pub max_pages_in_sec: f64,
    #[serde(rename = "coreBootGb")]
    pub core_boot_gb: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct McDriver {
    pub family: String,
    #[serde(rename = "trendHits")]
    pub trend_hits: usize,
    #[serde(rename = "spikeHits")]
    pub spike_hits: usize,
    #[serde(rename = "lowHitHits")]
    pub low_hit_hits: usize,
    #[serde(rename = "avgPrivMb")]
    pub avg_priv_mb: f64,
    #[serde(rename = "maxPrivMb")]
    pub max_priv_mb: f64,
    #[serde(rename = "presencePct")]
    pub presence_pct: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct McSpikeRecord {
    pub ts: Box<str>,
    #[serde(skip_serializing)]
    pub dt: UtcTimestamp,
    pub day: Box<str>,
    #[serde(rename = "hourKey")]
    pub hour_key: Box<str>,
    pub source: Box<str>,
    pub triggers: Box<[Box<str>]>,
    pub regime: Box<str>,
    #[serde(rename = "topProcs")]
    pub top_procs: Box<str>,
    #[serde(rename = "topIo")]
    pub top_io: Box<str>,
    #[serde(rename = "topRaw")]
    pub top_raw: Box<[Value]>,
    #[serde(rename = "usedGb")]
    pub used_gb: f32,
    #[serde(rename = "commitPct")]
    pub commit_pct: f32,
    #[serde(rename = "standbyGb")]
    pub standby_gb: OptF32,
    #[serde(rename = "freeGb")]
    pub free_gb: OptF32,
    #[serde(rename = "pagesInSec")]
    pub pages_in_sec: OptF32,
    #[serde(rename = "copyHitPct")]
    pub copy_hit_pct: OptF32,
    #[serde(rename = "softHitPct")]
    pub soft_hit_pct: OptF32,
    #[serde(rename = "repurposedSec")]
    pub repurposed_sec: OptF32,
    #[serde(rename = "isBenignCold")]
    pub is_benign_cold: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct McBootBaseline {
    #[serde(rename = "bootTimeUtc")]
    pub boot_time_utc: String,
    #[serde(rename = "coreBootPrivGb")]
    pub core_boot_priv_gb: f64,
    #[serde(rename = "earlyAppPrivGb")]
    pub early_app_priv_gb: f64,
    #[serde(rename = "usedGb")]
    pub used_gb: f64,
    #[serde(rename = "compressedMb")]
    pub compressed_mb: f64,
    #[serde(rename = "pagefilePeakMb")]
    pub pagefile_peak_mb: i64,
    #[serde(rename = "sysMainState")]
    pub sys_main_state: String,
    #[serde(rename = "hiberbootEnabled")]
    pub hiberboot_enabled: Option<i64>,
    #[serde(rename = "coreTop")]
    pub core_top: String,
    #[serde(rename = "peakUsedGb", skip_serializing_if = "Option::is_none")]
    pub peak_used_gb: Option<f64>,
    #[serde(rename = "peakCommitPct", skip_serializing_if = "Option::is_none")]
    pub peak_commit_pct: Option<f64>,
    #[serde(rename = "peakBootCpuPct", skip_serializing_if = "Option::is_none")]
    pub peak_boot_cpu_pct: Option<f64>,
    #[serde(rename = "startupOffenders", skip_serializing_if = "Vec::is_empty")]
    pub startup_offenders: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct McInsight {
    pub code: String,
    pub sev: String,
    pub msg: String,
    pub cmd: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct McNextAction {
    pub code: String,
    pub sev: String,
    pub cmd: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct McSummary {
    #[serde(rename = "totalTrendSamples")]
    pub total_trend_samples: usize,
    #[serde(rename = "windowSamples")]
    pub window_samples: usize,
    #[serde(rename = "activeCopySamples")]
    pub active_copy_samples: usize,
    #[serde(rename = "idleCopySamples")]
    pub idle_copy_samples: usize,
    #[serde(rename = "lowOpsFilteredSamples")]
    pub low_ops_filtered_samples: usize,
    #[serde(rename = "activeHitBasis")]
    pub active_hit_basis: String,
    #[serde(rename = "avgActiveCopyHitPct")]
    pub avg_active_copy_hit_pct: Option<f64>,
    #[serde(rename = "p10ActiveCopyHitPct")]
    pub p10_active_copy_hit_pct: Option<f64>,
    #[serde(rename = "minActiveCopyHitPct")]
    pub min_active_copy_hit_pct: Option<f64>,
    #[serde(rename = "lowCopyHitCount")]
    pub low_copy_hit_count: usize,
    #[serde(rename = "latestBootCopyHitPct")]
    pub latest_boot_copy_hit_pct: Option<f64>,
    #[serde(rename = "softSamples")]
    pub soft_samples: usize,
    #[serde(rename = "avgSoftFaultHitPct")]
    pub avg_soft_fault_hit_pct: Option<f64>,
    #[serde(rename = "p10SoftFaultHitPct")]
    pub p10_soft_fault_hit_pct: Option<f64>,
    #[serde(rename = "latestBootSoftHitPct")]
    pub latest_boot_soft_hit_pct: Option<f64>,
    #[serde(rename = "avgUsedGb")]
    pub avg_used_gb: Option<f64>,
    #[serde(rename = "maxUsedGb")]
    pub max_used_gb: Option<f64>,
    #[serde(rename = "latestUsedGb")]
    pub latest_used_gb: Option<f64>,
    #[serde(rename = "avgCommitPct")]
    pub avg_commit_pct: Option<f64>,
    #[serde(rename = "maxCommitPct")]
    pub max_commit_pct: Option<f64>,
    #[serde(rename = "latestCommitPct")]
    pub latest_commit_pct: Option<f64>,
    #[serde(rename = "avgStandbyGb")]
    pub avg_standby_gb: Option<f64>,
    #[serde(rename = "minStandbyGb")]
    pub min_standby_gb: Option<f64>,
    #[serde(rename = "latestStandbyGb")]
    pub latest_standby_gb: Option<f64>,
    #[serde(rename = "minFreeZeroGb")]
    pub min_free_zero_gb: Option<f64>,
    #[serde(rename = "avgSysCacheMb")]
    pub avg_sys_cache_mb: Option<f64>,
    #[serde(rename = "avgCompMb")]
    pub avg_comp_mb: f64,
    #[serde(rename = "avgPagesInSec")]
    pub avg_pages_in_sec: f64,
    #[serde(rename = "maxPagesInSec")]
    pub max_pages_in_sec: f64,
    #[serde(rename = "maxPagesInSec2h")]
    pub max_pages_in_sec_2h: Option<f64>,
    #[serde(rename = "minStandbyGb2h")]
    pub min_standby_gb_2h: Option<f64>,
    #[serde(rename = "hardFaultCount")]
    pub hard_fault_count: usize,
    #[serde(rename = "standbySqueezeCount")]
    pub standby_squeeze_count: usize,
    #[serde(rename = "coldBootStandbyPoints")]
    pub cold_boot_standby_points: usize,
    #[serde(rename = "maxRepurposedSec")]
    pub max_repurposed_sec: Option<f64>,
    #[serde(rename = "cacheMissSpikes24h")]
    pub cache_miss_spikes_24h: usize,
    #[serde(rename = "memSpikes24h")]
    pub mem_spikes_24h: usize,
    #[serde(rename = "recent2hCacheMiss")]
    pub recent_2h_cache_miss: usize,
    #[serde(rename = "recent2hThrash")]
    pub recent_2h_thrash: usize,
    #[serde(rename = "latestRegime")]
    pub latest_regime: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct McSlopes {
    #[serde(rename = "usedSlope2hGbH")]
    pub used_slope_2h_gb_h: Option<f64>,
    #[serde(rename = "usedSlope6hGbH")]
    pub used_slope_6h_gb_h: Option<f64>,
    #[serde(rename = "commitSlope2hPctH")]
    pub commit_slope_2h_pct_h: Option<f64>,
    #[serde(rename = "commitSlope6hPctH")]
    pub commit_slope_6h_pct_h: Option<f64>,
    #[serde(rename = "standbySlope2hGbH")]
    pub standby_slope_2h_gb_h: Option<f64>,
    #[serde(rename = "standbySlope6hGbH")]
    pub standby_slope_6h_gb_h: Option<f64>,
    #[serde(rename = "hoursToCommit80")]
    pub hours_to_commit_80: Option<f64>,
    #[serde(rename = "hoursToStandby4Gb")]
    pub hours_to_standby_4gb: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MemCacheAnalytics {
    #[serde(rename = "schemaVersion")]
    pub schema_version: String,
    #[serde(rename = "generatedAt")]
    pub generated_at: String,
    pub contract: String,
    #[serde(rename = "windowHours")]
    pub window_hours: i64,
    pub verdict: String,
    pub healthy: bool,
    pub summary: McSummary,
    pub slopes: McSlopes,
    #[serde(rename = "hourlySeries")]
    pub hourly_series: Vec<HourlyMcPoint>,
    #[serde(rename = "dailySeries")]
    pub daily_series: Vec<DailyMcPoint>,
    #[serde(rename = "topDrivers")]
    pub top_drivers: Vec<McDriver>,
    #[serde(rename = "recentSpikes")]
    pub recent_spikes: Vec<McSpikeRecord>,
    #[serde(rename = "bootBaseline")]
    pub boot_baseline: Vec<McBootBaseline>,
    pub insights: Vec<McInsight>,
    #[serde(rename = "nextActions")]
    pub next_actions: Vec<McNextAction>,
}

pub struct BuiltMemCacheReport {
    pub analytics: MemCacheAnalytics,
    pub json_path: PathBuf,
    pub md_path: PathBuf,
}

#[cfg(feature = "memcache-report")]
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct McSpikeMemRaw {
    pub top_runtime: Vec<Value>,
    pub copy_hit_delta_pct: Option<f64>,
    pub top_io3: Vec<String>,
    pub commit_pct: Option<f64>,
    pub standby_gb: Option<f64>,
    pub free_gb: Option<f64>,
    pub repurposed_sec: Option<f64>,
    pub used_gb: Option<f64>,
    pub pages_in_sec: Option<f64>,
    pub soft_hit_pct: Option<f64>,
    pub regime: Option<String>,
}

#[cfg(feature = "memcache-report")]
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct McSpikeRawRow {
    pub ts: Option<String>,
    pub source: Option<String>,
    pub triggers: Vec<String>,
    pub mem: Option<McSpikeMemRaw>,
}

#[cfg(feature = "memcache-report")]
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct McBootFamilyRaw {
    pub family: Option<String>,
    pub priv_mb: Option<f64>,
}

#[cfg(feature = "memcache-report")]
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct McBootRawRow {
    pub boot_time_utc: Option<String>,
    pub core_boot_priv_gb: Option<f64>,
    pub early_app_priv_gb: Option<f64>,
    pub used_gb: Option<f64>,
    pub compressed_mb: Option<f64>,
    pub pagefile_peak_mb: Option<f64>,
    pub sys_main_state: Option<String>,
    pub hiberboot_enabled: Option<i64>,
    pub core_top_families: Vec<McBootFamilyRaw>,
    pub peak_used_gb: Option<f64>,
    pub peak_commit_pct: Option<f64>,
    pub peak_boot_cpu_pct: Option<f64>,
    pub startup_offenders: Vec<String>,
}
