use maint_core::FastHashMap;
use serde::Deserialize;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Deserialize)]
pub(super) struct RawReclaimItem<'a> {
    #[serde(borrow, default)]
    pub category: Cow<'a, str>,
    #[serde(rename = "volumeId", borrow, default)]
    pub volume_id: Cow<'a, str>,
    #[serde(default)]
    pub mib: f64,
    #[serde(borrow, default)]
    pub target: Cow<'a, str>,
}

#[derive(Deserialize)]
pub(super) struct RawReclaimLedgerLine<'a> {
    #[serde(borrow, default)]
    pub ts: Cow<'a, str>,
    #[serde(borrow, default)]
    pub day: Cow<'a, str>,
    #[serde(borrow, default)]
    pub source: Cow<'a, str>,
    #[serde(borrow, default)]
    pub mode: Cow<'a, str>,
    #[serde(rename = "opId", borrow, default)]
    pub op_id: Cow<'a, str>,
    #[serde(rename = "logRef", borrow, default)]
    pub log_ref: Cow<'a, str>,
    #[serde(borrow, default = "default_disk_realm")]
    pub realm: Cow<'a, str>,
    #[serde(rename = "diskReclaimedMib", default)]
    pub disk_reclaimed_mib: f64,
    #[serde(
        rename = "byVolumeMib",
        borrow,
        default,
        deserialize_with = "borrowed_f64_map::deserialize"
    )]
    pub by_volume_mib: Vec<(Cow<'a, str>, f64)>,
    #[serde(
        rename = "byCategoryMib",
        borrow,
        default,
        deserialize_with = "borrowed_f64_map::deserialize"
    )]
    pub by_category_mib: Vec<(Cow<'a, str>, f64)>,
    #[serde(rename = "memReclaimedMib", default)]
    pub mem_reclaimed_mib: f64,
    #[serde(rename = "vramReclaimedMib", default)]
    pub vram_reclaimed_mib: f64,
    #[serde(rename = "orphansPruned", default)]
    pub orphans_pruned: i64,
    #[serde(rename = "systemFreeBeforeGib", default)]
    pub system_free_before_gib: maint_core::OptF32,
    #[serde(rename = "systemFreeAfterGib", default)]
    pub system_free_after_gib: maint_core::OptF32,
    #[serde(rename = "devFreeBeforeGib", default)]
    pub dev_free_before_gib: maint_core::OptF32,
    #[serde(rename = "devFreeAfterGib", default)]
    pub dev_free_after_gib: maint_core::OptF32,
    #[serde(borrow, default)]
    pub items: Vec<RawReclaimItem<'a>>,
}

fn default_disk_realm<'a>() -> Cow<'a, str> {
    Cow::Borrowed("DISK")
}

mod borrowed_f64_map {
    use serde::de::{Deserializer, MapAccess, Visitor};
    use std::borrow::Cow;

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Vec<(Cow<'de, str>, f64)>, D::Error> {
        struct MapVecVisitor;
        impl<'de> Visitor<'de> for MapVecVisitor {
            type Value = Vec<(Cow<'de, str>, f64)>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a map of string keys to f64 values")
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut out = Vec::with_capacity(map.size_hint().unwrap_or(0).min(16));
                while let Some((k, v)) = map.next_entry::<Cow<'de, str>, f64>()? {
                    out.push((k, v));
                }
                Ok(out)
            }
        }
        deserializer.deserialize_map(MapVecVisitor)
    }
}

#[derive(Default)]
pub(super) struct TraceSlots4 {
    slots: [Option<String>; 4],
    len: usize,
}

impl TraceSlots4 {
    pub(super) fn insert(&mut self, val: &str) {
        if val.is_empty() {
            return;
        }
        for s in self.slots.iter().take(self.len).flatten() {
            if s == val {
                return;
            }
        }
        if self.len < 4 {
            self.slots[self.len] = Some(val.to_owned());
            self.len += 1;
            self.slots[..self.len].sort_unstable();
        } else if let Some(last) = self.slots[3].as_deref()
            && val < last
        {
            self.slots[3] = Some(val.to_owned());
            self.slots.sort_unstable();
        }
    }

    pub(super) fn to_vec(&self) -> Vec<String> {
        self.slots
            .iter()
            .take(self.len)
            .flatten()
            .cloned()
            .collect()
    }
}

#[derive(Default)]
pub(super) struct DayAcc {
    pub disk_runs: usize,
    pub mem_runs: usize,
    pub disk_mib: f64,
    pub by_volume_mib: BTreeMap<String, f64>,
    pub lzx_mib: f64,
    pub mem_mib: f64,
    pub vram_mib: f64,
    pub orphans: i64,
    pub traces: TraceSlots4,
}

#[derive(Default)]
pub(super) struct SrcAcc {
    pub source: String,
    pub runs: usize,
    pub disk_mib: f64,
    pub by_volume_mib: BTreeMap<String, f64>,
    pub mem_mib: f64,
    pub vram_mib: f64,
}

pub(super) struct CatAcc {
    pub category: String,
    pub realm: String,
    pub mib: f64,
    pub count: usize,
    pub max_mib: f64,
    pub last_ts: String,
    pub volumes: BTreeSet<String>,
    pub samples: Vec<String>,
}

pub(super) struct VolDaySnap {
    pub ts: String,
    pub sys_gib: Option<f64>,
    pub dev_gib: Option<f64>,
}

pub(super) fn record_category_rollup<'a>(
    cat_acc: &mut FastHashMap<String, CatAcc>,
    entries: &[(Cow<'a, str>, f64)],
    realm: &str,
    ts_iso_ref: &str,
    mut tot_lzx_mib: Option<&mut f64>,
    mut day_lzx_mib: Option<&mut f64>,
) {
    for (ck, cv) in entries {
        let cks = ck.as_ref();
        if super::is_lzx_category(cks) {
            if let Some(ref mut tl) = tot_lzx_mib {
                **tl += *cv;
            }
            if let Some(ref mut dl) = day_lzx_mib {
                **dl += *cv;
            }
        }
        let ca = cat_acc.entry(cks.to_owned()).or_insert_with(|| CatAcc {
            category: cks.to_owned(),
            realm: realm.to_owned(),
            mib: 0.0,
            count: 0,
            max_mib: 0.0,
            last_ts: ts_iso_ref.to_owned(),
            volumes: BTreeSet::new(),
            samples: Vec::new(),
        });
        ca.mib += *cv;
        ca.count += 1;
        if *cv > ca.max_mib {
            ca.max_mib = *cv;
        }
        if ts_iso_ref > ca.last_ts.as_str() {
            ca.last_ts.clear();
            ca.last_ts.push_str(ts_iso_ref);
        }
    }
}
