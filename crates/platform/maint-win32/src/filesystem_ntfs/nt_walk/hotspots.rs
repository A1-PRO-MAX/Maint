use super::super::*;
use super::dir_walker::walk_kernel_tree_with;

/// Multi-level directory hotspot node aggregated in a single kernel traversal pass.
#[derive(Debug, Clone)]
pub struct DirHotspotNode {
    pub path: PathBuf,
    pub rel_path: String,
    pub depth: usize,
    pub logical_bytes: u64,
    pub physical_bytes: u64,
    pub direct_file_count: u64,
    pub subtree_file_count: u64,
    pub max_write_ft: u64,
    pub has_child_dirs: bool,
}

/// Options controlling single-pass multi-level hotspot aggregation [`probe_dir_hotspot_tree`].
#[derive(Debug, Clone, Copy)]
pub struct HotspotScanOpts {
    pub max_hotspot_depth: usize,
    pub compute_physical: bool,
    pub probe_wof_physical: bool,
    pub dedup_hardlinks: bool,
    pub max_tracked_file_ids: usize,
    pub workers: usize,
    pub bg_priority: bool,
}

impl Default for HotspotScanOpts {
    fn default() -> Self {
        Self {
            max_hotspot_depth: maint_core::config::policy::DEFAULT_HOTSPOT_DRILLDOWN_DEPTH,
            compute_physical: true,
            probe_wof_physical: false,
            dedup_hardlinks: true,
            max_tracked_file_ids: MAX_HARDLINK_TRACK_IDS,
            workers: 0,
            bg_priority: true,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct HotspotDirectAgg {
    logical_bytes: u64,
    physical_bytes: u64,
    file_count: u64,
    max_write_ft: u64,
    has_child_dirs: bool,
}

fn rel_bucket_from_parent_wide(
    parent_wide: &[u16],
    root_prefix_len: usize,
    max_depth: usize,
) -> String {
    let no_nul_len = parent_wide
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(parent_wide.len());
    if no_nul_len <= root_prefix_len || max_depth == 0 {
        return String::new();
    }
    let mut start = root_prefix_len;
    while start < no_nul_len && parent_wide[start] == b'\\' as u16 {
        start += 1;
    }
    if start >= no_nul_len {
        return String::new();
    }
    let rel_u16 = &parent_wide[start..no_nul_len];
    let mut seps = 0usize;
    let mut cap_end = rel_u16.len();
    for (idx, &ch) in rel_u16.iter().enumerate() {
        if ch == b'\\' as u16 {
            seps += 1;
            if seps >= max_depth {
                cap_end = idx;
                break;
            }
        }
    }
    crate::simd_utf16::utf16_decode_orig_lossy(&rel_u16[..cap_end])
}

/// Probe `root` in a single parallel kernel traversal pass and roll up subtree statistics at every depth `0..=max_hotspot_depth`.
/// Files deeper than `max_hotspot_depth` roll up into their ancestor bucket at `max_hotspot_depth` so zero bytes are lost.
#[must_use]
pub fn probe_dir_hotspot_tree(root: &Path, opts: HotspotScanOpts) -> Vec<DirHotspotNode> {
    use maint_core::FastHashSet;
    use std::sync::{Arc, Mutex};

    if symlink_metadata_long_safe(root).is_err_and(|_| !root.is_dir()) {
        return Vec::new();
    }
    let eff_max_depth = opts.max_hotspot_depth.clamp(1, 32);
    let root_wide = to_extended_wide(root);
    let mut root_prefix_len = root_wide
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(root_wide.len());
    while root_prefix_len > 0
        && root_wide[root_prefix_len - 1] == b'\\' as u16
        && !(root_prefix_len == 7
            && root_wide.starts_with(&[b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16]))
    {
        root_prefix_len -= 1;
    }

    const FID_SHARDS: usize = 64;
    type FileIdShardSet = Arc<Vec<Mutex<FastHashSet<(u32, u128)>>>>;
    let fid_shards: Option<FileIdShardSet> = opts.dedup_hardlinks.then(|| {
        let cap_per_shard = (opts.max_tracked_file_ids / FID_SHARDS).clamp(256, 8192);
        Arc::new(
            (0..FID_SHARDS)
                .map(|_| {
                    Mutex::new(FastHashSet::with_capacity_and_hasher(
                        cap_per_shard,
                        Default::default(),
                    ))
                })
                .collect(),
        )
    });
    let per_shard_cap = (opts.max_tracked_file_ids / FID_SHARDS).max(64);

    #[derive(Default)]
    struct HotspotLocal {
        buckets: Vec<HotspotDirectAgg>,
        keys: Vec<String>,
        key_to_idx: maint_core::FastHashMap<String, usize>,
        last_parent_wide: Vec<u16>,
        last_bucket_idx: Option<usize>,
    }
    struct HotspotSink<'a> {
        root_prefix_len: usize,
        max_hotspot_depth: usize,
        fid_shards: Option<FileIdShardSet>,
        per_shard_cap: usize,
        out: Mutex<maint_core::FastHashMap<String, HotspotDirectAgg>>,
        _marker: std::marker::PhantomData<&'a ()>,
    }
    impl HotspotSink<'_> {
        #[inline]
        fn resolve_bucket_idx(&self, local: &mut HotspotLocal, parent_wide: &[u16]) -> usize {
            if let Some(idx) = local.last_bucket_idx
                && local.last_parent_wide.as_slice() == parent_wide
            {
                return idx;
            }
            local.last_parent_wide.clear();
            local.last_parent_wide.extend_from_slice(parent_wide);
            let key = rel_bucket_from_parent_wide(
                parent_wide,
                self.root_prefix_len,
                self.max_hotspot_depth,
            );
            let idx = if let Some(&existing) = local.key_to_idx.get(&key) {
                existing
            } else {
                let new_idx = local.buckets.len();
                local.buckets.push(HotspotDirectAgg::default());
                local.keys.push(key.clone());
                local.key_to_idx.insert(key, new_idx);
                new_idx
            };
            local.last_bucket_idx = Some(idx);
            idx
        }
    }
    impl DirVisitSink for HotspotSink<'_> {
        type Local = HotspotLocal;
        const NEEDS_PARENT_DIR: bool = false;

        fn should_enter_dir(&self, local: &mut Self::Local, entry: &KernelEntryRef<'_>) -> bool {
            if (entry.attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return false;
            }
            if entry.depth < self.max_hotspot_depth {
                let idx = self.resolve_bucket_idx(local, entry.parent_wide);
                local.buckets[idx].has_child_dirs = true;
            }
            true
        }

        fn on_file(&self, local: &mut Self::Local, entry: &KernelEntryRef<'_>) {
            if let Some(ref shards) = self.fid_shards
                && entry.file_id_128 != 0
            {
                let shard_idx = (entry.file_id_128 as usize) & (FID_SHARDS - 1);
                if let Ok(mut guard) = shards[shard_idx].lock()
                    && guard.len() < self.per_shard_cap
                    && !guard.insert((entry.volume_serial, entry.file_id_128))
                {
                    return;
                }
            }
            let idx = self.resolve_bucket_idx(local, entry.parent_wide);
            let agg = &mut local.buckets[idx];
            agg.logical_bytes = agg.logical_bytes.saturating_add(entry.logical_eof);
            agg.physical_bytes = agg.physical_bytes.saturating_add(entry.physical_bytes);
            agg.file_count = agg.file_count.saturating_add(1);
            agg.max_write_ft = agg.max_write_ft.max(entry.last_write_ft);
        }

        fn merge(&self, locals: Vec<Self::Local>) {
            if let Ok(mut g) = self.out.lock() {
                for l in locals {
                    for (k, v) in l.keys.into_iter().zip(l.buckets) {
                        let dst = g.entry(k).or_default();
                        dst.logical_bytes = dst.logical_bytes.saturating_add(v.logical_bytes);
                        dst.physical_bytes = dst.physical_bytes.saturating_add(v.physical_bytes);
                        dst.file_count = dst.file_count.saturating_add(v.file_count);
                        dst.max_write_ft = dst.max_write_ft.max(v.max_write_ft);
                        dst.has_child_dirs |= v.has_child_dirs;
                    }
                }
            }
        }
    }

    let sink = HotspotSink {
        root_prefix_len,
        max_hotspot_depth: eff_max_depth,
        fid_shards,
        per_shard_cap,
        out: Mutex::new(maint_core::FastHashMap::default()),
        _marker: std::marker::PhantomData,
    };
    walk_kernel_tree_with(
        root,
        KernelDirScanOpts {
            compute_physical: opts.compute_physical,
            probe_wof_physical: opts.probe_wof_physical,
            dedup_hardlinks: false,
            max_tracked_file_ids: 0,
            max_depth: None,
        },
        opts.workers,
        opts.bg_priority,
        &sink,
    );

    let direct_map = sink.out.into_inner().unwrap_or_default();
    if direct_map.is_empty() {
        return Vec::new();
    }

    // Bottom-up roll-up across every ancestor prefix so every directory depth receives exact subtree sums.
    let mut rolled: maint_core::FastHashMap<String, DirHotspotNode> =
        maint_core::FastHashMap::with_capacity_and_hasher(direct_map.len() * 2, Default::default());
    let ensure_node =
        |map: &mut maint_core::FastHashMap<String, DirHotspotNode>, rel: &str, depth: usize| {
            map.entry(rel.to_owned()).or_insert_with(|| DirHotspotNode {
                path: if rel.is_empty() {
                    root.to_path_buf()
                } else {
                    root.join(rel)
                },
                rel_path: rel.to_owned(),
                depth,
                logical_bytes: 0,
                physical_bytes: 0,
                direct_file_count: 0,
                subtree_file_count: 0,
                max_write_ft: 0,
                has_child_dirs: false,
            });
        };

    for (rel, agg) in direct_map {
        let depth = if rel.is_empty() {
            0
        } else {
            rel.bytes().filter(|&b| b == b'\\').count() + 1
        };
        ensure_node(&mut rolled, &rel, depth);
        if let Some(n) = rolled.get_mut(&rel) {
            n.logical_bytes = n.logical_bytes.saturating_add(agg.logical_bytes);
            n.physical_bytes = n.physical_bytes.saturating_add(agg.physical_bytes);
            n.direct_file_count = n.direct_file_count.saturating_add(agg.file_count);
            n.subtree_file_count = n.subtree_file_count.saturating_add(agg.file_count);
            n.max_write_ft = n.max_write_ft.max(agg.max_write_ft);
            n.has_child_dirs |= agg.has_child_dirs;
        }
        let mut cur: &str = &rel;
        while !cur.is_empty() {
            let parent = cur.rsplit_once('\\').map_or("", |(p, _)| p);
            let p_depth = if parent.is_empty() {
                0
            } else {
                parent.bytes().filter(|&b| b == b'\\').count() + 1
            };
            ensure_node(&mut rolled, parent, p_depth);
            if let Some(pn) = rolled.get_mut(parent) {
                pn.logical_bytes = pn.logical_bytes.saturating_add(agg.logical_bytes);
                pn.physical_bytes = pn.physical_bytes.saturating_add(agg.physical_bytes);
                pn.subtree_file_count = pn.subtree_file_count.saturating_add(agg.file_count);
                pn.max_write_ft = pn.max_write_ft.max(agg.max_write_ft);
                pn.has_child_dirs = true;
            }
            cur = parent;
        }
    }

    let mut nodes: Vec<DirHotspotNode> = rolled.into_values().collect();
    nodes.sort_by(|a, b| {
        a.depth
            .cmp(&b.depth)
            .then_with(|| b.physical_bytes.cmp(&a.physical_bytes))
            .then_with(|| a.rel_path.cmp(&b.rel_path))
    });
    nodes
}

/// Adaptively drill down through [`DirHotspotNode`] containers into specific bloated multi-level subdirectories,
/// retaining parent containers only when no qualifying child subtree dominates or passes `min_bytes`.
#[must_use]
pub fn select_adaptive_hotspot_nodes(
    nodes: &[DirHotspotNode],
    min_bytes: u64,
    top_k: usize,
    is_drill_container: impl Fn(&DirHotspotNode) -> bool,
    is_atomic_leaf: impl Fn(&DirHotspotNode) -> bool,
) -> Vec<DirHotspotNode> {
    let Some(root_idx) = nodes.iter().position(|n| n.depth == 0) else {
        return Vec::new();
    };
    let mut by_rel: maint_core::FastHashMap<&str, usize> =
        maint_core::FastHashMap::with_capacity_and_hasher(nodes.len(), Default::default());
    for (i, n) in nodes.iter().enumerate() {
        by_rel.insert(n.rel_path.as_str(), i);
    }
    let mut children: Vec<Vec<usize>> = vec![Vec::new(); nodes.len()];
    for (i, n) in nodes.iter().enumerate() {
        if n.depth == 0 {
            continue;
        }
        let parent_rel = n.rel_path.rsplit_once('\\').map_or("", |(p, _)| p);
        if let Some(&p_idx) = by_rel.get(parent_rel) {
            children[p_idx].push(i);
        }
    }
    for ch in &mut children {
        ch.sort_by(|&ia, &ib| nodes[ib].physical_bytes.cmp(&nodes[ia].physical_bytes));
    }

    let mut selected = Vec::new();
    let mut queue: Vec<usize> = vec![root_idx];
    while let Some(idx) = queue.pop() {
        let node = &nodes[idx];
        if node.depth > 0 && node.physical_bytes < min_bytes {
            continue;
        }
        if node.depth > 0 && is_atomic_leaf(node) {
            selected.push(node.clone());
            continue;
        }
        let child_slice = &children[idx];
        let qual_end =
            child_slice.partition_point(|&c_idx| nodes[c_idx].physical_bytes >= min_bytes);
        let qual_children = &child_slice[..qual_end];
        let child_sum: u64 = qual_children
            .iter()
            .map(|&c_idx| nodes[c_idx].physical_bytes)
            .fold(0u64, u64::saturating_add);
        let dominant_children = node.physical_bytes > 0
            && child_sum.saturating_mul(100)
                >= node
                    .physical_bytes
                    .saturating_mul(crate::constants::ADAPTIVE_HOTSPOT_DOMINANCE_PCT);
        let should_drill = !qual_children.is_empty()
            && (node.depth == 0 || is_drill_container(node) || dominant_children);
        if should_drill {
            for &c_idx in qual_children.iter().rev() {
                queue.push(c_idx);
            }
        } else if node.depth > 0 {
            selected.push(node.clone());
        }
    }
    selected.sort_by(|a, b| {
        b.physical_bytes
            .cmp(&a.physical_bytes)
            .then_with(|| a.rel_path.cmp(&b.rel_path))
    });
    if top_k > 0 && selected.len() > top_k {
        selected.truncate(top_k);
    }
    selected
}
