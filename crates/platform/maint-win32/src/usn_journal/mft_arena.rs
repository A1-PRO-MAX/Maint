use maint_core::FastHashSet;

/// Compact file record stored inside [`MftArenaIndex`] without per-file `PathBuf` allocations.
#[derive(Debug, Clone)]
pub struct MftArenaEntry {
    pub parent_frn: u64,
    pub dir_node: maint_core::PathNodeId,
    pub name: maint_core::CompactName,
    pub frn: u64,
    pub attributes: u32,
}

/// Prefix-compressed drive-level NTFS `$MFT` index backed by [`maint_core::PathTrieArena`].
#[derive(Debug)]
pub struct MftArenaIndex {
    pub drive_root: String,
    pub arena: maint_core::PathTrieArena,
    pub entries: Vec<MftArenaEntry>,
}

impl MftArenaIndex {
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Reconstruct full Windows file path for `entry` into caller-owned `out` (`out` cleared first).
    pub fn materialize_entry_into(
        &self,
        entry: &MftArenaEntry,
        out: &mut String,
        scratch: &mut Vec<maint_core::SymId>,
    ) {
        self.arena.materialize_into(entry.dir_node, out, scratch);
        if !out.ends_with('\\') {
            out.push('\\');
        }
        out.push_str(entry.name.as_str());
    }

    #[must_use]
    pub fn materialize_entry_path(&self, entry: &MftArenaEntry) -> std::path::PathBuf {
        let mut s = String::with_capacity(128);
        let mut scratch = Vec::with_capacity(16);
        self.materialize_entry_into(entry, &mut s, &mut scratch);
        std::path::PathBuf::from(s)
    }

    /// Zero-allocation check whether any directory segment along `dir_node`'s chain satisfies `pred`.
    #[must_use]
    pub fn dir_has_component(
        &self,
        dir_node: maint_core::PathNodeId,
        mut pred: impl FnMut(&str) -> bool,
    ) -> bool {
        let mut cur = Some(dir_node);
        let mut hops = 0usize;
        while let Some(id) = cur {
            if hops >= 512 {
                break;
            }
            let Some((parent, seg)) = self.arena.node_info(id) else {
                break;
            };
            if pred(seg) {
                return true;
            }
            cur = parent;
            hops += 1;
        }
        false
    }

    /// Return `None` when `root` is a drive root (all entries match), or `Some(allowed_dir_nodes)`
    /// containing every [`maint_core::PathNodeId`] at or below `root` (case-insensitive) via O(N) DP.
    #[must_use]
    pub fn matching_dir_nodes(
        &self,
        root: &std::path::Path,
    ) -> Option<FastHashSet<maint_core::PathNodeId>> {
        let (_, root_norm_low) = parse_drive_and_root_norm(root)?;
        if root_norm_low.len() == 2 {
            return None;
        }
        let segs: Vec<&str> = root_norm_low
            .split(['\\', '/'])
            .filter(|s| !s.is_empty())
            .collect();
        let target_len = u16::try_from(segs.len()).ok()?;
        let n = self.arena.node_count();
        const UNSET: u16 = u16::MAX - 1;
        const DIVERGED: u16 = u16::MAX;
        let mut states = vec![UNSET; n];
        let mut allowed = FastHashSet::default();
        let mut stack: Vec<usize> = Vec::with_capacity(24);
        for i in 0..n {
            if states[i] == UNSET {
                let mut cur = Some(maint_core::PathNodeId(i as u32));
                while let Some(nid) = cur {
                    let idx = nid.0 as usize;
                    if states.get(idx).copied() != Some(UNSET) {
                        break;
                    }
                    stack.push(idx);
                    cur = self.arena.node_info(nid).and_then(|(p, _)| p);
                }
                while let Some(idx) = stack.pop() {
                    let Some((parent, seg)) =
                        self.arena.node_info(maint_core::PathNodeId(idx as u32))
                    else {
                        states[idx] = DIVERGED;
                        continue;
                    };
                    let p_state = match parent {
                        None => 0u16,
                        Some(pid) => states.get(pid.0 as usize).copied().unwrap_or(DIVERGED),
                    };
                    let next_state = if p_state == target_len {
                        target_len
                    } else if p_state < target_len
                        && segs
                            .get(p_state as usize)
                            .is_some_and(|want| seg.eq_ignore_ascii_case(want))
                    {
                        p_state + 1
                    } else {
                        DIVERGED
                    };
                    states[idx] = next_state;
                }
            }
            if states[i] == target_len {
                allowed.insert(maint_core::PathNodeId(i as u32));
            }
        }
        Some(allowed)
    }

    /// Find full paths for files or directories under `root` whose leaf segment case-insensitively matches `leaf_names_ci`,
    /// directly from the prefix-compressed `$MFT` arena at arbitrary directory depth.
    #[must_use]
    pub fn find_paths_by_leaf_names(
        &self,
        root: &std::path::Path,
        leaf_names_ci: &[&str],
        only_dirs: bool,
    ) -> Vec<std::path::PathBuf> {
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_DIRECTORY;
        if leaf_names_ci.is_empty() {
            return Vec::new();
        }
        let allowed = self.matching_dir_nodes(root);
        let mut out = Vec::new();
        let mut seen = FastHashSet::default();
        let mut path_s = String::with_capacity(160);
        let mut sym_scratch = Vec::with_capacity(16);

        // Scan directory nodes themselves when caller searches for directory leaves (e.g. `.git`, `.venv`, `target`).
        let n = self.arena.node_count();
        for i in 0..n {
            let nid = maint_core::PathNodeId(i as u32);
            if let Some(ref allow) = allowed
                && !allow.contains(&nid)
            {
                continue;
            }
            if let Some((_, seg)) = self.arena.node_info(nid)
                && leaf_names_ci
                    .iter()
                    .any(|want| seg.eq_ignore_ascii_case(want))
            {
                self.arena
                    .materialize_into(nid, &mut path_s, &mut sym_scratch);
                let low = path_s.to_ascii_lowercase();
                if seen.insert(low) {
                    out.push(std::path::PathBuf::from(&path_s));
                }
            }
        }

        if !only_dirs {
            for e in &self.entries {
                if (e.attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
                    continue;
                }
                if let Some(ref allow) = allowed
                    && !allow.contains(&e.dir_node)
                {
                    continue;
                }
                if leaf_names_ci
                    .iter()
                    .any(|want| e.name.as_str().eq_ignore_ascii_case(want))
                {
                    self.materialize_entry_into(e, &mut path_s, &mut sym_scratch);
                    let low = path_s.to_ascii_lowercase();
                    if seen.insert(low) {
                        out.push(std::path::PathBuf::from(&path_s));
                    }
                }
            }
        }
        out.sort();
        out
    }
}

pub(super) fn parse_drive_and_root_norm(root: &std::path::Path) -> Option<(char, String)> {
    let abs = std::path::absolute(root).ok()?;
    let abs_s = abs.to_string_lossy();
    let clean = abs_s.strip_prefix(r"\\?\").unwrap_or(&abs_s);
    let bytes = clean.as_bytes();
    if bytes.len() < 2 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
        return None;
    }
    let drv = (bytes[0] as char).to_ascii_uppercase();
    let norm_low = clean.trim_end_matches('\\').to_ascii_lowercase();
    Some((drv, norm_low))
}
