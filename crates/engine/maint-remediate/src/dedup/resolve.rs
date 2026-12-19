use maint_core::config::{PathPrefixTrie, Policy};
use maint_core::error::{MaintError, Result};
use maint_core::{GuardedTarget, StreamFrameKind, StreamSink, emit_typed_frame};
#[cfg(windows)]
use maint_win32::filesystem_ntfs::{files_share_same_extents, is_file_locked};
#[cfg(windows)]
use maint_win32::ntfs_dedup::{
    NtfsImmutableLinkOutcome, link_immutable_duplicate_ntfs,
    link_immutable_duplicate_ntfs_preverified,
};
#[cfg(windows)]
use maint_win32::refs_clone::{RefsCloneOutcome, clone_file_extents_refs};
use std::collections::BTreeMap;
use std::path::PathBuf;

use super::types::{DedupExecutionMode, DedupGroup};

#[cfg(not(windows))]
#[inline]
fn files_share_same_extents(_a: &std::path::Path, _b: &std::path::Path) -> bool {
    false
}

#[cfg(not(windows))]
#[inline]
fn is_file_locked(_path: &std::path::Path) -> bool {
    false
}

pub(super) type FullDupEntry = (PathBuf, u64, u64);
pub(super) type FullGroupBucket = ((u64, [u8; 32]), Vec<FullDupEntry>);

pub(super) struct ResolveStats {
    pub groups: Vec<DedupGroup>,
    pub duplicate_files: usize,
    pub already_shared_files: usize,
    pub reclaimable_bytes: u64,
    pub cloned_files: usize,
    pub cloned_bytes: u64,
    pub linked_files: usize,
    pub linked_bytes: u64,
    pub skipped_reasons: BTreeMap<String, usize>,
}

pub(super) fn resolve_duplicate_groups<'t>(
    policy: &Policy,
    protected_trie: &PathPrefixTrie,
    full_groups: Vec<FullGroupBucket>,
    dry_run: bool,
    effective_mode: DedupExecutionMode,
    is_refs: bool,
    mut sink: Option<&mut (dyn StreamSink + 't)>,
) -> Result<ResolveStats> {
    let mut groups: Vec<DedupGroup> = Vec::with_capacity(full_groups.len());
    let mut duplicate_files = 0usize;
    let mut already_shared_files = 0usize;
    let mut reclaimable_bytes = 0u64;
    let mut cloned_files = 0usize;
    let mut cloned_bytes = 0u64;
    let mut linked_files = 0usize;
    let mut linked_bytes = 0u64;
    let mut skipped_reasons: BTreeMap<String, usize> = BTreeMap::new();

    let immutable_root_strs: Vec<String> = policy
        .autogc
        .immutable_dedup_roots
        .iter()
        .map(|raw| maint_core::config::expand_env_vars(raw.trim()))
        .filter(|s| !s.is_empty())
        .collect();
    let immutable_trie = PathPrefixTrie::compile(&immutable_root_strs);

    for ((file_bytes, digest_raw), mut entries) in full_groups {
        if let Some(s) = sink.as_deref()
            && s.should_cancel()
        {
            return Err(MaintError::Cancelled {
                op_id: s.op_id().to_owned(),
                reason: "dedup cancelled during group resolution".to_owned(),
            });
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let (canonical_p, _, canonical_wft) = entries[0].clone();
        let mut unshared_dups: Vec<(PathBuf, u64, u64)> = Vec::with_capacity(entries.len() - 1);
        for (dup_p, dup_alloc, dup_wft) in entries.into_iter().skip(1) {
            if is_refs && files_share_same_extents(&canonical_p, &dup_p) {
                already_shared_files += 1;
                *skipped_reasons
                    .entry("already_shared_extents".to_owned())
                    .or_insert(0) += 1;
                continue;
            }
            unshared_dups.push((dup_p, dup_alloc, dup_wft));
        }
        if unshared_dups.is_empty() {
            continue;
        }
        let dup_cnt = unshared_dups.len();
        duplicate_files += dup_cnt;
        let grp_recl: u64 = unshared_dups.iter().map(|(_, alloc_b, _)| *alloc_b).sum();
        reclaimable_bytes = reclaimable_bytes.saturating_add(grp_recl);

        if !dry_run && effective_mode != DedupExecutionMode::DryRun {
            let use_refs_action = match effective_mode {
                DedupExecutionMode::RefsClone | DedupExecutionMode::AutoByVolume => is_refs,
                DedupExecutionMode::NtfsImmutableHardlink | DedupExecutionMode::DryRun => false,
            };
            if effective_mode == DedupExecutionMode::RefsClone && !is_refs {
                *skipped_reasons
                    .entry("non_refs_volume".to_owned())
                    .or_insert(0) += dup_cnt;
            } else if effective_mode == DedupExecutionMode::NtfsImmutableHardlink && is_refs {
                *skipped_reasons
                    .entry("use_refs_clone_on_refs".to_owned())
                    .or_insert(0) += dup_cnt;
            } else {
                for (dup_p, _, dup_wft) in &unshared_dups {
                    let validated = GuardedTarget::new((canonical_p.as_path(), dup_p.as_path()))
                        .validate_with(|(s, d)| {
                            if protected_trie.contains_or_is_descendant(s)
                                || protected_trie.contains_or_is_descendant(d)
                            {
                                return Err("protected_path");
                            }
                            if is_file_locked(s) || is_file_locked(d) {
                                return Err("file_locked");
                            }
                            if !use_refs_action
                                && effective_mode == DedupExecutionMode::AutoByVolume
                                && (immutable_root_strs.is_empty()
                                    || !immutable_trie.contains_or_is_descendant(s)
                                    || !immutable_trie.contains_or_is_descendant(d))
                            {
                                return Err("outside_immutable_dedup_roots");
                            }
                            Ok(())
                        });
                    match validated {
                        Err(reason) => {
                            *skipped_reasons.entry(reason.to_owned()).or_insert(0) += 1;
                        }
                        Ok(guarded) => {
                            let (s, d) = guarded.into_inner();
                            #[cfg(windows)]
                            if use_refs_action {
                                match clone_file_extents_refs(s, d) {
                                    Ok(RefsCloneOutcome::Cloned { logical_bytes, .. }) => {
                                        cloned_files += 1;
                                        cloned_bytes = cloned_bytes.saturating_add(logical_bytes);
                                    }
                                    Ok(RefsCloneOutcome::SkippedUnsupported(reason)) => {
                                        *skipped_reasons.entry(reason.to_owned()).or_insert(0) += 1;
                                    }
                                    Err(_) => {
                                        *skipped_reasons
                                            .entry("clone_ioctl_failed".to_owned())
                                            .or_insert(0) += 1;
                                    }
                                }
                            } else {
                                let res = if canonical_wft > 0 && *dup_wft > 0 {
                                    link_immutable_duplicate_ntfs_preverified(
                                        s,
                                        d,
                                        file_bytes,
                                        canonical_wft,
                                        *dup_wft,
                                    )
                                } else {
                                    link_immutable_duplicate_ntfs(s, d)
                                };
                                match res {
                                    Ok(NtfsImmutableLinkOutcome::Linked { saved_bytes }) => {
                                        linked_files += 1;
                                        linked_bytes = linked_bytes.saturating_add(saved_bytes);
                                    }
                                    Ok(NtfsImmutableLinkOutcome::Skipped(reason)) => {
                                        *skipped_reasons.entry(reason.to_owned()).or_insert(0) += 1;
                                    }
                                    Err(_) => {
                                        *skipped_reasons
                                            .entry("ntfs_hardlink_failed".to_owned())
                                            .or_insert(0) += 1;
                                    }
                                }
                            }
                            #[cfg(not(windows))]
                            {
                                let _ = (s, d, use_refs_action, canonical_wft, dup_wft);
                                cloned_files = 0;
                                cloned_bytes = 0;
                                linked_files = 0;
                                linked_bytes = 0;
                                *skipped_reasons
                                    .entry("platform_unsupported".to_owned())
                                    .or_insert(0) += 1;
                            }
                        }
                    }
                }
            }
        }

        let mut group_paths = Vec::with_capacity(1 + unshared_dups.len());
        group_paths.push(canonical_p.display().to_string());
        for (dp, _, _) in unshared_dups {
            group_paths.push(dp.display().to_string());
        }
        let hex_buf = maint_core::strings::format_hex_lower_32(&digest_raw);
        let grp = DedupGroup {
            digest: hex_buf,
            digest_algo: "blake3".to_owned(),
            file_bytes,
            reclaimable_bytes: grp_recl,
            paths: group_paths,
        };
        if let Some(s) = sink.as_deref_mut() {
            let _ = emit_typed_frame(s, StreamFrameKind::Item, &grp);
        }
        groups.push(grp);
    }

    Ok(ResolveStats {
        groups,
        duplicate_files,
        already_shared_files,
        reclaimable_bytes,
        cloned_files,
        cloned_bytes,
        linked_files,
        linked_bytes,
        skipped_reasons,
    })
}
