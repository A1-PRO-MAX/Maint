use maint_core::config::{Policy, expand_env_vars, normalize_win_path};
use maint_core::error::{MaintError, Result};
use std::fs;
use std::path::{Component, Path, PathBuf};

fn is_reparse_or_symlink(meta: &fs::Metadata) -> bool {
    maint_win32::metadata_is_reparse_or_symlink(meta)
}

fn fold_cur_dir_only(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        if !matches!(comp, Component::CurDir) {
            out.push(comp);
        }
    }
    out
}

fn check_inner_remove_guards(
    base_lower: &str,
    target_lower: &str,
    policy: &Policy,
    raw: &str,
) -> Result<()> {
    let base_prefix = format!("{base_lower}\\");
    if target_lower == base_lower || !target_lower.starts_with(&base_prefix) {
        return Err(MaintError::ProtectedPath {
            path: format!("remove path outside main_dir refused: {raw}"),
        });
    }

    let rel_lower = &target_lower[base_prefix.len()..];
    if rel_lower.is_empty()
        || rel_lower
            .split('\\')
            .any(|seg| seg.trim_end_matches(['.', ' ']) == ".git")
    {
        return Err(MaintError::ProtectedPath {
            path: format!("refusing .git removal inside main_dir: {raw}"),
        });
    }

    for raw_pref in &policy.protected_prefixes {
        let exp_pref = expand_env_vars(raw_pref);
        let pref_path = Path::new(&exp_pref);
        let pref_lower = normalize_win_path(pref_path).to_ascii_lowercase();
        let mut pref_candidates = Vec::with_capacity(2);
        if !pref_lower.is_empty() && pref_lower.len() > 3 {
            pref_candidates.push(pref_lower);
        }
        if let Ok(canon_pref) = fs::canonicalize(pref_path) {
            let canon_pref_lower = normalize_win_path(&canon_pref).to_ascii_lowercase();
            if !canon_pref_lower.is_empty()
                && canon_pref_lower.len() > 3
                && !pref_candidates.contains(&canon_pref_lower)
            {
                pref_candidates.push(canon_pref_lower);
            }
        }
        for pref in pref_candidates {
            if pref == base_lower || base_lower.starts_with(&format!("{pref}\\")) {
                continue;
            }
            if pref.starts_with(&base_prefix)
                && (target_lower == pref
                    || target_lower.starts_with(&format!("{pref}\\"))
                    || pref.starts_with(&format!("{target_lower}\\")))
            {
                return Err(MaintError::ProtectedPath {
                    path: format!("remove path conflicts with inner protected prefix: {raw}"),
                });
            }
        }
    }

    Ok(())
}

/// Verify removal target lies strictly inside `main_dir` without traversal, `.git` touch, protected prefixes, or junctions.
pub fn validate_scoped_remove_path(main_dir: &Path, policy: &Policy, raw: &str) -> Result<PathBuf> {
    let expanded = expand_env_vars(raw);
    let trimmed = expanded.trim();
    if trimmed.is_empty() {
        return Err(MaintError::ProtectedPath {
            path: "empty remove path refused".to_owned(),
        });
    }
    let raw_path = Path::new(trimmed);
    let mut has_prefix = false;
    let mut has_root = false;
    for comp in raw_path.components() {
        match comp {
            Component::ParentDir => {
                return Err(MaintError::ProtectedPath {
                    path: format!("parent traversal refused: {raw}"),
                });
            }
            Component::Prefix(p) => {
                if !matches!(p.kind(), std::path::Prefix::Disk(_)) {
                    return Err(MaintError::ProtectedPath {
                        path: format!("non-disk path prefix refused: {raw}"),
                    });
                }
                has_prefix = true;
            }
            Component::RootDir => has_root = true,
            Component::CurDir => {}
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s.is_empty()
                    || s == ".."
                    || s.contains(':')
                    || s.trim_end_matches(['.', ' ']) != s
                {
                    return Err(MaintError::ProtectedPath {
                        path: format!("disallowed path segment refused: {raw}"),
                    });
                }
            }
        }
    }
    if has_prefix != has_root {
        return Err(MaintError::ProtectedPath {
            path: format!("ambiguous rooted/drive-relative path refused: {raw}"),
        });
    }

    let main_abs = fold_cur_dir_only(&std::path::absolute(main_dir)?);
    let cand_abs = if raw_path.is_absolute() {
        fold_cur_dir_only(&std::path::absolute(raw_path)?)
    } else {
        fold_cur_dir_only(&main_abs.join(raw_path))
    };

    let norm_main = normalize_win_path(&main_abs);
    let norm_target = normalize_win_path(&cand_abs);
    if norm_main.len() <= 3 {
        return Err(MaintError::ProtectedPath {
            path: format!("refusing scoped removal under root main_dir: {norm_main}"),
        });
    }
    let main_lower = norm_main.to_ascii_lowercase();
    let target_lower = norm_target.to_ascii_lowercase();
    check_inner_remove_guards(&main_lower, &target_lower, policy, raw)?;

    let main_exists = match fs::symlink_metadata(&main_abs) {
        Ok(main_meta) => {
            if is_reparse_or_symlink(&main_meta) {
                return Err(MaintError::ProtectedPath {
                    path: format!(
                        "reparse point/symlink main_dir refused: {}",
                        main_abs.display()
                    ),
                });
            }
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(e.into()),
    };

    if !main_exists {
        return Ok(cand_abs);
    }

    let rel_lower = &target_lower[main_lower.len() + 1..];
    let mut walk = main_abs.clone();
    let mut deepest_existing = main_abs.clone();
    let mut missing_tail: Vec<&str> = Vec::new();
    let mut hit_missing = false;
    for seg in rel_lower.split('\\').filter(|s| !s.is_empty()) {
        if hit_missing {
            missing_tail.push(seg);
            continue;
        }
        walk.push(seg);
        match fs::symlink_metadata(&walk) {
            Ok(meta) => {
                if is_reparse_or_symlink(&meta) {
                    return Err(MaintError::ProtectedPath {
                        path: format!("reparse point/symlink refused: {}", walk.display()),
                    });
                }
                deepest_existing = walk.clone();
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                hit_missing = true;
                missing_tail.push(seg);
            }
            Err(e) => return Err(e.into()),
        }
    }

    let canon_main = fs::canonicalize(&main_abs)?;
    let canon_main_lower = normalize_win_path(&canon_main).to_ascii_lowercase();

    if !hit_missing && fs::symlink_metadata(&cand_abs).is_ok() {
        let canon_target = fs::canonicalize(&cand_abs)?;
        let canon_target_lower = normalize_win_path(&canon_target).to_ascii_lowercase();
        check_inner_remove_guards(&canon_main_lower, &canon_target_lower, policy, raw)?;
        return Ok(canon_target);
    }

    let canon_anc = fs::canonicalize(&deepest_existing)?;
    let canon_anc_lower = normalize_win_path(&canon_anc).to_ascii_lowercase();
    let canon_main_prefix = format!("{canon_main_lower}\\");
    if canon_anc_lower != canon_main_lower && !canon_anc_lower.starts_with(&canon_main_prefix) {
        return Err(MaintError::ProtectedPath {
            path: format!("canonical ancestor escapes main_dir: {raw}"),
        });
    }
    let mut canon_virtual = canon_anc;
    for seg in missing_tail {
        canon_virtual.push(seg);
    }
    let canon_virtual_lower = normalize_win_path(&canon_virtual).to_ascii_lowercase();
    check_inner_remove_guards(&canon_main_lower, &canon_virtual_lower, policy, raw)?;
    Ok(canon_virtual)
}

fn is_forbidden_remove_name(name: &std::ffi::OsStr) -> bool {
    let s = name.to_string_lossy();
    let trimmed = s.trim_end_matches(['.', ' ']);
    trimmed.len() != s.len() || trimmed.eq_ignore_ascii_case(".git")
}

/// Recursively remove directory contents while refusing reparse points, symlinks, `.git`, and trailing dot/space names.
pub fn remove_dir_no_reparse(dir: &Path) -> std::io::Result<()> {
    let meta = fs::symlink_metadata(dir)?;
    if is_reparse_or_symlink(&meta) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("reparse point/symlink refused: {}", dir.display()),
        ));
    }
    let Some(dir_name) = dir.file_name() else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("root directory refused: {}", dir.display()),
        ));
    };
    if is_forbidden_remove_name(dir_name) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "protected or trailing-dot/space directory refused: {}",
                dir.display()
            ),
        ));
    }
    for ent_res in fs::read_dir(dir)? {
        let ent = ent_res?;
        let child = ent.path();
        let cmeta = fs::symlink_metadata(&child)?;
        if is_reparse_or_symlink(&cmeta) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("reparse point/symlink refused: {}", child.display()),
            ));
        }
        if is_forbidden_remove_name(&ent.file_name()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "protected or trailing-dot/space entry refused: {}",
                    child.display()
                ),
            ));
        }
        if cmeta.is_dir() {
            remove_dir_no_reparse(&child)?;
        } else {
            fs::remove_file(&child)?;
        }
    }
    fs::remove_dir(dir)
}

/// Execute allowlisted scoped file and directory removals requested by the UAC plan.
pub fn execute_scoped_removals(
    main_dir: &Path,
    policy: &Policy,
    remove_files: &[String],
    remove_dirs: &[String],
    executed: &mut Vec<String>,
    errors: &mut Vec<String>,
) {
    for raw in remove_files {
        let target = match validate_scoped_remove_path(main_dir, policy, raw) {
            Ok(p) => p,
            Err(e) => {
                errors.push(format!("RemoveFile {raw}: {e}"));
                continue;
            }
        };
        match fs::symlink_metadata(&target) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                executed.push(format!("RemoveFile:{}=absent", target.display()));
            }
            Err(e) => errors.push(format!("RemoveFile {}: {e}", target.display())),
            Ok(meta) => {
                if !meta.file_type().is_file() {
                    errors.push(format!(
                        "RemoveFile {}: target is not a regular file",
                        target.display()
                    ));
                } else if let Err(e) = fs::remove_file(&target) {
                    errors.push(format!("RemoveFile {}: {e}", target.display()));
                } else {
                    executed.push(format!("RemoveFile:{}=ok", target.display()));
                }
            }
        }
    }

    for raw in remove_dirs {
        let target = match validate_scoped_remove_path(main_dir, policy, raw) {
            Ok(p) => p,
            Err(e) => {
                errors.push(format!("RemoveDir {raw}: {e}"));
                continue;
            }
        };
        match fs::symlink_metadata(&target) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                executed.push(format!("RemoveDir:{}=absent", target.display()));
            }
            Err(e) => errors.push(format!("RemoveDir {}: {e}", target.display())),
            Ok(meta) => {
                if !meta.is_dir() {
                    errors.push(format!(
                        "RemoveDir {}: target is not a directory",
                        target.display()
                    ));
                } else if let Err(e) = remove_dir_no_reparse(&target) {
                    errors.push(format!("RemoveDir {}: {e}", target.display()));
                } else {
                    executed.push(format!("RemoveDir:{}=ok", target.display()));
                }
            }
        }
    }
}

/// Strictly validate that `raw` is a direct `.msi`/`.msp` child inside `<win_dir>\Installer` without traversal.
pub fn validate_installer_msi_path(raw: &str, win_dir: &Path) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains("..") {
        return None;
    }
    let p = Path::new(trimmed);
    let leaf = p.file_name()?.to_str()?;
    let ext = p.extension()?.to_str()?;
    if !ext.eq_ignore_ascii_case("msi") && !ext.eq_ignore_ascii_case("msp") {
        return None;
    }
    let installer_dir = win_dir.join("Installer");
    let expected = installer_dir.join(leaf);
    let p_norm = normalize_win_path(p).to_ascii_lowercase();
    let exp_norm = normalize_win_path(&expected).to_ascii_lowercase();
    (p_norm == exp_norm).then_some(expected)
}
