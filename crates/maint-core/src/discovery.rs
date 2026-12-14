use crate::config::{HomePaths, catalog, expand_env_vars};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct MaintHomeResolution {
    pub main_dir: PathBuf,
    pub source: &'static str,
    pub out_dir: PathBuf,
    pub initialized: bool,
}

fn has_policy_cfg(dir: &Path) -> bool {
    HomePaths::new(dir).policy().is_file()
}

/// Resolve the active maintenance home directory cleanly in priority order:
/// 1. Explicit non-default CLI `--home`
/// 2. `MAINT_HOME` environment variable
/// 3. Executable directory (`<exe_dir>/config/policy.json`) or its parent (`<exe_dir>/../config/policy.json`, e.g., `<home>/bin/maint.exe`)
/// 4. Standalone default (`%LOCALAPPDATA%\Maint` or `$HOME/.local/share/maint`)
#[must_use]
pub fn resolve_maint_home(
    explicit_home: Option<&Path>,
    current_exe: Option<&Path>,
) -> MaintHomeResolution {
    if let Some(p) = explicit_home
        && !p.as_os_str().is_empty()
    {
        let expanded = PathBuf::from(expand_env_vars(&p.to_string_lossy()));
        let out_dir = resolve_out_dir_from_home(&expanded, None);
        return MaintHomeResolution {
            initialized: has_policy_cfg(&expanded),
            main_dir: expanded,
            source: "cli_arg",
            out_dir,
        };
    }

    if let Ok(env_home) = std::env::var(catalog::ENV_MAINT_HOME) {
        let trimmed = env_home.trim();
        if !trimmed.is_empty() {
            let expanded = PathBuf::from(expand_env_vars(trimmed));
            let out_dir = resolve_out_dir_from_home(&expanded, None);
            return MaintHomeResolution {
                initialized: has_policy_cfg(&expanded),
                main_dir: expanded,
                source: "env:MAINT_HOME",
                out_dir,
            };
        }
    }

    if let Some(exe) = current_exe
        && let Some(exe_dir) = exe.parent()
    {
        if has_policy_cfg(exe_dir) {
            let out_dir = resolve_out_dir_from_home(exe_dir, None);
            return MaintHomeResolution {
                main_dir: exe_dir.to_path_buf(),
                source: "exe_dir",
                out_dir,
                initialized: true,
            };
        }
        if let Some(parent) = exe_dir.parent()
            && has_policy_cfg(parent)
        {
            let out_dir = resolve_out_dir_from_home(parent, None);
            return MaintHomeResolution {
                main_dir: parent.to_path_buf(),
                source: "exe_parent",
                out_dir,
                initialized: true,
            };
        }
    }

    let fallback_home = default_user_maint_home();
    let initialized = has_policy_cfg(&fallback_home);
    let out_dir = resolve_out_dir_from_home(&fallback_home, None);
    MaintHomeResolution {
        main_dir: fallback_home,
        source: "default_user_home",
        out_dir,
        initialized,
    }
}

/// Platform-neutral fallback directory when no `MAINT_HOME` or exe-adjacent profile exists.
#[must_use]
pub fn default_user_maint_home() -> PathBuf {
    if let Ok(localapp) = std::env::var("LOCALAPPDATA")
        && !localapp.trim().is_empty()
    {
        return PathBuf::from(localapp).join("Maint");
    }
    // INTEROP_EXTERNAL: cross-OS sandbox runners populate POSIX HOME when Windows USERPROFILE is absent.
    if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME"))
        && !home.trim().is_empty()
    {
        return PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("maint");
    }
    std::env::temp_dir().join("maint")
}

/// Platform-neutral standard user directory bundle (`home`, `config_dir`, `data_dir`, `cache_dir`).
#[derive(Debug, Clone, Default)]
pub struct HostUserDirs {
    pub home: PathBuf,
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
    pub cache_dir: PathBuf,
}

/// Resolve active platform user directories without hardcoding Windows env vars on non-Windows targets.
#[must_use]
pub fn host_user_dirs() -> HostUserDirs {
    #[cfg(windows)]
    {
        let home = std::env::var("USERPROFILE")
            .map(PathBuf::from)
            .unwrap_or_default();
        let config_dir = std::env::var("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|_| home.join("AppData").join("Roaming"));
        let data_dir = std::env::var("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|_| home.join("AppData").join("Local"));
        HostUserDirs {
            home,
            config_dir,
            cache_dir: data_dir.clone(),
            data_dir,
        }
    }
    #[cfg(not(windows))]
    {
        let home = std::env::var("HOME").map(PathBuf::from).unwrap_or_default();
        let config_dir = std::env::var("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| home.join(".config"));
        let data_dir = std::env::var("XDG_DATA_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| home.join(".local").join("share"));
        let cache_dir = std::env::var("XDG_CACHE_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| home.join(".cache"));
        HostUserDirs {
            home,
            config_dir,
            data_dir,
            cache_dir,
        }
    }
}

/// Resolve output/data root cleanly from override, `policy.output_dir`, or active platform data dir / `<home>/data`.
#[must_use]
pub fn resolve_out_dir_from_home(main_dir: &Path, override_out: Option<&Path>) -> PathBuf {
    if let Some(ov) = override_out {
        return PathBuf::from(expand_env_vars(&ov.to_string_lossy()));
    }
    if let Ok(snap) = crate::pool::global_policy_pool().snapshot_for(main_dir) {
        return snap.policy.resolved_output_dir();
    }
    let user_dirs = host_user_dirs();
    if !user_dirs.data_dir.as_os_str().is_empty() {
        return user_dirs.data_dir.join("Maint");
    }
    main_dir.join("data")
}

/// Return invoked executable path string for hint/action commands using the active platform's `exe_suffix`.
#[must_use]
pub fn maint_exe_display() -> String {
    std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| format!("maint{}", crate::platform_ports().identity.exe_suffix))
}
