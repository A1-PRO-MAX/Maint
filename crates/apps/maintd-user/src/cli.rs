use maint_core::config::catalog::BIN_MAINT_EXE;
use std::path::{Path, PathBuf};
use std::process::Stdio;

#[derive(Debug, Default)]
pub struct Args {
    pub once: bool,
    pub dry_run: bool,
    pub skip_resource_guard: bool,
    pub root_dir: Option<PathBuf>,
    pub main_dir: Option<PathBuf>,
    /// Execute sibling `maint.exe` completely windowless (`CREATE_NO_WINDOW`) for Scheduled Tasks.
    pub bg_exec: bool,
    pub bg_args: Vec<String>,
}

impl Args {
    pub fn try_parse_from<I, T>(iter: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = T>,
        T: Into<String>,
    {
        let mut out = Self::default();
        let mut it = iter.into_iter().map(Into::into);
        let _prog = it.next();
        while let Some(arg) = it.next() {
            if out.bg_exec {
                out.bg_args.push(arg);
                continue;
            }
            match arg.as_str() {
                "--once" => out.once = true,
                "--dry-run" => out.dry_run = true,
                "--skip-resource-guard" => out.skip_resource_guard = true,
                "--bg-exec" => out.bg_exec = true,
                "--root-dir" => {
                    let v = it
                        .next()
                        .ok_or_else(|| "missing --root-dir value".to_owned())?;
                    out.root_dir = Some(PathBuf::from(v));
                }
                "--home" => {
                    let v = it.next().ok_or_else(|| format!("missing {arg} value"))?;
                    out.main_dir = Some(PathBuf::from(v));
                }
                "-V" | "--version" => {
                    return Err(format!("maintd-user {}", env!("CARGO_PKG_VERSION")));
                }
                "-h" | "--help" => {
                    return Err("maintd-user [--once] [--dry-run] [--skip-resource-guard] [--root-dir PATH] [--home PATH] [--bg-exec ...]".to_owned());
                }
                other => return Err(format!("unknown flag: {other}")),
            }
        }
        Ok(out)
    }

    pub fn parse_cli() -> Self {
        let raw: Vec<String> = std::env::args().collect();
        match Self::try_parse_from(raw.iter().cloned()) {
            Ok(a) => a,
            Err(msg) => {
                if raw
                    .iter()
                    .any(|a| matches!(a.as_str(), "-V" | "--version" | "-h" | "--help"))
                {
                    println!("{msg}");
                    std::process::exit(0);
                }
                eprintln!("{msg}");
                std::process::exit(2);
            }
        }
    }
}

pub fn run_windowless_maint_exec(exe_p: Option<&Path>, main_dir: &Path, bg_args: &[String]) -> i32 {
    if bg_args.is_empty() {
        return 30;
    }
    let Some(maint_exe) = exe_p
        .and_then(Path::parent)
        .map(|d| d.join(BIN_MAINT_EXE))
        .filter(|p| p.is_file())
    else {
        return 1;
    };
    let has_home_flag = bg_args
        .iter()
        .any(|a| a == "--home" || a.starts_with("--home="));
    let mut cmd = maint_win32::hidden_command(&maint_exe);
    if !has_home_flag {
        cmd.arg("--home").arg(main_dir);
    }
    cmd.args(bg_args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    match cmd.status() {
        Ok(st) => st.code().unwrap_or(1),
        Err(_) => 1,
    }
}
