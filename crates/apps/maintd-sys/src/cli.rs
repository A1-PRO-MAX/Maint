use maint_core::config::expand_env_vars;
use maint_core::discovery::resolve_maint_home;
use maint_win32::os_env::is_current_process_admin;
use std::path::PathBuf;

#[derive(Debug, Default)]
pub struct Args {
    pub once: bool,
    pub root_dir: Option<PathBuf>,
    pub main_dir: Option<PathBuf>,
    pub skip_doh: bool,
    /// Windowless High-IL DNS-over-HTTPS verification entrypoint for Scheduled Tasks (`\DNS-DoH-Guard`).
    pub apply_dns_over_https_check: bool,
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
            match arg.as_str() {
                "--once" => out.once = true,
                "--skip-doh" => out.skip_doh = true,
                "--apply-dns-over-https-check" => out.apply_dns_over_https_check = true,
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
                    return Err(format!("maintd-sys {}", env!("CARGO_PKG_VERSION")));
                }
                "-h" | "--help" => {
                    return Err("maintd-sys [--once] [--skip-doh] [--apply-dns-over-https-check] [--root-dir PATH] [--home PATH]".to_owned());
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

pub fn resolve_proxy_root(
    cli_root: Option<PathBuf>,
    network: &maint_core::config::NetworkConfig,
) -> PathBuf {
    cli_root.unwrap_or_else(|| PathBuf::from(expand_env_vars(&network.profile.proxy_root)))
}

pub fn resolve_main_dir(cli_main: Option<PathBuf>) -> PathBuf {
    resolve_maint_home(cli_main.as_deref(), std::env::current_exe().ok().as_deref()).main_dir
}

pub fn verify_admin_or_exit() -> bool {
    is_current_process_admin()
}
