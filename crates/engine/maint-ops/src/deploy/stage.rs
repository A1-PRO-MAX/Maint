use super::DeployOpts;
use super::releases::{
    locate_extracted_bin_dir, prepare_release_source_dir, verify_archive_sha256_sidecar,
};
use crate::verify::contains_self_test;
use maint_core::config::catalog;
use maint_core::sync::{ZipExtractLimits, extract_zip_archive_safe};
use maint_core::{MaintError, Policy, SemVer3, TempStageDir, sha256_hex_file};
use maint_win32::hidden_command;
use std::fs;
use std::path::{Path, PathBuf};

pub(super) struct StagedBinaryArtifact<'a> {
    pub name: &'a str,
    pub ver: SemVer3,
    pub sha256: String,
    pub bytes: u64,
    pub stage_path: PathBuf,
}

pub(super) fn resolve_deploy_source_bin_dir(
    opts: &DeployOpts,
    pol_cfg: &Policy,
) -> anyhow::Result<(PathBuf, Option<TempStageDir>)> {
    let cur_exe = std::env::current_exe()?;
    let (source_bin_dir, archive_stage_td) = if let Some(ref tag_or_latest) = opts.from_release {
        let td = TempStageDir::create("maint_release_dl")?;
        let zip_p =
            prepare_release_source_dir(tag_or_latest, &opts.target_home, pol_cfg, td.path())?;
        let unpack_dir = td.path().join("unpacked");
        let _ = extract_zip_archive_safe(&zip_p, &unpack_dir, ZipExtractLimits::default())?;
        let bin_dir = locate_extracted_bin_dir(&unpack_dir)?;
        (bin_dir, Some(td))
    } else if let Some(ref archive_path) = opts.from_archive {
        verify_archive_sha256_sidecar(archive_path)?;
        let td = TempStageDir::create("maint_archive_unpack")?;
        let unpack_dir = td.path().join("unpacked");
        let _ = extract_zip_archive_safe(archive_path, &unpack_dir, ZipExtractLimits::default())?;
        let bin_dir = locate_extracted_bin_dir(&unpack_dir)?;
        (bin_dir, Some(td))
    } else {
        let dir = opts
            .source_bin_dir
            .clone()
            .or_else(|| cur_exe.parent().map(Path::to_path_buf))
            .ok_or_else(|| anyhow::anyhow!("cannot resolve source binary directory"))?;
        (dir, None)
    };
    if !source_bin_dir.is_dir() {
        return Err(MaintError::InvalidConfig(format!(
            "missing source binary directory: {}",
            source_bin_dir.display()
        ))
        .into());
    }
    maint_win32::check_no_pdbs_in(&source_bin_dir, true)?;
    verify_clean_prod_binary_surface(&source_bin_dir)?;
    Ok((source_bin_dir, archive_stage_td))
}

/// Enforce that `bin_dir` contains clean stripped PE32+ release binaries with zero `testing`/`dev-ops` routes and proper UAC execution levels.
pub fn verify_clean_prod_binary_surface(bin_dir: &Path) -> anyhow::Result<()> {
    maint_win32::check_no_pdbs_in(bin_dir, true)?;
    let src_maint = bin_dir.join(catalog::BIN_MAINT_EXE);
    let help_out = hidden_command(&src_maint).arg("--help").output()?;
    let help_txt = String::from_utf8_lossy(&help_out.stdout);
    if !help_out.status.success() || contains_self_test(&help_txt) {
        return Err(MaintError::InvalidConfig(
            "refusing release maint.exe exposing self-test route or failing --help".to_owned(),
        )
        .into());
    }
    let dep_help = hidden_command(&src_maint)
        .args(["deploy", "--help"])
        .output()?;
    if String::from_utf8_lossy(&dep_help.stdout).contains("--run-bench") {
        return Err(MaintError::InvalidConfig(
            "refusing release maint.exe exposing dev-ops `--run-bench` flag".to_owned(),
        )
        .into());
    }
    for args in [
        &["self-test"][..],
        &["doh", "selftest"][..],
        &["release", "--help"][..],
        &["bench", "--help"][..],
        &["changelog", "--help"][..],
        &["compat", "--help"][..],
        &["git", "--help"][..],
    ] {
        let out = hidden_command(&src_maint).args(args).output()?;
        if out.status.code() != Some(30) {
            return Err(MaintError::InvalidConfig(format!(
                "refusing release maint.exe where {:?} exited {:?} instead of 30",
                args,
                out.status.code()
            ))
            .into());
        }
    }
    let self_test_probe_flag = maint_win32::self_test_marker_needle();
    let user_exe = bin_dir.join(catalog::BIN_MAINTD_USER_EXE);
    if user_exe.is_file() {
        maint_win32::verify_pe_execution_level(&user_exe, "asInvoker")?;
        maint_win32::verify_prod_pe_hygiene(&user_exe, true)?;
        let st_out = hidden_command(&user_exe)
            .arg(&self_test_probe_flag)
            .output()?;
        if st_out.status.code() != Some(2) {
            return Err(MaintError::InvalidConfig(format!(
                "refusing release maintd-user.exe where self-test probe exited {:?}",
                st_out.status.code()
            ))
            .into());
        }
    }
    let sys_exe = bin_dir.join(catalog::BIN_MAINTD_SYS_EXE);
    if sys_exe.is_file() {
        maint_win32::verify_pe_execution_level(&sys_exe, "requireAdministrator")?;
        maint_win32::verify_prod_pe_hygiene(&sys_exe, true)?;
        if maint_win32::is_current_process_admin() {
            let sys_help = hidden_command(&sys_exe).arg("--help").output()?;
            if !sys_help.status.success()
                || contains_self_test(&String::from_utf8_lossy(&sys_help.stdout))
            {
                return Err(MaintError::InvalidConfig(
                    "refusing release maintd-sys.exe exposing self-test flag or failing --help"
                        .to_owned(),
                )
                .into());
            }
            let st_out = hidden_command(&sys_exe)
                .arg(&self_test_probe_flag)
                .output()?;
            if st_out.status.code() != Some(2) {
                return Err(MaintError::InvalidConfig(format!(
                    "refusing release maintd-sys.exe where self-test probe exited {:?}",
                    st_out.status.code()
                ))
                .into());
            }
        }
    }
    maint_win32::verify_pe_execution_level(&src_maint, "asInvoker")?;
    maint_win32::verify_prod_pe_hygiene(&src_maint, false)?;
    Ok(())
}

pub(super) fn stage_and_verify_binaries<'a>(
    source_bin_dir: &Path,
    stage_bin: &Path,
    bins: &'a [&'a str],
    max_threads: usize,
) -> anyhow::Result<(SemVer3, Vec<StagedBinaryArtifact<'a>>)> {
    let worker_cap = max_threads.max(1);
    let mut staged_bins = Vec::with_capacity(bins.len());
    for chunk in bins.chunks(worker_cap) {
        let bin_results: Vec<anyhow::Result<StagedBinaryArtifact<'_>>> =
            std::thread::scope(|scope| {
                let handles: Vec<_> = chunk
                    .iter()
                    .map(|&b| {
                        scope.spawn(move || -> anyhow::Result<StagedBinaryArtifact<'_>> {
                            let bp = source_bin_dir.join(b);
                            if !bp.is_file() {
                                return Err(MaintError::InvalidConfig(format!(
                                    "missing release binary: {}",
                                    bp.display()
                                ))
                                .into());
                            }
                            let _ = maint_win32::verify_stripped_pe32_plus(&bp)?;
                            maint_win32::verify_prod_pe_hygiene(&bp, b != catalog::BIN_MAINT_EXE)?;
                            let ver = maint_win32::probe_binary_version(&bp)?;
                            let dst_stage = stage_bin.join(b);
                            fs::copy(&bp, &dst_stage)?;
                            let (sha256, bytes) = sha256_hex_file(&dst_stage)?;
                            Ok(StagedBinaryArtifact {
                                name: b,
                                ver,
                                sha256,
                                bytes,
                                stage_path: dst_stage,
                            })
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|h| {
                        h.join()
                            .map_err(|_| anyhow::anyhow!("binary staging worker panicked"))?
                    })
                    .collect()
            });
        for res in bin_results {
            staged_bins.push(res?);
        }
    }
    let maint_ver = staged_bins
        .first()
        .map(|x| x.ver)
        .ok_or_else(|| anyhow::anyhow!("no staged binaries resolved"))?;
    for art in &staged_bins {
        if art.ver != maint_ver {
            return Err(MaintError::InvalidConfig(format!(
                "version mismatch across staged release binaries: maint.exe is {maint_ver}, {} is {}",
                art.name, art.ver
            ))
            .into());
        }
    }
    Ok((maint_ver, staged_bins))
}
