//! Migrated external unit/contract tests for `maint-cli` (zero `#[cfg(test)]` in `src/`).

mod tests {
    use maint_cli::args::Cli;
    #[cfg(windows)]
    use maint_ops::services::decode_win_cli_bytes_with_codepages;

    #[test]
    fn cli_subcommand_parses_all_production_routes() {
        let p1 = Cli::try_parse_from([
            "maint",
            "audit",
            "--scope",
            "Quick",
            "--no-wsl",
            "--agent-summary",
        ]);
        assert!(p1.is_ok());
        let p1_lower = Cli::try_parse_from([
            "maint", "audit", "--scope", "full", "--quiet", "--format", "json",
        ]);
        assert!(p1_lower.is_ok());
        let p2 = Cli::try_parse_from(["maint", "doh", "nudge", "--quiet"]);
        assert!(p2.is_ok());
        let p3 = Cli::try_parse_from(["maint", "uac-worker", "--plan", "plan.json"]);
        assert!(p3.is_ok());
        let p4 = Cli::try_parse_from([
            "maint",
            "report",
            "logs",
            "--hours",
            "12",
            "--level",
            "WARN,ERROR",
            "--domain",
            "MEM",
            "--no-external",
            "--agent-summary",
        ]);
        assert!(p4.is_ok());
        let p5 = Cli::try_parse_from([
            "maint",
            "governor",
            "--once",
            "--wsl-only",
            "--immediate-if-idle",
            "--agent-summary",
        ]);
        assert!(p5.is_ok());
        let p6 = Cli::try_parse_from([
            "maint",
            "autogc",
            "--all-safe",
            "--ids",
            "GC-1,GC-2",
            "--categories",
            "CargoSweep",
            "--compact-only",
            "--include-soft-locked",
            "--agent-summary",
        ]);
        assert!(p6.is_ok());
        assert!(Cli::try_parse_from(["maint", "verify-prod", "--expect-daemons"]).is_ok());
        assert!(
            Cli::try_parse_from(["maint", "deploy", "--target", r"D:\Maint", "--dry-run"]).is_ok()
        );
        assert!(Cli::try_parse_from(["maint", "tasks", "install", "--dry-run"]).is_ok());
        assert!(Cli::try_parse_from(["maint", "uac-batch", "--sys-temp", "--vss-check"]).is_ok());

        assert!(Cli::try_parse_from(["maint", "--format", "jsonl", "capabilities"]).is_ok());
        assert!(Cli::try_parse_from(["maint", "schema", "audit"]).is_ok());
        assert!(Cli::try_parse_from(["maint", "plan", "--target", "clean"]).is_ok());
        assert!(Cli::try_parse_from(["maint", "apply", "--plan", "p.json", "--dry-run"]).is_ok());
        assert!(Cli::try_parse_from(["maint", "rollback", "--plan", "p.json"]).is_ok());
        assert!(Cli::try_parse_from(["maint", "daemon", "status"]).is_ok());
        assert!(Cli::try_parse_from(["maint", "mcp-serve"]).is_ok());
        assert!(
            Cli::try_parse_from([
                "maint",
                "mcp-serve",
                "--transport",
                "http",
                "--bind",
                "127.0.0.1",
                "--port",
                "43119",
                "--trusted-host",
                "peer.example.test",
                "--audience",
                "maint-cloud-debian",
                "--role",
                "prod_src_only",
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "maint",
                "dedup",
                "--path",
                r"R:\cargo-build",
                "--min-kb",
                "128"
            ])
            .is_ok()
        );
        assert!(Cli::try_parse_from(["maint", "changelog", "preview"]).is_err());
        assert!(
            Cli::try_parse_from(["maint", "release", "--follow-commits", "--dry-run"]).is_err()
        );
        assert!(Cli::try_parse_from(["maint", "bench", "--sandbox-only"]).is_err());
        assert!(Cli::try_parse_from(["maint", "compat", "gate"]).is_err());
        assert!(Cli::try_parse_from(["maint", "git", "preflight"]).is_err());
        assert!(Cli::try_parse_from(["maint", "releases", "list"]).is_ok());
        assert!(Cli::try_parse_from(["maint", "releases", "show", "--version", "0.2.4"]).is_ok());
        assert!(Cli::try_parse_from(["maint", "clean", "--include-protected-exceptions"]).is_err());
    }

    #[test]
    fn cli_parser_contract_gates_self_test_routes() {
        let p_self = Cli::try_parse_from(["maint", "self-test"]);
        let p_doh = Cli::try_parse_from(["maint", "doh", "selftest"]);
        assert!(p_self.is_err());
        assert!(p_doh.is_err());
    }

    #[cfg(windows)]
    #[test]
    fn manifested_cli_decodes_cp936_fsutil_bytes_losslessly() {
        let gbk_fsutil = [
            0xD5u8, 0xE2, 0xB2, 0xBB, 0xCA, 0xC7, 0xBF, 0xAA, 0xB7, 0xA2, 0xC8, 0xCB, 0xD4, 0xB1,
            0xBE, 0xED,
        ];
        assert_eq!(
            decode_win_cli_bytes_with_codepages(b"caf\xE9", 1252, 1252), // typos:ignore
            "café"
        );
        if decode_win_cli_bytes_with_codepages(&[0xD5, 0xE2], 936, 936) == "这" {
            assert_eq!(
                decode_win_cli_bytes_with_codepages(&gbk_fsutil, 936, 936),
                "这不是开发人员卷"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn host_runtime_registers_native_win32_pal() {
        maint_ops::services::init_host_runtime();
        assert!(maint_core::is_native_pal_initialized());
        assert_eq!(
            maint_core::platform_ports().backend,
            maint_core::PalBackendKind::Win32Native
        );
    }

    #[cfg(all(unix, not(windows)))]
    #[test]
    fn host_runtime_registers_native_posix_pal() {
        maint_ops::services::init_host_runtime();
        assert!(maint_core::is_native_pal_initialized());
        assert_eq!(maint_core::platform_ports().identity.family, "posix");
    }
}

mod mcp_server {
    use maint_cli::mcp_server::read_bounded_stdio_line;

    #[test]
    fn read_bounded_stdio_line_rejects_oversized_frame_without_truncation() {
        let mut cur = std::io::Cursor::new(b"0123456789abcdef\n{\"ok\":true}\n".as_slice());
        let mut line_buf = String::new();
        let first = read_bounded_stdio_line(&mut cur, &mut line_buf, 8).unwrap_or(None);
        assert_eq!(first, Some(false));
        let second = read_bounded_stdio_line(&mut cur, &mut line_buf, 64).unwrap_or(None);
        assert_eq!(second, Some(true));
        assert_eq!(line_buf.trim(), "{\"ok\":true}");
    }
}

mod protocol {
    use maint_cli::protocol::*;
    use maint_core::error::MaintError;

    #[test]
    fn error_envelope_maps_semantic_exit_codes_cleanly() {
        let admin = MaintError::RequiresAdmin { op: "harden" };
        assert_eq!(admin.exit_code(), 20);
        assert_eq!(admin.to_envelope().error_code, "E_REQUIRES_ADMIN");

        let cfg = MaintError::InvalidConfig("bad threshold".to_owned());
        assert_eq!(cfg.exit_code(), 30);
        assert_eq!(cfg.to_envelope().error_code, "E_INVALID_CONFIG");

        let prot = MaintError::ProtectedPath {
            path: r"C:\Windows".to_owned(),
        };
        assert_eq!(prot.exit_code(), 20);
    }

    #[test]
    fn args_want_json_detects_format_and_legacy_flags() {
        assert!(args_want_json(&[
            "maint".into(),
            "--format".into(),
            "jsonl".into()
        ]));
        assert!(args_want_json(&["maint".into(), "--format=json".into()]));
        assert!(args_want_json(&[
            "maint".into(),
            "audit".into(),
            "--agent-summary".into()
        ]));
        assert!(!args_want_json(&[
            "maint".into(),
            "--format".into(),
            "md".into()
        ]));
    }

    #[test]
    fn protocol_build_cli_schema_and_tier_contract() {
        let schema = build_cli_schema(Some("config"));
        assert!(schema.get("openBus").is_some());
        assert_eq!(
            subcommand_tier("config", "split-local"),
            "T2_USER_APPROVAL_GATED"
        );
        assert_eq!(
            subcommand_tier("tasks", "register"),
            "T2_USER_APPROVAL_GATED"
        );
        assert_eq!(subcommand_tier("tasks", "run"), "T1_USER_AUTO_SAFE");
    }
}
