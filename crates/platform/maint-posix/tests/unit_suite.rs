//! Migrated external unit/contract tests for `maint-posix` (zero `#[cfg(test)]` in `src/`).

mod tests {
    use maint_posix::*;

    #[test]
    fn posix_ports_descriptor_is_open_and_self_describing() {
        let ports = posix_platform_ports();
        assert_eq!(ports.identity.id, "posix-native");
        assert_eq!(ports.identity.family, "posix");
        assert!(ports.identity.is_native);
        assert_eq!(ports.identity.exe_suffix, "");
        assert!(ports.ipc_bus.supported_schemes().contains(&"unix"));
        assert!(ports.host_paths.protected_system_roots().contains(&"/etc"));
    }

    #[test]
    fn proc_parsers_extract_cpu_load_net_mounts_and_tcp_listeners() {
        let cpuinfo = "\
processor\t: 0
model name\t: AMD EPYC 7763 64-Core Processor
physical id\t: 0
core id\t\t: 0

processor\t: 1
model name\t: AMD EPYC 7763 64-Core Processor
physical id\t: 0
core id\t\t: 0

processor\t: 2
model name\t: AMD EPYC 7763 64-Core Processor
physical id\t: 0
core id\t\t: 1
";
        let (model, logical, physical) = proc_probes::parse_proc_cpuinfo(cpuinfo);
        assert_eq!(model, "AMD EPYC 7763 64-Core Processor");
        assert_eq!(logical, 3);
        assert_eq!(physical, 2);

        let (l1, l5, l15) = proc_probes::parse_proc_loadavg("0.42 1.15 0.98 1/248 1932\n");
        assert!((l1 - 0.42).abs() < 1e-6);
        assert!((l5 - 1.15).abs() < 1e-6);
        assert!((l15 - 0.98).abs() < 1e-6);

        let s1 = proc_probes::parse_proc_stat_cpu_totals("cpu  100 0 50 850 0 0 0 0 0 0\n")
            .unwrap_or((0, 0));
        let s2 = proc_probes::parse_proc_stat_cpu_totals("cpu  125 0 75 950 0 0 0 0 0 0\n")
            .unwrap_or((0, 0));
        let pct = proc_probes::compute_cpu_busy_pct_delta(Some(s1), s2);
        assert!((pct - (50.0 / 150.0) * 100.0).abs() < 1e-6);

        let net_dev = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets
    lo: 12345 10 0 0 0 0 0 0 12345 10 0 0 0 0 0 0
  eth0: 1000 5 0 0 0 0 0 0 2500 8 0 0 0 0 0 0
";
        assert_eq!(proc_probes::parse_proc_net_dev(net_dev), (1000, 2500));

        let mountinfo = "\
22 1 0:21 / /proc rw,nosuid - proc proc rw
28 1 259:1 / / rw,relatime - ext4 /dev/nvme0n1p1 rw
29 28 259:1 /home /mnt/bind rw,relatime - ext4 /dev/nvme0n1p1 rw
30 28 8:16 / /data rw,relatime - xfs /dev/sdb1 rw
";
        let mounts = proc_probes::parse_proc_mountinfo(mountinfo);
        assert_eq!(mounts.len(), 2);
        assert_eq!(mounts[0].mount_point, "/");
        assert_eq!(mounts[0].fs_type, "ext4");
        assert_eq!(mounts[1].mount_point, "/data");

        let tcp4 = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:A8D3 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345
   1: 0100007F:1F90 0100007F:C350 01 00000000:00000000 00:00000000 00000000  1000        0 12346
";
        let listeners = proc_probes::parse_proc_net_tcp(tcp4, false);
        assert_eq!(listeners.len(), 1);
        assert_eq!(listeners[0].local_addr, "127.0.0.1");
        assert_eq!(listeners[0].local_port, 0xA8D3);
    }

    #[test]
    fn generalized_cpu_sysfs_and_uevent_parsers_handle_multiple_arches() {
        let x86 = "\
processor\t: 0
model name\t: AMD EPYC
cpu MHz\t\t: 2450.500
physical id\t: 0
core id\t\t: 0
";
        let sx86 = proc_probes::parse_proc_cpuinfo_ext(x86);
        assert_eq!(sx86.model, "AMD EPYC");
        assert_eq!(sx86.mhz, Some(2450.5));

        let arm = "\
processor\t: 0
Processor\t: Neoverse-N1
Hardware\t: Generic ARM64

processor\t: 1
Processor\t: Neoverse-N1
";
        let sarm = proc_probes::parse_proc_cpuinfo_ext(arm);
        assert_eq!(sarm.model, "Neoverse-N1");
        assert_eq!(sarm.logical_cores, 2);
        assert_eq!(sarm.physical_cores, 2);

        let riscv = "\
processor\t: 0
hart\t\t: 0
isa\t\t: rv64imafdc
uarch\t\t: sifive,u74-mc
";
        let sriscv = proc_probes::parse_proc_cpuinfo_ext(riscv);
        assert_eq!(sriscv.model, "sifive,u74-mc");
        assert_eq!(sriscv.logical_cores, 1);
        assert_eq!(sriscv.physical_cores, 1);

        assert_eq!(
            proc_probes::sanitize_sysfs_text("  Custom Board v1\0\n"),
            Some("Custom Board v1".to_owned())
        );
        assert_eq!(proc_probes::sanitize_sysfs_text("\0\n  "), None);
        assert_eq!(
            proc_probes::normalize_non_zero_mac("00:00:00:00:00:00\n"),
            None
        );
        assert_eq!(
            proc_probes::normalize_non_zero_mac("52:54:00:12:34:56\n"),
            Some("52:54:00:12:34:56".to_owned())
        );
        assert!(proc_probes::is_numa_node_dir_name("node0"));
        assert!(!proc_probes::is_numa_node_dir_name("node"));
        assert_eq!(
            proc_probes::parse_sysfs_uevent_kv("DRIVER=virtio-pci\nPCI_SLOT_NAME=0000:00:02.0\n"),
            vec![("DRIVER", "virtio-pci"), ("PCI_SLOT_NAME", "0000:00:02.0")]
        );
    }

    #[test]
    fn posix_rule_catalog_uses_canonical_v5_access_tiers_and_approval_modes() {
        use maint_core::PlatformRuleCatalogPort;
        use maint_core::strings::{AccessTier, ApprovalMode};

        let catalog = PosixRuleCatalogPort;
        assert!(catalog.is_supported());
        let rules = catalog.builtin_clean_rules();
        assert_eq!(rules.len(), 2);
        for rule in &rules {
            assert!(
                rule.action_tier.parse::<AccessTier>().is_ok(),
                "invalid AccessTier `{}` on `{}`",
                rule.action_tier,
                rule.id
            );
            assert!(
                rule.approval.parse::<ApprovalMode>().is_ok(),
                "invalid ApprovalMode `{}` on `{}`",
                rule.approval,
                rule.id
            );
            assert!(rule.id.is_ascii());
            assert!(rule.approval.is_ascii());
        }
    }
}
