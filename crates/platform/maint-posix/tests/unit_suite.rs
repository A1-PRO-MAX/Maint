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
}
