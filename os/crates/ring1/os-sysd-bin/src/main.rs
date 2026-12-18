//! Thin bare-metal ELF64 `_start` shim forwarding to zero-unsafe `os_sysd_bin::run_sysd`.

#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]
#![deny(unsafe_code)]

#[cfg(target_os = "none")]
// ALLOW_REASON: Edition 2024 bare-metal ELF64 `_start` linker symbol export (zero unsafe blocks).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "sysv64" fn _start(portal_va: u64) -> ! {
    os_sysd_bin::run_sysd(portal_va)
}

#[cfg(target_os = "none")]
#[panic_handler]
fn panic_halt(_info: &core::panic::PanicInfo<'_>) -> ! {
    os_user_rt::sys_exit_console(os_abi::KERN_USER_EXIT_PORTAL_ERR)
}

#[cfg(not(target_os = "none"))]
fn main() {
    let mut state = os_sysd_bin::SysdRuntimeState::new();
    assert!(state.init_default().is_ok());
    let mut reply = os_abi::ConsoleIpcReplyV2::empty();
    let req = os_abi::ConsoleIpcRequestV2 {
        req_seq: 1,
        domain_id: os_abi::constants::DOMAIN_CONSOLE,
        operation_id: os_abi::constants::OP_CONSOLE_STATUS,
        ..os_abi::ConsoleIpcRequestV2::empty()
    };
    let peer = os_abi::operation_abi::AuthenticatedPeer {
        caller_pid: 2,
        caller_domain_id: os_abi::constants::DOMAIN_CONSOLE,
        caller_realm: os_abi::operation_abi::ProcessRealm::UserSession as u8,
        session_id: 1,
        session_max_tier: 2,
        session_rights_mask: os_abi::constants::KERN_CAP_RIGHT_ALL,
        ..os_abi::operation_abi::AuthenticatedPeer::default()
    };
    let _ = state.handle_non_t2_request(
        &req,
        peer,
        os_abi::ConsoleLiveTelemetryV2::default(),
        10,
        &mut reply,
    );
    assert!(reply.chunk_count >= 1);
}
