//! Thin bare-metal ELF64 `_start` entry shim forwarding to zero-unsafe `os_console_bin::run_user_console`.

#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]
#![deny(unsafe_code)]

#[cfg(target_os = "none")]
// ALLOW_REASON: Edition 2024 bare-metal ELF64 `_start` linker symbol export (zero unsafe blocks/ops).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "sysv64" fn _start(portal_va: u64) -> ! {
    os_console_bin::run_user_console(portal_va)
}

#[cfg(target_os = "none")]
#[panic_handler]
fn panic_halt(_info: &core::panic::PanicInfo<'_>) -> ! {
    os_user_rt::sys_exit_console(os_abi::RING0_USER_EXIT_PORTAL_ERR)
}

#[cfg(not(target_os = "none"))]
fn main() {
    use os_abi::console_shm::ConsoleLiveTelemetryV2;
    use os_abi::constants::{RING0_CAP_RIGHT_ALL, RING0_OP_CONSOLE_STATUS, RING0_TIER_MAX};
    use os_abi::display_abi::DirtyRectV2;
    use os_abi::theme_abi::ConsoleThemePreset;
    use os_console::FullscreenModernConsole;
    use os_svc_compositor::CompositorPipeline;

    assert_ne!(
        os_user_rt::pack_dirty_rect_arg(DirtyRectV2 {
            x: 1,
            y: 2,
            width: 3,
            height: 4,
        }),
        0
    );
    let mut console = FullscreenModernConsole::<124, 46, 5704>::new(
        1024,
        768,
        ConsoleThemePreset::CatppuccinMocha,
        RING0_TIER_MAX,
        RING0_CAP_RIGHT_ALL,
        1,
    )
    .ok();
    assert!(console.is_some());
    if let Some(c) = console.as_mut() {
        let _ = c.render_live_query(
            RING0_OP_CONSOLE_STATUS,
            &os_console_bin::telemetry_to_snapshot(
                ConsoleLiveTelemetryV2::default(),
                &CompositorPipeline::<8>::new(),
            ),
        );
    }
}
