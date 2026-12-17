//! Minimal pure-Rust UEFI Graphics Output Protocol (`EFI_GRAPHICS_OUTPUT_PROTOCOL`) discovery,
//! PAT Write-Combining framebuffer mapping, and immutable CPL3 self-test probe staging.

use core::ffi::c_void;

use os_abi::arch_port::PagePerms;
use os_abi::constants::{
    RING0_CPL3_SELFTEST_CODE_VA, RING0_CPL3_SELFTEST_STACK_VA, RING0_FB_BASE_VA,
    RING0_FB_FLAG_PAT_WC_MAPPED, RING0_FB_MAX_BYTES, RING0_FB_PREF_HEIGHT, RING0_FB_PREF_WIDTH,
    RING0_PAGE_PERM_EXEC, RING0_PAGE_PERM_READ, RING0_PAGE_PERM_WRITE,
    RING0_PAGE_PERM_WRITE_COMBINE, RING0_PIXEL_FMT_BGRX8888, RING0_PIXEL_FMT_RGBX8888,
};
use os_abi::display_abi::BootFramebufferDescV2;
use os_abi::error::KernelErrorCode;
use os_boot_uefi::{HUGE_PAGE_2M_BYTES, PageFrameSink, PageTableBuilder};

use super::uefi_fs::{EfiBootServices, EfiGuid, alloc_zeroed_pages};

const EFI_SUCCESS: usize = 0;

/// `EFI_GRAPHICS_OUTPUT_PROTOCOL_GUID` (`9042A9DE-23DC-4A38-96FB-7ADED080516A`).
const EFI_GOP_GUID: EfiGuid = EfiGuid {
    data1: 0x9042_A9DE,
    data2: 0x23DC,
    data3: 0x4A38,
    data4: [0x96, 0xFB, 0x7A, 0xDE, 0xD0, 0x80, 0x51, 0x6A],
};

#[repr(C)]
struct EfiGopModeInfo {
    version: u32,
    horizontal_resolution: u32,
    vertical_resolution: u32,
    pixel_format: u32,
    pixel_information: [u32; 4],
    pixels_per_scan_line: u32,
}

#[repr(C)]
struct EfiGopMode {
    max_mode: u32,
    mode: u32,
    info: *const EfiGopModeInfo,
    size_of_info: usize,
    frame_buffer_base: u64,
    frame_buffer_size: usize,
}

type FnGopQueryMode =
    extern "efiapi" fn(*mut c_void, u32, *mut usize, *mut *const EfiGopModeInfo) -> usize;
type FnGopSetMode = extern "efiapi" fn(*mut c_void, u32) -> usize;

#[repr(C)]
struct EfiGraphicsOutputProtocol {
    query_mode: FnGopQueryMode,
    set_mode: FnGopSetMode,
    _blt: usize,
    mode: *const EfiGopMode,
}

/// 19-byte immutable CPL3 x86_64 user probe:
/// `mov eax, 7 (ClockRead); syscall; mov rdi, rax; mov eax, 0x7FFF0001 (Done); syscall; ud2`.
const CPL3_SELFTEST_PROBE_CODE: [u8; 19] = [
    0xB8, 0x07, 0x00, 0x00, 0x00, // mov eax, 7
    0x0F, 0x05, // syscall
    0x48, 0x89, 0xC7, // mov rdi, rax
    0xB8, 0x01, 0x00, 0xFF, 0x7F, // mov eax, 0x7FFF_0001
    0x0F, 0x05, // syscall
    0x0F, 0x0B, // ud2
];

/// Acquire the active UEFI GOP 32bpp linear framebuffer (preferring 1024x768) and seal a 64 B
/// [`BootFramebufferDescV2`]. Returns `None` gracefully on pure-headless firmware without GOP.
///
/// # Safety
/// `bs` must be valid before `ExitBootServices`.
pub unsafe fn acquire_uefi_gop(bs: *mut EfiBootServices) -> Option<BootFramebufferDescV2> {
    if bs.is_null() {
        return None;
    }
    let mut gop_ptr: *mut c_void = core::ptr::null_mut();
    // SAFETY: Standard UEFI `LocateProtocol` query for `EFI_GRAPHICS_OUTPUT_PROTOCOL`.
    let st = unsafe { ((*bs).locate_protocol)(&EFI_GOP_GUID, core::ptr::null_mut(), &mut gop_ptr) };
    if st != EFI_SUCCESS || gop_ptr.is_null() {
        return None;
    }
    let gop = gop_ptr as *mut EfiGraphicsOutputProtocol;
    // SAFETY: `gop` is non-null UEFI GOP protocol interface.
    let mode_ptr = unsafe { (*gop).mode };
    if mode_ptr.is_null() {
        return None;
    }
    // SAFETY: Inspect available modes to select preferred 1024x768 32bpp mode if present.
    let max_mode = unsafe { (*mode_ptr).max_mode }.min(64);
    let mut best_mode: Option<u32> = None;
    for m in 0..max_mode {
        let mut info_sz = 0usize;
        let mut info_ptr: *const EfiGopModeInfo = core::ptr::null();
        // SAFETY: Valid `QueryMode` call on GOP protocol before `ExitBootServices`.
        let qst = unsafe { ((*gop).query_mode)(gop_ptr, m, &mut info_sz, &mut info_ptr) };
        if qst == EFI_SUCCESS && !info_ptr.is_null() {
            // SAFETY: Firmware populated valid `EfiGopModeInfo`.
            let info = unsafe { &*info_ptr };
            let is_32bpp = info.pixel_format == 0 || info.pixel_format == 1;
            if is_32bpp
                && info.horizontal_resolution == RING0_FB_PREF_WIDTH
                && info.vertical_resolution == RING0_FB_PREF_HEIGHT
            {
                best_mode = Some(m);
                break;
            }
        }
    }
    if let Some(m) = best_mode {
        // SAFETY: Switching to verified 1024x768 32bpp GOP mode before `ExitBootServices`.
        let _ = unsafe { ((*gop).set_mode)(gop_ptr, m) };
    }
    // SAFETY: Re-read active GOP mode descriptor after optional mode switch.
    let mode = unsafe { &*(*gop).mode };
    if mode.info.is_null() || mode.frame_buffer_base == 0 || mode.frame_buffer_size == 0 {
        return None;
    }
    // SAFETY: `mode.info` is non-null and owned by firmware until `ExitBootServices`.
    let info = unsafe { &*mode.info };
    let pixel_format = match info.pixel_format {
        0 => RING0_PIXEL_FMT_RGBX8888,
        1 => RING0_PIXEL_FMT_BGRX8888,
        _ => return None,
    };
    let size_bytes = (mode.frame_buffer_size as u64).min(RING0_FB_MAX_BYTES);
    let fb = BootFramebufferDescV2 {
        magic: 0,
        abi_version: 0,
        pixel_format,
        flags: RING0_FB_FLAG_PAT_WC_MAPPED,
        reserved0: 0,
        width: info.horizontal_resolution,
        height: info.vertical_resolution,
        stride_pixels: info.pixels_per_scan_line,
        phys_base: mode.frame_buffer_base,
        virt_base: RING0_FB_BASE_VA,
        size_bytes,
        reserved1: 0,
        reserved2: 0,
        crc32c: 0,
    }
    .seal();
    if fb.validate().is_ok() {
        Some(fb)
    } else {
        None
    }
}

/// Map a validated linear framebuffer at `RING0_FB_BASE_VA` with PAT Write-Combining (`WC + NX`).
pub fn map_framebuffer_wc<S: PageFrameSink>(
    ptb: &mut PageTableBuilder<'_, S>,
    fb: &BootFramebufferDescV2,
) -> Result<(), KernelErrorCode> {
    let aligned_bytes = (fb.size_bytes.saturating_add(4095)) & !4095;
    if fb.phys_base.is_multiple_of(HUGE_PAGE_2M_BYTES)
        && fb.virt_base.is_multiple_of(HUGE_PAGE_2M_BYTES)
    {
        let huge_count = aligned_bytes.div_ceil(HUGE_PAGE_2M_BYTES);
        for i in 0..huge_count {
            let off = i * HUGE_PAGE_2M_BYTES;
            ptb.map_huge_2m_wc(fb.virt_base + off, fb.phys_base + off)?;
        }
        return Ok(());
    }
    let wc_perms =
        PagePerms(RING0_PAGE_PERM_READ | RING0_PAGE_PERM_WRITE | RING0_PAGE_PERM_WRITE_COMBINE);
    let _ = ptb.map_range_4k(fb.virt_base, fb.phys_base, aligned_bytes, wc_perms)?;
    Ok(())
}

/// Allocate & map immutable W^X CPL3 self-test code (`0x40_0000`, R|X, USER) and stack (`0x40_2000`,
/// R|W, USER) with unmapped guard page at `0x40_1000`.
///
/// # Safety
/// `bs` must be valid before `ExitBootServices`.
pub unsafe fn stage_and_map_cpl3_selftest<S: PageFrameSink>(
    bs: *mut EfiBootServices,
    ptb: &mut PageTableBuilder<'_, S>,
) -> Result<(), KernelErrorCode> {
    // SAFETY: Allocates two exclusive 4 KiB physical pages before `ExitBootServices`.
    let code_phys = unsafe { alloc_zeroed_pages(bs, 1, false)? };
    // SAFETY: Allocates CPL3 stack page before `ExitBootServices`.
    let stack_phys = unsafe { alloc_zeroed_pages(bs, 1, false)? };
    // SAFETY: Copy 19-byte immutable CPL3 probe into zeroed physical code page before CR3 switch.
    unsafe {
        core::ptr::copy_nonoverlapping(
            CPL3_SELFTEST_PROBE_CODE.as_ptr(),
            code_phys as *mut u8,
            CPL3_SELFTEST_PROBE_CODE.len(),
        );
    }
    ptb.map_page_4k(
        RING0_CPL3_SELFTEST_CODE_VA,
        code_phys,
        PagePerms(RING0_PAGE_PERM_READ | RING0_PAGE_PERM_EXEC),
    )?;
    ptb.map_page_4k(
        RING0_CPL3_SELFTEST_STACK_VA,
        stack_phys,
        PagePerms(RING0_PAGE_PERM_READ | RING0_PAGE_PERM_WRITE),
    )?;
    Ok(())
}
