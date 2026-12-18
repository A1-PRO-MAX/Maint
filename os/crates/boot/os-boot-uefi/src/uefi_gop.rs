//! Minimal pure-Rust UEFI Graphics Output Protocol (`EFI_GRAPHICS_OUTPUT_PROTOCOL`) discovery,
//! PAT Write-Combining framebuffer mapping, and immutable CPL3 self-test probe staging.

use core::ffi::c_void;
use core::mem::MaybeUninit;

use os_abi::arch_port::PagePerms;
use os_abi::boot_handoff::{ELF_PF_W, ELF_PF_X};
use os_abi::compositor_abi::{
    CONSOLE_PORTAL_FLAG_HAS_GOP, CONSOLE_PORTAL_FLAG_INTERACTIVE, CONSOLE_PORTAL_FLAG_SELFCHECK,
    ConsoleShmPortalHeaderV2, INIT_USER_FLAG_INTERACTIVE, INIT_USER_FLAG_SELFCHECK,
    InitUserProcessDescV2,
};
use os_abi::constants::{
    RING0_CONSOLE_SHM_IDL_BUF_BYTES, RING0_CONSOLE_SHM_IDL_REP_OFF, RING0_CONSOLE_SHM_IDL_REQ_OFF,
    RING0_CONSOLE_SHM_INPUT_RING_OFF, RING0_CONSOLE_SHM_INPUT_SLOTS, RING0_CONSOLE_SHM_SURFACE_OFF,
    RING0_CPL3_SELFTEST_CODE_VA, RING0_CPL3_SELFTEST_STACK_VA, RING0_DOMAIN_CONSOLE,
    RING0_FB_BASE_VA, RING0_FB_FLAG_PAT_WC_MAPPED, RING0_FB_MAX_BYTES, RING0_FB_PREF_HEIGHT,
    RING0_FB_PREF_WIDTH, RING0_HHDM_OFFSET, RING0_PAGE_BYTES, RING0_PAGE_BYTES_U64,
    RING0_PAGE_PERM_EXEC, RING0_PAGE_PERM_READ, RING0_PAGE_PERM_WRITE,
    RING0_PAGE_PERM_WRITE_COMBINE, RING0_PIXEL_FMT_BGRX8888, RING0_PIXEL_FMT_RGBX8888,
    RING0_USER_CONSOLE_MAX_IMAGE_BYTES, RING0_USER_CONSOLE_SHM_VA,
    RING0_USER_CONSOLE_STACK_BASE_VA, RING0_USER_CONSOLE_STACK_GUARD_VA,
    RING0_USER_CONSOLE_STACK_PAGES, RING0_USER_CONSOLE_STACK_TOP_VA,
};
use os_abi::crypto::sha256;
use os_abi::display_abi::BootFramebufferDescV2;
use os_abi::error::KernelErrorCode;
use os_abi::theme_abi::ConsoleThemePreset;
use os_boot_uefi::{
    HUGE_PAGE_2M_BYTES, PageFrameSink, PageTableBuilder, parse_and_validate_user_elf64,
};

use super::uefi_fs::{
    EfiBootServices, alloc_zeroed_pages, ascii_to_utf16z, free_pages, read_esp_file,
};
use super::uefi_proto::{
    EFI_GOP_GUID, EFI_SUCCESS, EfiGopMode, EfiGopModeInfo, EfiGraphicsOutputProtocol,
    validate_uefi_ptr,
};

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
    let bs_nn = validate_uefi_ptr::<EfiBootServices>(bs.cast())?;
    let mut gop_out = MaybeUninit::<*mut c_void>::uninit();
    // SAFETY: Standard UEFI `LocateProtocol` query for `EFI_GRAPHICS_OUTPUT_PROTOCOL`.
    let st = unsafe {
        (bs_nn.as_ref().locate_protocol)(&EFI_GOP_GUID, core::ptr::null_mut(), gop_out.as_mut_ptr())
    };
    if st != EFI_SUCCESS {
        return None;
    }
    // SAFETY: Firmware populated `gop_out` on `EFI_SUCCESS`.
    let gop = validate_uefi_ptr::<EfiGraphicsOutputProtocol>(unsafe { gop_out.assume_init() })?;
    // SAFETY: `gop` is a non-null aligned UEFI GOP protocol interface.
    let gop_ref = unsafe { gop.as_ref() };
    let mode_ptr = validate_uefi_ptr::<EfiGopMode>(gop_ref.mode.cast_mut().cast())?;
    // SAFETY: Inspect available modes to select preferred 1024x768 32bpp mode if present.
    let max_mode = unsafe { mode_ptr.as_ref().max_mode }.min(64);
    let mut best_mode: Option<u32> = None;
    for m in 0..max_mode {
        let mut info_sz = 0usize;
        let mut info_out = MaybeUninit::<*const EfiGopModeInfo>::uninit();
        // SAFETY: Valid `QueryMode` call on GOP protocol before `ExitBootServices`.
        let qst = unsafe {
            (gop_ref.query_mode)(gop.as_ptr().cast(), m, &mut info_sz, info_out.as_mut_ptr())
        };
        if qst == EFI_SUCCESS
            && let Some(info_nn) = validate_uefi_ptr::<EfiGopModeInfo>(
                // SAFETY: Firmware populated `info_out` on `EFI_SUCCESS`.
                unsafe { info_out.assume_init() }.cast_mut().cast(),
            )
        {
            // SAFETY: Firmware populated valid aligned `EfiGopModeInfo`.
            let info = unsafe { info_nn.as_ref() };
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
        let _ = unsafe { (gop_ref.set_mode)(gop.as_ptr().cast(), m) };
    }
    // SAFETY: Re-read and validate active GOP mode descriptor after optional mode switch.
    let active_mode_nn =
        validate_uefi_ptr::<EfiGopMode>(unsafe { gop.as_ref().mode }.cast_mut().cast())?;
    // SAFETY: `active_mode_nn` is non-null aligned `EfiGopMode`.
    let mode = unsafe { active_mode_nn.as_ref() };
    if mode.frame_buffer_base == 0 || mode.frame_buffer_size == 0 {
        return None;
    }
    let active_info_nn = validate_uefi_ptr::<EfiGopModeInfo>(mode.info.cast_mut().cast())?;
    // SAFETY: `active_info_nn` is non-null aligned and owned by firmware until `ExitBootServices`.
    let info = unsafe { active_info_nn.as_ref() };
    if info.horizontal_resolution == 0
        || info.vertical_resolution == 0
        || info.pixels_per_scan_line < info.horizontal_resolution
    {
        return None;
    }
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
    let aligned_bytes =
        (fb.size_bytes.saturating_add(RING0_PAGE_BYTES_U64 - 1)) & !(RING0_PAGE_BYTES_U64 - 1);
    if fb.phys_base.is_multiple_of(HUGE_PAGE_2M_BYTES)
        && fb.virt_base.is_multiple_of(HUGE_PAGE_2M_BYTES)
    {
        let huge_count = aligned_bytes.div_ceil(HUGE_PAGE_2M_BYTES);
        for i in 0..huge_count {
            let off = i
                .checked_mul(HUGE_PAGE_2M_BYTES)
                .ok_or(KernelErrorCode::InvalidLength)?;
            let va = fb
                .virt_base
                .checked_add(off)
                .ok_or(KernelErrorCode::InvalidLength)?;
            let pa = fb
                .phys_base
                .checked_add(off)
                .ok_or(KernelErrorCode::InvalidLength)?;
            ptb.map_huge_2m_wc(va, pa)?;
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

/// Load, SHA-256 measure, W^X validate, and map `\EFI\OS\CONSOLE.ELF` plus its user stack
/// (with unmapped guard page) and dual-mapped `ConsoleShmPortalV2` (user VA + supervisor HHDM).
///
/// # Safety
/// `image_handle` and `bs` must be valid UEFI pointers before `ExitBootServices`.
pub unsafe fn stage_and_map_user_console<S: PageFrameSink>(
    image_handle: *mut c_void,
    bs: *mut EfiBootServices,
    ptb: &mut PageTableBuilder<'_, S>,
    gop_fb: Option<&BootFramebufferDescV2>,
    interactive_mode: bool,
) -> Result<Option<InitUserProcessDescV2>, KernelErrorCode> {
    const CONSOLE_PATH: [u16; 20] = ascii_to_utf16z(b"\\EFI\\OS\\CONSOLE.ELF");
    let max_pages = RING0_USER_CONSOLE_MAX_IMAGE_BYTES / RING0_PAGE_BYTES;
    // SAFETY: Optional measured Ring 2 console binary read from ESP before ExitBootServices.
    let Ok((elf_phys, elf_len)) =
        (unsafe { read_esp_file(image_handle, bs, &CONSOLE_PATH, max_pages) })
    else {
        return Ok(None);
    };
    // SAFETY: `read_esp_file` populated `elf_len` bytes at `elf_phys`.
    let elf_bytes = unsafe { core::slice::from_raw_parts(elf_phys as *const u8, elf_len) };
    let image_sha256 = sha256(elf_bytes);
    let parsed = match parse_and_validate_user_elf64(elf_bytes) {
        Ok(p) => p,
        Err(e) => {
            // SAFETY: Free temporary console ELF page buffer on parse/W^X failure.
            unsafe { free_pages(bs, elf_phys, max_pages) };
            return Err(e);
        }
    };

    for idx in 0..parsed.load_count {
        let seg = parsed.load_segments[idx];
        let file_off = parsed.file_offsets[idx] as usize;
        let seg_va_base = seg.vaddr & !(RING0_PAGE_BYTES_U64 - 1);
        let page_off = (seg.vaddr & (RING0_PAGE_BYTES_U64 - 1)) as usize;
        let pages = page_off
            .saturating_add(seg.mem_len as usize)
            .div_ceil(RING0_PAGE_BYTES);
        // SAFETY: Allocate dedicated zeroed 4 KiB pages for this user ELF W^X segment.
        let seg_phys = match unsafe { alloc_zeroed_pages(bs, pages, false) } {
            Ok(p) => p,
            Err(e) => {
                // SAFETY: Free temporary console ELF page buffer on allocation failure.
                unsafe { free_pages(bs, elf_phys, max_pages) };
                return Err(e);
            }
        };
        let flen = seg.file_len as usize;
        if flen > 0 {
            // SAFETY: Bounds validated by `parse_and_validate_user_elf64`.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    elf_bytes.as_ptr().add(file_off),
                    (seg_phys as *mut u8).add(page_off),
                    flen,
                );
            }
        }
        let perms = if (seg.flags & ELF_PF_X) != 0 {
            PagePerms(RING0_PAGE_PERM_READ | RING0_PAGE_PERM_EXEC)
        } else if (seg.flags & ELF_PF_W) != 0 {
            PagePerms(RING0_PAGE_PERM_READ | RING0_PAGE_PERM_WRITE)
        } else {
            PagePerms(RING0_PAGE_PERM_READ)
        };
        if let Err(e) = ptb.map_range_4k(
            seg_va_base,
            seg_phys,
            (pages * RING0_PAGE_BYTES) as u64,
            perms,
        ) {
            // SAFETY: Free temporary console ELF page buffer on mapping failure.
            unsafe { free_pages(bs, elf_phys, max_pages) };
            return Err(e);
        }
    }
    // SAFETY: All `PT_LOAD` segments have been copied into dedicated pages; reclaim temporary ELF buffer.
    unsafe { free_pages(bs, elf_phys, max_pages) };

    let rw_nx = PagePerms(RING0_PAGE_PERM_READ | RING0_PAGE_PERM_WRITE);
    // SAFETY: Allocate 192 KiB user console stack leaving `RING0_USER_CONSOLE_STACK_GUARD_VA` unmapped.
    let stack_phys = unsafe { alloc_zeroed_pages(bs, RING0_USER_CONSOLE_STACK_PAGES, false)? };
    let _ = ptb.map_range_4k(
        RING0_USER_CONSOLE_STACK_BASE_VA,
        stack_phys,
        (RING0_USER_CONSOLE_STACK_PAGES * RING0_PAGE_BYTES) as u64,
        rw_nx,
    )?;

    let (fb_w, fb_h, fb_stride, px_fmt, surf_bytes, has_gop) = match gop_fb {
        Some(fb) => {
            let need = fb
                .stride_pixels
                .checked_mul(fb.height)
                .and_then(|px| px.checked_mul(4))
                .ok_or(KernelErrorCode::InvalidLength)?;
            (
                fb.width,
                fb.height,
                fb.stride_pixels,
                fb.pixel_format,
                need,
                true,
            )
        }
        None => (0, 0, 0, RING0_PIXEL_FMT_BGRX8888, 65_536, false),
    };
    let raw_total = RING0_CONSOLE_SHM_SURFACE_OFF
        .checked_add(surf_bytes)
        .ok_or(KernelErrorCode::InvalidLength)?;
    let shm_pages = (raw_total as usize).div_ceil(RING0_PAGE_BYTES);
    let total_shm_bytes = u32::try_from(
        shm_pages
            .checked_mul(RING0_PAGE_BYTES)
            .ok_or(KernelErrorCode::InvalidLength)?,
    )
    .map_err(|_| KernelErrorCode::InvalidLength)?;
    // SAFETY: Allocate contiguous WB-RAM pages for `ConsoleShmPortalV2` (input ring + IDL + surface).
    let shm_phys = unsafe { alloc_zeroed_pages(bs, shm_pages, false)? };
    let _ = ptb.map_range_4k(
        RING0_USER_CONSOLE_SHM_VA,
        shm_phys,
        u64::from(total_shm_bytes),
        rw_nx,
    )?;

    // Also map all 2 MiB blocks covering `shm_phys` into supervisor HHDM (SMAP-safe zero-copy access).
    let mut cur_2m = shm_phys & !(HUGE_PAGE_2M_BYTES - 1);
    let end_phys = shm_phys.saturating_add(u64::from(total_shm_bytes));
    while cur_2m < end_phys {
        let _ = ptb.map_huge_2m_nx(RING0_HHDM_OFFSET + cur_2m, cur_2m, true);
        cur_2m = cur_2m.saturating_add(HUGE_PAGE_2M_BYTES);
    }

    let mut portal_flags = if interactive_mode {
        CONSOLE_PORTAL_FLAG_INTERACTIVE
    } else {
        CONSOLE_PORTAL_FLAG_SELFCHECK
    };
    if has_gop {
        portal_flags |= CONSOLE_PORTAL_FLAG_HAS_GOP;
    }
    let portal_hdr = ConsoleShmPortalHeaderV2 {
        magic: 0,
        abi_version: 0,
        pixel_format: px_fmt,
        fb_width: fb_w,
        fb_height: fb_h,
        fb_stride_pixels: fb_stride,
        boot_mode_flags: portal_flags,
        input_ring_offset: RING0_CONSOLE_SHM_INPUT_RING_OFF,
        input_ring_slots: RING0_CONSOLE_SHM_INPUT_SLOTS,
        theme_preset_id: ConsoleThemePreset::CatppuccinMocha as u16,
        idl_req_offset: RING0_CONSOLE_SHM_IDL_REQ_OFF,
        idl_rep_offset: RING0_CONSOLE_SHM_IDL_REP_OFF,
        idl_buf_bytes: RING0_CONSOLE_SHM_IDL_BUF_BYTES,
        surface_offset: RING0_CONSOLE_SHM_SURFACE_OFF,
        surface_bytes: surf_bytes,
        total_shm_bytes,
        surface_cap_slot: 1,
        surface_cap_gen: 1,
        input_cap_slot: 2,
        input_cap_gen: 1,
        idl_cap_slot: 3,
        idl_cap_gen: 1,
        portal_user_va: RING0_USER_CONSOLE_SHM_VA,
        portal_phys_base: shm_phys,
        boot_tick: 1,
        reserved0: [0; 5],
        crc32c: 0,
    }
    .seal();
    // SAFETY: `shm_phys` is our exclusive zeroed page-aligned WB-RAM portal buffer before ExitBootServices.
    unsafe {
        core::ptr::write(shm_phys as *mut ConsoleShmPortalHeaderV2, portal_hdr);
    }

    let desc = InitUserProcessDescV2 {
        magic: 0,
        abi_version: 0,
        flags: if interactive_mode {
            INIT_USER_FLAG_INTERACTIVE
        } else {
            INIT_USER_FLAG_SELFCHECK
        },
        entry_vaddr: parsed.entry_vaddr,
        stack_top_vaddr: RING0_USER_CONSOLE_STACK_TOP_VA,
        stack_guard_vaddr: RING0_USER_CONSOLE_STACK_GUARD_VA,
        shm_portal_vaddr: RING0_USER_CONSOLE_SHM_VA,
        shm_portal_phys: shm_phys,
        shm_total_bytes: total_shm_bytes,
        image_bytes: elf_len as u32,
        domain_id: u32::from(RING0_DOMAIN_CONSOLE),
        reserved0: 0,
        image_sha256,
        reserved1: [0; 7],
        crc32c: 0,
    }
    .seal();
    desc.validate()?;
    Ok(Some(desc))
}
