//! Minimal pure-Rust UEFI PE32+ protocol bindings (`LoadedImage`, `SimpleFileSystem`, `File`,
//! `AllocatePages`, `GetMemoryMap`, `ExitBootServices`) + physical `PageFrameSink` and
//! SMEP-safe higher-half CR3 jump trampoline. Zero external `uefi` crate dependencies.

use core::ffi::c_void;

use os_abi::boot::MemoryMapEntryV2;
use os_abi::boot_handoff::{UefiExitBootServicesMachine, UefiExitState};
use os_abi::constants::{
    RING0_MEM_TYPE_ACPI_RECLAIM, RING0_MEM_TYPE_FW_RESERVED, RING0_MEM_TYPE_MMIO,
    RING0_MEM_TYPE_RESERVED, RING0_MEM_TYPE_USABLE, RING0_PAGE_BYTES,
};
use os_abi::error::KernelErrorCode;

const EFI_SUCCESS: usize = 0;
const EFI_ALLOCATE_ANY_PAGES: u32 = 0;
const EFI_LOADER_CODE: u32 = 1;
const EFI_LOADER_DATA: u32 = 2;
const EFI_FILE_MODE_READ: u64 = 1;
const PAGE_BYTES: usize = RING0_PAGE_BYTES;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct EfiGuid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

const LOADED_IMAGE_GUID: EfiGuid = EfiGuid {
    data1: 0x5B1B_31A1,
    data2: 0x9562,
    data3: 0x11D2,
    data4: [0x8E, 0x3F, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B],
};

const SIMPLE_FS_GUID: EfiGuid = EfiGuid {
    data1: 0x964E_5B22,
    data2: 0x6459,
    data3: 0x11D2,
    data4: [0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B],
};

/// ACPI 2.0+ RSDP UEFI Configuration Table GUID (`8868E871-E4F1-11D3-BC22-0080C73C8881`).
const ACPI_20_TABLE_GUID: EfiGuid = EfiGuid {
    data1: 0x8868_E871,
    data2: 0xE4F1,
    data3: 0x11D3,
    data4: [0xBC, 0x22, 0x00, 0x80, 0xC7, 0x3C, 0x88, 0x81],
};

impl EfiGuid {
    #[inline]
    #[must_use]
    pub const fn eq_guid(&self, other: &Self) -> bool {
        self.data1 == other.data1
            && self.data2 == other.data2
            && self.data3 == other.data3
            && self.data4[0] == other.data4[0]
            && self.data4[1] == other.data4[1]
            && self.data4[2] == other.data4[2]
            && self.data4[3] == other.data4[3]
            && self.data4[4] == other.data4[4]
            && self.data4[5] == other.data4[5]
            && self.data4[6] == other.data4[6]
            && self.data4[7] == other.data4[7]
    }
}

#[repr(C)]
struct EfiTableHeader {
    _hdr: [u64; 3],
}

type FnAllocatePages = extern "efiapi" fn(u32, u32, usize, *mut u64) -> usize;
type FnGetMemoryMap =
    extern "efiapi" fn(*mut usize, *mut u8, *mut usize, *mut usize, *mut u32) -> usize;
type FnHandleProtocol = extern "efiapi" fn(*mut c_void, *const EfiGuid, *mut *mut c_void) -> usize;
type FnLocateProtocol = extern "efiapi" fn(*const EfiGuid, *mut c_void, *mut *mut c_void) -> usize;
type FnExitBootServices = extern "efiapi" fn(*mut c_void, usize) -> usize;
type FnOpenVolume = extern "efiapi" fn(*mut c_void, *mut *mut EfiFileProtocol) -> usize;
type FnFileOpen = extern "efiapi" fn(
    *mut EfiFileProtocol,
    *mut *mut EfiFileProtocol,
    *const u16,
    u64,
    u64,
) -> usize;
type FnFileClose = extern "efiapi" fn(*mut EfiFileProtocol) -> usize;
type FnFileRead = extern "efiapi" fn(*mut EfiFileProtocol, *mut usize, *mut u8) -> usize;

#[repr(C)]
pub struct EfiBootServices {
    hdr: EfiTableHeader,
    _raise_tpl: usize,
    _restore_tpl: usize,
    allocate_pages: FnAllocatePages,
    _free_pages: usize,
    get_memory_map: FnGetMemoryMap,
    _alloc_pool: usize,
    _free_pool: usize,
    _events: [usize; 6],
    _install_proto: usize,
    _reinstall_proto: usize,
    _uninstall_proto: usize,
    handle_protocol: FnHandleProtocol,
    _reserved: usize,
    _register_notify: usize,
    _locate_handle: usize,
    _locate_dev_path: usize,
    _install_cfg: usize,
    _load_image: usize,
    _start_image: usize,
    _exit: usize,
    _unload_image: usize,
    exit_boot_services: FnExitBootServices,
    _misc_and_open: [usize; 10],
    pub locate_protocol: FnLocateProtocol,
}

#[repr(C)]
pub struct EfiConfigurationTable {
    pub vendor_guid: EfiGuid,
    pub vendor_table: *mut c_void,
}

#[repr(C)]
pub struct EfiSystemTable {
    _prefix: [usize; 12],
    pub boot_services: *mut EfiBootServices,
    pub number_of_table_entries: usize,
    pub configuration_table: *const EfiConfigurationTable,
}

#[repr(C)]
struct EfiLoadedImage {
    _prefix: [usize; 3],
    device_handle: *mut c_void,
}

#[repr(C)]
struct EfiSimpleFileSystem {
    revision: u64,
    open_volume: FnOpenVolume,
}

#[repr(C)]
struct EfiFileProtocol {
    revision: u64,
    open: FnFileOpen,
    close: FnFileClose,
    _delete: usize,
    read: FnFileRead,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct EfiMemoryDescriptor {
    mem_type: u32,
    _pad: u32,
    phys_start: u64,
    virt_start: u64,
    num_pages: u64,
    attr: u64,
}

/// Allocate `pages` 4 KiB-aligned zeroed physical pages via UEFI `AllocatePages`.
///
/// # Safety
/// `bs` must be a valid non-null UEFI `EfiBootServices` pointer before `ExitBootServices`.
pub unsafe fn alloc_zeroed_pages(
    bs: *mut EfiBootServices,
    pages: usize,
    executable: bool,
) -> Result<u64, KernelErrorCode> {
    if bs.is_null() || pages == 0 {
        return Err(KernelErrorCode::InvalidField);
    }
    let mem_type = if executable {
        EFI_LOADER_CODE
    } else {
        EFI_LOADER_DATA
    };
    let mut phys = 0u64;
    // SAFETY: Caller guarantees `bs` is valid before `ExitBootServices`; `phys` is a valid out ptr.
    let status =
        unsafe { ((*bs).allocate_pages)(EFI_ALLOCATE_ANY_PAGES, mem_type, pages, &mut phys) };
    if status != EFI_SUCCESS || phys == 0 || !phys.is_multiple_of(PAGE_BYTES as u64) {
        return Err(KernelErrorCode::QuotaExceeded);
    }
    // SAFETY: UEFI `AllocatePages` returned `pages * 4096` exclusive writable identity-mapped bytes.
    unsafe {
        core::ptr::write_bytes(phys as *mut u8, 0, pages * PAGE_BYTES);
    }
    Ok(phys)
}

/// Locate and verify the real ACPI 2.0+ RSDP physical address from `EfiSystemTable`.
///
/// # Safety
/// `system_table` must be a valid non-null UEFI `EfiSystemTable` before `ExitBootServices`.
pub unsafe fn find_acpi20_rsdp(system_table: *const EfiSystemTable) -> Option<u64> {
    if system_table.is_null() {
        return None;
    }
    // SAFETY: Caller guarantees valid UEFI `EfiSystemTable` before `ExitBootServices`.
    let (count, ptr) = unsafe {
        (
            (*system_table).number_of_table_entries,
            (*system_table).configuration_table,
        )
    };
    if ptr.is_null() || count == 0 || count > 256 {
        return None;
    }
    for i in 0..count {
        // SAFETY: `i < count` within firmware-provided UEFI ConfigurationTable array.
        let ent = unsafe { &*ptr.add(i) };
        if ent.vendor_guid.eq_guid(&ACPI_20_TABLE_GUID) && !ent.vendor_table.is_null() {
            let phys = ent.vendor_table as u64;
            // SAFETY: Firmware ACPI 2.0 RSDP is at least 36 readable bytes before ExitBootServices.
            let bytes = unsafe { core::slice::from_raw_parts(phys as *const u8, 36) };
            if os_abi::boot_handoff::validate_acpi_rsdp_v2(bytes).is_ok() {
                return Some(phys);
            }
        }
    }
    None
}

/// Read an arbitrary ESP file specified as null-terminated UTF-16LE into freshly allocated pages.
///
/// # Safety
/// `image_handle` and `bs` must be valid UEFI handles/tables before `ExitBootServices`.
pub unsafe fn read_esp_file(
    image_handle: *mut c_void,
    bs: *mut EfiBootServices,
    path_utf16: &[u16],
    max_pages: usize,
) -> Result<(u64, usize), KernelErrorCode> {
    if image_handle.is_null() || bs.is_null() || max_pages == 0 || path_utf16.is_empty() {
        return Err(KernelErrorCode::InvalidField);
    }
    let mut loaded_img_ptr: *mut c_void = core::ptr::null_mut();
    // SAFETY: Valid UEFI `HandleProtocol` query on `image_handle` for `LOADED_IMAGE_GUID`.
    let st1 =
        unsafe { ((*bs).handle_protocol)(image_handle, &LOADED_IMAGE_GUID, &mut loaded_img_ptr) };
    if st1 != EFI_SUCCESS || loaded_img_ptr.is_null() {
        return Err(KernelErrorCode::ResourceNotFound);
    }
    // SAFETY: Firmware returned non-null `EfiLoadedImage` protocol pointer for `image_handle`.
    let dev_handle = unsafe { (*(loaded_img_ptr as *const EfiLoadedImage)).device_handle };
    if dev_handle.is_null() {
        return Err(KernelErrorCode::ResourceNotFound);
    }
    let mut sfs_ptr: *mut c_void = core::ptr::null_mut();
    // SAFETY: Valid UEFI `HandleProtocol` query on boot `device_handle` for `SIMPLE_FS_GUID`.
    let st2 = unsafe { ((*bs).handle_protocol)(dev_handle, &SIMPLE_FS_GUID, &mut sfs_ptr) };
    if st2 != EFI_SUCCESS || sfs_ptr.is_null() {
        return Err(KernelErrorCode::ResourceNotFound);
    }
    let mut root_dir: *mut EfiFileProtocol = core::ptr::null_mut();
    // SAFETY: `sfs_ptr` is a valid `EfiSimpleFileSystem`; `OpenVolume` populates `root_dir`.
    let st3 =
        unsafe { ((*(sfs_ptr as *const EfiSimpleFileSystem)).open_volume)(sfs_ptr, &mut root_dir) };
    if st3 != EFI_SUCCESS || root_dir.is_null() {
        return Err(KernelErrorCode::ResourceNotFound);
    }
    let mut file_handle: *mut EfiFileProtocol = core::ptr::null_mut();
    // SAFETY: `root_dir` is an open volume root; `path_utf16` is null-terminated UTF-16LE.
    let st4 = unsafe {
        ((*root_dir).open)(
            root_dir,
            &mut file_handle,
            path_utf16.as_ptr(),
            EFI_FILE_MODE_READ,
            0,
        )
    };
    if st4 != EFI_SUCCESS || file_handle.is_null() {
        // SAFETY: Best-effort close of `root_dir` on open failure.
        let _ = unsafe { ((*root_dir).close)(root_dir) };
        return Err(KernelErrorCode::ResourceNotFound);
    }
    // SAFETY: Caller guarantees `bs` is valid before `ExitBootServices`.
    let buf_phys = unsafe { alloc_zeroed_pages(bs, max_pages, false)? };
    let max_bytes = max_pages * PAGE_BYTES;
    let mut total_read = 0usize;
    while total_read < max_bytes {
        let mut chunk = max_bytes - total_read;
        // SAFETY: `buf_phys + total_read` has `chunk` writable bytes inside our allocated buffer.
        let st_r = unsafe {
            ((*file_handle).read)(
                file_handle,
                &mut chunk,
                (buf_phys as *mut u8).add(total_read),
            )
        };
        if st_r != EFI_SUCCESS {
            return Err(KernelErrorCode::InternalCorruption);
        }
        if chunk == 0 {
            break;
        }
        total_read = total_read.saturating_add(chunk);
    }
    // SAFETY: Closing opened UEFI file and root volume handles cleanly before ExitBootServices.
    unsafe {
        let _ = ((*file_handle).close)(file_handle);
        let _ = ((*root_dir).close)(root_dir);
    }
    if total_read == 0 || total_read >= max_bytes {
        return Err(KernelErrorCode::InvalidLength);
    }
    Ok((buf_phys, total_read))
}

pub const fn ascii_to_utf16z<const N: usize>(s: &[u8]) -> [u16; N] {
    let mut out = [0u16; N];
    let mut i = 0usize;
    while i < s.len() && i + 1 < N {
        out[i] = s[i] as u16;
        i += 1;
    }
    out
}

/// Read `\EFI\OS\KERNEL.ELF` from the boot ESP into a newly allocated UEFI page buffer.
///
/// # Safety
/// `image_handle` and `bs` must be valid UEFI handles/tables before `ExitBootServices`.
pub unsafe fn load_kernel_elf_from_esp(
    image_handle: *mut c_void,
    bs: *mut EfiBootServices,
    max_pages: usize,
) -> Result<(u64, usize), KernelErrorCode> {
    const PATH_UTF16: [u16; 19] = ascii_to_utf16z(b"\\EFI\\OS\\KERNEL.ELF");
    // SAFETY: Delegates directly to `read_esp_file` with valid static null-terminated path.
    unsafe { read_esp_file(image_handle, bs, &PATH_UTF16, max_pages) }
}

/// Check optional `\EFI\OS\BOOTMODE.CFG`; returns `true` when interactive console mode is requested.
///
/// # Safety
/// `image_handle` and `bs` must be valid UEFI handles/tables before `ExitBootServices`.
pub unsafe fn check_interactive_boot_cfg(
    image_handle: *mut c_void,
    bs: *mut EfiBootServices,
) -> bool {
    const CFG_PATH: [u16; 21] = ascii_to_utf16z(b"\\EFI\\OS\\BOOTMODE.CFG");
    // SAFETY: Optional file lookup before `ExitBootServices`.
    let Ok((phys, len)) = (unsafe { read_esp_file(image_handle, bs, &CFG_PATH, 1) }) else {
        return false;
    };
    // SAFETY: `read_esp_file` populated `len` readable bytes at `phys`.
    let data = unsafe { core::slice::from_raw_parts(phys as *const u8, len) };
    data.starts_with(b"INTERACTIVE")
}

/// Convert UEFI memory map into `MemoryMapEntryV2` and complete `ExitBootServices` MapKey retry.
///
/// # Safety
/// Must be called once as the final UEFI BootServices action; `scratch_phys` must hold `scratch_len`
/// writable bytes and `out_entries` receives up to its capacity of parsed entries.
pub unsafe fn fetch_memmap_and_exit_boot_services(
    image_handle: *mut c_void,
    bs: *mut EfiBootServices,
    scratch_phys: u64,
    scratch_len: usize,
    out_entries: &mut [MemoryMapEntryV2],
) -> Result<usize, KernelErrorCode> {
    let mut exit_sm = UefiExitBootServicesMachine::new(4);
    for _ in 0..4 {
        let mut map_size = scratch_len;
        let mut map_key = 0usize;
        let mut desc_size = 0usize;
        let mut desc_ver = 0u32;
        // SAFETY: `scratch_phys` is a writable page-aligned buffer of length `scratch_len`.
        let st_mm = unsafe {
            ((*bs).get_memory_map)(
                &mut map_size,
                scratch_phys as *mut u8,
                &mut map_key,
                &mut desc_size,
                &mut desc_ver,
            )
        };
        if st_mm != EFI_SUCCESS || desc_size < core::mem::size_of::<EfiMemoryDescriptor>() {
            return Err(KernelErrorCode::InternalCorruption);
        }
        exit_sm.record_memory_map(map_key as u64)?;
        let count = parse_efi_memmap(scratch_phys, map_size, desc_size, out_entries);
        // SAFETY: `image_handle` and `map_key` come directly from the preceding `GetMemoryMap`.
        let st_exit = unsafe { ((*bs).exit_boot_services)(image_handle, map_key) };
        if st_exit == EFI_SUCCESS {
            let _ = exit_sm.try_exit_boot_services(map_key as u64, map_key as u64);
            if exit_sm.state() == UefiExitState::ExitedToKernel {
                return Ok(count);
            }
            return Err(KernelErrorCode::InternalCorruption);
        }
        let _ = exit_sm.try_exit_boot_services(map_key as u64, (map_key as u64).wrapping_add(1));
    }
    Err(KernelErrorCode::InvalidGeneration)
}

fn parse_efi_memmap(
    scratch_phys: u64,
    map_size: usize,
    desc_size: usize,
    out: &mut [MemoryMapEntryV2],
) -> usize {
    let mut written = 0usize;
    let mut off = 0usize;
    while off.saturating_add(desc_size) <= map_size && written < out.len() {
        // SAFETY: `off + size_of::<EfiMemoryDescriptor>() <= map_size` inside `GetMemoryMap` buffer.
        let d = unsafe {
            core::ptr::read_unaligned(
                (scratch_phys as *const u8).add(off) as *const EfiMemoryDescriptor
            )
        };
        let len = d.num_pages.saturating_mul(PAGE_BYTES as u64);
        if len > 0 {
            let mem_type = match d.mem_type {
                7 => RING0_MEM_TYPE_USABLE,
                9 => RING0_MEM_TYPE_ACPI_RECLAIM,
                11 | 12 => RING0_MEM_TYPE_MMIO,
                1..=6 => RING0_MEM_TYPE_FW_RESERVED,
                _ => RING0_MEM_TYPE_RESERVED,
            };
            let mut entry = MemoryMapEntryV2 {
                base_phys: d.phys_start,
                len_bytes: len,
                mem_type,
                flags: 0,
                reserved0: 0,
                entry_crc32c: 0,
                reserved1: [0; 24],
            };
            let raw = entry.to_le_bytes();
            entry.entry_crc32c = os_abi::codec::read_u32_le(&raw, 20);
            out[written] = entry;
            written += 1;
        }
        off = off.saturating_add(desc_size);
    }
    written
}
