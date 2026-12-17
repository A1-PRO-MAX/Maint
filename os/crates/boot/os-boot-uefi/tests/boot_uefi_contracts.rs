//! Host contracts for `os-boot-uefi`: A/B anti-rollback slot selection & ELF64 W^X validator.

use os_abi::boot_handoff::{ELF_PF_R, ELF_PF_W, ELF_PF_X};
use os_abi::error::KernelErrorCode;
use os_boot_uefi::{BootSlotId, BootSlotMeta, parse_and_validate_elf64, select_boot_slot};

fn build_synthetic_elf64(entry: u64, seg_vaddr: u64, seg_flags: u32) -> [u8; 256] {
    let mut buf = [0u8; 256];
    buf[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // Little-endian
    buf[6] = 1; // EV_CURRENT
    buf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    buf[24..32].copy_from_slice(&entry.to_le_bytes());
    buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff = 64
    buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    buf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum = 1
    // Program header at offset 64: PT_LOAD
    buf[64..68].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    buf[68..72].copy_from_slice(&seg_flags.to_le_bytes());
    buf[72..80].copy_from_slice(&128u64.to_le_bytes()); // p_offset
    buf[80..88].copy_from_slice(&seg_vaddr.to_le_bytes());
    buf[96..104].copy_from_slice(&64u64.to_le_bytes()); // p_filesz
    buf[104..112].copy_from_slice(&4096u64.to_le_bytes()); // p_memsz
    buf
}

#[test]
fn ab_slot_selection_enforces_anti_rollback_and_rescue_fallback() {
    let good_hash = [0xAA; 32];
    let bad_hash = [0xBB; 32];
    let slot_a = BootSlotMeta {
        slot: BootSlotId::SlotA,
        security_version: 3,
        kernel_sha256: good_hash,
        expected_sha256: bad_hash, // tampered hash
        verified_signature: true,
        boot_attempts_left: 2,
        marked_good: true,
    };
    let slot_b = BootSlotMeta {
        slot: BootSlotId::SlotB,
        security_version: 2, // rollback below min=3
        kernel_sha256: good_hash,
        expected_sha256: good_hash,
        verified_signature: true,
        boot_attempts_left: 2,
        marked_good: true,
    };
    let rescue = BootSlotMeta {
        slot: BootSlotId::Rescue,
        security_version: 3,
        kernel_sha256: good_hash,
        expected_sha256: good_hash,
        verified_signature: true,
        boot_attempts_left: 1,
        marked_good: true,
    };
    let sel = select_boot_slot(BootSlotId::SlotA, &slot_a, &slot_b, &rescue, 3);
    assert!(sel.is_ok());
    if let Ok(s) = sel {
        assert_eq!(s.chosen, BootSlotId::Rescue);
        assert!(s.fell_back);
    }
    // If rescue is also below min_security_version, loader fails closed.
    assert_eq!(
        select_boot_slot(BootSlotId::SlotA, &slot_a, &slot_b, &rescue, 4),
        Err(KernelErrorCode::InvalidPolicy)
    );
}

#[test]
fn elf64_loader_enforces_higher_half_and_strict_wx() {
    let ok_elf = build_synthetic_elf64(
        0xFFFF_FFFF_8000_0000,
        0xFFFF_FFFF_8000_0000,
        ELF_PF_R | ELF_PF_X,
    );
    let parsed = parse_and_validate_elf64(&ok_elf);
    assert!(parsed.is_ok());
    if let Ok(img) = parsed {
        assert_eq!(img.load_count, 1);
        assert_eq!(img.entry_vaddr, 0xFFFF_FFFF_8000_0000);
    }

    // W+X segment MUST be rejected fail-closed.
    let wx_elf = build_synthetic_elf64(
        0xFFFF_FFFF_8000_0000,
        0xFFFF_FFFF_8000_0000,
        ELF_PF_R | ELF_PF_W | ELF_PF_X,
    );
    assert_eq!(
        parse_and_validate_elf64(&wx_elf),
        Err(KernelErrorCode::PermissionDenied)
    );

    // Lower-half segment MUST be rejected fail-closed.
    let low_elf = build_synthetic_elf64(0xFFFF_FFFF_8000_0000, 0x0010_0000, ELF_PF_R | ELF_PF_X);
    assert_eq!(
        parse_and_validate_elf64(&low_elf),
        Err(KernelErrorCode::PermissionDenied)
    );
}
