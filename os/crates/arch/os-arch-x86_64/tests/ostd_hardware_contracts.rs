//! Phase 2A Asterinas OSTD x86_64 hardware box contract tests:
//! GDT/TSS/IST, 256-entry IDT, SYSCALL/SWAPGS MSR, FrameAllocator, PCID, ContextFrame/XSAVE,
//! ACPI MADT/MCFG/DMAR parsers, DualMonotonicClock, VT-d IOMMU, and GPR-only hardware CRC32C.

use os_abi::arch_port::{ArchPort, FrameId, IommuDomainId, MonotonicClockKind, PagePerms};
use os_abi::boot::MemoryMapEntryV2;
use os_abi::codec::crc32c_abi;
use os_abi::constants::{
    RING0_MEM_TYPE_RESERVED, RING0_MEM_TYPE_USABLE, RING0_PAGE_PERM_EXEC, RING0_PAGE_PERM_READ,
    RING0_PAGE_PERM_WRITE,
};
use os_abi::error::KernelErrorCode;
use os_arch_x86_64::acpi::{McfgSegment, parse_dmar, parse_madt, parse_mcfg};
use os_arch_x86_64::context::{ContextFrame, XSaveOwnerTracker};
use os_arch_x86_64::cpu::idt::{VEC_DOUBLE_FAULT, VEC_MACHINE_CHECK, VEC_NMI, VEC_PAGE_FAULT};
use os_arch_x86_64::cpu::syscall::is_safe_sysret_rip;
use os_arch_x86_64::cpu::{
    GdtTable, IST_DOUBLE_FAULT, IST_MACHINE_CHECK, IST_NMI, IdtTable256, PerCpuArea,
    SyscallMsrConfig, Tss64,
};
use os_arch_x86_64::iommu::{IommuBackendKind, VtdHardwareUnit};
use os_arch_x86_64::mm::{PcidPool, StaticFrameAllocator, encode_cr3_with_pcid};
use os_arch_x86_64::sync::DisableLocalIrqGuard;
use os_arch_x86_64::time::DualMonotonicClock;
use os_arch_x86_64::{X86_64Arch, crc32c_gpr};

fn finalize_acpi_checksum(buf: &mut [u8]) {
    buf[9] = 0;
    let sum = buf.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    buf[9] = 0u8.wrapping_sub(sum);
}

#[test]
fn ostd_gdt_tss_ist_idt_and_syscall_msr_contracts() {
    let mut tss = Tss64::new();
    assert_eq!(
        tss.configure_stacks(0xFFFF_8000_0001_0008, 0x2000, 0x3000, 0x4000),
        Err(KernelErrorCode::InvalidField)
    );
    assert_eq!(
        tss.configure_stacks(
            0xFFFF_8000_0001_0000,
            0xFFFF_8000_0002_0000,
            0xFFFF_8000_0003_0000,
            0xFFFF_8000_0004_0000
        ),
        Ok(())
    );
    let gdt = GdtTable::build_for_tss(&tss);
    assert_eq!(gdt.entry(0), Some(0));
    assert_ne!(gdt.entry(5), Some(0));

    let mut idt = IdtTable256::new();
    assert_eq!(
        idt.set_handler(VEC_DOUBLE_FAULT, 0xFFFF_8000_0010_0000),
        Ok(())
    );
    assert_eq!(idt.set_handler(VEC_NMI, 0xFFFF_8000_0010_0100), Ok(()));
    assert_eq!(
        idt.set_handler(VEC_MACHINE_CHECK, 0xFFFF_8000_0010_0200),
        Ok(())
    );
    assert_eq!(
        idt.set_handler(VEC_PAGE_FAULT, 0xFFFF_8000_0010_0300),
        Ok(())
    );
    assert_eq!(idt.entry(VEC_DOUBLE_FAULT).ist, IST_DOUBLE_FAULT);
    assert_eq!(idt.entry(VEC_NMI).ist, IST_NMI);
    assert_eq!(idt.entry(VEC_MACHINE_CHECK).ist, IST_MACHINE_CHECK);
    assert_eq!(idt.entry(VEC_PAGE_FAULT).ist, 0);
    assert_eq!(
        idt.entry(VEC_PAGE_FAULT).handler_addr(),
        0xFFFF_8000_0010_0300
    );

    let percpu = PerCpuArea {
        kernel_rsp: 0xFFFF_8000_0001_0000,
        ..PerCpuArea::default()
    };
    assert!(SyscallMsrConfig::build(0x0000_8000_0000_0000, &percpu).is_err());
    let cfg = SyscallMsrConfig::build(0xFFFF_8000_0020_0000, &percpu);
    assert!(cfg.is_ok());
    assert!(is_safe_sysret_rip(0x0000_0000_0040_1000));
    assert!(!is_safe_sysret_rip(0x0000_8000_0000_0000));
    assert!(!is_safe_sysret_rip(0xFFFF_8000_0000_0000));

    let guard = DisableLocalIrqGuard::enter();
    let _mode = guard.atomic_mode();
}

#[test]
fn ostd_frame_allocator_pcid_context_and_xsave_contracts() {
    let entries = [
        MemoryMapEntryV2 {
            base_phys: 0,
            len_bytes: 0x4000,
            mem_type: RING0_MEM_TYPE_USABLE,
            flags: 0,
            reserved0: 0,
            entry_crc32c: 0,
            reserved1: [0; 24],
        },
        MemoryMapEntryV2 {
            base_phys: 0x10_0000,
            len_bytes: 0x2000,
            mem_type: RING0_MEM_TYPE_RESERVED,
            flags: 0,
            reserved0: 0,
            entry_crc32c: 0,
            reserved1: [0; 24],
        },
    ];
    let Ok(mut alloc) = StaticFrameAllocator::<8, 8>::from_memmap(&entries) else {
        std::process::exit(101);
    };
    // Physical page 0 MUST be skipped (null-page defense).
    assert_eq!(alloc.alloc_frame(), Ok(FrameId(0x1000)));
    assert_eq!(alloc.alloc_frame(), Ok(FrameId(0x2000)));
    assert_eq!(alloc.alloc_frame(), Ok(FrameId(0x3000)));
    assert_eq!(alloc.alloc_frame(), Err(KernelErrorCode::QuotaExceeded));
    assert_eq!(alloc.free_frame(FrameId(0x2000)), Ok(()));
    assert_eq!(alloc.alloc_frame(), Ok(FrameId(0x2000)));

    let mut pcids = PcidPool::new();
    assert_eq!(pcids.allocate(), Ok((1, false)));
    assert!(encode_cr3_with_pcid(0x2000, 1, true).is_ok());
    assert!(encode_cr3_with_pcid(0x2000, 4096, false).is_err());

    assert!(ContextFrame::new_entry(0xFFFF_8000_0010_0000, 0xFFFF_8000_0020_0000).is_ok());
    assert!(ContextFrame::new_entry(0x1000, 0x2008).is_err());
    let mut xsave = XSaveOwnerTracker::new();
    assert!(xsave.on_task_switch(1));
    assert_eq!(xsave.on_device_not_available_trap(1), (None, 1));
    assert!(!xsave.on_task_switch(1));
    assert!(xsave.on_task_switch(2));
    assert_eq!(xsave.on_device_not_available_trap(2), (Some(1), 2));
    assert_eq!(xsave.save_restore_counts(), (1, 2));
}

#[test]
fn ostd_acpi_madt_mcfg_dmar_vtd_clock_and_gpr_crc32c_contracts() {
    // 1. MADT parser
    let mut madt = [0u8; 64];
    madt[0..4].copy_from_slice(b"APIC");
    madt[4..8].copy_from_slice(&(64u32).to_le_bytes());
    madt[36..40].copy_from_slice(&0xFEE0_0000u32.to_le_bytes());
    // Type 0 (LAPIC, len 8): APIC ID 3, enabled
    madt[44] = 0;
    madt[45] = 8;
    madt[47] = 3;
    madt[48..52].copy_from_slice(&1u32.to_le_bytes());
    // Type 1 (IOAPIC, len 12): base 0xFEC0_0000
    madt[52] = 1;
    madt[53] = 12;
    madt[56..60].copy_from_slice(&0xFEC0_0000u32.to_le_bytes());
    finalize_acpi_checksum(&mut madt);
    let parsed_madt = parse_madt(&madt);
    assert!(parsed_madt.is_ok());
    if let Ok(m) = parsed_madt {
        assert_eq!(m.lapic_phys_base, 0xFEE0_0000);
        assert_eq!(m.ioapic_phys_base, Some(0xFEC0_0000));
        assert_eq!(m.lapic_count, 1);
        assert_eq!(m.lapic_ids[0], 3);
    }

    // 2. MCFG parser
    let mut mcfg = [0u8; 60];
    mcfg[0..4].copy_from_slice(b"MCFG");
    mcfg[4..8].copy_from_slice(&(60u32).to_le_bytes());
    mcfg[44..52].copy_from_slice(&0xE000_0000u64.to_le_bytes());
    mcfg[54] = 0;
    mcfg[55] = 255;
    finalize_acpi_checksum(&mut mcfg);
    let mut segs = [McfgSegment::default(); 2];
    assert_eq!(parse_mcfg(&mcfg, &mut segs), Ok(1));
    assert_eq!(segs[0].ecam_base_phys, 0xE000_0000);

    // 3. DMAR parser + VT-d unit wiring into X86_64Arch
    let mut dmar = [0u8; 64];
    dmar[0..4].copy_from_slice(b"DMAR");
    dmar[4..8].copy_from_slice(&(64u32).to_le_bytes());
    dmar[36] = 38; // HAW = 39 bits
    dmar[48..50].copy_from_slice(&0u16.to_le_bytes()); // DRHD type 0
    dmar[50..52].copy_from_slice(&16u16.to_le_bytes());
    dmar[56..64].copy_from_slice(&0xFED9_0000u64.to_le_bytes());
    finalize_acpi_checksum(&mut dmar);
    let parsed_dmar = parse_dmar(&dmar);
    assert!(parsed_dmar.is_ok());
    if let Ok(d) = parsed_dmar {
        assert_eq!(d.host_addr_width_bits, 39);
        assert_eq!(d.unit_count, 1);
        let Ok(mut vtd) = VtdHardwareUnit::new(
            IommuBackendKind::IntelVtd,
            0xFFFF_8000_0000_0000 + d.units[0].register_base_phys,
            false,
        ) else {
            std::process::exit(101);
        };
        assert_eq!(vtd.attach_pcie_device(0x0100, 1, IommuDomainId(1)), Ok(()));
        // Same ACS group cannot be split across two IOMMU domains.
        assert_eq!(
            vtd.attach_pcie_device(0x0101, 1, IommuDomainId(2)),
            Err(KernelErrorCode::PermissionDenied)
        );
        let mut arch = X86_64Arch::new(0xFFFF_8000_0000_0000, 0x1000, None, None);
        arch.attach_vtd_unit(vtd);
        let rw = PagePerms(RING0_PAGE_PERM_READ | RING0_PAGE_PERM_WRITE);
        assert_eq!(
            arch.iommu_map(IommuDomainId(1), 0x2000, FrameId(0x4000), 4096, rw),
            Ok(())
        );
        // Overlapping DMA mapping and EXEC DMA mapping fail closed.
        assert_eq!(
            arch.iommu_map(IommuDomainId(1), 0x2000, FrameId(0x5000), 4096, rw),
            Err(KernelErrorCode::ProviderConflict)
        );
        assert_eq!(
            arch.iommu_map(
                IommuDomainId(1),
                0x8000,
                FrameId(0x6000),
                4096,
                PagePerms(RING0_PAGE_PERM_READ | RING0_PAGE_PERM_EXEC)
            ),
            Err(KernelErrorCode::InvalidField)
        );
        assert_eq!(arch.iommu_unmap(IommuDomainId(1), 0x2000, 4096), Ok(()));
        assert_eq!(
            arch.vtd_unit()
                .map(VtdHardwareUnit::iotlb_invalidation_epoch),
            Some(1)
        );
    }

    // 4. Dual monotonic clock (ActiveOnly vs IncludeSleep)
    let mut clk = DualMonotonicClock::new();
    assert_eq!(clk.read_kind(100, MonotonicClockKind::ActiveOnly), 100);
    clk.account_sleep_delta(500);
    assert_eq!(clk.read_kind(120, MonotonicClockKind::ActiveOnly), 120);
    assert_eq!(clk.read_kind(120, MonotonicClockKind::IncludeSleep), 620);

    // 5. GPR-only hardware CRC32C matches Castagnoli standard vector and software fallback bit-for-bit!
    assert_eq!(crc32c_gpr(b"123456789"), 0xE306_9283);
    assert_eq!(crc32c_gpr(b"123456789"), crc32c_abi(b"123456789"));
    let sample = [0x5Au8; 137];
    assert_eq!(crc32c_gpr(&sample), crc32c_abi(&sample));
}
