//! Read-only PCIe ECAM header, BAR, MSI-X, ACS, and MCFG segment scanning contracts.

use os_abi::constants::{
    PCI_SPEC_CAP_ID_MSIX, PCI_SPEC_CFG_BAR0, PCI_SPEC_CFG_CAP_PTR, PCI_SPEC_CFG_DEVICE_ID,
    PCI_SPEC_CFG_IRQ_LINE, PCI_SPEC_CFG_REV_CLASS, PCI_SPEC_CFG_STATUS, PCI_SPEC_CFG_VENDOR_ID,
    PCI_SPEC_CLASS_MASS_STORAGE, PCI_SPEC_ECAP_BASE, PCI_SPEC_ECAP_ID_ACS, PCI_SPEC_PROGIF_NVME,
    PCI_SPEC_STATUS_CAP_LIST, PCI_SPEC_SUBCLASS_NVME, RING0_DEV_FLAG_IOMMU_PROTECTED,
    RING0_DEV_FLAG_MSIX_CAPABLE,
};
use os_abi::device_abi::DeviceDescV2;
use os_abi::error::KernelErrorCode;
use os_arch_x86_64::acpi::McfgSegment;
use os_arch_x86_64::pci::{
    EcamReadWindow, PciEcamReadPort, encode_bdf, parse_pcie_config_function,
    scan_mcfg_segment_readonly,
};

struct MockEcamReader {
    func_cfg: [u8; 4096],
    present_dev: u8,
}

impl PciEcamReadPort for MockEcamReader {
    fn read_u32(&self, bus: u8, dev: u8, func: u8, offset: u16) -> Result<u32, KernelErrorCode> {
        if bus != 0 || dev != self.present_dev || func != 0 {
            return Ok(u32::MAX);
        }
        let off = usize::from(offset);
        if off + 4 > self.func_cfg.len() {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(u32::from_le_bytes([
            self.func_cfg[off],
            self.func_cfg[off + 1],
            self.func_cfg[off + 2],
            self.func_cfg[off + 3],
        ]))
    }
}

fn build_synthetic_nvme_cfg() -> [u8; 4096] {
    let mut cfg = [0u8; 4096];
    cfg[PCI_SPEC_CFG_VENDOR_ID..PCI_SPEC_CFG_VENDOR_ID + 2]
        .copy_from_slice(&0x144Du16.to_le_bytes());
    cfg[PCI_SPEC_CFG_DEVICE_ID..PCI_SPEC_CFG_DEVICE_ID + 2]
        .copy_from_slice(&0xA80Au16.to_le_bytes());
    cfg[PCI_SPEC_CFG_STATUS..PCI_SPEC_CFG_STATUS + 2]
        .copy_from_slice(&PCI_SPEC_STATUS_CAP_LIST.to_le_bytes());
    let rev_class = (u32::from(PCI_SPEC_CLASS_MASS_STORAGE) << 24)
        | (u32::from(PCI_SPEC_SUBCLASS_NVME) << 16)
        | (u32::from(PCI_SPEC_PROGIF_NVME) << 8)
        | 0x01;
    cfg[PCI_SPEC_CFG_REV_CLASS..PCI_SPEC_CFG_REV_CLASS + 4]
        .copy_from_slice(&rev_class.to_le_bytes());
    // 64-bit MMIO BAR0 at 0x0000_0001_FEB0_0000.
    cfg[PCI_SPEC_CFG_BAR0..PCI_SPEC_CFG_BAR0 + 4]
        .copy_from_slice(&(0xFEB0_0000u32 | 0x04).to_le_bytes());
    cfg[PCI_SPEC_CFG_BAR0 + 4..PCI_SPEC_CFG_BAR0 + 8].copy_from_slice(&1u32.to_le_bytes());
    cfg[PCI_SPEC_CFG_CAP_PTR] = 0x50;
    cfg[0x50] = PCI_SPEC_CAP_ID_MSIX;
    cfg[0x51] = 0x00;
    cfg[PCI_SPEC_CFG_IRQ_LINE] = 42;
    // Extended cap: ACS at 0x100.
    let ecap_hdr = u32::from(PCI_SPEC_ECAP_ID_ACS) | (1u32 << 16);
    cfg[PCI_SPEC_ECAP_BASE..PCI_SPEC_ECAP_BASE + 4].copy_from_slice(&ecap_hdr.to_le_bytes());
    cfg
}

#[test]
fn ecam_window_bounds_and_readonly_scan_verify_cleanly() {
    let seg = McfgSegment {
        ecam_base_phys: 0xE000_0000,
        segment_group: 0,
        start_bus: 0,
        end_bus: 0,
    };
    let win = EcamReadWindow::new(0xFFFF_8000_0000_0000, seg);
    assert!(win.is_ok());
    if let Ok(w) = win {
        assert!(w.checked_addr(0, 3, 0, 0).is_ok());
        assert_eq!(
            w.checked_addr(1, 0, 0, 0),
            Err(KernelErrorCode::InvalidField)
        );
        assert_eq!(
            w.checked_addr(0, 0, 0, 2),
            Err(KernelErrorCode::InvalidField)
        );
    }

    let cfg = build_synthetic_nvme_cfg();
    let parsed = parse_pcie_config_function(&cfg);
    assert!(parsed.is_ok());
    if let Ok(Some(f)) = parsed {
        assert_eq!(f.class_code, PCI_SPEC_CLASS_MASS_STORAGE);
        assert_eq!(f.subclass, PCI_SPEC_SUBCLASS_NVME);
        assert_eq!(f.prog_if, PCI_SPEC_PROGIF_NVME);
        assert_eq!(f.bar0_phys, 0x0000_0001_FEB0_0000);
        assert!(f.has_msix);
        assert!(f.has_acs);
    }

    let reader = MockEcamReader {
        func_cfg: cfg,
        present_dev: 4,
    };
    let mut out = [DeviceDescV2::default(); 4];
    let scanned = scan_mcfg_segment_readonly(&reader, seg, 0, true, 100, &mut out);
    assert_eq!(scanned, Ok(1));
    assert_eq!(out[0].validate(), Ok(()));
    assert_eq!(out[0].device_uid, 100);
    assert_eq!(out[0].bus_addr_bdf, u32::from(encode_bdf(0, 4, 0)));
    assert_ne!(out[0].flags & RING0_DEV_FLAG_MSIX_CAPABLE, 0);
    assert_ne!(out[0].flags & RING0_DEV_FLAG_IOMMU_PROTECTED, 0);
}
