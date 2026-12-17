//! A/B boot slot selector with monotonic `min_security_version` anti-rollback and rescue fallback.

use os_abi::crypto::ct_eq;
use os_abi::error::KernelErrorCode;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootSlotId {
    SlotA = 0,
    SlotB = 1,
    Rescue = 2,
}

/// Sealed boot slot metadata verified against hardware/policy `min_security_version`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootSlotMeta {
    pub slot: BootSlotId,
    pub security_version: u32,
    pub kernel_sha256: [u8; 32],
    pub expected_sha256: [u8; 32],
    pub verified_signature: bool,
    pub boot_attempts_left: u8,
    pub marked_good: bool,
}

impl BootSlotMeta {
    #[must_use]
    pub fn is_bootable(&self, min_security_version: u32) -> bool {
        self.verified_signature
            && self.security_version >= min_security_version
            && (self.marked_good || self.boot_attempts_left > 0)
            && ct_eq(&self.kernel_sha256, &self.expected_sha256)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotSelection {
    pub chosen: BootSlotId,
    pub security_version: u32,
    pub fell_back: bool,
}

/// Select the highest-priority valid slot obeying `min_security_version` anti-rollback:
/// preferred slot -> alternate A/B slot -> read-only rescue slot -> fail-closed `InvalidPolicy`.
pub fn select_boot_slot(
    preferred: BootSlotId,
    slot_a: &BootSlotMeta,
    slot_b: &BootSlotMeta,
    rescue: &BootSlotMeta,
    min_security_version: u32,
) -> Result<SlotSelection, KernelErrorCode> {
    let order: [&BootSlotMeta; 3] = match preferred {
        BootSlotId::SlotA => [slot_a, slot_b, rescue],
        BootSlotId::SlotB => [slot_b, slot_a, rescue],
        BootSlotId::Rescue => [rescue, slot_a, slot_b],
    };
    for (idx, candidate) in order.iter().enumerate() {
        if candidate.is_bootable(min_security_version) {
            return Ok(SlotSelection {
                chosen: candidate.slot,
                security_version: candidate.security_version,
                fell_back: idx > 0,
            });
        }
    }
    Err(KernelErrorCode::InvalidPolicy)
}
