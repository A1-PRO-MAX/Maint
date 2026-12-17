//! Zero-copy shared-memory console portal reader/writer (`ConsoleShmPortalView`).
//!
//! Confines raw pointer projection of the bootloader-mapped SHM window to 2 audited `unsafe`
//! blocks after strict CRC32C header validation.

use core::sync::atomic::{AtomicU32, Ordering};

use os_abi::compositor_abi::ConsoleShmPortalHeaderV2;
use os_abi::console_shm::{
    ConsoleLiveTelemetryV2, SHM_INPUT_RING_CONS_TAIL_OFF, SHM_INPUT_RING_PROD_HEAD_OFF,
    SHM_INPUT_RING_SLOTS_OFF,
};
use os_abi::error::KernelErrorCode;
use os_abi::input_abi::KeyEventV2;

/// Validated zero-copy view over the CPL3 `ConsoleShmPortalV2` shared memory mapping.
pub struct ConsoleShmPortalView {
    base_va: usize,
    header: ConsoleShmPortalHeaderV2,
}

impl ConsoleShmPortalView {
    /// Validate and bind to the Ring 0/Bootloader-mapped SHM portal at `portal_va`.
    pub fn from_user_va(portal_va: u64) -> Result<Self, KernelErrorCode> {
        if portal_va == 0 || !portal_va.is_multiple_of(4096) {
            return Err(KernelErrorCode::InvalidField);
        }
        let base_va = portal_va as usize;
        // SAFETY: `portal_va` is a page-aligned user-accessible SHM base passed by Ring 0 via
        // `InitUserProcessDescV2`; we copy the 128 B header by value and validate its CRC32C.
        let header =
            unsafe { core::ptr::read_volatile(base_va as *const ConsoleShmPortalHeaderV2) };
        header.validate()?;
        Ok(Self { base_va, header })
    }

    #[inline]
    #[must_use]
    pub const fn header(&self) -> &ConsoleShmPortalHeaderV2 {
        &self.header
    }

    /// Zero-syscall SPSC consumer pop from `InputRing` (`Acquire` on producer head, `Release` on tail).
    pub fn poll_key_event(&self) -> Option<KeyEventV2> {
        let ring_base = self.base_va + (self.header.input_ring_offset as usize);
        let mask = u32::from(self.header.input_ring_slots) - 1;
        // SAFETY: `header.validate()` verified `input_ring_offset` + `input_ring_slots` (power of 2)
        // fit within `total_shm_bytes`; `prod_head` and `cons_tail` occupy separate 64 B cache lines.
        unsafe {
            let prod = &*((ring_base + SHM_INPUT_RING_PROD_HEAD_OFF) as *const AtomicU32);
            let cons = &*((ring_base + SHM_INPUT_RING_CONS_TAIL_OFF) as *const AtomicU32);
            let tail = cons.load(Ordering::Relaxed);
            let head = prod.load(Ordering::Acquire);
            if tail == head {
                return None;
            }
            let slot_idx = (tail & mask) as usize;
            let slots_ptr = (ring_base + SHM_INPUT_RING_SLOTS_OFF) as *const KeyEventV2;
            let ev = core::ptr::read_volatile(slots_ptr.add(slot_idx));
            cons.store(tail.wrapping_add(1), Ordering::Release);
            Some(ev)
        }
    }

    /// Borrow mutable WB-RAM surface pixels and read the sealed `ConsoleLiveTelemetryV2` reply.
    pub fn with_surface_and_telemetry<R>(
        &mut self,
        f: impl FnOnce(&mut [u32], Option<ConsoleLiveTelemetryV2>) -> R,
    ) -> R {
        let surf_ptr = (self.base_va + (self.header.surface_offset as usize)) as *mut u32;
        let surf_len = (self.header.surface_bytes as usize) / 4;
        let rep_ptr =
            (self.base_va + (self.header.idl_rep_offset as usize)) as *const ConsoleLiveTelemetryV2;
        // SAFETY: `header.validate()` proved `surface_offset + surface_bytes <= total_shm_bytes`
        // and `idl_rep_offset + 128 <= idl_rep_offset + idl_buf_bytes <= surface_offset` (disjoint).
        let (pixels, telem) = unsafe {
            let px = core::slice::from_raw_parts_mut(surf_ptr, surf_len);
            let raw = core::ptr::read_volatile(rep_ptr);
            let valid = if raw.validate().is_ok() {
                Some(raw)
            } else {
                None
            };
            (px, valid)
        };
        f(pixels, telem)
    }
}
