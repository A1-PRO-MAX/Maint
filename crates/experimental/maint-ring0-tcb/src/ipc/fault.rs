//! Fault endpoint: bounded ring of deterministic `FaultFrameV2` records (no panic paths).

use maint_ring0_abi::constants::{RING0_ABI_VERSION, RING0_FAULT_MAGIC};
use maint_ring0_abi::error::KernelErrorCode;
use maint_ring0_abi::ipc::FaultFrameV2;

#[derive(Debug, Clone)]
pub struct FaultEndpoint<const CAP: usize> {
    frames: [FaultFrameV2; CAP],
    head: usize,
    len: usize,
    pub bound_tcb_id: u32,
}

impl<const CAP: usize> Default for FaultEndpoint<CAP> {
    fn default() -> Self {
        Self::new(0)
    }
}

impl<const CAP: usize> FaultEndpoint<CAP> {
    #[must_use]
    pub const fn new(bound_tcb_id: u32) -> Self {
        Self {
            frames: [const {
                FaultFrameV2 {
                    magic: RING0_FAULT_MAGIC,
                    abi_version: RING0_ABI_VERSION,
                    fault_code: 0,
                    faulting_tcb_id: 0,
                    reserved0: 0,
                    flags: 0,
                    faulting_badge: 0,
                    addr_or_detail_hash: 0,
                    policy_epoch: 0,
                    reserved1: [0; 20],
                    crc32c: 0,
                }
            }; CAP],
            head: 0,
            len: 0,
            bound_tcb_id,
        }
    }

    #[must_use]
    pub const fn pending(&self) -> usize {
        self.len
    }

    /// Queue a fault frame (bounded; returns `BackpressureFull` when saturated).
    pub fn report(&mut self, mut frame: FaultFrameV2) -> Result<(), KernelErrorCode> {
        if CAP == 0 || self.len >= CAP {
            return Err(KernelErrorCode::BackpressureFull);
        }
        if frame.magic != RING0_FAULT_MAGIC || frame.abi_version != RING0_ABI_VERSION {
            return Err(KernelErrorCode::InvalidMagic);
        }
        frame.faulting_tcb_id = if frame.faulting_tcb_id == 0 {
            self.bound_tcb_id
        } else {
            frame.faulting_tcb_id
        };
        let idx = (self.head + self.len) % CAP;
        self.frames[idx] = frame;
        self.len += 1;
        Ok(())
    }

    pub fn take(&mut self) -> Option<FaultFrameV2> {
        if self.len == 0 {
            return None;
        }
        let frame = self.frames[self.head];
        self.head = (self.head + 1) % CAP;
        self.len -= 1;
        Some(frame)
    }
}
