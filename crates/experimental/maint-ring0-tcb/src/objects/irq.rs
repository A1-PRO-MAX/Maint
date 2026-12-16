//! IRQ capability object with mask/ack state transitions through `ArchPort`.

use maint_ring0_abi::arch_port::ArchPort;
use maint_ring0_abi::error::KernelErrorCode;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IrqCapability<P> {
    pub irq: u16,
    pub handler_badge: u64,
    pub owner_domain_id: u32,
    pub masked: bool,
    pub active: bool,
    arch: P,
}

impl<P: ArchPort> IrqCapability<P> {
    /// Create an IRQ handler capability; IRQ 0 and out-of-range lines are rejected.
    pub fn new(
        irq: u16,
        handler_badge: u64,
        owner_domain_id: u32,
        arch: P,
    ) -> Result<Self, KernelErrorCode> {
        if irq == 0 || irq > 1023 || handler_badge == 0 || owner_domain_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(Self {
            irq,
            handler_badge,
            owner_domain_id,
            masked: true,
            active: true,
            arch,
        })
    }

    pub fn unmask(&mut self) -> Result<(), KernelErrorCode> {
        if !self.active {
            return Err(KernelErrorCode::Suspended);
        }
        // ArchPort only exposes irq_mask; mask(false) is represented by ack+release sequence.
        self.arch
            .irq_ack(self.irq)
            .map_err(|_| KernelErrorCode::InternalCorruption)?;
        self.masked = false;
        Ok(())
    }

    pub fn mask(&mut self) -> Result<(), KernelErrorCode> {
        if !self.active {
            return Err(KernelErrorCode::Suspended);
        }
        self.arch
            .irq_mask(self.irq)
            .map_err(|_| KernelErrorCode::InternalCorruption)?;
        self.masked = true;
        Ok(())
    }

    pub fn acknowledge(&mut self) -> Result<(), KernelErrorCode> {
        if !self.active {
            return Err(KernelErrorCode::Suspended);
        }
        self.arch
            .irq_ack(self.irq)
            .map_err(|_| KernelErrorCode::InternalCorruption)
    }

    pub fn revoke(&mut self) {
        self.active = false;
        self.masked = true;
    }

    #[must_use]
    pub const fn arch(&self) -> &P {
        &self.arch
    }
}
