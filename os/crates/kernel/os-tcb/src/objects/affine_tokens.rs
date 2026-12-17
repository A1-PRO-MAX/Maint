//! Theseus-inspired affine/linear hardware tokens (`IrqToken`, `DmaGrantToken`, `ReplyToken`).
//!
//! Non-`Copy`, non-`Clone`, `#[must_use]` handles whose `Drop` implementation tracks leaks via
//! lock-free atomic counters (zero panic in `#![no_std]` Ring 0).

use core::sync::atomic::{AtomicU64, Ordering};

use os_abi::error::KernelErrorCode;

static UNACKED_IRQ_DROPS: AtomicU64 = AtomicU64::new(0);
static UNRELEASED_DMA_DROPS: AtomicU64 = AtomicU64::new(0);
static UNCONSUMED_REPLY_DROPS: AtomicU64 = AtomicU64::new(0);

#[must_use]
pub fn unacked_irq_drops() -> u64 {
    UNACKED_IRQ_DROPS.load(Ordering::Relaxed)
}

#[must_use]
pub fn unreleased_dma_drops() -> u64 {
    UNRELEASED_DMA_DROPS.load(Ordering::Relaxed)
}

#[must_use]
pub fn unconsumed_reply_drops() -> u64 {
    UNCONSUMED_REPLY_DROPS.load(Ordering::Relaxed)
}

/// Linear handle representing a delivered hardware IRQ that MUST be explicitly acknowledged.
#[derive(Debug)]
#[must_use = "IrqToken must be consumed via ack() so the IRQ line is not left masked/leaked"]
pub struct IrqToken {
    irq: u16,
    owner_domain_id: u32,
    consumed: bool,
}

impl IrqToken {
    pub fn issue(irq: u16, owner_domain_id: u32) -> Result<Self, KernelErrorCode> {
        if irq == 0 || owner_domain_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(Self {
            irq,
            owner_domain_id,
            consumed: false,
        })
    }

    #[must_use]
    pub const fn irq(&self) -> u16 {
        self.irq
    }

    #[must_use]
    pub const fn owner_domain_id(&self) -> u32 {
        self.owner_domain_id
    }

    /// Consume this token after acknowledging hardware EOI.
    pub fn ack(mut self) -> u16 {
        self.consumed = true;
        self.irq
    }
}

impl Drop for IrqToken {
    fn drop(&mut self) {
        if !self.consumed {
            UNACKED_IRQ_DROPS.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Linear handle representing an active IOMMU DMA mapping that MUST be unmapped and invalidated.
#[derive(Debug)]
#[must_use = "DmaGrantToken must be consumed via release_unmap() before dropping"]
pub struct DmaGrantToken {
    iommu_domain_id: u64,
    iova: u64,
    len_bytes: u64,
    consumed: bool,
}

impl DmaGrantToken {
    pub fn issue(iommu_domain_id: u64, iova: u64, len_bytes: u64) -> Result<Self, KernelErrorCode> {
        if iommu_domain_id == 0 || iova == 0 || len_bytes == 0 || !len_bytes.is_multiple_of(4096) {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(Self {
            iommu_domain_id,
            iova,
            len_bytes,
            consumed: false,
        })
    }

    #[must_use]
    pub const fn iommu_domain_id(&self) -> u64 {
        self.iommu_domain_id
    }

    #[must_use]
    pub const fn iova(&self) -> u64 {
        self.iova
    }

    #[must_use]
    pub const fn len_bytes(&self) -> u64 {
        self.len_bytes
    }

    /// Consume this token after unmapping and invalidating the IOTLB.
    pub fn release_unmap(mut self) -> (u64, u64, u64) {
        self.consumed = true;
        (self.iommu_domain_id, self.iova, self.len_bytes)
    }
}

impl Drop for DmaGrantToken {
    fn drop(&mut self) {
        if !self.consumed {
            UNRELEASED_DMA_DROPS.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// One-shot linear reply handle bound to a blocked synchronous IPC caller.
#[derive(Debug)]
#[must_use = "ReplyToken must be consumed via send_reply()"]
pub struct ReplyToken {
    reply_slot: u32,
    generation: u32,
    consumed: bool,
}

impl ReplyToken {
    pub fn issue(reply_slot: u32, generation: u32) -> Result<Self, KernelErrorCode> {
        if reply_slot == 0 || generation == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(Self {
            reply_slot,
            generation,
            consumed: false,
        })
    }

    /// Consume this one-shot reply capability to unblock the waiting caller.
    pub fn send_reply(mut self) -> (u32, u32) {
        self.consumed = true;
        (self.reply_slot, self.generation)
    }
}

impl Drop for ReplyToken {
    fn drop(&mut self) {
        if !self.consumed {
            UNCONSUMED_REPLY_DROPS.fetch_add(1, Ordering::Relaxed);
        }
    }
}
