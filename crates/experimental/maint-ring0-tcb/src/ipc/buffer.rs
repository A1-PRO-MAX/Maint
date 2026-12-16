//! Bounds-checked IPC buffer and out-of-band capability slot transfer validation.

use super::{RING0_IPC_MAX_CAPS, RING0_IPC_MAX_WORDS};
use maint_ring0_abi::constants::RING0_CAP_RIGHT_GRANT;
use maint_ring0_abi::error::KernelErrorCode;
use maint_ring0_abi::ipc::IpcBufferDescV2;
use maint_ring0_abi::mcp_reply::CapTransferDescV2;

use crate::cspace::CapSpace;

/// Fixed word+cap buffer exposed to a TCB (bounded writes only).
#[derive(Debug, Clone)]
pub struct IpcBuffer<const WORDS: usize> {
    pub cap_id: u32,
    pub generation: u32,
    pub owner_domain_id: u32,
    pub buffer_bytes: u32,
    pub vaddr: u64,
    words: [u64; WORDS],
    len: usize,
}

impl<const WORDS: usize> IpcBuffer<WORDS> {
    pub fn new(
        cap_id: u32,
        generation: u32,
        owner_domain_id: u32,
        buffer_bytes: u32,
        vaddr: u64,
    ) -> Result<Self, KernelErrorCode> {
        if cap_id == 0 || generation == 0 || owner_domain_id == 0 || buffer_bytes == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(Self {
            cap_id,
            generation,
            owner_domain_id,
            buffer_bytes,
            vaddr,
            words: [0; WORDS],
            len: 0,
        })
    }

    pub fn from_desc(desc: &IpcBufferDescV2) -> Result<Self, KernelErrorCode> {
        desc.validate()?;
        if desc.buffer_bytes == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(Self {
            cap_id: desc.cap_id,
            generation: desc.generation,
            owner_domain_id: desc.owner_domain_id,
            buffer_bytes: desc.buffer_bytes,
            vaddr: desc.vaddr,
            words: [0; WORDS],
            len: 0,
        })
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn write_words(&mut self, words: &[u64]) -> Result<usize, KernelErrorCode> {
        if words.len() > RING0_IPC_MAX_WORDS {
            return Err(KernelErrorCode::InvalidTransfer);
        }
        let required = words
            .len()
            .checked_mul(8)
            .ok_or(KernelErrorCode::InvalidLength)?;
        if required > self.buffer_bytes as usize {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        if words.len() > WORDS {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        self.words[..words.len()].copy_from_slice(words);
        self.len = words.len();
        Ok(self.len)
    }

    pub fn read_words(&self) -> &[u64] {
        &self.words[..self.len]
    }
}

/// Message envelope shared between IPC buffer and MCP bridge layers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpcMessageV2 {
    pub label: u16,
    pub word_count: u8,
    pub cap_count: u8,
    pub words: [u64; RING0_IPC_MAX_WORDS],
    pub cap_ids: [u32; RING0_IPC_MAX_CAPS],
    pub cap_generations: [u32; RING0_IPC_MAX_CAPS],
}

impl Default for IpcMessageV2 {
    fn default() -> Self {
        Self {
            label: 0,
            word_count: 0,
            cap_count: 0,
            words: [0; RING0_IPC_MAX_WORDS],
            cap_ids: [0; RING0_IPC_MAX_CAPS],
            cap_generations: [0; RING0_IPC_MAX_CAPS],
        }
    }
}

/// Validate and apply out-of-band capability transfers from `src` to `dst` CSpace.
/// Only capabilities carrying `GRANT` are transferable; failures leave prior transfers
/// rolled back whenever possible (best-effort revocation of newly minted child caps).
pub fn apply_cap_transfers<const N: usize, const E: usize, const M: usize, const F: usize>(
    src: &CapSpace<N, E>,
    dst: &mut CapSpace<M, F>,
    transfers: &[CapTransferDescV2],
) -> Result<usize, KernelErrorCode> {
    if transfers.len() > RING0_IPC_MAX_CAPS {
        return Err(KernelErrorCode::InvalidTransfer);
    }
    let mut applied: [u32; RING0_IPC_MAX_CAPS] = [0; RING0_IPC_MAX_CAPS];
    let mut applied_count = 0usize;
    for desc in transfers {
        let Some(entry) = src.lookup(desc.src_cspace_slot, desc.src_generation) else {
            let _ = rollback(dst, &applied[..applied_count]);
            return Err(KernelErrorCode::SlotNotFound);
        };
        if (entry.rights & RING0_CAP_RIGHT_GRANT) == 0
            || entry.badge != desc.badge
            || entry.kind != desc.object_kind
            || (desc.rights_mask & !entry.rights) != 0
            || desc.rights_mask == 0
        {
            let _ = rollback(dst, &applied[..applied_count]);
            return Err(KernelErrorCode::InvalidRights);
        }
        let requested = desc.rights_mask & !RING0_CAP_RIGHT_GRANT;
        let minted = match dst.mint(
            desc.src_cspace_slot,
            desc.src_generation,
            requested,
            desc.badge,
        ) {
            Ok(entry) => entry,
            Err(err) => {
                let _ = rollback(dst, &applied[..applied_count]);
                return Err(err);
            }
        };
        if applied_count < applied.len() {
            applied[applied_count] = minted.cap_id;
            applied_count += 1;
        }
    }
    Ok(applied_count)
}

fn rollback<const M: usize, const F: usize>(
    dst: &mut CapSpace<M, F>,
    applied: &[u32],
) -> Result<(), KernelErrorCode> {
    for cap_id in applied {
        if let Some(entry) = dst.lookup(*cap_id, 1) {
            let generation = entry.generation;
            let _ = dst.revoke(*cap_id, generation, 0);
        }
    }
    Ok(())
}
