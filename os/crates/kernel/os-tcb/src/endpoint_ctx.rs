//! Kernel-authoritative trusted endpoint registry and role-isolated event queues.
//!
//! Enforces strict separation between:
//! - Principal identity (`NativePrincipalRole`)
//! - Presentation frontend (`FrontendKind`)
//! - Approval authority (`ApprovalAuthority` — held exclusively by `EndpointRole::Approver`)
//!
//! Wire headers can never escalate role or claim approval authority; the kernel binds every
//! invocation exclusively from its registered endpoint record.

use os_abi::error::KernelErrorCode;
use os_abi::native_bus::{ApprovalAuthority, FrontendKind, NativePrincipalRole};

/// Kernel endpoint privilege role.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EndpointRole {
    Caller = 1,
    Service = 2,
    Approver = 3,
    ControlPlane = 4,
}

/// Unforgeable handle (zero-ABA `(slot, generation)`) referencing a registered kernel endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TrustedEndpointHandle {
    pub slot: u16,
    pub generation: u32,
}

/// Kernel-registered endpoint metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegisteredEndpoint {
    pub session_badge: u64,
    pub owner_domain_id: u32,
    pub role: EndpointRole,
    pub principal_role: NativePrincipalRole,
    pub frontend: FrontendKind,
    pub approval_authority: ApprovalAuthority,
}

impl RegisteredEndpoint {
    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.session_badge == 0 || self.owner_domain_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        match self.role {
            EndpointRole::Approver => {
                if self.approval_authority == ApprovalAuthority::None {
                    return Err(KernelErrorCode::PermissionDenied);
                }
            }
            EndpointRole::Caller | EndpointRole::Service | EndpointRole::ControlPlane => {
                if self.approval_authority != ApprovalAuthority::None {
                    return Err(KernelErrorCode::PermissionDenied);
                }
            }
        }
        Ok(())
    }

    /// Strict policy principal mapping: returns `PrincipalDenied` for unmapped roles
    /// (`UserApp` / `Automation` never silently alias `DAEMON_USER` or borrow `KERNEL_SERVICE`).
    pub const fn policy_principal_kind(&self) -> Result<u8, KernelErrorCode> {
        match self.principal_role.policy_principal_kind() {
            Some(kind) => Ok(kind),
            None => Err(KernelErrorCode::PrincipalDenied),
        }
    }

    #[must_use]
    pub const fn can_approve(&self) -> bool {
        matches!(self.role, EndpointRole::Approver)
            && !matches!(self.approval_authority, ApprovalAuthority::None)
    }
}

const fn valid_endpoint_mask<const N: usize>() -> u64 {
    assert!(N <= 64);
    if N == 64 {
        u64::MAX
    } else if N == 0 {
        0
    } else {
        (1u64 << N) - 1
    }
}

const fn empty_endpoint() -> RegisteredEndpoint {
    RegisteredEndpoint {
        session_badge: 0,
        owner_domain_id: 0,
        role: EndpointRole::Caller,
        principal_role: NativePrincipalRole::AiAgent,
        frontend: FrontendKind::AgentRuntime,
        approval_authority: ApprovalAuthority::None,
    }
}

/// Fixed-capacity SoA kernel endpoint registry (`N <= 64`, zero heap, O(1) bitset alloc).
#[derive(Debug, Clone)]
pub struct EndpointRegistry<const N: usize> {
    badges: [u64; N],
    generations: [u32; N],
    live_mask: u64,
    retired_mask: u64,
    endpoints: [RegisteredEndpoint; N],
}

impl<const N: usize> Default for EndpointRegistry<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> EndpointRegistry<N> {
    const VALID_MASK: u64 = valid_endpoint_mask::<N>();

    #[must_use]
    pub const fn new() -> Self {
        let _ = Self::VALID_MASK;
        Self {
            badges: [0u64; N],
            generations: [0u32; N],
            live_mask: 0,
            retired_mask: 0,
            endpoints: [const { empty_endpoint() }; N],
        }
    }

    #[must_use]
    pub const fn live_count(&self) -> usize {
        self.live_mask.count_ones() as usize
    }

    /// Register a new trusted endpoint; rejects duplicate badges across live endpoints so
    /// an ordinary caller badge can never collide with an approver or service badge.
    pub fn register(
        &mut self,
        endpoint: RegisteredEndpoint,
    ) -> Result<TrustedEndpointHandle, KernelErrorCode> {
        endpoint.validate()?;
        if self.find_by_badge(endpoint.session_badge).is_some() {
            return Err(KernelErrorCode::ProviderConflict);
        }
        loop {
            let free = (!(self.live_mask | self.retired_mask)) & Self::VALID_MASK;
            if free == 0 {
                return Err(KernelErrorCode::QuotaExceeded);
            }
            let idx = free.trailing_zeros() as usize;
            let bit = 1u64 << idx;
            let Some(next_gen) = self.generations[idx].checked_add(1) else {
                self.retired_mask |= bit;
                continue;
            };
            let Ok(slot_u16) = u16::try_from(idx + 1) else {
                return Err(KernelErrorCode::QuotaExceeded);
            };
            self.badges[idx] = endpoint.session_badge;
            self.generations[idx] = next_gen;
            self.endpoints[idx] = endpoint;
            self.live_mask |= bit;
            return Ok(TrustedEndpointHandle {
                slot: slot_u16,
                generation: next_gen,
            });
        }
    }

    /// Authenticate an invocation by kernel-issued endpoint handle.
    #[inline]
    pub fn authenticate(
        &self,
        handle: TrustedEndpointHandle,
    ) -> Result<&RegisteredEndpoint, KernelErrorCode> {
        if handle.slot == 0 || handle.generation == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let idx = usize::from(handle.slot - 1);
        if idx >= N {
            return Err(KernelErrorCode::SlotNotFound);
        }
        let bit = 1u64 << idx;
        if (self.retired_mask & bit) != 0 {
            return Err(KernelErrorCode::CapRetired);
        }
        if (self.live_mask & bit) == 0 || self.generations[idx] != handle.generation {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        Ok(&self.endpoints[idx])
    }

    /// Lookup a live registered endpoint strictly by its kernel-bound badge (hot SoA scan).
    #[inline]
    #[must_use]
    pub fn find_by_badge(&self, session_badge: u64) -> Option<&RegisteredEndpoint> {
        if session_badge == 0 {
            return None;
        }
        let mut mask = self.live_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.badges[idx] == session_badge {
                return Some(&self.endpoints[idx]);
            }
        }
        None
    }

    /// Revoke an endpoint handle; slot generation advances on next reuse (zero ABA).
    pub fn revoke(&mut self, handle: TrustedEndpointHandle) -> Result<(), KernelErrorCode> {
        if handle.slot == 0 || handle.generation == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let idx = usize::from(handle.slot - 1);
        if idx >= N {
            return Err(KernelErrorCode::SlotNotFound);
        }
        let bit = 1u64 << idx;
        if (self.live_mask & bit) == 0 || self.generations[idx] != handle.generation {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        self.live_mask &= !bit;
        self.badges[idx] = 0;
        if self.generations[idx] == u32::MAX {
            self.retired_mask |= bit;
        }
        Ok(())
    }
}

/// Maximum encoded event frame bytes in an isolated kernel event queue.
pub const KERNEL_EVENT_FRAME_BYTES: usize = 128;

#[derive(Debug, Clone, Copy)]
struct EventSlot {
    buf: [u8; KERNEL_EVENT_FRAME_BYTES],
    len: u16,
}

impl EventSlot {
    const fn empty() -> Self {
        Self {
            buf: [0; KERNEL_EVENT_FRAME_BYTES],
            len: 0,
        }
    }
}

/// Bounded zero-alloc FIFO event queue; short output buffers fail closed without dropping items.
#[derive(Debug, Clone)]
pub struct IsolatedEventQueue<const N: usize> {
    slots: [EventSlot; N],
    head: usize,
    len: usize,
}

impl<const N: usize> Default for IsolatedEventQueue<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> IsolatedEventQueue<N> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [const { EventSlot::empty() }; N],
            head: 0,
            len: 0,
        }
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn push_bytes(&mut self, frame: &[u8]) -> Result<(), KernelErrorCode> {
        if frame.is_empty() || frame.len() > KERNEL_EVENT_FRAME_BYTES {
            return Err(KernelErrorCode::InvalidLength);
        }
        if N == 0 || self.len >= N {
            return Err(KernelErrorCode::BackpressureFull);
        }
        let idx = (self.head + self.len) % N;
        let Ok(len_u16) = u16::try_from(frame.len()) else {
            return Err(KernelErrorCode::InvalidLength);
        };
        self.slots[idx].buf[..frame.len()].copy_from_slice(frame);
        self.slots[idx].len = len_u16;
        self.len += 1;
        Ok(())
    }

    /// Pop the next frame into `out_frame`; if `out_frame` is too small, returns
    /// `BufferTooSmall` WITHOUT popping or discarding the frame.
    pub fn pop_into(&mut self, out_frame: &mut [u8]) -> Result<Option<usize>, KernelErrorCode> {
        if self.len == 0 || N == 0 {
            return Ok(None);
        }
        let idx = self.head;
        let len = usize::from(self.slots[idx].len);
        if out_frame.len() < len {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        out_frame[..len].copy_from_slice(&self.slots[idx].buf[..len]);
        self.slots[idx].buf[..len].fill(0);
        self.slots[idx].len = 0;
        self.head = (self.head + 1) % N;
        self.len -= 1;
        Ok(Some(len))
    }
}
