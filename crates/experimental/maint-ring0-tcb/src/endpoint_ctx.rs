//! Kernel-authoritative trusted endpoint registry and role-isolated event queues.
//!
//! Enforces strict separation between:
//! - Principal identity (`NativePrincipalRole`)
//! - Presentation frontend (`FrontendKind`)
//! - Approval authority (`ApprovalAuthority` — held exclusively by `EndpointRole::Approver`)
//!
//! Wire headers can never escalate role or claim approval authority; the kernel binds every
//! invocation exclusively from its registered endpoint record.

use maint_ring0_abi::error::KernelErrorCode;
use maint_ring0_abi::native_bus::{ApprovalAuthority, FrontendKind, NativePrincipalRole};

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EndpointSlot {
    live: bool,
    retired: bool,
    generation: u32,
    endpoint: RegisteredEndpoint,
}

impl EndpointSlot {
    const fn empty() -> Self {
        Self {
            live: false,
            retired: false,
            generation: 0,
            endpoint: RegisteredEndpoint {
                session_badge: 0,
                owner_domain_id: 0,
                role: EndpointRole::Caller,
                principal_role: NativePrincipalRole::AiAgent,
                frontend: FrontendKind::AgentRuntime,
                approval_authority: ApprovalAuthority::None,
            },
        }
    }
}

/// Fixed-capacity kernel endpoint registry (zero heap, monotonic generations).
#[derive(Debug, Clone)]
pub struct EndpointRegistry<const N: usize> {
    slots: [EndpointSlot; N],
}

impl<const N: usize> Default for EndpointRegistry<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> EndpointRegistry<N> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [const { EndpointSlot::empty() }; N],
        }
    }

    #[must_use]
    pub fn live_count(&self) -> usize {
        self.slots.iter().filter(|s| s.live).count()
    }

    /// Register a new trusted endpoint; rejects duplicate badges across live endpoints so
    /// an ordinary caller badge can never collide with an approver or service badge.
    pub fn register(
        &mut self,
        endpoint: RegisteredEndpoint,
    ) -> Result<TrustedEndpointHandle, KernelErrorCode> {
        endpoint.validate()?;
        if self
            .slots
            .iter()
            .any(|s| s.live && s.endpoint.session_badge == endpoint.session_badge)
        {
            return Err(KernelErrorCode::ProviderConflict);
        }
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if slot.live || slot.retired {
                continue;
            }
            let Some(next_gen) = slot.generation.checked_add(1) else {
                slot.retired = true;
                continue;
            };
            let Ok(slot_u16) = u16::try_from(idx + 1) else {
                return Err(KernelErrorCode::QuotaExceeded);
            };
            slot.live = true;
            slot.generation = next_gen;
            slot.endpoint = endpoint;
            return Ok(TrustedEndpointHandle {
                slot: slot_u16,
                generation: next_gen,
            });
        }
        Err(KernelErrorCode::QuotaExceeded)
    }

    /// Authenticate an invocation by kernel-issued endpoint handle.
    pub fn authenticate(
        &self,
        handle: TrustedEndpointHandle,
    ) -> Result<&RegisteredEndpoint, KernelErrorCode> {
        if handle.slot == 0 || handle.generation == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let idx = usize::from(handle.slot - 1);
        let Some(slot) = self.slots.get(idx) else {
            return Err(KernelErrorCode::SlotNotFound);
        };
        if slot.retired {
            return Err(KernelErrorCode::CapRetired);
        }
        if !slot.live || slot.generation != handle.generation {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        Ok(&slot.endpoint)
    }

    /// Lookup a live registered endpoint strictly by its kernel-bound badge.
    #[must_use]
    pub fn find_by_badge(&self, session_badge: u64) -> Option<&RegisteredEndpoint> {
        if session_badge == 0 {
            return None;
        }
        self.slots
            .iter()
            .find(|s| s.live && s.endpoint.session_badge == session_badge)
            .map(|s| &s.endpoint)
    }

    /// Revoke an endpoint handle; slot generation advances on next reuse (zero ABA).
    pub fn revoke(&mut self, handle: TrustedEndpointHandle) -> Result<(), KernelErrorCode> {
        if handle.slot == 0 || handle.generation == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let idx = usize::from(handle.slot - 1);
        let Some(slot) = self.slots.get_mut(idx) else {
            return Err(KernelErrorCode::SlotNotFound);
        };
        if !slot.live || slot.generation != handle.generation {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        slot.live = false;
        if slot.generation == u32::MAX {
            slot.retired = true;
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
