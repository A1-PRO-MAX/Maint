//! Typed Plan 9 plumber router (Ring 1 OS service): authenticated badge identity,
//! canonical TLV attributes via `os_abi::tlv`, hop limits, and no auto-approval.

use os_abi::constants::{RING0_MAX_PLUMB_ATTR_BYTES, RING0_MAX_PLUMB_HOPS};
use os_abi::error::KernelErrorCode;
use os_abi::tlv::validate_args_tlv_v2;

pub const PLUMBER_MAX_HOPS: u8 = RING0_MAX_PLUMB_HOPS;
pub const PLUMBER_MAX_ATTRS_BYTES: usize = RING0_MAX_PLUMB_ATTR_BYTES;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PlumberRule {
    pub rule_id: u32,
    pub source_domain: u32,
    pub dest_domain: u32,
    pub event_kind: u16,
    pub max_hops: u8,
    pub active: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlumberEvent {
    pub event_id: u64,
    pub rule_id: u32,
    pub source_domain: u32,
    pub dest_domain: u32,
    pub event_kind: u16,
    pub sender_badge: u64,
    pub hops: u8,
    pub attrs_len: u16,
    pub attrs: [u8; PLUMBER_MAX_ATTRS_BYTES],
}

impl Default for PlumberEvent {
    fn default() -> Self {
        Self {
            event_id: 0,
            rule_id: 0,
            source_domain: 0,
            dest_domain: 0,
            event_kind: 0,
            sender_badge: 0,
            hops: 0,
            attrs_len: 0,
            attrs: [0; PLUMBER_MAX_ATTRS_BYTES],
        }
    }
}

/// Caller-supplied dispatch hints; plumber never treats these as authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PlumberDispatch {
    pub event_kind: u16,
    pub requires_approval: bool,
    pub destructive: bool,
    pub hops_so_far: u8,
}

/// Validate canonical TLV attributes (`[u16 tag][u16 len][value]...`, bounded <= 16 items).
pub fn validate_attrs(bytes: &[u8]) -> Result<usize, KernelErrorCode> {
    if bytes.len() > PLUMBER_MAX_ATTRS_BYTES {
        return Err(KernelErrorCode::InvalidLength);
    }
    let count = validate_args_tlv_v2(bytes)?;
    if count > 16 {
        return Err(KernelErrorCode::InvalidLength);
    }
    Ok(count)
}

/// Zero-copy event referencing a pre-registered `FixedBufTable` window (no 512 B payload copy).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PlumberRefEvent {
    pub event_id: u64,
    pub rule_id: u32,
    pub source_domain: u32,
    pub dest_domain: u32,
    pub event_kind: u16,
    pub buf_slot: u16,
    pub sender_badge: u64,
    pub buf_offset: u32,
    pub buf_len: u32,
    pub hops: u8,
}

#[derive(Debug, Clone)]
pub struct PlumberRouter<const R: usize, const E: usize> {
    rule_active_mask: u64,
    rule_ids: [u32; R],
    rules: [PlumberRule; R],
    events: [PlumberEvent; E],
    ref_events: [PlumberRefEvent; E],
    event_head: usize,
    event_len: usize,
    ref_head: usize,
    ref_len: usize,
    next_event_id: u64,
}

impl<const R: usize, const E: usize> Default for PlumberRouter<R, E> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const R: usize, const E: usize> PlumberRouter<R, E> {
    #[must_use]
    pub const fn new() -> Self {
        assert!(R <= 64);
        Self {
            rule_active_mask: 0,
            rule_ids: [0u32; R],
            rules: [const {
                PlumberRule {
                    rule_id: 0,
                    source_domain: 0,
                    dest_domain: 0,
                    event_kind: 0,
                    max_hops: 0,
                    active: false,
                }
            }; R],
            events: [const {
                PlumberEvent {
                    event_id: 0,
                    rule_id: 0,
                    source_domain: 0,
                    dest_domain: 0,
                    event_kind: 0,
                    sender_badge: 0,
                    hops: 0,
                    attrs_len: 0,
                    attrs: [0; PLUMBER_MAX_ATTRS_BYTES],
                }
            }; E],
            ref_events: [const {
                PlumberRefEvent {
                    event_id: 0,
                    rule_id: 0,
                    source_domain: 0,
                    dest_domain: 0,
                    event_kind: 0,
                    buf_slot: 0,
                    sender_badge: 0,
                    buf_offset: 0,
                    buf_len: 0,
                    hops: 0,
                }
            }; E],
            event_head: 0,
            event_len: 0,
            ref_head: 0,
            ref_len: 0,
            next_event_id: 1,
        }
    }

    #[inline(always)]
    const fn wrap_e(idx: usize) -> usize {
        if E.is_power_of_two() {
            idx & (E - 1)
        } else {
            idx % E
        }
    }

    #[inline]
    fn find_rule(&self, rule_id: u32) -> Option<PlumberRule> {
        let mut mask = self.rule_active_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.rule_ids[idx] == rule_id {
                return Some(self.rules[idx]);
            }
        }
        None
    }

    pub fn add_rule(
        &mut self,
        rule_id: u32,
        source_domain: u32,
        dest_domain: u32,
        event_kind: u16,
        max_hops: u8,
    ) -> Result<(), KernelErrorCode> {
        if rule_id == 0
            || source_domain == 0
            || dest_domain == 0
            || event_kind == 0
            || max_hops == 0
            || max_hops > PLUMBER_MAX_HOPS
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let full = if R == 64 {
            u64::MAX
        } else if R == 0 {
            0
        } else {
            (1u64 << R) - 1
        };
        let free = (!self.rule_active_mask) & full;
        if free == 0 {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let slot = free.trailing_zeros() as usize;
        self.rule_active_mask |= 1u64 << slot;
        self.rule_ids[slot] = rule_id;
        self.rules[slot] = PlumberRule {
            rule_id,
            source_domain,
            dest_domain,
            event_kind,
            max_hops,
            active: true,
        };
        Ok(())
    }

    /// Dispatch across a rule: caller identity must match source domain & non-zero badge.
    pub fn dispatch(
        &mut self,
        rule_id: u32,
        authenticated_domain: u32,
        sender_badge: u64,
        attrs: &[u8],
        input: &PlumberDispatch,
    ) -> Result<u64, KernelErrorCode> {
        if sender_badge == 0 || authenticated_domain == 0 {
            return Err(KernelErrorCode::IdentityMismatch);
        }
        let Some(rule) = self.find_rule(rule_id) else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        if rule.source_domain != authenticated_domain || rule.event_kind != input.event_kind {
            return Err(KernelErrorCode::IdentityMismatch);
        }
        if input.requires_approval || input.destructive {
            return Err(KernelErrorCode::ApprovalRequired);
        }
        let next_hop = input
            .hops_so_far
            .checked_add(1)
            .ok_or(KernelErrorCode::Overrun)?;
        if next_hop > rule.max_hops.min(PLUMBER_MAX_HOPS) {
            return Err(KernelErrorCode::Overrun);
        }
        let _ = validate_attrs(attrs)?;
        if E == 0 || self.event_len >= E {
            return Err(KernelErrorCode::BackpressureFull);
        }
        let event_id = self.next_event_id;
        self.next_event_id = self
            .next_event_id
            .checked_add(1)
            .ok_or(KernelErrorCode::ReceiptSeqOverflow)?;
        let mut event = PlumberEvent {
            event_id,
            rule_id,
            source_domain: authenticated_domain,
            dest_domain: rule.dest_domain,
            event_kind: rule.event_kind,
            sender_badge,
            hops: next_hop,
            attrs_len: attrs.len() as u16,
            ..PlumberEvent::default()
        };
        let copy_len = attrs.len().min(PLUMBER_MAX_ATTRS_BYTES);
        event.attrs[..copy_len].copy_from_slice(&attrs[..copy_len]);
        let idx = Self::wrap_e(self.event_head + self.event_len);
        self.events[idx] = event;
        self.event_len += 1;
        Ok(event_id)
    }

    /// Zero-copy high-throughput dispatch referencing a pre-registered `FixedBuf` slice.
    // ALLOW_REASON: flat zero-copy dispatch fields avoiding heap wrapper allocation.
    #[allow(clippy::too_many_arguments)]
    pub fn dispatch_ref(
        &mut self,
        rule_id: u32,
        authenticated_domain: u32,
        sender_badge: u64,
        buf_slot: u16,
        buf_offset: u32,
        buf_len: u32,
        input: &PlumberDispatch,
    ) -> Result<u64, KernelErrorCode> {
        if sender_badge == 0 || authenticated_domain == 0 {
            return Err(KernelErrorCode::IdentityMismatch);
        }
        let Some(rule) = self.find_rule(rule_id) else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        if rule.source_domain != authenticated_domain || rule.event_kind != input.event_kind {
            return Err(KernelErrorCode::IdentityMismatch);
        }
        if input.requires_approval || input.destructive {
            return Err(KernelErrorCode::ApprovalRequired);
        }
        let next_hop = input
            .hops_so_far
            .checked_add(1)
            .ok_or(KernelErrorCode::Overrun)?;
        if next_hop > rule.max_hops.min(PLUMBER_MAX_HOPS) {
            return Err(KernelErrorCode::Overrun);
        }
        if E == 0 || self.ref_len >= E {
            return Err(KernelErrorCode::BackpressureFull);
        }
        let event_id = self.next_event_id;
        self.next_event_id = self
            .next_event_id
            .checked_add(1)
            .ok_or(KernelErrorCode::ReceiptSeqOverflow)?;
        let idx = Self::wrap_e(self.ref_head + self.ref_len);
        self.ref_events[idx] = PlumberRefEvent {
            event_id,
            rule_id,
            source_domain: authenticated_domain,
            dest_domain: rule.dest_domain,
            event_kind: rule.event_kind,
            buf_slot,
            sender_badge,
            buf_offset,
            buf_len,
            hops: next_hop,
        };
        self.ref_len += 1;
        Ok(event_id)
    }

    pub fn pop_ref_event(&mut self) -> Option<PlumberRefEvent> {
        if self.ref_len == 0 || E == 0 {
            return None;
        }
        let ev = self.ref_events[self.ref_head];
        self.ref_head = Self::wrap_e(self.ref_head + 1);
        self.ref_len -= 1;
        Some(ev)
    }

    pub fn pop_event(&mut self) -> Option<PlumberEvent> {
        if self.event_len == 0 || E == 0 {
            return None;
        }
        let event = self.events[self.event_head];
        self.event_head = Self::wrap_e(self.event_head + 1);
        self.event_len -= 1;
        Some(event)
    }

    #[must_use]
    pub const fn pending(&self) -> usize {
        self.event_len
    }
}
