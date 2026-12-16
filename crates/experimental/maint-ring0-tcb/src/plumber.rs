//! Typed Plan 9 plumber router: authenticated badge identity, bounded TLV attributes,
//! hop limit, event throttling, and no automatic approval.

use maint_ring0_abi::error::KernelErrorCode;

pub const PLUMBER_MAX_HOPS: u8 = 8;
pub const PLUMBER_MAX_ATTRS_BYTES: usize = 64;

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

/// Validate length-prefixed plumber attributes (`[u16 tag][u16 len][value]...`).
pub fn validate_attrs(bytes: &[u8]) -> Result<usize, KernelErrorCode> {
    if bytes.len() > PLUMBER_MAX_ATTRS_BYTES {
        return Err(KernelErrorCode::InvalidLength);
    }
    let mut pos = 0usize;
    let mut items = 0usize;
    let mut last_tag = 0u16;
    while pos < bytes.len() {
        let Some(header) = bytes.get(pos..pos + 4) else {
            return Err(KernelErrorCode::InvalidLength);
        };
        let tag = u16::from_le_bytes([header[0], header[1]]);
        let len = usize::from(u16::from_le_bytes([header[2], header[3]]));
        if tag == 0 || (items > 0 && tag <= last_tag) {
            return Err(KernelErrorCode::InvalidField);
        }
        pos += 4;
        let Some(_value) =
            bytes.get(pos..pos.checked_add(len).ok_or(KernelErrorCode::InvalidLength)?)
        else {
            return Err(KernelErrorCode::InvalidLength);
        };
        pos += len;
        last_tag = tag;
        items += 1;
        if items > 16 {
            return Err(KernelErrorCode::InvalidLength);
        }
    }
    Ok(items)
}

#[derive(Debug, Clone)]
pub struct PlumberRouter<const R: usize, const E: usize> {
    rules: [PlumberRule; R],
    events: [PlumberEvent; E],
    event_head: usize,
    event_len: usize,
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
        Self {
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
            event_head: 0,
            event_len: 0,
            next_event_id: 1,
        }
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
        let Some(slot) = self.rules.iter_mut().find(|r| !r.active) else {
            return Err(KernelErrorCode::QuotaExceeded);
        };
        *slot = PlumberRule {
            rule_id,
            source_domain,
            dest_domain,
            event_kind,
            max_hops,
            active: true,
        };
        Ok(())
    }

    /// Dispatch across a rule: caller identity must match the rule source domain and a
    /// non-zero kernel-authenticated badge. Approval-requiring events are never auto-approved.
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
        let Some(rule) = self
            .rules
            .iter()
            .find(|r| r.active && r.rule_id == rule_id)
            .copied()
        else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        if rule.source_domain != authenticated_domain || rule.event_kind != input.event_kind {
            return Err(KernelErrorCode::IdentityMismatch);
        }
        if input.requires_approval || input.destructive {
            // Plumber only routes events; approval is exclusively a human/approval-channel act.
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
        let idx = (self.event_head + self.event_len) % E;
        self.events[idx] = event;
        self.event_len += 1;
        Ok(event_id)
    }

    pub fn pop_event(&mut self) -> Option<PlumberEvent> {
        if self.event_len == 0 || E == 0 {
            return None;
        }
        let event = self.events[self.event_head];
        self.event_head = (self.event_head + 1) % E;
        self.event_len -= 1;
        Some(event)
    }

    #[must_use]
    pub const fn pending(&self) -> usize {
        self.event_len
    }
}
