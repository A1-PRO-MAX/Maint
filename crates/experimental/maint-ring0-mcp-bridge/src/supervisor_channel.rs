//! Host supervisor channel + isolated in-memory approval transport (D7 agent separation).

use std::collections::VecDeque;

use maint_ring0_wire_proto::{
    ApprovalDecisionV2, ApprovalRequestV2, ApprovalTransport, ProtoError,
};

/// Supervisor-side approval channel. Requests submitted by the bridge land in
/// `pending_for_supervisor`; supervisor decisions arrive via `submit_decision` and are
/// returned to the bridge by [`ApprovalTransport::poll_decision`].
///
/// This channel is deliberately distinct from the agent transport and can only be created
/// with an explicit approval endpoint badge; the agent router never holds it.
#[derive(Debug, Default)]
pub struct HostSupervisorChannel {
    connected: bool,
    approval_endpoint_badge: u64,
    pending_for_supervisor: VecDeque<ApprovalRequestV2>,
    supervisor_decisions: VecDeque<ApprovalDecisionV2>,
    outbound_decisions: VecDeque<ApprovalDecisionV2>,
    max_queue: usize,
}

impl HostSupervisorChannel {
    /// Construct a channel bound to a dedicated non-zero approval endpoint badge.
    #[must_use]
    pub fn new(approval_endpoint_badge: u64) -> Self {
        Self {
            connected: approval_endpoint_badge != 0,
            approval_endpoint_badge,
            pending_for_supervisor: VecDeque::new(),
            supervisor_decisions: VecDeque::new(),
            outbound_decisions: VecDeque::new(),
            max_queue: 64,
        }
    }

    /// Simulate link loss (elicitation must no longer be advertised / decisions refused).
    pub fn set_connected(&mut self, connected: bool) {
        self.connected = connected;
    }

    #[must_use]
    pub const fn approval_endpoint_badge(&self) -> u64 {
        self.approval_endpoint_badge
    }

    /// Supervisor UI consumes the next pending approval request.
    pub fn next_pending_request(&mut self) -> Option<ApprovalRequestV2> {
        self.pending_for_supervisor.pop_front()
    }

    /// Supervisor UI submits a decision on the approval channel (requires live channel +
    /// matching approver badge; agent callers cannot reach this method).
    pub fn submit_decision(&mut self, decision: ApprovalDecisionV2) -> Result<(), ProtoError> {
        decision.validate()?;
        if !self.connected || self.approval_endpoint_badge == 0 {
            return Err(ProtoError::NotInitialized);
        }
        if decision.approver_badge != self.approval_endpoint_badge {
            return Err(ProtoError::ApprovalMalformed("approver badge mismatch"));
        }
        if self.supervisor_decisions.len() >= self.max_queue {
            return Err(ProtoError::NotInitialized);
        }
        self.supervisor_decisions.push_back(decision);
        Ok(())
    }

    /// Drain decisions forwarded by the bridge to the kernel approval endpoint.
    pub fn take_outbound_decisions(&mut self) -> Vec<ApprovalDecisionV2> {
        self.outbound_decisions.drain(..).collect()
    }

    #[must_use]
    pub fn pending_request_count(&self) -> usize {
        self.pending_for_supervisor.len()
    }
}

impl ApprovalTransport for HostSupervisorChannel {
    fn is_connected(&self) -> bool {
        self.connected && self.approval_endpoint_badge != 0
    }

    fn send_request(&mut self, request: &ApprovalRequestV2) -> Result<(), ProtoError> {
        request.validate()?;
        if !self.is_connected() {
            return Err(ProtoError::NotInitialized);
        }
        if self.pending_for_supervisor.len() >= self.max_queue {
            return Err(ProtoError::NotInitialized);
        }
        self.pending_for_supervisor.push_back(request.clone());
        Ok(())
    }

    fn poll_decision(&mut self) -> Result<Option<ApprovalDecisionV2>, ProtoError> {
        Ok(self.supervisor_decisions.pop_front())
    }

    fn send_decision(&mut self, decision: &ApprovalDecisionV2) -> Result<(), ProtoError> {
        decision.validate()?;
        if !self.is_connected() {
            return Err(ProtoError::NotInitialized);
        }
        if self.outbound_decisions.len() >= self.max_queue {
            return Err(ProtoError::NotInitialized);
        }
        self.outbound_decisions.push_back(decision.clone());
        Ok(())
    }
}

/// Standalone in-memory approval transport (host/test harness) with explicit connected flag.
#[derive(Debug, Default)]
pub struct InMemoryApprovalChannel {
    connected: bool,
    requests: Vec<ApprovalRequestV2>,
    decisions: VecDeque<ApprovalDecisionV2>,
}

impl InMemoryApprovalChannel {
    #[must_use]
    pub fn new(connected: bool) -> Self {
        Self {
            connected,
            requests: Vec::new(),
            decisions: VecDeque::new(),
        }
    }

    pub fn push_decision(&mut self, decision: ApprovalDecisionV2) {
        self.decisions.push_back(decision);
    }

    #[must_use]
    pub fn requests(&self) -> &[ApprovalRequestV2] {
        &self.requests
    }
}

impl ApprovalTransport for InMemoryApprovalChannel {
    fn is_connected(&self) -> bool {
        self.connected
    }

    fn send_request(&mut self, request: &ApprovalRequestV2) -> Result<(), ProtoError> {
        request.validate()?;
        if !self.connected {
            return Err(ProtoError::NotInitialized);
        }
        self.requests.push(request.clone());
        Ok(())
    }

    fn poll_decision(&mut self) -> Result<Option<ApprovalDecisionV2>, ProtoError> {
        Ok(self.decisions.pop_front())
    }

    fn send_decision(&mut self, decision: &ApprovalDecisionV2) -> Result<(), ProtoError> {
        decision.validate()?;
        Ok(())
    }
}
