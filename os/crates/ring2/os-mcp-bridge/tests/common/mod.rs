//! Test-only in-memory approval channel shared by bridge integration tests.

use std::collections::VecDeque;

use os_wire_proto::{ApprovalDecisionV2, ApprovalRequestV2, ApprovalTransport, ProtoError};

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
