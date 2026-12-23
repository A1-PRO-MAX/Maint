//! Dashboard state: cached Quick audit summary, load status, and refresh gate.

use crate::backend::AuditSummary;
use crate::pages::refresh::RefreshGate;
use std::time::Instant;

#[derive(Debug, Clone, Default)]
pub struct DashboardState {
    pub audit: Option<AuditSummary>,
    pub loading: bool,
    pub error: Option<String>,
    pub last_success: Option<Instant>,
    pub pending_request: Option<u64>,
    pub gate: RefreshGate,
}

impl DashboardState {
    pub fn begin_request(&mut self, now: Instant, request_id: u64) -> bool {
        if !self.gate.begin(now) {
            return false;
        }
        self.loading = true;
        self.error = None;
        self.pending_request = Some(request_id);
        true
    }

    pub fn finish_success(&mut self, audit: AuditSummary, now: Instant) {
        self.gate.finish();
        self.loading = false;
        self.error = None;
        self.audit = Some(audit);
        self.last_success = Some(now);
        self.pending_request = None;
    }

    pub fn finish_error(&mut self, message: String) {
        self.gate.finish();
        self.loading = false;
        self.error = Some(message);
        self.pending_request = None;
    }
}
