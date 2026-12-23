//! Reports state indexed by the five v5.0.0 telemetry categories.

use crate::backend::TelemetryKind;
use crate::pages::refresh::RefreshGate;
use serde_json::Value;
use std::time::Instant;

fn kind_index(kind: TelemetryKind) -> usize {
    match kind {
        TelemetryKind::Digest => 0,
        TelemetryKind::Logs => 1,
        TelemetryKind::StorageReclaim => 2,
        TelemetryKind::MemoryFileCache => 3,
        TelemetryKind::Sessions => 4,
    }
}

#[derive(Debug, Clone, Default)]
pub struct ReportEntry {
    pub payload: Option<Value>,
    pub loading: bool,
    pub error: Option<String>,
    pub last_success: Option<Instant>,
    pub pending_request: Option<u64>,
    pub gate: RefreshGate,
}

impl ReportEntry {
    pub fn begin_request(&mut self, now: Instant, request_id: u64) -> bool {
        if !self.gate.begin(now) {
            return false;
        }
        self.loading = true;
        self.error = None;
        self.pending_request = Some(request_id);
        true
    }

    pub fn finish_success(&mut self, payload: Value, now: Instant) {
        self.gate.finish();
        self.loading = false;
        self.error = None;
        self.payload = Some(payload);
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

#[derive(Debug, Clone)]
pub struct ReportsState {
    pub selected: TelemetryKind,
    entries: [ReportEntry; 5],
}

impl Default for ReportsState {
    fn default() -> Self {
        Self {
            selected: TelemetryKind::Digest,
            entries: std::array::from_fn(|_| ReportEntry::default()),
        }
    }
}

impl ReportsState {
    #[must_use]
    pub fn selected_entry(&self) -> &ReportEntry {
        &self.entries[kind_index(self.selected)]
    }

    #[must_use]
    pub fn selected_entry_mut(&mut self) -> &mut ReportEntry {
        &mut self.entries[kind_index(self.selected)]
    }

    #[must_use]
    pub fn entry(&self, kind: TelemetryKind) -> &ReportEntry {
        &self.entries[kind_index(kind)]
    }

    pub fn begin_request(&mut self, kind: TelemetryKind, now: Instant, request_id: u64) -> bool {
        self.entries[kind_index(kind)].begin_request(now, request_id)
    }

    pub fn kind_for_request(&self, request_id: u64) -> Option<TelemetryKind> {
        TelemetryKind::ALL
            .into_iter()
            .find(|kind| self.entries[kind_index(*kind)].pending_request == Some(request_id))
    }

    pub fn finish_success(&mut self, kind: TelemetryKind, payload: Value, now: Instant) {
        self.entries[kind_index(kind)].finish_success(payload, now);
    }

    pub fn finish_error(&mut self, kind: TelemetryKind, message: String) {
        self.entries[kind_index(kind)].finish_error(message);
    }
}
