//! In-memory stream sink collector for tests.

use maint_core::error::Result;
use maint_core::redaction::redact_json_value;
use maint_core::stream::{OwnedNdjsonFrameV1, STREAM_SCHEMA_V1, StreamFrameKind, StreamSink};
use serde_json::Value;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Debug, Default)]
pub struct VecStreamSink {
    pub frames: Vec<OwnedNdjsonFrameV1>,
    op_id: String,
    seq: u64,
    cancel_flag: Option<Arc<AtomicBool>>,
}

impl VecStreamSink {
    #[must_use]
    pub fn new(op_id: impl Into<String>) -> Self {
        Self {
            frames: Vec::new(),
            op_id: op_id.into(),
            seq: 0,
            cancel_flag: None,
        }
    }

    #[must_use]
    pub fn with_cancel_flag(mut self, flag: Arc<AtomicBool>) -> Self {
        self.cancel_flag = Some(flag);
        self
    }
}

impl StreamSink for VecStreamSink {
    fn op_id(&self) -> &str {
        &self.op_id
    }

    fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.saturating_add(1);
        self.seq
    }

    fn emit_frame_value(&mut self, kind: StreamFrameKind, payload: &Value) -> Result<()> {
        let seq = self.next_seq();
        let mut clean = payload.clone();
        redact_json_value(&mut clean);
        self.frames.push(OwnedNdjsonFrameV1 {
            schema: STREAM_SCHEMA_V1.to_owned(),
            frame: kind,
            seq,
            ts: maint_core::now_iso_utc(),
            op_id: self.op_id.clone(),
            payload: clean,
        });
        Ok(())
    }

    fn should_cancel(&self) -> bool {
        self.cancel_flag
            .as_ref()
            .is_some_and(|f| f.load(Ordering::Acquire))
    }
}
