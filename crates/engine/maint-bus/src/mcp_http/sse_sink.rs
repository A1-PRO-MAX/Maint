//! Chunked HTTP/1.1 + WHATWG SSE progress stream sink for Open Bus Streamable HTTP `/mcp`.

use std::io::Write;
use std::net::TcpStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use maint_core::limits::MAX_SSE_REPLAY_EVENTS;
use maint_core::{StreamFrameKind, StreamSink};
use serde_json::{Value, json};

use crate::PushRuntimeState;

fn write_http_chunk(stream: &mut TcpStream, data: &[u8]) -> std::io::Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    write!(stream, "{:x}\r\n", data.len())?;
    stream.write_all(data)?;
    stream.write_all(b"\r\n")?;
    stream.flush()
}

pub(super) struct ChunkedSseStreamSink<'a> {
    pub(super) op_id: String,
    pub(super) seq: u64,
    pub(super) shared: &'a PushRuntimeState,
    pub(super) cancel: Arc<AtomicBool>,
    pub(super) progress_token: Option<Value>,
    pub(super) sse_writer: Option<(&'a mut TcpStream, String)>,
    pub(super) headers_written: bool,
    pub(super) io_failed: bool,
    pub(super) collected_events: Vec<String>,
}

impl ChunkedSseStreamSink<'_> {
    fn ensure_headers(&mut self) -> std::io::Result<()> {
        let Some((ref mut stream, ref hdr)) = self.sse_writer else {
            return Ok(());
        };
        if !self.headers_written {
            stream.write_all(hdr.as_bytes())?;
            stream.flush()?;
            self.headers_written = true;
        }
        Ok(())
    }

    fn write_sse_frame(&mut self, data_json: &str) {
        if self.io_failed {
            return;
        }
        if self.ensure_headers().is_err() {
            self.io_failed = true;
            self.cancel.store(true, Ordering::Release);
            return;
        }
        let Some((ref mut stream, _)) = self.sse_writer else {
            return;
        };
        let event_id = self.shared.mcp_sse_seq.fetch_add(1, Ordering::AcqRel) + 1;
        if let Ok(mut q) = self.shared.mcp_sse_replay.lock() {
            if q.len() >= MAX_SSE_REPLAY_EVENTS {
                q.pop_front();
            }
            q.push_back((event_id, data_json.to_owned()));
        }
        let frame = format!("id: {event_id}\nevent: message\ndata: {data_json}\n\n");
        if write_http_chunk(stream, frame.as_bytes()).is_err() {
            self.io_failed = true;
            self.cancel.store(true, Ordering::Release);
        }
    }

    pub(super) fn finish_with_response(&mut self, resp_json: &str, force_sse: bool) -> bool {
        if (!self.headers_written && !force_sse) || self.sse_writer.is_none() || self.io_failed {
            return self.headers_written;
        }
        self.write_sse_frame(resp_json);
        if self.io_failed {
            return true;
        }
        if let Some((ref mut stream, _)) = self.sse_writer {
            let _ = stream.write_all(b"0\r\n\r\n");
            let _ = stream.flush();
        }
        true
    }
}

impl StreamSink for ChunkedSseStreamSink<'_> {
    fn op_id(&self) -> &str {
        &self.op_id
    }

    fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.saturating_add(1);
        self.seq
    }

    fn emit_frame_value(
        &mut self,
        kind: StreamFrameKind,
        payload: &Value,
    ) -> maint_core::Result<()> {
        if kind == StreamFrameKind::Progress
            && (self.sse_writer.is_some() || self.progress_token.is_some())
        {
            let mut clean = payload.clone();
            maint_core::redact_json_value(&mut clean);
            let mut params = json!({
                "progress": clean.get("progress").cloned().unwrap_or(json!(0)),
                "total": clean.get("total").cloned().unwrap_or(json!(1)),
                "message": clean.get("message").cloned().unwrap_or(json!("")),
            });
            if let Some(ref tok) = self.progress_token
                && let Some(obj) = params.as_object_mut()
            {
                obj.insert("progressToken".to_owned(), tok.clone());
            }
            let notif = json!({
                "jsonrpc": "2.0",
                "method": "notifications/progress",
                "params": params,
            });
            if let Ok(line) = serde_json::to_string(&notif) {
                if self.sse_writer.is_some() && self.progress_token.is_some() {
                    self.write_sse_frame(&line);
                } else {
                    self.collected_events.push(line);
                }
            }
        }
        Ok(())
    }

    fn should_cancel(&self) -> bool {
        self.io_failed || self.cancel.load(Ordering::Acquire)
    }
}
