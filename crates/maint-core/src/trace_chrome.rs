//! Pure-Rust Chrome Trace Event JSON recorder (gated behind `trace-chrome`).
//! Never enabled in production binaries (`maint-win32::pe_audit` rejects `MAINT_TRACE_OUT` markers).

use crate::sync::write_atomic_utf8;
use serde::Serialize;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::Instant;

fn lock_unpoisoned<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

static TRACE_ACTIVE: AtomicBool = AtomicBool::new(false);
static TRACE_EVENTS: OnceLock<Mutex<TraceBuffer>> = OnceLock::new();

#[derive(Serialize)]
struct TraceEventJson<'a> {
    name: &'a str,
    cat: &'a str,
    ph: &'static str,
    ts: u64,
    dur: u64,
    pid: u32,
    tid: u64,
}

#[derive(Clone)]
struct RecordedSpan {
    name: String,
    cat: String,
    ts_us: u64,
    dur_us: u64,
    tid: u64,
}

struct TraceBuffer {
    started: Instant,
    events: Vec<RecordedSpan>,
}

impl TraceBuffer {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            events: Vec::with_capacity(256),
        }
    }
}

fn trace_buf() -> &'static Mutex<TraceBuffer> {
    TRACE_EVENTS.get_or_init(|| Mutex::new(TraceBuffer::new()))
}

fn current_tid_u64() -> u64 {
    let tid = std::thread::current().id();
    let s = format!("{tid:?}");
    s.trim_start_matches("ThreadId(")
        .trim_end_matches(')')
        .parse::<u64>()
        .unwrap_or(1)
}

/// Record a completed duration span (`ph: "X"`) when `trace-chrome` is active.
pub fn record_span(name: &str, cat: &str, start: Instant) {
    if !TRACE_ACTIVE.load(Ordering::Acquire) {
        return;
    }
    let dur_us = start.elapsed().as_micros() as u64;
    let mut guard = lock_unpoisoned(trace_buf());
    let start_us = start
        .checked_duration_since(guard.started)
        .map_or(0, |d| d.as_micros() as u64);
    guard.events.push(RecordedSpan {
        name: name.to_owned(),
        cat: cat.to_owned(),
        ts_us: start_us,
        dur_us,
        tid: current_tid_u64(),
    });
}

/// RAII duration span guard emitted on drop.
pub struct ChromeSpan {
    name: &'static str,
    cat: &'static str,
    start: Instant,
}

impl ChromeSpan {
    #[must_use]
    pub fn enter(name: &'static str, cat: &'static str) -> Self {
        Self {
            name,
            cat,
            start: Instant::now(),
        }
    }
}

impl Drop for ChromeSpan {
    fn drop(&mut self) {
        record_span(self.name, self.cat, self.start);
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ChromeTraceDoc<'a> {
    trace_events: Vec<TraceEventJson<'a>>,
    display_time_unit: &'static str,
}

/// RAII trace session guard writing `trace-chrome.json` (or `MAINT_TRACE_OUT`) on drop.
pub struct ChromeTraceGuard {
    out_path: PathBuf,
}

impl ChromeTraceGuard {
    #[must_use]
    pub fn from_env() -> Self {
        let out_path = std::env::var_os("MAINT_TRACE_OUT")
            .filter(|v| !v.is_empty())
            .map_or_else(|| PathBuf::from("trace-chrome.json"), PathBuf::from);
        {
            let mut guard = lock_unpoisoned(trace_buf());
            *guard = TraceBuffer::new();
        }
        TRACE_ACTIVE.store(true, Ordering::Release);
        Self { out_path }
    }

    pub fn flush(&self) {
        TRACE_ACTIVE.store(false, Ordering::Release);
        let guard = lock_unpoisoned(trace_buf());
        let pid = std::process::id();
        let events: Vec<TraceEventJson<'_>> = guard
            .events
            .iter()
            .map(|e| TraceEventJson {
                name: &e.name,
                cat: &e.cat,
                ph: "X",
                ts: e.ts_us,
                dur: e.dur_us,
                pid,
                tid: e.tid,
            })
            .collect();
        let doc = ChromeTraceDoc {
            trace_events: events,
            display_time_unit: "ms",
        };
        if let Ok(json) = crate::to_pretty_json(&doc) {
            let _ = write_atomic_utf8(&self.out_path, &format!("{json}\n"));
        }
    }
}

impl Drop for ChromeTraceGuard {
    fn drop(&mut self) {
        self.flush();
    }
}
