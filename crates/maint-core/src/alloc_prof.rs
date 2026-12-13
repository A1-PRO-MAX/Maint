//! Pure-Rust, zero-dependency DHAT-v2-compatible heap allocation profiler (gated behind `alloc-prof`).
//! Never enabled in production binaries (`maint-win32::pe_audit` rejects `MAINT_DHAT_OUT` / `dhat-heap.json` markers).

use crate::sync::write_atomic_utf8;
use serde::Serialize;
use std::alloc::{GlobalAlloc, Layout, System};
use std::backtrace::Backtrace;
use std::cell::Cell;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::Instant;

fn lock_unpoisoned<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

static PROF_ACTIVE: AtomicBool = AtomicBool::new(false);
static PROF_STATE: OnceLock<Mutex<HeapProfState>> = OnceLock::new();

thread_local! {
    // ALLOW_REASON: clippy false-positive on `thread_local!` `const { ... }` initializer.
    #[allow(clippy::missing_const_for_thread_local)]
    static IN_ALLOC_HOOK: Cell<bool> = const { Cell::new(false) };
}

struct PpStats {
    total_bytes: u64,
    total_blocks: u64,
    max_bytes: u64,
    max_blocks: u64,
    curr_bytes: u64,
    curr_blocks: u64,
    frames: Vec<usize>,
}

struct HeapProfState {
    started: Instant,
    curr_live_bytes: u64,
    max_live_bytes: u64,
    frame_table: Vec<String>,
    frame_index: HashMap<String, usize>,
    stack_index: HashMap<Vec<usize>, usize>,
    pps: Vec<PpStats>,
    live_ptrs: HashMap<usize, (usize, usize)>,
}

impl HeapProfState {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            curr_live_bytes: 0,
            max_live_bytes: 0,
            frame_table: vec!["[root]".to_owned()],
            frame_index: HashMap::new(),
            stack_index: HashMap::new(),
            pps: Vec::new(),
            live_ptrs: HashMap::new(),
        }
    }

    fn intern_frame(&mut self, sym: String) -> usize {
        if let Some(&id) = self.frame_index.get(&sym) {
            return id;
        }
        let id = self.frame_table.len();
        self.frame_table.push(sym.clone());
        self.frame_index.insert(sym, id);
        id
    }

    fn record_alloc(&mut self, ptr: usize, size: usize, frames_raw: Vec<String>) {
        if ptr == 0 {
            return;
        }
        let mut frame_ids = Vec::with_capacity(frames_raw.len());
        for f in frames_raw {
            frame_ids.push(self.intern_frame(f));
        }
        if frame_ids.is_empty() {
            frame_ids.push(0);
        }
        let pp_idx = if let Some(&idx) = self.stack_index.get(&frame_ids) {
            idx
        } else {
            let idx = self.pps.len();
            self.stack_index.insert(frame_ids.clone(), idx);
            self.pps.push(PpStats {
                total_bytes: 0,
                total_blocks: 0,
                max_bytes: 0,
                max_blocks: 0,
                curr_bytes: 0,
                curr_blocks: 0,
                frames: frame_ids,
            });
            idx
        };

        let sz = size as u64;
        if let Some(pp) = self.pps.get_mut(pp_idx) {
            pp.total_bytes = pp.total_bytes.saturating_add(sz);
            pp.total_blocks = pp.total_blocks.saturating_add(1);
            pp.curr_bytes = pp.curr_bytes.saturating_add(sz);
            pp.curr_blocks = pp.curr_blocks.saturating_add(1);
            pp.max_bytes = pp.max_bytes.max(pp.curr_bytes);
            pp.max_blocks = pp.max_blocks.max(pp.curr_blocks);
        }
        self.curr_live_bytes = self.curr_live_bytes.saturating_add(sz);
        self.max_live_bytes = self.max_live_bytes.max(self.curr_live_bytes);
        self.live_ptrs.insert(ptr, (pp_idx, size));
    }

    fn record_dealloc(&mut self, ptr: usize) {
        if ptr == 0 {
            return;
        }
        if let Some((pp_idx, sz)) = self.live_ptrs.remove(&ptr) {
            let sz_u64 = sz as u64;
            self.curr_live_bytes = self.curr_live_bytes.saturating_sub(sz_u64);
            if let Some(pp) = self.pps.get_mut(pp_idx) {
                pp.curr_bytes = pp.curr_bytes.saturating_sub(sz_u64);
                pp.curr_blocks = pp.curr_blocks.saturating_sub(1);
            }
        }
    }
}

fn state_lock() -> &'static Mutex<HeapProfState> {
    PROF_STATE.get_or_init(|| Mutex::new(HeapProfState::new()))
}

fn capture_trimmed_frames() -> Vec<String> {
    let bt = Backtrace::force_capture();
    let rendered = bt.to_string();
    let mut frames = Vec::with_capacity(16);
    for line in rendered.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("at ") {
            if trimmed.starts_with("at ") {
                if let Some(last) = frames.last_mut() {
                    let loc = trimmed.trim_start_matches("at ").trim();
                    *last = format!("{last} ({loc})");
                }
            }
            continue;
        }
        let clean = trimmed
            .split_once(':')
            .map_or(trimmed, |(_, rest)| rest.trim())
            .trim();
        if clean.is_empty()
            || clean.contains("alloc_prof::")
            || clean.contains("alloc_prof.rs")
            || clean.contains("capture_trimmed_frames")
            || clean.contains("backtrace_rs::")
            || clean.contains("std::backtrace::")
            || clean.contains("__rust_alloc")
            || clean.contains("alloc::alloc::")
            || clean.starts_with("alloc (")
            || clean.starts_with("alloc_zeroed (")
            || clean.starts_with("realloc (")
        {
            continue;
        }
        frames.push(clean.to_owned());
        if frames.len() >= 16 {
            break;
        }
    }
    frames
}

fn run_in_hook(f: impl FnOnce(&mut HeapProfState)) {
    if !PROF_ACTIVE.load(Ordering::Acquire) {
        return;
    }
    let entered = IN_ALLOC_HOOK.with(|flag| {
        if flag.get() {
            false
        } else {
            flag.set(true);
            true
        }
    });
    if !entered {
        return;
    }
    let mut guard = lock_unpoisoned(state_lock());
    f(&mut guard);
    drop(guard);
    IN_ALLOC_HOOK.with(|flag| flag.set(false));
}

/// Global allocator wrapper recording allocation stacks into a DHAT-v2 JSON session.
pub struct DhatSystemAlloc;

// SAFETY: Every allocator operation delegates directly to `std::alloc::System` with identical layout/pointer invariants,
// while recording statistics only when `IN_ALLOC_HOOK` guarantees non-reentrant execution.
unsafe impl GlobalAlloc for DhatSystemAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Caller guarantees non-zero layout size and valid alignment for `System::alloc`.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() && PROF_ACTIVE.load(Ordering::Relaxed) {
            let frames = IN_ALLOC_HOOK.with(|flag| {
                if flag.get() {
                    None
                } else {
                    flag.set(true);
                    let f = capture_trimmed_frames();
                    flag.set(false);
                    Some(f)
                }
            });
            if let Some(frames) = frames {
                run_in_hook(|st| st.record_alloc(ptr as usize, layout.size(), frames));
            }
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if !ptr.is_null() && PROF_ACTIVE.load(Ordering::Relaxed) {
            run_in_hook(|st| st.record_dealloc(ptr as usize));
        }
        // SAFETY: Caller guarantees `ptr` was allocated by `System` with `layout`.
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Caller guarantees valid layout for `System::alloc_zeroed`.
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() && PROF_ACTIVE.load(Ordering::Relaxed) {
            let frames = IN_ALLOC_HOOK.with(|flag| {
                if flag.get() {
                    None
                } else {
                    flag.set(true);
                    let f = capture_trimmed_frames();
                    flag.set(false);
                    Some(f)
                }
            });
            if let Some(frames) = frames {
                run_in_hook(|st| st.record_alloc(ptr as usize, layout.size(), frames));
            }
        }
        ptr
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if !ptr.is_null() && PROF_ACTIVE.load(Ordering::Relaxed) {
            run_in_hook(|st| st.record_dealloc(ptr as usize));
        }
        // SAFETY: Caller guarantees `ptr` was allocated with `layout` and `new_size` is valid.
        let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !new_ptr.is_null() && PROF_ACTIVE.load(Ordering::Relaxed) {
            let frames = IN_ALLOC_HOOK.with(|flag| {
                if flag.get() {
                    None
                } else {
                    flag.set(true);
                    let f = capture_trimmed_frames();
                    flag.set(false);
                    Some(f)
                }
            });
            if let Some(frames) = frames {
                run_in_hook(|st| st.record_alloc(new_ptr as usize, new_size, frames));
            }
        }
        new_ptr
    }
}

#[derive(Serialize)]
struct DhatPpJson {
    tb: u64,
    tbk: u64,
    mb: u64,
    mbk: u64,
    gb: u64,
    gbk: u64,
    eb: u64,
    ebk: u64,
    fs: Vec<usize>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DhatDocV2 {
    dhat_file_version: u32,
    mode: &'static str,
    verb: &'static str,
    bklt: bool,
    bkacc: bool,
    tu: &'static str,
    #[serde(rename = "Mtu")]
    mtu: &'static str,
    tuth: u32,
    cmd: String,
    pid: u32,
    tg: u64,
    te: u64,
    pps: Vec<DhatPpJson>,
    ftbl: Vec<String>,
}

/// RAII session guard activating heap recording and writing `dhat-heap.json` on drop.
pub struct DhatSessionGuard {
    out_path: PathBuf,
}

impl DhatSessionGuard {
    /// Activate heap profiling targeting `MAINT_DHAT_OUT` (default: `dhat-heap.json`).
    #[must_use]
    pub fn from_env() -> Self {
        let out_path = std::env::var_os("MAINT_DHAT_OUT")
            .filter(|v| !v.is_empty())
            .map_or_else(|| PathBuf::from("dhat-heap.json"), PathBuf::from);
        {
            let mut st = lock_unpoisoned(state_lock());
            *st = HeapProfState::new();
        }
        PROF_ACTIVE.store(true, Ordering::Release);
        Self { out_path }
    }

    /// Flush the captured heap profile to disk immediately.
    pub fn flush(&self) {
        PROF_ACTIVE.store(false, Ordering::Release);
        let (doc_json, out_path) = IN_ALLOC_HOOK.with(|flag| {
            flag.set(true);
            let st = lock_unpoisoned(state_lock());
            let elapsed_us = st.started.elapsed().as_micros() as u64;
            let mut pps: Vec<DhatPpJson> = st
                .pps
                .iter()
                .map(|p| DhatPpJson {
                    tb: p.total_bytes,
                    tbk: p.total_blocks,
                    mb: p.max_bytes,
                    mbk: p.max_blocks,
                    gb: p.curr_bytes,
                    gbk: p.curr_blocks,
                    eb: p.curr_bytes,
                    ebk: p.curr_blocks,
                    fs: p.frames.clone(),
                })
                .collect();
            pps.sort_by(|a, b| b.tb.cmp(&a.tb).then_with(|| b.tbk.cmp(&a.tbk)));
            let cmd = std::env::args().collect::<Vec<_>>().join(" ");
            let doc = DhatDocV2 {
                dhat_file_version: 2,
                mode: "heap",
                verb: "allocated",
                bklt: true,
                bkacc: false,
                tu: "us",
                mtu: "s",
                tuth: 10,
                cmd,
                pid: std::process::id(),
                tg: elapsed_us / 2,
                te: elapsed_us,
                pps,
                ftbl: st.frame_table.clone(),
            };
            let serialized = crate::to_pretty_json(&doc).ok();
            drop(st);
            flag.set(false);
            (serialized, self.out_path.clone())
        });
        if let Some(raw) = doc_json {
            let _ = write_atomic_utf8(&out_path, &format!("{raw}\n"));
        }
    }
}

impl Drop for DhatSessionGuard {
    fn drop(&mut self) {
        self.flush();
    }
}
