//! `os-console`: Ring 2 `#![no_std]`, `#![forbid(unsafe_code)]` Zero-PTY typed command console,
//! redacted bounded history, isolated supervisor approval proxy, and session handle bindings.

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

pub mod approval_overlay;
pub mod approval_proxy;
pub mod console;
pub mod console_history;
pub mod highlight_predict;
pub mod idl_parse;
mod modern_local_ops;
mod modern_render;
pub mod modern_shell;
pub mod pipe_parse;
pub mod screen_model;
pub mod session_loop;
pub mod terminal_grid;
pub mod user_iface;

pub use approval_overlay::{ApprovalCardOverlay, ApprovalKeyOutcome};
pub use highlight_predict::{
    PredictionResult, PredictionViewMode, StyledTokenSpan, compute_predictions,
    format_agnoster_short_ns, highlight_input_line, is_sensitive_history_line,
};
pub use modern_shell::FullscreenModernConsole;
pub use pipe_parse::{ParsedPlan9Line, parse_plan9_pipeline};
pub use screen_model::{ConsoleScreenModel, StyledRow};
pub use session_loop::{ConsoleLoopEvent, ConsoleSessionLoop};
pub use terminal_grid::{
    DEFAULT_GRID_CELLS, DEFAULT_GRID_COLS, DEFAULT_GRID_ROWS, TerminalGridSoA,
};
