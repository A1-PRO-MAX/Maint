//! Lightweight MaintDesk-owned JSON-lines log.
//!
//! Only lifecycle and redacted JSON-RPC summaries are written; request arguments and results are
//! never logged. The log lives under MaintDesk's own data directory, never in Maint's log tree.

use super::settings::desk_data_dir;
use serde_json::json;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// Directory under the MaintDesk data root for UI-side logs.
pub const LOG_DIR_NAME: &str = "logs";
/// MaintDesk application log file name.
pub const LOG_FILE_NAME: &str = "maint-desk.log";
const MAX_LOG_BYTES: u64 = 2 * 1024 * 1024;
const MAX_MESSAGE_CHARS: usize = 2048;

/// Cloneable, thread-safe handle to the MaintDesk log file.
#[derive(Clone, Debug)]
pub struct DeskLogger {
    path: PathBuf,
    lock: Arc<Mutex<()>>,
}

impl DeskLogger {
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            lock: Arc::new(Mutex::new(())),
        }
    }

    /// Logger at the default MaintDesk log path.
    #[must_use]
    pub fn default_logger() -> Self {
        Self::new(default_log_path())
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        self.path.as_path()
    }

    pub fn info(&self, event: &str, message: &str) {
        self.write("info", event, message);
    }

    pub fn warn(&self, event: &str, message: &str) {
        self.write("warn", event, message);
    }

    pub fn error(&self, event: &str, message: &str) {
        self.write("error", event, message);
    }

    fn write(&self, level: &str, event: &str, message: &str) {
        let Ok(_guard) = self.lock.lock() else {
            return;
        };
        let _ = write_log_line(&self.path, level, event, message);
    }
}

/// Default MaintDesk log file path.
#[must_use]
pub fn default_log_path() -> PathBuf {
    desk_data_dir().join(LOG_DIR_NAME).join(LOG_FILE_NAME)
}

fn write_log_line(path: &Path, level: &str, event: &str, message: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    if fs::metadata(path).is_ok_and(|metadata| metadata.len() > MAX_LOG_BYTES) {
        let rotated = path.with_extension("log.1");
        let _ = fs::remove_file(&rotated);
        let _ = fs::rename(path, &rotated);
    }
    let timestamp_unix_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    let mut line = serde_json::to_vec(&json!({
        "timestampUnixSecs": timestamp_unix_secs,
        "level": level,
        "event": event,
        "message": sanitize_message(message),
    }))
    .map_err(std::io::Error::other)?;
    line.push(b'\n');
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    file.write_all(&line)?;
    file.flush()
}

fn sanitize_message(message: &str) -> String {
    message
        .chars()
        .map(|character| match character {
            '\n' | '\r' | '\t' => ' ',
            other => other,
        })
        .take(MAX_MESSAGE_CHARS)
        .collect()
}
