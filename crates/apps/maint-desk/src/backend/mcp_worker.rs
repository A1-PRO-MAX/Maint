//! Lifecycle of the resident Maint stdio MCP worker process.

use super::settings::DeskSettings;
use maint_core::config::catalog::BIN_MAINT_EXE;
use std::ffi::OsString;
use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

/// Environment override pointing at the `maint.exe` to launch.
pub const MAINT_EXE_ENV: &str = "MAINT_EXE";

const SHUTDOWN_GRACE: Duration = Duration::from_secs(2);
const SHUTDOWN_POLL: Duration = Duration::from_millis(10);

/// How to launch the resident Maint stdio MCP worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerConfig {
    pub maint_exe: PathBuf,
    /// Explicit `--home` for the worker; `None` lets Maint resolve its own default.
    pub home: Option<PathBuf>,
    /// Explicit `--out-dir` for the worker; `None` lets Maint resolve its own default.
    pub out_dir: Option<PathBuf>,
}

impl WorkerConfig {
    /// Build a config for an explicit engine binary; paths are left to Maint's own resolution.
    #[must_use]
    pub fn new(maint_exe: impl Into<PathBuf>) -> Self {
        Self {
            maint_exe: maint_exe.into(),
            home: None,
            out_dir: None,
        }
    }

    /// Set the explicit Maint home passed to the worker as `--home`.
    #[must_use]
    pub fn with_home(mut self, home: impl Into<PathBuf>) -> Self {
        self.home = Some(home.into());
        self
    }

    /// Set the explicit Maint output directory passed to the worker as `--out-dir`.
    #[must_use]
    pub fn with_out_dir(mut self, out_dir: impl Into<PathBuf>) -> Self {
        self.out_dir = Some(out_dir.into());
        self
    }

    /// Locate the engine binary for the desktop app.
    ///
    /// # Errors
    ///
    /// Returns [`WorkerError::MaintExeNotFound`] when no `maint.exe` candidate exists.
    pub fn discover() -> Result<Self, WorkerError> {
        let settings = DeskSettings::load_default();
        Self::discover_with_settings(&settings)
    }

    /// Resolve the worker from explicit desktop settings.
    ///
    /// # Errors
    ///
    /// Returns [`WorkerError::MaintExeNotFound`] when no engine binary candidate exists.
    pub fn discover_with_settings(settings: &DeskSettings) -> Result<Self, WorkerError> {
        let engine_path = settings
            .engine_path
            .as_deref()
            .filter(|path| !path.as_os_str().is_empty());
        let maint_exe =
            locate_maint_exe_with_engine_path(engine_path).ok_or(WorkerError::MaintExeNotFound)?;
        Ok(Self {
            maint_exe,
            home: settings
                .home
                .clone()
                .filter(|path| !path.as_os_str().is_empty()),
            out_dir: settings
                .out_dir
                .clone()
                .filter(|path| !path.as_os_str().is_empty()),
        })
    }

    fn arguments(&self) -> Vec<OsString> {
        let mut args = Vec::new();
        if let Some(home) = &self.home {
            args.push(OsString::from("--home"));
            args.push(home.as_os_str().to_owned());
        }
        if let Some(out_dir) = &self.out_dir {
            args.push(OsString::from("--out-dir"));
            args.push(out_dir.as_os_str().to_owned());
        }
        args.extend(
            ["mcp-serve", "--profile", "full", "--transport", "stdio"]
                .into_iter()
                .map(OsString::from),
        );
        args
    }
}

/// Find the Maint engine binary without searching the filesystem broadly.
///
/// Order: `MAINT_EXE`, `<app dir>/bin/maint.exe`, the user settings `enginePath`, then
/// `<app dir>/maint.exe`. The last candidate covers a development build where both binaries live
/// in the same target directory.
#[must_use]
pub fn locate_maint_exe() -> Option<PathBuf> {
    let settings = DeskSettings::load_default();
    locate_maint_exe_with_engine_path(settings.engine_path.as_deref())
}

/// Find the engine binary using an explicit user-configured path candidate.
#[must_use]
pub fn locate_maint_exe_with_engine_path(engine_path: Option<&Path>) -> Option<PathBuf> {
    if let Some(override_path) = std::env::var_os(MAINT_EXE_ENV) {
        let override_path = PathBuf::from(override_path);
        if !override_path.as_os_str().is_empty() && override_path.is_file() {
            return Some(override_path);
        }
    }

    let current_exe = std::env::current_exe().ok()?;
    let app_dir = current_exe.parent()?;
    locate_maint_exe_in_dir(app_dir, engine_path)
}

/// Resolve the engine binary in an explicit app directory; useful for tests and packaging checks.
#[must_use]
pub fn locate_maint_exe_in_dir(app_dir: &Path, engine_path: Option<&Path>) -> Option<PathBuf> {
    let file_name = if cfg!(windows) {
        BIN_MAINT_EXE
    } else {
        "maint"
    };
    let bundled = app_dir.join("bin").join(file_name);
    if bundled.is_file() {
        return Some(bundled);
    }
    if let Some(configured) = engine_path
        && !configured.as_os_str().is_empty()
        && configured.is_file()
    {
        return Some(configured.to_path_buf());
    }
    let adjacent = app_dir.join(file_name);
    adjacent.is_file().then_some(adjacent)
}

/// Errors raised while spawning or writing to the worker process.
#[derive(Debug)]
pub enum WorkerError {
    MaintExeNotFound,
    Spawn { exe: PathBuf, message: String },
    MissingPipe(&'static str),
    Write { message: String },
    ReaderSpawn { message: String },
}

impl fmt::Display for WorkerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MaintExeNotFound => write!(
                formatter,
                "maint.exe was not found; install Maint v5, place maint.exe beside Maint Desk, \
                 or set MAINT_EXE"
            ),
            Self::Spawn { exe, message } => {
                write!(formatter, "failed to start `{}`: {message}", exe.display())
            }
            Self::MissingPipe(pipe) => write!(formatter, "Maint worker did not expose its {pipe}"),
            Self::Write { message } => {
                write!(formatter, "failed to write to the Maint worker: {message}")
            }
            Self::ReaderSpawn { message } => {
                write!(
                    formatter,
                    "failed to start the MCP reader thread: {message}"
                )
            }
        }
    }
}

impl std::error::Error for WorkerError {}

/// A spawned `maint.exe ... mcp-serve --profile full --transport stdio` child.
pub struct McpWorker {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: Option<ChildStdout>,
}

impl fmt::Debug for McpWorker {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("McpWorker")
            .field("pid", &self.child.id())
            .finish_non_exhaustive()
    }
}

impl McpWorker {
    /// Spawn the resident worker with piped stdio; HTTP transport is never used.
    ///
    /// # Errors
    ///
    /// Returns a [`WorkerError`] when the process cannot be spawned or its pipes are unavailable.
    pub fn spawn(config: &WorkerConfig) -> Result<Self, WorkerError> {
        let mut command = Command::new(&config.maint_exe);
        command.args(config.arguments());
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt as _;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            command.creation_flags(CREATE_NO_WINDOW);
        }

        let mut child = command.spawn().map_err(|error| WorkerError::Spawn {
            exe: config.maint_exe.clone(),
            message: error.to_string(),
        })?;
        let Some(stdin) = child.stdin.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(WorkerError::MissingPipe("stdin"));
        };
        let Some(stdout) = child.stdout.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(WorkerError::MissingPipe("stdout"));
        };
        Ok(Self {
            child,
            stdin: Some(stdin),
            stdout: Some(stdout),
        })
    }

    /// Take ownership of the worker stdout pipe for the reader thread.
    pub fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.stdout.take()
    }

    /// Write one newline-delimited JSON-RPC frame to the worker stdin.
    ///
    /// # Errors
    ///
    /// Returns a [`WorkerError`] when the pipe is missing or the write fails.
    pub fn send_line(&mut self, line: &str) -> Result<(), WorkerError> {
        let stdin = self
            .stdin
            .as_mut()
            .ok_or(WorkerError::MissingPipe("stdin"))?;
        stdin
            .write_all(line.as_bytes())
            .and_then(|()| stdin.write_all(b"\n"))
            .and_then(|()| stdin.flush())
            .map_err(|error| WorkerError::Write {
                message: error.to_string(),
            })
    }

    /// Close worker stdin, wait briefly for exit, then kill if the worker is stuck.
    pub fn shutdown(&mut self) {
        self.stdin.take();
        let deadline = Instant::now() + SHUTDOWN_GRACE;
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(SHUTDOWN_POLL);
                }
                Ok(None) | Err(_) => {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    return;
                }
            }
        }
    }
}

impl Drop for McpWorker {
    fn drop(&mut self) {
        self.shutdown();
    }
}
