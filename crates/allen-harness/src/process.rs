//! Process-group lifecycle management and async-backgrounding `bash` and `jobs` tools.
//!
//! `LocalProcessManager` spawns `sh -c <command>` inside a symlink-confined
//! [`crate::skills::ConfinedFsWorkspace`] using `env_clear()`, piped `stdin`/`stdout`/`stderr`,
//! Unix process-group isolation (`process_group(0)`), bounded head-and-tail output capture,
//! per-job log files, and deterministic `-pgid` process-tree teardown on kill, timeout, or drop.

use crate::skills::{ConfinedFsWorkspace, SkillRelPath, SkillWorkspace, SkillWorkspaceError};
use allen_policy::policy::{ActionDescriptor, EffectClass, Permit, PolicyGate, ToolIdentity};
use allen_runtime::tools::{ExecutionMode, Tool, ToolDescribeError, ToolOutput};
use allen_types::tool::ToolDeclaration;
use futures_util::future::BoxFuture;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::process::ChildStdin;
use tokio::sync::{Mutex as AsyncMutex, broadcast, oneshot, watch};
use tokio::task::JoinHandle;

/// Default maximum concurrent active (running) jobs permitted per session manager.
pub const DEFAULT_MAX_CONCURRENT_JOBS: usize = 32;

/// Default foreground wait duration in seconds before auto-backgrounding without killing.
pub const DEFAULT_BASH_WAIT_SECS: u64 = 60;

/// Maximum caller-supplied foreground wait duration in seconds.
pub const MAX_BASH_WAIT_SECS: u64 = 300;

/// Default hard safety kill timeout in seconds when `daemon == false`.
pub const DEFAULT_BASH_TIMEOUT_SECS: u64 = 600;

/// Maximum caller-supplied hard safety timeout in seconds.
pub const MAX_BASH_TIMEOUT_SECS: u64 = 1800;

/// Default per-stream byte ceiling retained in RAM (`256 KiB`) before switching to head+tail.
pub const DEFAULT_MAX_JOB_OUTPUT_BYTES: usize = 256 * 1024;

/// Default exponential backoff ladder in seconds for zero-arg `jobs(action="wait")`.
pub const DEFAULT_WAIT_BACKOFF_SECS: [u64; 4] = [10, 30, 60, 180];

/// Default coalescing settle window after a completion while sibling non-daemon jobs run.
pub const DEFAULT_SETTLE_WINDOW: Duration = Duration::from_millis(1500);

/// Default grace period between `SIGTERM` and `SIGKILL` when stopping a process group.
pub const DEFAULT_KILL_GRACE: Duration = Duration::from_secs(2);

const DEFAULT_MAX_OUTPUT_BYTES: usize = 32 * 1024;
const DEFAULT_JOBS_TAIL_BYTES: usize = 16 * 1024;
const MIN_JOBS_TAIL_BYTES: u64 = 256;
const MAX_JOBS_TAIL_BYTES: u64 = 64 * 1024;
const MAX_JOBS_WAIT_SECS: u64 = 300;

/// Exit disposition reported for a synchronously completed workspace command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecExitStatus {
    /// Process ran to completion and returned an OS status code (`-1` when killed by a signal).
    Exited(i32),
    /// Process exceeded its hard safety timeout and was terminated.
    TimedOut,
    /// Process was terminated because the cancellation watch channel fired.
    Cancelled,
}

impl ExecExitStatus {
    /// Returns `true` only when the process exited normally with status code `0`.
    #[must_use]
    pub const fn is_success(self) -> bool {
        matches!(self, Self::Exited(0))
    }

    /// Returns the numeric exit code for [`Self::Exited`], or `None` on timeout/cancellation.
    #[must_use]
    pub const fn exit_code(self) -> Option<i32> {
        match self {
            Self::Exited(code) => Some(code),
            Self::TimedOut | Self::Cancelled => None,
        }
    }
}

/// Configuration parameters for [`LocalProcessManager`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessManagerConfig {
    /// Maximum concurrent running jobs allowed simultaneously (`0` rejects all spawns).
    pub max_concurrent_jobs: usize,
    /// Bounded output capture cap in bytes for combined/tail memory buffers.
    pub max_output_bytes: usize,
    /// Optional parent directory override for background job log files (defaults to OS temp dir).
    pub temp_log_dir: Option<PathBuf>,
    /// Additional default `(key, value)` environment pairs applied after `env_clear()`.
    pub allowlisted_env: Vec<(String, String)>,
    /// Coalescing settle duration after an observed completion while other non-daemon jobs run.
    pub settle_window: Duration,
    /// Grace interval between `SIGTERM` and `SIGKILL` when stopping a process group.
    pub kill_grace: Duration,
}

impl Default for ProcessManagerConfig {
    fn default() -> Self {
        Self {
            max_concurrent_jobs: DEFAULT_MAX_CONCURRENT_JOBS,
            max_output_bytes: DEFAULT_MAX_JOB_OUTPUT_BYTES,
            temp_log_dir: None,
            allowlisted_env: Vec::new(),
            settle_window: DEFAULT_SETTLE_WINDOW,
            kill_grace: DEFAULT_KILL_GRACE,
        }
    }
}

impl ProcessManagerConfig {
    /// Sets [`Self::max_concurrent_jobs`].
    #[must_use]
    pub const fn with_max_concurrent_jobs(mut self, max_concurrent_jobs: usize) -> Self {
        self.max_concurrent_jobs = max_concurrent_jobs;
        self
    }

    /// Sets [`Self::max_output_bytes`].
    #[must_use]
    pub const fn with_max_output_bytes(mut self, max_output_bytes: usize) -> Self {
        self.max_output_bytes = max_output_bytes;
        self
    }

    /// Sets [`Self::temp_log_dir`].
    #[must_use]
    pub fn with_temp_log_dir(mut self, temp_log_dir: PathBuf) -> Self {
        self.temp_log_dir = Some(temp_log_dir);
        self
    }

    /// Sets [`Self::allowlisted_env`].
    #[must_use]
    pub fn with_allowlisted_env(mut self, allowlisted_env: Vec<(String, String)>) -> Self {
        self.allowlisted_env = allowlisted_env;
        self
    }

    /// Sets [`Self::settle_window`].
    #[must_use]
    pub const fn with_settle_window(mut self, settle_window: Duration) -> Self {
        self.settle_window = settle_window;
        self
    }

    /// Sets [`Self::kill_grace`].
    #[must_use]
    pub const fn with_kill_grace(mut self, kill_grace: Duration) -> Self {
        self.kill_grace = kill_grace;
        self
    }
}

/// Configuration preset governing `bash` foreground wait, timeout bounds, concurrency cap,
/// prompt guidance, and elapsed duration formatting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BashToolConfig {
    /// Default foreground wait duration in seconds before auto-backgrounding (`0` = always async).
    pub default_wait_secs: u64,
    /// Upper clamp for per-command `wait_secs`.
    pub max_wait_secs: u64,
    /// Default per-command hard safety timeout when `timeout_secs` is omitted (`daemon == false`).
    pub default_timeout_secs: u64,
    /// Upper clamp for per-command `timeout_secs`.
    pub max_timeout_secs: u64,
    /// Maximum concurrent running background jobs permitted per session.
    pub max_concurrent_jobs: usize,
    /// When `true`, removes the anti-bash file-inspection restriction for isolated containers.
    pub allow_shell_inspection: bool,
    /// When `true`, appends elapsed execution duration suffixes on slow OKs (`>= 5s`) and errors.
    pub report_elapsed_duration: bool,
}

impl Default for BashToolConfig {
    fn default() -> Self {
        Self::production()
    }
}

impl BashToolConfig {
    /// Standard interactive/production preset (`wait_secs` `0..=300` default `60`, `timeout_secs`
    /// `1..=1800` default `600`, max `32` concurrent jobs).
    #[must_use]
    pub const fn production() -> Self {
        Self {
            default_wait_secs: DEFAULT_BASH_WAIT_SECS,
            max_wait_secs: MAX_BASH_WAIT_SECS,
            default_timeout_secs: DEFAULT_BASH_TIMEOUT_SECS,
            max_timeout_secs: MAX_BASH_TIMEOUT_SECS,
            max_concurrent_jobs: DEFAULT_MAX_CONCURRENT_JOBS,
            allow_shell_inspection: false,
            report_elapsed_duration: false,
        }
    }

    /// Isolated container preset (`wait_secs` `0..=300` default `60`, `timeout_secs` `1..=1800`
    /// default `600`, max `32` concurrent jobs, full container shell inspection allowed).
    #[must_use]
    pub const fn eval_container() -> Self {
        Self {
            default_wait_secs: DEFAULT_BASH_WAIT_SECS,
            max_wait_secs: MAX_BASH_WAIT_SECS,
            default_timeout_secs: DEFAULT_BASH_TIMEOUT_SECS,
            max_timeout_secs: MAX_BASH_TIMEOUT_SECS,
            max_concurrent_jobs: DEFAULT_MAX_CONCURRENT_JOBS,
            allow_shell_inspection: true,
            report_elapsed_duration: true,
        }
    }
}

/// Spawn parameters passed to [`ProcessManager::start_job`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartJobRequest {
    /// Shell command string executed via `sh -c <command>`.
    pub command: String,
    /// Workspace-relative working directory resolved through [`SkillWorkspace`].
    pub cwd_rel: SkillRelPath,
    /// Foreground wait window before promoting the running process into background without killing.
    pub wait: Duration,
    /// Optional hard safety timeout after which the process group is terminated (`None` for daemons).
    pub timeout: Option<Duration>,
    /// When `true`, marks the job as a long-running daemon excluded from blocking waits.
    pub daemon: bool,
    /// Explicit `(key, value)` environment pairs injected after `env_clear()`.
    pub allowlisted_env: Vec<(String, String)>,
    /// Maximum bytes retained per stream in RAM (`0` uses manager default).
    pub max_output_bytes: usize,
}

/// Lifecycle state of a tracked job.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobState {
    /// Process is still running in the background.
    Running,
    /// Process exited normally with an OS status code.
    Exited(i32),
    /// Process exceeded its hard safety timeout and was killed.
    TimedOut,
    /// Process was explicitly killed via `jobs(action="kill")` or session teardown.
    Killed,
    /// Process was aborted because the turn cancellation signal fired.
    Cancelled,
}

impl JobState {
    /// Returns `true` once the job is no longer running.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        !matches!(self, Self::Running)
    }

    /// Returns a human-readable state label suitable for summaries and notifications.
    #[must_use]
    pub fn label(self) -> String {
        match self {
            Self::Running => "running".to_owned(),
            Self::Exited(code) => format!("exit code {code}"),
            Self::TimedOut => "timed out".to_owned(),
            Self::Killed => "killed".to_owned(),
            Self::Cancelled => "cancelled".to_owned(),
        }
    }
}

/// Result returned when a command finishes before `wait` expires.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompletedJob {
    /// Terminal execution disposition.
    pub status: ExecExitStatus,
    /// Captured UTF-8 `stdout` (head+tail bounded).
    pub stdout: String,
    /// Captured UTF-8 `stderr` (head+tail bounded).
    pub stderr: String,
    /// Wall-clock elapsed time before completion.
    pub elapsed: Duration,
    /// Whether either stream was truncated by memory caps.
    pub truncated: bool,
}

/// Metadata returned when a running command exceeds `wait` or starts with `wait == 0`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackgroundedJob {
    /// Session-scoped identifier (`job_1`, `job_2`, ...).
    pub job_id: String,
    /// Command string executed by the job.
    pub command: String,
    /// Leader PID (and Unix PGID), when known.
    pub pid: Option<u32>,
    /// Elapsed wall-clock duration at promotion time.
    pub elapsed: Duration,
    /// Trailing combined output emitted before promotion.
    pub output_tail: String,
    /// Path to the append-only session log file on disk, when created.
    pub log_path: Option<PathBuf>,
    /// Hard safety timeout in seconds, or `None` when running as a daemon.
    pub timeout_secs: Option<u64>,
    /// Whether the job was launched as a daemon.
    pub daemon: bool,
    /// Whether output so far exceeded memory caps.
    pub truncated: bool,
}

/// Outcome returned by [`ProcessManager::start_job`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StartJobOutcome {
    /// Command finished inside the foreground wait window.
    Completed(CompletedJob),
    /// Command was promoted to background without being killed.
    Backgrounded(BackgroundedJob),
}

/// Concise summary row for a background job.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobSummary {
    /// Session-scoped identifier (`job_1`, `job_2`, ...).
    pub job_id: String,
    /// Shell command string executed by the job.
    pub command: String,
    /// Current lifecycle state.
    pub state: JobState,
    /// Whether the job was launched with `daemon: true`.
    pub daemon: bool,
    /// Elapsed wall-clock time since launch (or total runtime once finished).
    pub elapsed: Duration,
    /// Path to the append-only session log file on disk, if created.
    pub log_path: Option<PathBuf>,
    /// Configured hard timeout in seconds, or `None` for daemon jobs.
    pub timeout_secs: Option<u64>,
}

/// Detailed status view returned by [`ProcessManager::job_status`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobStatusSnapshot {
    /// Summary metadata for the job.
    pub summary: JobSummary,
    /// Bounded tail of combined `stdout`/`stderr` output up to the requested `tail_bytes`.
    pub output_tail: String,
    /// Whether the stored memory buffer was truncated.
    pub truncated: bool,
    /// Total combined output bytes observed from the process so far.
    pub total_output_bytes: usize,
}

/// Result returned by [`ProcessManager::send_input`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SendInputResult {
    /// Target job identifier.
    pub job_id: String,
    /// UTF-8 byte length written to child stdin.
    pub bytes_written: usize,
    /// `true` if child stdin was closed (`eof: true`) after writing.
    pub eof_closed: bool,
}

/// Completion notification emitted when a backgrounded job terminates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobCompletionEvent {
    /// Completed job identifier.
    pub job_id: String,
    /// Command string executed by the job.
    pub command: String,
    /// Terminal job state.
    pub state: JobState,
    /// Whether the job was launched with `daemon: true`.
    pub daemon: bool,
    /// Total elapsed wall-clock runtime.
    pub elapsed: Duration,
    /// Trailing combined output emitted by the job.
    pub output_tail: String,
    /// Path to the append-only session log file on disk, if created.
    pub log_path: Option<PathBuf>,
    /// Whether combined output was truncated in RAM.
    pub truncated: bool,
}

/// Result returned by [`ProcessManager::wait_for_jobs`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WaitOutcome {
    /// One or more jobs reached terminal state.
    Completed {
        /// Newly completed jobs (coalesced within the settle window when waiting broadly).
        completed: Vec<JobCompletionEvent>,
        /// Any remaining active non-daemon jobs.
        still_running: Vec<JobSummary>,
    },
    /// Wait window elapsed with no watched jobs completing.
    StillRunning {
        /// Time spent waiting during this call.
        waited: Duration,
        /// Active non-daemon jobs still executing.
        still_running: Vec<JobSummary>,
    },
    /// No active non-daemon jobs or un-notified completions remain.
    NoActiveJobs,
}

/// Errors produced while starting, inspecting, signaling, waiting on, or writing to jobs.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum ProcessManagerError {
    /// Referenced `job_id` is unknown in this session.
    #[error("unknown job '{0}'")]
    JobNotFound(String),
    /// Maximum concurrent active job limit was reached.
    #[error(
        "concurrency limit reached: {limit} background jobs already running; wait or kill unneeded jobs first"
    )]
    ConcurrencyLimitReached {
        /// Configured ceiling.
        limit: usize,
    },
    /// Operation requires a live process, but the job already terminated.
    #[error("job '{0}' is no longer running")]
    JobNotRunning(String),
    /// Child `stdin` pipe has already been closed.
    #[error("stdin for job '{0}' is already closed")]
    StdinClosed(String),
    /// Underlying workspace confinement error.
    #[error("workspace path error: {0}")]
    Workspace(#[source] SkillWorkspaceError),
    /// Underlying OS or I/O failure.
    #[error("process manager I/O error: {0}")]
    Io(String),
}

/// Session-scoped contract for foreground-backed and backgrounded workspace processes.
pub trait ProcessManager: Send + Sync {
    /// Starts a command; returns inline if finished within `req.wait`, or promotes it to the
    /// background without killing when `req.wait` expires.
    fn start_job<'a>(
        &'a self,
        req: StartJobRequest,
        cancel: watch::Receiver<bool>,
    ) -> BoxFuture<'a, Result<StartJobOutcome, ProcessManagerError>>;

    /// Lists all backgrounded jobs tracked in this session, ordered by job identifier.
    fn list_jobs(&self) -> Vec<JobSummary>;

    /// Returns detailed status and trailing output for `job_id`.
    ///
    /// # Errors
    ///
    /// Returns [`ProcessManagerError::JobNotFound`] when `job_id` is absent.
    fn job_status(
        &self,
        job_id: &str,
        tail_bytes: usize,
    ) -> Result<JobStatusSnapshot, ProcessManagerError>;

    /// Writes `data` to child `stdin` and optionally closes `stdin` (`eof: true`).
    fn send_input<'a>(
        &'a self,
        job_id: &'a str,
        data: &'a str,
        eof: bool,
    ) -> BoxFuture<'a, Result<SendInputResult, ProcessManagerError>>;

    /// Terminates a running job's process group (`SIGTERM`, grace period, then `SIGKILL`).
    fn kill_job<'a>(
        &'a self,
        job_id: &'a str,
    ) -> BoxFuture<'a, Result<JobSummary, ProcessManagerError>>;

    /// Waits for `job_id` (or any non-daemon job when `None`) with backoff and settle coalescing.
    fn wait_for_jobs<'a>(
        &'a self,
        job_id: Option<&'a str>,
        explicit_wait: Option<Duration>,
        cancel: watch::Receiver<bool>,
    ) -> BoxFuture<'a, Result<WaitOutcome, ProcessManagerError>>;

    /// Number of currently running jobs with `daemon == false`.
    fn active_non_daemon_count(&self) -> usize;

    /// Marks `job_id` as notified; returns `true` only for the first caller.
    fn mark_notified(&self, job_id: &str) -> bool;

    /// Subscribes to terminal background job completion events.
    fn subscribe_completions(&self) -> broadcast::Receiver<JobCompletionEvent>;

    /// Immediately terminates all running jobs and returns how many were stopped.
    fn shutdown_all(&self) -> BoxFuture<'_, usize>;
}

fn kill_pgid_signal(pid: u32, kill_hard: bool) {
    #[cfg(unix)]
    {
        if let Ok(raw) = i32::try_from(pid)
            && let Some(pgid) = rustix::process::Pid::from_raw(raw)
        {
            let sig = if kill_hard {
                rustix::process::Signal::KILL
            } else {
                rustix::process::Signal::TERM
            };
            let _ = rustix::process::kill_process_group(pgid, sig);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (pid, kill_hard);
    }
}

fn kill_pgid_now(pid: u32) {
    kill_pgid_signal(pid, true);
}

async fn terminate_process_group(
    child: &mut tokio::process::Child,
    grace: Duration,
) -> Option<std::process::ExitStatus> {
    let pid = child.id();
    #[cfg(unix)]
    {
        if let Some(pid_u32) = pid {
            kill_pgid_signal(pid_u32, false);
            if !grace.is_zero()
                && let Ok(Ok(status)) = tokio::time::timeout(grace, child.wait()).await
            {
                kill_pgid_signal(pid_u32, true);
                return Some(status);
            }
            kill_pgid_signal(pid_u32, true);
        }
        let _ = child.start_kill();
        match tokio::time::timeout(Duration::from_millis(500), child.wait()).await {
            Ok(Ok(status)) => Some(status),
            _ => None,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (pid, grace);
        let _ = child.start_kill();
        match tokio::time::timeout(Duration::from_millis(500), child.wait()).await {
            Ok(Ok(status)) => Some(status),
            _ => None,
        }
    }
}

fn trim_incomplete_utf8_end(bytes: &[u8]) -> &[u8] {
    let len = bytes.len();
    let mut lead_idx = len;
    let mut cont = 0usize;
    while lead_idx > 0 && cont < 3 && (bytes[lead_idx - 1] & 0b1100_0000) == 0b1000_0000 {
        lead_idx -= 1;
        cont += 1;
    }
    if lead_idx == 0 {
        return &bytes[..0];
    }
    let lead = bytes[lead_idx - 1];
    let expected_len = if lead < 0x80 {
        1
    } else if (lead & 0b1110_0000) == 0b1100_0000 {
        2
    } else if (lead & 0b1111_0000) == 0b1110_0000 {
        3
    } else if (lead & 0b1111_1000) == 0b1111_0000 {
        4
    } else {
        return bytes;
    };
    if len - (lead_idx - 1) < expected_len {
        &bytes[..lead_idx - 1]
    } else {
        bytes
    }
}

fn trim_incomplete_utf8_start(bytes: &[u8]) -> &[u8] {
    // Skip up to 3 leading UTF-8 continuation bytes (0b10xx_xxxx) left after cutting a prefix.
    let mut skip = 0;
    while skip < bytes.len() && skip < 3 && (bytes[skip] & 0b1100_0000) == 0b1000_0000 {
        skip += 1;
    }
    &bytes[skip..]
}

#[derive(Debug)]
struct StreamBuffer {
    max_bytes: usize,
    kept: Vec<u8>,
    head: Vec<u8>,
    tail: VecDeque<u8>,
    omitted_bytes: usize,
    truncated: bool,
}

impl StreamBuffer {
    fn new(max_bytes: usize) -> Self {
        let cap = if max_bytes == 0 {
            DEFAULT_MAX_JOB_OUTPUT_BYTES
        } else {
            max_bytes
        };
        Self {
            max_bytes: cap,
            kept: Vec::with_capacity(cap.min(8192)),
            head: Vec::new(),
            tail: VecDeque::new(),
            omitted_bytes: 0,
            truncated: false,
        }
    }

    fn push(&mut self, slice: &[u8]) {
        if slice.is_empty() {
            return;
        }
        let max_bytes = self.max_bytes;
        let marker_reserve = 96usize;
        let head_cap = if max_bytes >= 512 { max_bytes / 4 } else { 0 };
        let tail_cap = if max_bytes >= 512 {
            max_bytes
                .saturating_sub(head_cap)
                .saturating_sub(marker_reserve)
        } else {
            max_bytes
        };
        let preserve_tail = (max_bytes >= 512 && tail_cap >= 128) || (64..512).contains(&max_bytes);

        if !self.truncated {
            if self.kept.len().saturating_add(slice.len()) <= max_bytes {
                self.kept.extend_from_slice(slice);
                return;
            }
            self.truncated = true;
            if !preserve_tail {
                let room = max_bytes.saturating_sub(self.kept.len());
                self.kept.extend_from_slice(&slice[..slice.len().min(room)]);
                return;
            }
            self.head = self.kept[..head_cap.min(self.kept.len())].to_vec();
            let remainder = &self.kept[self.head.len()..];
            self.tail = VecDeque::with_capacity(tail_cap);
            for &b in remainder.iter().chain(slice.iter()) {
                if self.tail.len() == tail_cap {
                    self.tail.pop_front();
                    self.omitted_bytes = self.omitted_bytes.saturating_add(1);
                }
                self.tail.push_back(b);
            }
            self.kept.clear();
        } else if preserve_tail {
            if slice.len() >= tail_cap {
                self.omitted_bytes = self
                    .omitted_bytes
                    .saturating_add(self.tail.len())
                    .saturating_add(slice.len() - tail_cap);
                self.tail.clear();
                self.tail.extend(&slice[slice.len() - tail_cap..]);
            } else {
                let overflow = self
                    .tail
                    .len()
                    .saturating_add(slice.len())
                    .saturating_sub(tail_cap);
                if overflow > 0 {
                    self.tail.drain(..overflow);
                    self.omitted_bytes = self.omitted_bytes.saturating_add(overflow);
                }
                self.tail.extend(slice);
            }
        }
    }

    fn render_string(&self) -> (String, bool) {
        if !self.truncated {
            return (String::from_utf8_lossy(&self.kept).into_owned(), false);
        }
        let max_bytes = self.max_bytes;
        let head_cap = if max_bytes >= 512 { max_bytes / 4 } else { 0 };
        let tail_cap = if max_bytes >= 512 {
            max_bytes.saturating_sub(head_cap).saturating_sub(96)
        } else {
            max_bytes
        };
        let preserve_tail = (max_bytes >= 512 && tail_cap >= 128) || (64..512).contains(&max_bytes);
        if !preserve_tail {
            return (
                String::from_utf8_lossy(trim_incomplete_utf8_end(&self.kept)).into_owned(),
                true,
            );
        }
        let head_slice = trim_incomplete_utf8_end(&self.head);
        let (a, b) = self.tail.as_slices();
        let mut tail_vec = Vec::with_capacity(a.len() + b.len());
        tail_vec.extend_from_slice(a);
        tail_vec.extend_from_slice(b);
        let tail_slice = trim_incomplete_utf8_start(&tail_vec);
        if head_slice.is_empty() {
            return (String::from_utf8_lossy(tail_slice).into_owned(), true);
        }
        let marker = format!(
            "\n... [{} bytes omitted from command stream; showing head and tail] ...\n",
            self.omitted_bytes
        );
        let mut combined = Vec::with_capacity(head_slice.len() + marker.len() + tail_slice.len());
        combined.extend_from_slice(head_slice);
        combined.extend_from_slice(marker.as_bytes());
        combined.extend_from_slice(tail_slice);
        (String::from_utf8_lossy(&combined).into_owned(), true)
    }

    fn render_tail(&self, tail_bytes: usize) -> (String, bool) {
        let (full, trunc) = self.render_string();
        let cap = tail_bytes.max(1);
        if full.len() <= cap {
            return (full, trunc);
        }
        let mut start = full.len().saturating_sub(cap);
        while start < full.len() && !full.is_char_boundary(start) {
            start += 1;
        }
        if let Some(nl) = full[start..].find('\n')
            && nl <= cap / 2
            && start + nl + 1 < full.len()
        {
            start += nl + 1;
        }
        (full[start..].to_owned(), true)
    }
}

struct CapturedStreams {
    stdout: StreamBuffer,
    stderr: StreamBuffer,
    combined: StreamBuffer,
    total_bytes: usize,
    log_file: Option<File>,
}

impl CapturedStreams {
    fn new(max_output_bytes: usize) -> Self {
        Self {
            stdout: StreamBuffer::new(max_output_bytes),
            stderr: StreamBuffer::new(max_output_bytes),
            combined: StreamBuffer::new(max_output_bytes),
            total_bytes: 0,
            log_file: None,
        }
    }

    fn push_chunk(&mut self, is_stderr: bool, chunk: &[u8]) {
        self.total_bytes = self.total_bytes.saturating_add(chunk.len());
        if is_stderr {
            self.stderr.push(chunk);
        } else {
            self.stdout.push(chunk);
        }
        self.combined.push(chunk);
        if let Some(ref mut file) = self.log_file {
            let _ = file.write_all(chunk);
        }
    }

    fn attach_log_file(&mut self, mut file: File) {
        let (snapshot, _) = self.combined.render_string();
        if !snapshot.is_empty() {
            let _ = file.write_all(snapshot.as_bytes());
            let _ = file.flush();
        }
        self.log_file = Some(file);
    }

    fn flush_log(&mut self) {
        if let Some(ref mut file) = self.log_file {
            let _ = file.flush();
        }
    }
}

fn spawn_capture_reader<R: tokio::io::AsyncRead + Unpin + Send + 'static>(
    mut reader: R,
    streams: Arc<StdMutex<CapturedStreams>>,
    is_stderr: bool,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut chunk = [0u8; 8192];
        loop {
            match reader.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if let Ok(mut guard) = streams.lock() {
                        guard.push_chunk(is_stderr, &chunk[..n]);
                    }
                }
            }
        }
        if let Ok(mut guard) = streams.lock() {
            guard.flush_log();
        }
    })
}

async fn finish_readers(
    stdout_task: Option<JoinHandle<()>>,
    stderr_task: Option<JoinHandle<()>>,
    max_wait: Duration,
) {
    if let Some(mut t) = stdout_task
        && tokio::time::timeout(max_wait, &mut t).await.is_err()
    {
        t.abort();
    }
    if let Some(mut t) = stderr_task
        && tokio::time::timeout(max_wait, &mut t).await.is_err()
    {
        t.abort();
    }
}

struct JobEntry {
    job_id: String,
    command: String,
    pid: Option<u32>,
    daemon: bool,
    timeout_secs: Option<u64>,
    started_at: Instant,
    finished_at: Option<Instant>,
    state: JobState,
    notified: bool,
    log_path: Option<PathBuf>,
    streams: Arc<StdMutex<CapturedStreams>>,
    stdin: Arc<AsyncMutex<Option<ChildStdin>>>,
    kill_tx: Option<oneshot::Sender<()>>,
    supervisor_task: Option<JoinHandle<()>>,
}

impl JobEntry {
    fn elapsed(&self) -> Duration {
        self.finished_at
            .unwrap_or_else(Instant::now)
            .saturating_duration_since(self.started_at)
    }

    fn summary(&self) -> JobSummary {
        JobSummary {
            job_id: self.job_id.clone(),
            command: self.command.clone(),
            state: self.state,
            daemon: self.daemon,
            elapsed: self.elapsed(),
            log_path: self.log_path.clone(),
            timeout_secs: self.timeout_secs,
        }
    }
}

struct ManagerState {
    next_job_num: u64,
    backoff_idx: usize,
    pending_spawns: usize,
    log_dir: Option<PathBuf>,
    owned_log_dir: Option<tempfile::TempDir>,
    jobs: BTreeMap<String, JobEntry>,
}

impl ManagerState {
    fn new(log_dir: Option<PathBuf>) -> Self {
        Self {
            next_job_num: 1,
            backoff_idx: 0,
            pending_spawns: 0,
            log_dir,
            owned_log_dir: None,
            jobs: BTreeMap::new(),
        }
    }

    fn active_running_count(&self) -> usize {
        self.jobs
            .values()
            .filter(|j| j.state == JobState::Running)
            .count()
            .saturating_add(self.pending_spawns)
    }

    fn active_non_daemon_count(&self) -> usize {
        self.jobs
            .values()
            .filter(|j| !j.daemon && j.state == JobState::Running)
            .count()
    }

    fn active_non_daemon_summaries(&self) -> Vec<JobSummary> {
        self.jobs
            .values()
            .filter(|j| !j.daemon && j.state == JobState::Running)
            .map(JobEntry::summary)
            .collect()
    }

    fn allocate_job_id(&mut self) -> String {
        let num = self.next_job_num;
        self.next_job_num = self.next_job_num.saturating_add(1);
        format!("job_{num}")
    }
}

struct SharedState {
    config: ProcessManagerConfig,
    state: StdMutex<ManagerState>,
    seq_tx: watch::Sender<u64>,
    seq_rx: watch::Receiver<u64>,
    completions_tx: broadcast::Sender<JobCompletionEvent>,
    shutting_down: AtomicBool,
}

impl SharedState {
    fn bump_seq(&self) {
        self.seq_tx.send_modify(|n| {
            *n = n.wrapping_add(1);
        });
    }

    fn mark_terminal(
        &self,
        job_id: &str,
        new_state: JobState,
        mark_notified_immediately: bool,
    ) -> Option<JobCompletionEvent> {
        let ev = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let entry = guard.jobs.get_mut(job_id)?;
            entry.pid = None;
            entry.kill_tx = None;
            if entry.state == JobState::Running {
                entry.state = new_state;
                entry.finished_at = Some(Instant::now());
            }
            if mark_notified_immediately {
                entry.notified = true;
            }
            let (output_tail, truncated) = entry
                .streams
                .lock()
                .map(|mut s| {
                    s.flush_log();
                    s.combined.render_tail(DEFAULT_JOBS_TAIL_BYTES)
                })
                .unwrap_or_default();
            Some(JobCompletionEvent {
                job_id: entry.job_id.clone(),
                command: entry.command.clone(),
                state: entry.state,
                daemon: entry.daemon,
                elapsed: entry.elapsed(),
                output_tail,
                log_path: entry.log_path.clone(),
                truncated,
            })
        };
        if let Some(ref event) = ev {
            self.bump_seq();
            if !mark_notified_immediately {
                let _ = self.completions_tx.send(event.clone());
            }
        }
        ev
    }
}

/// Process-group-isolating [`ProcessManager`] anchored to a symlink-confined
/// [`ConfinedFsWorkspace`].
///
/// Dropping the manager terminates all still-running child process groups synchronously and cleans
/// up its temporary log directory.
pub struct LocalProcessManager {
    workspace: Arc<dyn SkillWorkspace>,
    shared: Arc<SharedState>,
}

impl LocalProcessManager {
    /// Opens `root` through [`ConfinedFsWorkspace::open`] and constructs a process manager.
    ///
    /// # Errors
    ///
    /// Returns [`SkillWorkspaceError`] when `root` cannot be canonicalized as a directory.
    pub fn open(
        root: impl AsRef<Path>,
        config: ProcessManagerConfig,
    ) -> Result<Self, SkillWorkspaceError> {
        let ws = ConfinedFsWorkspace::open(root)?;
        Ok(Self::from_workspace(Arc::new(ws), config))
    }

    /// Creates a process manager confined to `workspace`.
    #[must_use]
    pub fn from_workspace(
        workspace: Arc<dyn SkillWorkspace>,
        config: ProcessManagerConfig,
    ) -> Self {
        let initial_dir = config.temp_log_dir.clone();
        let (seq_tx, seq_rx) = watch::channel(0u64);
        let (completions_tx, _) = broadcast::channel(128);
        Self {
            workspace,
            shared: Arc::new(SharedState {
                config,
                state: StdMutex::new(ManagerState::new(initial_dir)),
                seq_tx,
                seq_rx,
                completions_tx,
                shutting_down: AtomicBool::new(false),
            }),
        }
    }

    fn ensure_log_path(&self, job_id: &str) -> Option<(PathBuf, File)> {
        let dir = {
            let mut guard = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ref existing) = guard.log_dir {
                existing.clone()
            } else {
                let tempdir = tempfile::Builder::new()
                    .prefix("allen-jobs-")
                    .tempdir()
                    .ok()?;
                let created = tempdir.path().to_path_buf();
                guard.log_dir = Some(created.clone());
                guard.owned_log_dir = Some(tempdir);
                created
            }
        };
        if std::fs::create_dir_all(&dir).is_err() {
            return None;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        }
        let path = dir.join(format!("{job_id}.log"));
        let mut opts = OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        opts.open(&path).ok().map(|file| (path, file))
    }

    fn current_wait_duration(&self, explicit_wait: Option<Duration>) -> Duration {
        if let Some(d) = explicit_wait {
            return d;
        }
        let idx = self
            .shared
            .state
            .lock()
            .map_or(0, |g| g.backoff_idx)
            .min(DEFAULT_WAIT_BACKOFF_SECS.len() - 1);
        Duration::from_secs(DEFAULT_WAIT_BACKOFF_SECS[idx])
    }

    fn reset_backoff(&self) {
        if let Ok(mut g) = self.shared.state.lock() {
            g.backoff_idx = 0;
        }
    }

    fn advance_backoff(&self) {
        if let Ok(mut g) = self.shared.state.lock() {
            g.backoff_idx = (g.backoff_idx + 1).min(DEFAULT_WAIT_BACKOFF_SECS.len() - 1);
        }
    }

    fn collect_pending_non_daemon_completions(&self) -> Vec<JobCompletionEvent> {
        let mut guard = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut events = Vec::new();
        for entry in guard.jobs.values_mut() {
            if !entry.daemon && entry.state.is_terminal() && !entry.notified {
                entry.notified = true;
                let (output_tail, truncated) = entry
                    .streams
                    .lock()
                    .map(|mut s| {
                        s.flush_log();
                        s.combined.render_tail(DEFAULT_JOBS_TAIL_BYTES)
                    })
                    .unwrap_or_default();
                events.push(JobCompletionEvent {
                    job_id: entry.job_id.clone(),
                    command: entry.command.clone(),
                    state: entry.state,
                    daemon: entry.daemon,
                    elapsed: entry.elapsed(),
                    output_tail,
                    log_path: entry.log_path.clone(),
                    truncated,
                });
            }
        }
        events
    }
}

impl Drop for LocalProcessManager {
    fn drop(&mut self) {
        self.shared.shutting_down.store(true, Ordering::Release);
        let mut guard = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
        for entry in guard.jobs.values_mut() {
            if let Some(tx) = entry.kill_tx.take() {
                let _ = tx.send(());
            }
            if let Some(pid) = entry.pid.take() {
                kill_pgid_now(pid);
            }
            if let Some(handle) = entry.supervisor_task.take() {
                handle.abort();
            }
        }
        // Drop only the manager-owned TempDir; never delete a caller-supplied temp_log_dir.
        let _ = guard.owned_log_dir.take();
    }
}

struct PendingSpawnGuard {
    shared: Arc<SharedState>,
    active: bool,
}

impl PendingSpawnGuard {
    fn acquire(shared: &Arc<SharedState>) -> Result<Self, ProcessManagerError> {
        let mut st = shared
            .state
            .lock()
            .map_err(|_| ProcessManagerError::Io("process manager lock poisoned".to_owned()))?;
        if st.active_running_count() >= shared.config.max_concurrent_jobs {
            return Err(ProcessManagerError::ConcurrencyLimitReached {
                limit: shared.config.max_concurrent_jobs,
            });
        }
        st.pending_spawns = st.pending_spawns.saturating_add(1);
        Ok(Self {
            shared: Arc::clone(shared),
            active: true,
        })
    }

    fn disarm_under_lock(&mut self, st: &mut ManagerState) {
        if self.active {
            st.pending_spawns = st.pending_spawns.saturating_sub(1);
            self.active = false;
        }
    }
}

impl Drop for PendingSpawnGuard {
    fn drop(&mut self) {
        if self.active {
            let mut st = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
            st.pending_spawns = st.pending_spawns.saturating_sub(1);
            self.active = false;
        }
    }
}

struct BackgroundSupervisorArgs {
    shared: Arc<SharedState>,
    job_id: String,
    child: tokio::process::Child,
    streams: Arc<StdMutex<CapturedStreams>>,
    stdin: Arc<AsyncMutex<Option<ChildStdin>>>,
    stdout_task: Option<JoinHandle<()>>,
    stderr_task: Option<JoinHandle<()>>,
    hard_deadline: Option<tokio::time::Instant>,
    kill_rx: oneshot::Receiver<()>,
}

async fn run_background_supervisor(args: BackgroundSupervisorArgs) {
    let BackgroundSupervisorArgs {
        shared,
        job_id,
        mut child,
        streams,
        stdin,
        stdout_task,
        stderr_task,
        hard_deadline,
        mut kill_rx,
    } = args;
    let terminal_state = tokio::select! {
        res = child.wait() => {
            match res {
                Ok(exit) => JobState::Exited(exit.code().unwrap_or(-1)),
                Err(_) => JobState::Exited(-1),
            }
        }
        _ = async {
            match hard_deadline {
                Some(dl) => tokio::time::sleep_until(dl).await,
                None => std::future::pending::<()>().await,
            }
        } => {
            terminate_process_group(&mut child, shared.config.kill_grace).await;
            JobState::TimedOut
        }
        _ = &mut kill_rx => {
            terminate_process_group(&mut child, shared.config.kill_grace).await;
            JobState::Killed
        }
    };

    {
        let mut stdin_guard = stdin.lock().await;
        *stdin_guard = None;
    }

    finish_readers(stdout_task, stderr_task, Duration::from_millis(250)).await;
    if let Ok(mut s) = streams.lock() {
        s.flush_log();
    }
    let mark_already_notified =
        terminal_state == JobState::Killed || shared.shutting_down.load(Ordering::Acquire);
    shared.mark_terminal(&job_id, terminal_state, mark_already_notified);
}

impl ProcessManager for LocalProcessManager {
    fn start_job<'a>(
        &'a self,
        req: StartJobRequest,
        mut cancel: watch::Receiver<bool>,
    ) -> BoxFuture<'a, Result<StartJobOutcome, ProcessManagerError>> {
        let workspace = Arc::clone(&self.workspace);
        let shared = Arc::clone(&self.shared);
        let span = tracing::info_span!(
            "allen_harness.process_start_job",
            daemon = req.daemon,
            wait_ms = req.wait.as_millis() as u64
        );
        Box::pin(tracing::Instrument::instrument(
            async move {
                let mut spawn_guard = PendingSpawnGuard::acquire(&shared)?;

                let cwd = workspace
                    .resolve_canonical_dir(&req.cwd_rel)
                    .map_err(ProcessManagerError::Workspace)?;
                let mut cmd = tokio::process::Command::new("sh");
                cmd.arg("-c")
                    .arg(&req.command)
                    .current_dir(&cwd)
                    .stdin(std::process::Stdio::piped())
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .kill_on_drop(true)
                    .env_clear();

                #[cfg(unix)]
                {
                    cmd.process_group(0);
                }

                let mut merged_env = shared.config.allowlisted_env.clone();
                for (k, v) in &req.allowlisted_env {
                    if let Some(existing) = merged_env.iter_mut().find(|(ek, _)| ek == k) {
                        existing.1.clone_from(v);
                    } else {
                        merged_env.push((k.clone(), v.clone()));
                    }
                }
                for fallback_var in ["PATH", "HOME", "TMPDIR"] {
                    if !merged_env.iter().any(|(k, _)| k == fallback_var)
                        && let Some(val) = std::env::var_os(fallback_var)
                    {
                        cmd.env(fallback_var, val);
                    }
                }
                for (k, v) in &merged_env {
                    cmd.env(k, v);
                }

                let mut child = cmd
                    .spawn()
                    .map_err(|e| ProcessManagerError::Io(format!("failed to spawn shell: {e}")))?;

                let started_at = Instant::now();
                let tokio_started = tokio::time::Instant::now();
                let cap = if req.max_output_bytes == 0 {
                    shared.config.max_output_bytes
                } else {
                    req.max_output_bytes
                };
                let streams = Arc::new(StdMutex::new(CapturedStreams::new(cap)));
                let child_stdin = child.stdin.take();
                let stdout_task = child
                    .stdout
                    .take()
                    .map(|pipe| spawn_capture_reader(pipe, Arc::clone(&streams), false));
                let stderr_task = child
                    .stderr
                    .take()
                    .map(|pipe| spawn_capture_reader(pipe, Arc::clone(&streams), true));

                let hard_duration = if req.daemon { None } else { req.timeout };
                let hard_deadline = hard_duration.map(|d| tokio_started + d);

                enum ForegroundDecision {
                    Finished(ExecExitStatus),
                    PromoteToBackground,
                }

                let decision = if req.wait.is_zero() && hard_duration.is_none_or(|d| !d.is_zero()) {
                    if *cancel.borrow() {
                        terminate_process_group(&mut child, shared.config.kill_grace).await;
                        ForegroundDecision::Finished(ExecExitStatus::Cancelled)
                    } else {
                        match child.try_wait() {
                            Ok(Some(exit)) => ForegroundDecision::Finished(ExecExitStatus::Exited(
                                exit.code().unwrap_or(-1),
                            )),
                            Ok(None) | Err(_) => ForegroundDecision::PromoteToBackground,
                        }
                    }
                } else {
                    let wait_deadline = match hard_deadline {
                        Some(hd) => (tokio_started + req.wait).min(hd),
                        None => tokio_started + req.wait,
                    };
                    tokio::select! {
                        res = child.wait() => {
                            let exit = res.map_err(|e| ProcessManagerError::Io(format!("wait failed: {e}")))?;
                            ForegroundDecision::Finished(ExecExitStatus::Exited(exit.code().unwrap_or(-1)))
                        }
                        _ = async {
                            match hard_deadline {
                                Some(hd) => tokio::time::sleep_until(hd).await,
                                None => std::future::pending::<()>().await,
                            }
                        }, if hard_deadline.is_some_and(|hd| hd <= tokio_started + req.wait) => {
                            terminate_process_group(&mut child, shared.config.kill_grace).await;
                            ForegroundDecision::Finished(ExecExitStatus::TimedOut)
                        }
                        _ = tokio::time::sleep_until(wait_deadline) => {
                            if let Some(hd) = hard_deadline
                                && tokio::time::Instant::now() >= hd
                            {
                                terminate_process_group(&mut child, shared.config.kill_grace).await;
                                ForegroundDecision::Finished(ExecExitStatus::TimedOut)
                            } else {
                                ForegroundDecision::PromoteToBackground
                            }
                        }
                        _ = async {
                            while !*cancel.borrow() {
                                if cancel.changed().await.is_err() {
                                    std::future::pending::<()>().await;
                                }
                            }
                        } => {
                            terminate_process_group(&mut child, shared.config.kill_grace).await;
                            ForegroundDecision::Finished(ExecExitStatus::Cancelled)
                        }
                    }
                };

                match decision {
                    ForegroundDecision::Finished(status) => {
                        drop(child_stdin);
                        finish_readers(stdout_task, stderr_task, Duration::from_millis(250)).await;
                        let (stdout, stdout_trunc, stderr, stderr_trunc) = {
                            let s = streams.lock().map_err(|_| {
                                ProcessManagerError::Io("stream lock poisoned".to_owned())
                            })?;
                            let (out, ot) = s.stdout.render_string();
                            let (err, et) = s.stderr.render_string();
                            (out, ot, err, et)
                        };
                        self.reset_backoff();
                        Ok(StartJobOutcome::Completed(CompletedJob {
                            status,
                            stdout,
                            stderr,
                            elapsed: started_at.elapsed(),
                            truncated: stdout_trunc || stderr_trunc,
                        }))
                    }
                    ForegroundDecision::PromoteToBackground => {
                        let job_id = {
                            let mut st = shared.state.lock().map_err(|_| {
                                ProcessManagerError::Io("process lock poisoned".to_owned())
                            })?;
                            st.allocate_job_id()
                        };
                        let log_path = if let Some((path, file)) = self.ensure_log_path(&job_id) {
                            if let Ok(mut s) = streams.lock() {
                                s.attach_log_file(file);
                            }
                            Some(path)
                        } else {
                            None
                        };
                        let (output_tail, truncated) = streams
                            .lock()
                            .map(|s| s.combined.render_tail(8 * 1024))
                            .unwrap_or_default();

                        let pid = child.id();
                        let stdin = Arc::new(AsyncMutex::new(child_stdin));
                        let (kill_tx, kill_rx) = oneshot::channel();
                        let sup_shared = Arc::clone(&shared);
                        let sup_job_id = job_id.clone();
                        let sup_streams = Arc::clone(&streams);
                        let sup_stdin = Arc::clone(&stdin);

                        let supervisor_task =
                            tokio::spawn(run_background_supervisor(BackgroundSupervisorArgs {
                                shared: sup_shared,
                                job_id: sup_job_id,
                                child,
                                streams: sup_streams,
                                stdin: sup_stdin,
                                stdout_task,
                                stderr_task,
                                hard_deadline,
                                kill_rx,
                            }));

                        let timeout_secs = hard_duration.map(|d| d.as_secs().max(1));
                        let elapsed = started_at.elapsed();
                        {
                            let mut st = shared.state.lock().map_err(|_| {
                                ProcessManagerError::Io("process lock poisoned".to_owned())
                            })?;
                            st.backoff_idx = 0;
                            spawn_guard.disarm_under_lock(&mut st);
                            st.jobs.insert(
                                job_id.clone(),
                                JobEntry {
                                    job_id: job_id.clone(),
                                    command: req.command.clone(),
                                    pid,
                                    daemon: req.daemon,
                                    timeout_secs,
                                    started_at,
                                    finished_at: None,
                                    state: JobState::Running,
                                    notified: false,
                                    log_path: log_path.clone(),
                                    streams,
                                    stdin,
                                    kill_tx: Some(kill_tx),
                                    supervisor_task: Some(supervisor_task),
                                },
                            );
                        }
                        shared.bump_seq();

                        Ok(StartJobOutcome::Backgrounded(BackgroundedJob {
                            job_id,
                            command: req.command,
                            pid,
                            elapsed,
                            output_tail,
                            log_path,
                            timeout_secs,
                            daemon: req.daemon,
                            truncated,
                        }))
                    }
                }
            },
            span,
        ))
    }

    fn list_jobs(&self) -> Vec<JobSummary> {
        let guard = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.jobs.values().map(JobEntry::summary).collect()
    }

    fn job_status(
        &self,
        job_id: &str,
        tail_bytes: usize,
    ) -> Result<JobStatusSnapshot, ProcessManagerError> {
        let guard = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
        let entry = guard
            .jobs
            .get(job_id)
            .ok_or_else(|| ProcessManagerError::JobNotFound(job_id.to_owned()))?;
        let summary = entry.summary();
        let (output_tail, truncated, total_output_bytes) = entry
            .streams
            .lock()
            .map(|s| {
                let (t, tr) = s.combined.render_tail(tail_bytes);
                (t, tr || s.combined.truncated, s.total_bytes)
            })
            .unwrap_or_default();
        Ok(JobStatusSnapshot {
            summary,
            output_tail,
            truncated,
            total_output_bytes,
        })
    }

    fn send_input<'a>(
        &'a self,
        job_id: &'a str,
        data: &'a str,
        eof: bool,
    ) -> BoxFuture<'a, Result<SendInputResult, ProcessManagerError>> {
        Box::pin(async move {
            let stdin_arc = {
                let guard = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
                let entry = guard
                    .jobs
                    .get(job_id)
                    .ok_or_else(|| ProcessManagerError::JobNotFound(job_id.to_owned()))?;
                if entry.state != JobState::Running {
                    return Err(ProcessManagerError::JobNotRunning(job_id.to_owned()));
                }
                Arc::clone(&entry.stdin)
            };

            let bytes = data.as_bytes();
            let mut stdin_guard = stdin_arc.lock().await;
            let Some(writer) = stdin_guard.as_mut() else {
                return Err(ProcessManagerError::StdinClosed(job_id.to_owned()));
            };
            if !bytes.is_empty() {
                writer
                    .write_all(bytes)
                    .await
                    .map_err(|e| ProcessManagerError::Io(e.to_string()))?;
                writer
                    .flush()
                    .await
                    .map_err(|e| ProcessManagerError::Io(e.to_string()))?;
            }
            if eof {
                *stdin_guard = None;
            }
            self.reset_backoff();
            Ok(SendInputResult {
                job_id: job_id.to_owned(),
                bytes_written: bytes.len(),
                eof_closed: eof,
            })
        })
    }

    fn kill_job<'a>(
        &'a self,
        job_id: &'a str,
    ) -> BoxFuture<'a, Result<JobSummary, ProcessManagerError>> {
        let span = tracing::info_span!("allen_harness.process_kill_job", job_id);
        Box::pin(tracing::Instrument::instrument(
            async move {
                let (kill_tx, pid, sup_task) = {
                    let mut guard = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
                    let entry = guard
                        .jobs
                        .get_mut(job_id)
                        .ok_or_else(|| ProcessManagerError::JobNotFound(job_id.to_owned()))?;
                    if entry.state != JobState::Running {
                        return Err(ProcessManagerError::JobNotRunning(job_id.to_owned()));
                    }
                    entry.notified = true;
                    (
                        entry.kill_tx.take(),
                        entry.pid,
                        entry.supervisor_task.take(),
                    )
                };
                if let Some(tx) = kill_tx {
                    let _ = tx.send(());
                } else if let Some(p) = pid {
                    kill_pgid_now(p);
                }
                if let Some(mut handle) = sup_task {
                    let wait_cap = self.shared.config.kill_grace + Duration::from_secs(1);
                    if tokio::time::timeout(wait_cap, &mut handle).await.is_err() {
                        if let Some(p) = pid {
                            kill_pgid_now(p);
                        }
                        handle.abort();
                        self.shared.mark_terminal(job_id, JobState::Killed, true);
                    }
                }
                let guard = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
                let entry = guard
                    .jobs
                    .get(job_id)
                    .ok_or_else(|| ProcessManagerError::JobNotFound(job_id.to_owned()))?;
                Ok(entry.summary())
            },
            span,
        ))
    }

    fn wait_for_jobs<'a>(
        &'a self,
        job_id: Option<&'a str>,
        explicit_wait: Option<Duration>,
        mut cancel: watch::Receiver<bool>,
    ) -> BoxFuture<'a, Result<WaitOutcome, ProcessManagerError>> {
        let span = tracing::info_span!(
            "allen_harness.process_wait_jobs",
            has_job_id = job_id.is_some()
        );
        Box::pin(tracing::Instrument::instrument(
            async move {
                let started = Instant::now();
                let wait_dur = self.current_wait_duration(explicit_wait);
                let deadline = tokio::time::Instant::now() + wait_dur;
                let mut seq_rx = self.shared.seq_rx.clone();
                let _ = seq_rx.borrow_and_update();

                if let Some(target_id) = job_id {
                    loop {
                        {
                            let mut guard =
                                self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
                            let is_terminal = guard
                                .jobs
                                .get(target_id)
                                .ok_or_else(|| {
                                    ProcessManagerError::JobNotFound(target_id.to_owned())
                                })?
                                .state
                                .is_terminal();
                            if is_terminal {
                                let still_running = guard.active_non_daemon_summaries();
                                let entry = guard.jobs.get_mut(target_id).ok_or_else(|| {
                                    ProcessManagerError::JobNotFound(target_id.to_owned())
                                })?;
                                entry.notified = true;
                                let (output_tail, truncated) = entry
                                    .streams
                                    .lock()
                                    .map(|mut s| {
                                        s.flush_log();
                                        s.combined.render_tail(DEFAULT_JOBS_TAIL_BYTES)
                                    })
                                    .unwrap_or_default();
                                let ev = JobCompletionEvent {
                                    job_id: entry.job_id.clone(),
                                    command: entry.command.clone(),
                                    state: entry.state,
                                    daemon: entry.daemon,
                                    elapsed: entry.elapsed(),
                                    output_tail,
                                    log_path: entry.log_path.clone(),
                                    truncated,
                                };
                                guard.backoff_idx = 0;
                                return Ok(WaitOutcome::Completed {
                                    completed: vec![ev],
                                    still_running,
                                });
                            }
                        }

                        tokio::select! {
                            changed = seq_rx.changed() => {
                                if changed.is_err() {
                                    return Err(ProcessManagerError::Io("state watcher closed".to_owned()));
                                }
                            }
                            _ = tokio::time::sleep_until(deadline) => {
                                if explicit_wait.is_none() {
                                    self.advance_backoff();
                                }
                                let still_running = self
                                    .shared
                                    .state
                                    .lock()
                                    .map(|g| g.active_non_daemon_summaries())
                                    .unwrap_or_default();
                                return Ok(WaitOutcome::StillRunning {
                                    waited: started.elapsed(),
                                    still_running,
                                });
                            }
                            _ = async {
                                while !*cancel.borrow() {
                                    if cancel.changed().await.is_err() {
                                        std::future::pending::<()>().await;
                                    }
                                }
                            } => {
                                let still_running = self
                                    .shared
                                    .state
                                    .lock()
                                    .map(|g| g.active_non_daemon_summaries())
                                    .unwrap_or_default();
                                return Ok(WaitOutcome::StillRunning {
                                    waited: started.elapsed(),
                                    still_running,
                                });
                            }
                        }
                    }
                }

                let initial = self.collect_pending_non_daemon_completions();
                if !initial.is_empty() {
                    self.reset_backoff();
                    let still_running = self
                        .shared
                        .state
                        .lock()
                        .map(|g| g.active_non_daemon_summaries())
                        .unwrap_or_default();
                    return Ok(WaitOutcome::Completed {
                        completed: initial,
                        still_running,
                    });
                }

                if self.active_non_daemon_count() == 0 {
                    return Ok(WaitOutcome::NoActiveJobs);
                }

                loop {
                    tokio::select! {
                        changed = seq_rx.changed() => {
                            if changed.is_err() {
                                return Err(ProcessManagerError::Io("state watcher closed".to_owned()));
                            }
                            let ready = {
                                let guard = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
                                guard.jobs.values().any(|j| !j.daemon && j.state.is_terminal() && !j.notified)
                            };
                            if ready {
                                break;
                            }
                            if self.active_non_daemon_count() == 0 {
                                return Ok(WaitOutcome::NoActiveJobs);
                            }
                        }
                        _ = tokio::time::sleep_until(deadline) => {
                            if explicit_wait.is_none() {
                                self.advance_backoff();
                            }
                            let still_running = self
                                .shared
                                .state
                                .lock()
                                .map(|g| g.active_non_daemon_summaries())
                                .unwrap_or_default();
                            return Ok(WaitOutcome::StillRunning {
                                waited: started.elapsed(),
                                still_running,
                            });
                        }
                        _ = async {
                            while !*cancel.borrow() {
                                if cancel.changed().await.is_err() {
                                    std::future::pending::<()>().await;
                                }
                            }
                        } => {
                            let still_running = self
                                .shared
                                .state
                                .lock()
                                .map(|g| g.active_non_daemon_summaries())
                                .unwrap_or_default();
                            return Ok(WaitOutcome::StillRunning {
                                waited: started.elapsed(),
                                still_running,
                            });
                        }
                    }
                }

                if !self.shared.config.settle_window.is_zero() && self.active_non_daemon_count() > 0
                {
                    let settle_deadline =
                        tokio::time::Instant::now() + self.shared.config.settle_window;
                    while self.active_non_daemon_count() > 0
                        && tokio::time::Instant::now() < settle_deadline
                    {
                        tokio::select! {
                            changed = seq_rx.changed() => {
                                if changed.is_err() {
                                    break;
                                }
                            }
                            _ = tokio::time::sleep_until(settle_deadline) => break,
                            _ = async {
                                while !*cancel.borrow() {
                                    if cancel.changed().await.is_err() {
                                        std::future::pending::<()>().await;
                                    }
                                }
                            } => break,
                        }
                    }
                }

                let completed = self.collect_pending_non_daemon_completions();
                self.reset_backoff();
                let still_running = self
                    .shared
                    .state
                    .lock()
                    .map(|g| g.active_non_daemon_summaries())
                    .unwrap_or_default();
                if completed.is_empty() && still_running.is_empty() {
                    Ok(WaitOutcome::NoActiveJobs)
                } else if completed.is_empty() {
                    Ok(WaitOutcome::StillRunning {
                        waited: started.elapsed(),
                        still_running,
                    })
                } else {
                    Ok(WaitOutcome::Completed {
                        completed,
                        still_running,
                    })
                }
            },
            span,
        ))
    }

    fn active_non_daemon_count(&self) -> usize {
        self.shared
            .state
            .lock()
            .map_or(0, |g| g.active_non_daemon_count())
    }

    fn mark_notified(&self, job_id: &str) -> bool {
        let Ok(mut guard) = self.shared.state.lock() else {
            return false;
        };
        let Some(entry) = guard.jobs.get_mut(job_id) else {
            return false;
        };
        if entry.notified {
            false
        } else {
            entry.notified = true;
            true
        }
    }

    fn subscribe_completions(&self) -> broadcast::Receiver<JobCompletionEvent> {
        self.shared.completions_tx.subscribe()
    }

    fn shutdown_all(&self) -> BoxFuture<'_, usize> {
        Box::pin(async move {
            self.shared.shutting_down.store(true, Ordering::Release);
            let mut killed_items = Vec::new();
            {
                let mut guard = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
                for entry in guard.jobs.values_mut() {
                    if entry.state == JobState::Running {
                        entry.notified = true;
                        killed_items.push((
                            entry.job_id.clone(),
                            entry.kill_tx.take(),
                            entry.pid,
                            entry.supervisor_task.take(),
                        ));
                    }
                }
            }
            let count = killed_items.len();
            for (job_id, kill_tx, pid, sup_task) in killed_items {
                if let Some(tx) = kill_tx {
                    let _ = tx.send(());
                } else if let Some(p) = pid {
                    kill_pgid_now(p);
                }
                if let Some(mut handle) = sup_task {
                    let wait_cap = self.shared.config.kill_grace + Duration::from_secs(1);
                    if tokio::time::timeout(wait_cap, &mut handle).await.is_err() {
                        if let Some(p) = pid {
                            kill_pgid_now(p);
                        }
                        handle.abort();
                        self.shared.mark_terminal(&job_id, JobState::Killed, true);
                    }
                }
            }
            self.shared.shutting_down.store(false, Ordering::Release);
            count
        })
    }
}

fn make_identity(decl: &ToolDeclaration, impl_id: &str) -> ToolIdentity {
    let mut hasher = Sha256::new();
    let canonical = serde_json::to_vec(&serde_json::json!({
        "name": decl.name,
        "description": decl.description,
        "parameters": decl.parameters,
    }))
    .unwrap_or_default();
    hasher.update(&canonical);
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        let _ = write!(hex, "{byte:02x}");
    }
    ToolIdentity {
        name: decl.name.clone(),
        implementation_id: impl_id.to_owned(),
        schema_sha256: hex,
    }
}

fn require_str_arg<'a>(
    arguments: &'a serde_json::Value,
    key: &'static str,
) -> Result<&'a str, ToolDescribeError> {
    match arguments.get(key) {
        None | Some(serde_json::Value::Null) => Err(ToolDescribeError::MissingArgument(key)),
        Some(v) => v
            .as_str()
            .ok_or_else(|| ToolDescribeError::InvalidArgument {
                name: key,
                reason: "expected string".to_owned(),
            }),
    }
}

fn floor_char_boundary(s: &str, idx: usize) -> usize {
    let mut i = idx.min(s.len());
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn ceil_char_boundary(s: &str, idx: usize) -> usize {
    let mut i = idx.min(s.len());
    while i < s.len() && !s.is_char_boundary(i) {
        i += 1;
    }
    i
}

fn truncate_head_tail_utf8(input: &str, max_bytes: usize) -> (String, bool) {
    if input.len() <= max_bytes {
        return (input.to_owned(), false);
    }
    let marker = "\n... [truncated] ...\n";
    if max_bytes <= marker.len() + 32 {
        let end = floor_char_boundary(input, max_bytes);
        return (input[..end].to_owned(), true);
    }
    let avail = max_bytes - marker.len();
    let head_budget = avail / 3;
    let tail_budget = avail - head_budget;
    let head_end = floor_char_boundary(input, head_budget);
    let tail_start = ceil_char_boundary(input, input.len().saturating_sub(tail_budget));
    (
        format!("{}{}{}", &input[..head_end], marker, &input[tail_start..]),
        true,
    )
}

/// Shell execution [`Tool`] (`bash`) backed by a session [`ProcessManager`] that
/// auto-backgrounds long commands instead of killing them prematurely.
pub struct BashTool {
    manager: Arc<dyn ProcessManager>,
    config: BashToolConfig,
    decl: ToolDeclaration,
    ident: ToolIdentity,
}

impl BashTool {
    /// Creates a [`BashTool`] bound to `manager` and governed by `config`.
    #[must_use]
    pub fn new_with_manager(manager: Arc<dyn ProcessManager>, config: BashToolConfig) -> Self {
        let description = if config.allow_shell_inspection {
            format!(
                "Execute a shell command in the workspace for inspections, builds, tests, compilers, scripts, and system commands. Commands exceeding `wait_secs` (default {}s) automatically continue in the background with a `job_id` without being killed (manage with `jobs`); structured workspace file tools are also available for workspace-relative paths.",
                config.default_wait_secs
            )
        } else {
            format!(
                "Execute a shell command inside the workspace for builds, tests, compilers, servers, and git operations. Commands exceeding `wait_secs` (default {}s) automatically continue in the background with a `job_id` without being killed (manage with `jobs`). Do NOT use bash for reading files, listing/finding files, searching text, or editing/creating files when structured workspace file tools are enabled.",
                config.default_wait_secs
            )
        };
        let wait_desc = format!(
            "Optional foreground wait in seconds before auto-backgrounding without killing (0-{}, default: {}). Use 0 (or async: true) to start immediately in background.",
            config.max_wait_secs, config.default_wait_secs
        );
        let timeout_desc = format!(
            "Optional hard kill timeout in seconds (1-{}, default: {}). Ignored when daemon=true.",
            config.max_timeout_secs, config.default_timeout_secs
        );
        let decl = ToolDeclaration {
            name: "bash".to_owned(),
            description,
            parameters: serde_json::json!({
                "type": "object",
                "properties": {
                    "command": {
                        "type": "string",
                        "description": "Shell command to execute inside the workspace root."
                    },
                    "wait_secs": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": config.max_wait_secs,
                        "description": wait_desc
                    },
                    "async": {
                        "type": "boolean",
                        "description": "Optional: start immediately in background (equivalent to wait_secs=0) and return job_id."
                    },
                    "timeout_secs": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": config.max_timeout_secs,
                        "description": timeout_desc
                    },
                    "daemon": {
                        "type": "boolean",
                        "description": "Optional: run as a session-scoped background daemon (no hard timeout; does not block session exit; killed on session teardown or `jobs(action=\"kill\")`)."
                    }
                },
                "required": ["command"]
            }),
            strict: Some(false),
        };
        let ident = make_identity(&decl, "allen-harness::bash");
        Self {
            manager,
            config,
            decl,
            ident,
        }
    }
}

impl Tool for BashTool {
    fn declaration(&self) -> &ToolDeclaration {
        &self.decl
    }

    fn identity(&self) -> &ToolIdentity {
        &self.ident
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::SpawnProcess
    }

    fn mode(&self) -> ExecutionMode {
        ExecutionMode::Sequential
    }

    fn describe(
        &self,
        arguments: &serde_json::Value,
    ) -> Result<ActionDescriptor, ToolDescribeError> {
        let cmd = require_str_arg(arguments, "command")?;
        Ok(ActionDescriptor::new(
            self.ident.clone(),
            EffectClass::SpawnProcess,
            vec![cmd.to_owned()],
            arguments,
        ))
    }

    fn execute(
        &self,
        arguments: serde_json::Value,
        permit: Permit,
        gate: Arc<dyn PolicyGate>,
        cancel: watch::Receiver<bool>,
    ) -> BoxFuture<'static, ToolOutput> {
        let action = match self.describe(&arguments) {
            Ok(a) => a,
            Err(e) => return Box::pin(async move { ToolOutput::err(e.to_string()) }),
        };
        if let Err(e) = gate.verify_permit(&permit, &action) {
            return Box::pin(async move { ToolOutput::err(format!("policy denied: {e}")) });
        }
        let manager = Arc::clone(&self.manager);
        let default_wait = self.config.default_wait_secs;
        let max_wait = self.config.max_wait_secs;
        let default_timeout = self.config.default_timeout_secs;
        let max_timeout = self.config.max_timeout_secs;
        let report_elapsed = self.config.report_elapsed_duration;
        Box::pin(tracing::Instrument::instrument(
            async move {
                let command = arguments["command"].as_str().unwrap_or("").to_owned();
                let is_daemon = arguments
                    .get("daemon")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let is_async = arguments
                    .get("async")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let wait_secs = if is_async {
                    0
                } else {
                    arguments
                        .get("wait_secs")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(default_wait)
                        .min(max_wait)
                };
                let timeout_secs = arguments
                    .get("timeout_secs")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(default_timeout)
                    .clamp(1, max_timeout);
                let timeout = if is_daemon {
                    None
                } else {
                    Some(Duration::from_secs(timeout_secs))
                };
                let cwd_rel = match SkillRelPath::parse(".") {
                    Ok(p) => p,
                    Err(e) => return ToolOutput::err(e.to_string()),
                };
                let req = StartJobRequest {
                    command,
                    cwd_rel,
                    wait: Duration::from_secs(wait_secs),
                    timeout,
                    daemon: is_daemon,
                    allowlisted_env: vec![("CI".to_owned(), "true".to_owned())],
                    max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES * 2,
                };
                match manager.start_job(req, cancel).await {
                    Ok(StartJobOutcome::Completed(out)) => {
                        let elapsed_secs = out.elapsed.as_secs_f64();
                        let combined = if out.stderr.is_empty() {
                            out.stdout
                        } else if out.stdout.is_empty() {
                            out.stderr
                        } else {
                            format!("{}\n{}", out.stdout, out.stderr)
                        };
                        let (body, trunc) =
                            truncate_head_tail_utf8(&combined, DEFAULT_MAX_OUTPUT_BYTES);
                        match out.status {
                            ExecExitStatus::Exited(0) => {
                                if report_elapsed && elapsed_secs >= 5.0 {
                                    let msg = if body.is_empty() {
                                        format!("[ok, {elapsed_secs:.1}s]")
                                    } else {
                                        format!("{body}\n[ok, {elapsed_secs:.1}s]")
                                    };
                                    ToolOutput::ok(msg, out.truncated || trunc)
                                } else {
                                    ToolOutput::ok(body, out.truncated || trunc)
                                }
                            }
                            ExecExitStatus::Exited(code) => {
                                let suffix = if report_elapsed {
                                    format!("[exit code {code}] ({elapsed_secs:.1}s)")
                                } else {
                                    format!("[exit code {code}]")
                                };
                                let msg = if body.is_empty() {
                                    suffix
                                } else {
                                    format!("{body}\n{suffix}")
                                };
                                ToolOutput::err(msg)
                            }
                            ExecExitStatus::TimedOut => {
                                let msg = if body.is_empty() {
                                    format!("[timed out after {timeout_secs}s]")
                                } else {
                                    format!("{body}\n[timed out after {timeout_secs}s]")
                                };
                                ToolOutput::err(msg)
                            }
                            ExecExitStatus::Cancelled => {
                                let msg = if body.is_empty() {
                                    "[cancelled]".to_owned()
                                } else {
                                    format!("{body}\n[cancelled]")
                                };
                                ToolOutput::err(msg)
                            }
                        }
                    }
                    Ok(StartJobOutcome::Backgrounded(bg)) => {
                        let mut out = String::new();
                        let _ = writeln!(
                            out,
                            "[backgrounded as {} after {:.1}s; still running]",
                            bg.job_id,
                            bg.elapsed.as_secs_f64()
                        );
                        let _ = writeln!(out, "command: {}", bg.command);
                        if bg.daemon {
                            let _ =
                                writeln!(out, "mode: daemon (no timeout; killed on session exit)");
                        } else if let Some(limit) = bg.timeout_secs {
                            let _ = writeln!(out, "hard timeout: {limit}s");
                        }
                        if let Some(ref lp) = bg.log_path {
                            let _ = writeln!(out, "log: {}", lp.display());
                        }
                        let _ = writeln!(
                            out,
                            "Use `jobs` to wait for completion, inspect status/list, send stdin, or kill; non-daemon jobs also notify automatically on completion."
                        );
                        if !bg.output_tail.is_empty() {
                            let _ = write!(out, "\n--- output so far ---\n{}", bg.output_tail);
                        }
                        let (body, trunc) = truncate_head_tail_utf8(&out, DEFAULT_MAX_OUTPUT_BYTES);
                        ToolOutput::ok(body, bg.truncated || trunc)
                    }
                    Err(e) => ToolOutput::err(e.to_string()),
                }
            },
            tracing::info_span!("allen_harness.bash_tool"),
        ))
    }
}

/// Background job-management [`Tool`] (`jobs`) paired with [`BashTool`].
pub struct JobsTool {
    manager: Arc<dyn ProcessManager>,
    decl: ToolDeclaration,
    ident: ToolIdentity,
}

impl JobsTool {
    /// Creates a [`JobsTool`] bound to `manager`.
    #[must_use]
    pub fn new(manager: Arc<dyn ProcessManager>) -> Self {
        let description = "Inspect, wait on, send stdin to, or kill background shell jobs started by `bash` in this session. Calling with no arguments waits for running non-daemon jobs using a progressive backoff schedule (10s, 30s, 60s, 180s) and coalesces simultaneous completions.".to_owned();
        let decl = ToolDeclaration {
            name: "jobs".to_owned(),
            description,
            parameters: serde_json::json!({
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["wait", "list", "status", "send_input", "kill"],
                        "description": "Operation to perform (default: 'wait')."
                    },
                    "job_id": {
                        "type": "string",
                        "description": "Target background job ID (required for 'status', 'send_input', and 'kill'; optional for 'wait')."
                    },
                    "wait_secs": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_JOBS_WAIT_SECS,
                        "description": "Optional explicit wait duration in seconds for action='wait' (1-300)."
                    },
                    "input": {
                        "type": "string",
                        "description": "UTF-8 text to write to child stdin for action='send_input' (include '\\n' for line-buffered programs)."
                    },
                    "eof": {
                        "type": "boolean",
                        "description": "Optional: close child stdin (send EOF) after writing when true (action='send_input')."
                    },
                    "tail_bytes": {
                        "type": "integer",
                        "minimum": MIN_JOBS_TAIL_BYTES,
                        "maximum": MAX_JOBS_TAIL_BYTES,
                        "description": "Optional trailing output window in bytes for action='status' (default: 16384)."
                    }
                }
            }),
            strict: Some(false),
        };
        let ident = make_identity(&decl, "allen-harness::jobs");
        Self {
            manager,
            decl,
            ident,
        }
    }
}

fn parse_jobs_action(arguments: &serde_json::Value) -> Result<&str, ToolDescribeError> {
    match arguments.get("action") {
        None | Some(serde_json::Value::Null) => Ok("wait"),
        Some(v) => {
            let s = v
                .as_str()
                .ok_or_else(|| ToolDescribeError::InvalidArgument {
                    name: "action",
                    reason: "expected string".to_owned(),
                })?;
            match s {
                "wait" | "list" | "status" | "send_input" | "kill" => Ok(s),
                _ => Err(ToolDescribeError::InvalidArgument {
                    name: "action",
                    reason: format!(
                        "unsupported action '{s}'; expected wait, list, status, send_input, or kill"
                    ),
                }),
            }
        }
    }
}

fn optional_nonempty_str<'a>(
    arguments: &'a serde_json::Value,
    name: &'static str,
) -> Result<Option<&'a str>, ToolDescribeError> {
    match arguments.get(name) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(v) => {
            let s = v
                .as_str()
                .ok_or_else(|| ToolDescribeError::InvalidArgument {
                    name,
                    reason: "expected string".to_owned(),
                })?;
            if s.trim().is_empty() {
                Ok(None)
            } else {
                Ok(Some(s))
            }
        }
    }
}

fn format_completion_event(ev: &JobCompletionEvent) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "[{} ({}) in {:.1}s] command: {}",
        ev.job_id,
        ev.state.label(),
        ev.elapsed.as_secs_f64(),
        ev.command
    );
    if let Some(ref path) = ev.log_path {
        let _ = writeln!(out, "log: {}", path.display());
    }
    if !ev.output_tail.is_empty() {
        let _ = writeln!(out, "--- output ---\n{}", ev.output_tail);
    }
    out
}

impl Tool for JobsTool {
    fn declaration(&self) -> &ToolDeclaration {
        &self.decl
    }

    fn identity(&self) -> &ToolIdentity {
        &self.ident
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::SpawnProcess
    }

    fn mode(&self) -> ExecutionMode {
        ExecutionMode::Sequential
    }

    fn describe(
        &self,
        arguments: &serde_json::Value,
    ) -> Result<ActionDescriptor, ToolDescribeError> {
        let action = parse_jobs_action(arguments)?;
        let targets = match action {
            "wait" => match optional_nonempty_str(arguments, "job_id")? {
                Some(id) => vec![format!("jobs:wait:{id}")],
                None => vec!["jobs:wait".to_owned()],
            },
            "list" => vec!["jobs:list".to_owned()],
            "status" => {
                let id = require_str_arg(arguments, "job_id")?;
                if id.trim().is_empty() {
                    return Err(ToolDescribeError::InvalidArgument {
                        name: "job_id",
                        reason: "job_id cannot be empty".to_owned(),
                    });
                }
                vec![format!("jobs:status:{id}")]
            }
            "kill" => {
                let id = require_str_arg(arguments, "job_id")?;
                if id.trim().is_empty() {
                    return Err(ToolDescribeError::InvalidArgument {
                        name: "job_id",
                        reason: "job_id cannot be empty".to_owned(),
                    });
                }
                vec![format!("jobs:kill:{id}")]
            }
            "send_input" => {
                let id = require_str_arg(arguments, "job_id")?;
                if id.trim().is_empty() {
                    return Err(ToolDescribeError::InvalidArgument {
                        name: "job_id",
                        reason: "job_id cannot be empty".to_owned(),
                    });
                }
                let eof = arguments
                    .get("eof")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let input = match arguments.get("input") {
                    None | Some(serde_json::Value::Null) => {
                        if !eof {
                            return Err(ToolDescribeError::MissingArgument("input"));
                        }
                        ""
                    }
                    Some(v) => v
                        .as_str()
                        .ok_or_else(|| ToolDescribeError::InvalidArgument {
                            name: "input",
                            reason: "expected string".to_owned(),
                        })?,
                };
                if input.trim().is_empty() {
                    vec![format!("jobs:send_input:{id}")]
                } else {
                    vec![input.to_owned()]
                }
            }
            _ => unreachable!("validated by parse_jobs_action"),
        };
        Ok(ActionDescriptor::new(
            self.ident.clone(),
            EffectClass::SpawnProcess,
            targets,
            arguments,
        ))
    }

    fn execute(
        &self,
        arguments: serde_json::Value,
        permit: Permit,
        gate: Arc<dyn PolicyGate>,
        cancel: watch::Receiver<bool>,
    ) -> BoxFuture<'static, ToolOutput> {
        let action_desc = match self.describe(&arguments) {
            Ok(a) => a,
            Err(e) => return Box::pin(async move { ToolOutput::err(e.to_string()) }),
        };
        if let Err(e) = gate.verify_permit(&permit, &action_desc) {
            return Box::pin(async move { ToolOutput::err(format!("policy denied: {e}")) });
        }

        let manager = Arc::clone(&self.manager);
        Box::pin(async move {
            let action = match parse_jobs_action(&arguments) {
                Ok(a) => a.to_owned(),
                Err(e) => return ToolOutput::err(e.to_string()),
            };

            match action.as_str() {
                "list" => {
                    let jobs = manager.list_jobs();
                    if jobs.is_empty() {
                        return ToolOutput::ok("No background jobs in this session.", false);
                    }
                    let mut out = String::new();
                    for job in jobs {
                        let mode_tag = if job.daemon { " [daemon]" } else { "" };
                        let timeout_tag = match job.timeout_secs {
                            Some(t) => format!(", timeout {t}s"),
                            None => String::new(),
                        };
                        let _ = writeln!(
                            out,
                            "- {}{}: {} ({:.1}s{}) — {}",
                            job.job_id,
                            mode_tag,
                            job.state.label(),
                            job.elapsed.as_secs_f64(),
                            timeout_tag,
                            job.command
                        );
                        if let Some(ref lp) = job.log_path {
                            let _ = writeln!(out, "  log: {}", lp.display());
                        }
                    }
                    let (body, trunc) = truncate_head_tail_utf8(&out, DEFAULT_MAX_OUTPUT_BYTES);
                    ToolOutput::ok(body, trunc)
                }
                "status" => {
                    let job_id = arguments["job_id"].as_str().unwrap_or("");
                    let tail_bytes = arguments
                        .get("tail_bytes")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(DEFAULT_JOBS_TAIL_BYTES as u64)
                        .clamp(MIN_JOBS_TAIL_BYTES, MAX_JOBS_TAIL_BYTES)
                        as usize;
                    match manager.job_status(job_id, tail_bytes) {
                        Ok(snap) => {
                            let mut out = String::new();
                            let mode_tag = if snap.summary.daemon { "daemon" } else { "job" };
                            let _ = writeln!(
                                out,
                                "{}: {} ({}, elapsed {:.1}s, {} total bytes)",
                                snap.summary.job_id,
                                snap.summary.state.label(),
                                mode_tag,
                                snap.summary.elapsed.as_secs_f64(),
                                snap.total_output_bytes
                            );
                            let _ = writeln!(out, "command: {}", snap.summary.command);
                            if let Some(ref lp) = snap.summary.log_path {
                                let _ = writeln!(out, "log: {}", lp.display());
                            }
                            if !snap.output_tail.is_empty() {
                                let _ = writeln!(out, "--- output tail ---\n{}", snap.output_tail);
                            }
                            let (body, trunc) =
                                truncate_head_tail_utf8(&out, DEFAULT_MAX_OUTPUT_BYTES);
                            ToolOutput::ok(body, snap.truncated || trunc)
                        }
                        Err(e) => ToolOutput::err(e.to_string()),
                    }
                }
                "send_input" => {
                    let job_id = arguments["job_id"].as_str().unwrap_or("");
                    let data = arguments
                        .get("input")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let eof = arguments
                        .get("eof")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    match manager.send_input(job_id, data, eof).await {
                        Ok(res) => {
                            let suffix = if res.eof_closed {
                                "; closed stdin (EOF)"
                            } else {
                                ""
                            };
                            ToolOutput::ok(
                                format!(
                                    "Wrote {} bytes to {} stdin{suffix}.",
                                    res.bytes_written, res.job_id
                                ),
                                false,
                            )
                        }
                        Err(e) => ToolOutput::err(e.to_string()),
                    }
                }
                "kill" => {
                    let job_id = arguments["job_id"].as_str().unwrap_or("");
                    match manager.kill_job(job_id).await {
                        Ok(summary) => ToolOutput::ok(
                            format!(
                                "Killed {} (elapsed {:.1}s): {}",
                                summary.job_id,
                                summary.elapsed.as_secs_f64(),
                                summary.command
                            ),
                            false,
                        ),
                        Err(e) => ToolOutput::err(e.to_string()),
                    }
                }
                "wait" => {
                    let job_id = arguments
                        .get("job_id")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    let explicit_wait = arguments
                        .get("wait_secs")
                        .and_then(|v| v.as_u64())
                        .map(|s| Duration::from_secs(s.clamp(1, MAX_JOBS_WAIT_SECS)));
                    match manager.wait_for_jobs(job_id, explicit_wait, cancel).await {
                        Ok(WaitOutcome::NoActiveJobs) => {
                            ToolOutput::ok("No active background jobs.", false)
                        }
                        Ok(WaitOutcome::StillRunning {
                            waited,
                            still_running,
                        }) => {
                            let mut out = format!(
                                "Still running after {:.1}s wait ({} active non-daemon jobs):",
                                waited.as_secs_f64(),
                                still_running.len()
                            );
                            for j in still_running {
                                let _ = write!(
                                    out,
                                    "\n- {}: {:.1}s — {}",
                                    j.job_id,
                                    j.elapsed.as_secs_f64(),
                                    j.command
                                );
                            }
                            ToolOutput::ok(out, false)
                        }
                        Ok(WaitOutcome::Completed {
                            completed,
                            still_running,
                        }) => {
                            let any_trunc = completed.iter().any(|c| c.truncated);
                            let mut out = String::new();
                            for ev in &completed {
                                if !out.is_empty() {
                                    out.push('\n');
                                }
                                out.push_str(&format_completion_event(ev));
                            }
                            if !still_running.is_empty() {
                                let ids: Vec<&str> =
                                    still_running.iter().map(|j| j.job_id.as_str()).collect();
                                let _ = write!(
                                    out,
                                    "\nRemaining active non-daemon jobs ({}): {}",
                                    still_running.len(),
                                    ids.join(", ")
                                );
                            }
                            let (body, trunc) =
                                truncate_head_tail_utf8(&out, DEFAULT_MAX_OUTPUT_BYTES);
                            ToolOutput::ok(body, any_trunc || trunc)
                        }
                        Err(e) => ToolOutput::err(e.to_string()),
                    }
                }
                _ => ToolOutput::err(format!("unsupported action '{action}'")),
            }
        })
    }
}

/// Builds `bash` and `jobs` bound to a fresh [`LocalProcessManager`] opened at `workspace_root`
/// with [`BashToolConfig::production`].
///
/// # Errors
///
/// Returns [`SkillWorkspaceError`] when `workspace_root` does not exist or is not a directory.
pub fn process_tools(
    workspace_root: impl AsRef<Path>,
) -> Result<Vec<Arc<dyn allen_runtime::tools::Tool>>, SkillWorkspaceError> {
    process_tools_with_config(workspace_root, BashToolConfig::production())
}

/// Builds `bash` and `jobs` bound to a fresh [`LocalProcessManager`] opened at `workspace_root`
/// with explicit `config`.
///
/// # Errors
///
/// Returns [`SkillWorkspaceError`] when `workspace_root` does not exist or is not a directory.
pub fn process_tools_with_config(
    workspace_root: impl AsRef<Path>,
    config: BashToolConfig,
) -> Result<Vec<Arc<dyn allen_runtime::tools::Tool>>, SkillWorkspaceError> {
    let pm_cfg =
        ProcessManagerConfig::default().with_max_concurrent_jobs(config.max_concurrent_jobs);
    let manager: Arc<dyn ProcessManager> =
        Arc::new(LocalProcessManager::open(workspace_root, pm_cfg)?);
    Ok(process_tools_with_manager(manager, config))
}

/// Builds `bash` and `jobs` bound to a caller-managed [`ProcessManager`] so the caller can
/// subscribe to completions and call [`ProcessManager::shutdown_all`] on teardown.
#[must_use]
pub fn process_tools_with_manager(
    manager: Arc<dyn ProcessManager>,
    config: BashToolConfig,
) -> Vec<Arc<dyn allen_runtime::tools::Tool>> {
    vec![
        Arc::new(BashTool::new_with_manager(Arc::clone(&manager), config)),
        Arc::new(JobsTool::new(manager)),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use allen_policy::policy::{Allowlist, ExecutionRole, PolicyCeiling, StaticPolicyGate};
    use serde_json::json;

    fn scratch_dir(label: &str) -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix(&format!("allen-harness-proc-{label}-"))
            .tempdir()
            .unwrap()
    }

    fn spawn_gate() -> Arc<dyn PolicyGate> {
        let ceiling = PolicyCeiling::try_new(
            ExecutionRole::Worker,
            vec![EffectClass::SpawnProcess],
            Allowlist::Any,
            Allowlist::Any,
            Allowlist::Any,
            None,
            0,
        )
        .unwrap();
        Arc::new(StaticPolicyGate::new(ceiling, 1))
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn bash_auto_backgrounds_supports_piped_stdin_wait_list_and_kills_process_group() {
        let root = scratch_dir("async");
        let pm = Arc::new(
            LocalProcessManager::open(root.path(), ProcessManagerConfig::default()).unwrap(),
        );
        let tools = process_tools_with_manager(
            Arc::clone(&pm) as Arc<dyn ProcessManager>,
            BashToolConfig::eval_container(),
        );
        let bash = Arc::clone(&tools[0]);
        let jobs = Arc::clone(&tools[1]);
        let gate = spawn_gate();
        let (_tx, cancel) = watch::channel(false);

        // 1. Launch backgrounded interactive stdin reader via `async: true`.
        let start_args = json!({
            "command": "read line; echo \"got:$line\"",
            "async": true
        });
        let permit = gate
            .authorize(&bash.describe(&start_args).unwrap())
            .unwrap();
        let start_out = bash
            .execute(start_args, permit, Arc::clone(&gate), cancel.clone())
            .await;
        assert!(
            !start_out.is_error(),
            "unexpected err: {}",
            start_out.text()
        );
        assert!(start_out.text().contains("[backgrounded as job_1"));

        // 2. `jobs(action="list")` shows active job_1.
        let list_args = json!({ "action": "list" });
        let permit = gate.authorize(&jobs.describe(&list_args).unwrap()).unwrap();
        let list_out = jobs
            .execute(list_args, permit, Arc::clone(&gate), cancel.clone())
            .await;
        assert!(list_out.text().contains("job_1: running"));

        // 3. `jobs(action="send_input")` sends stdin + EOF and lets job_1 finish.
        let send_args = json!({
            "action": "send_input",
            "job_id": "job_1",
            "input": "hello\n",
            "eof": true
        });
        let permit = gate.authorize(&jobs.describe(&send_args).unwrap()).unwrap();
        let send_out = jobs
            .execute(send_args, permit, Arc::clone(&gate), cancel.clone())
            .await;
        assert!(
            !send_out.is_error(),
            "send_input failed: {}",
            send_out.text()
        );

        let wait_args = json!({ "action": "wait", "job_id": "job_1", "wait_secs": 5 });
        let permit = gate.authorize(&jobs.describe(&wait_args).unwrap()).unwrap();
        let wait_out = jobs
            .execute(wait_args, permit, Arc::clone(&gate), cancel.clone())
            .await;
        assert!(wait_out.text().contains("exit code 0"));
        assert!(wait_out.text().contains("got:hello"));

        // 4. Spawn a process that spawns a child sleep and kill via `jobs(action="kill")`.
        let subshell_args = json!({
            "command": "sleep 60 & wait",
            "async": true
        });
        let permit = gate
            .authorize(&bash.describe(&subshell_args).unwrap())
            .unwrap();
        let sub_out = bash
            .execute(subshell_args, permit, Arc::clone(&gate), cancel.clone())
            .await;
        assert!(sub_out.text().contains("job_2"));

        let kill_args = json!({ "action": "kill", "job_id": "job_2" });
        let permit = gate.authorize(&jobs.describe(&kill_args).unwrap()).unwrap();
        let kill_out = jobs
            .execute(kill_args, permit, Arc::clone(&gate), cancel)
            .await;
        assert!(kill_out.text().contains("Killed job_2"));
        assert_eq!(pm.active_non_daemon_count(), 0);

        let _ = pm.shutdown_all().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn process_manager_enforces_concurrent_job_ceiling() {
        let root = scratch_dir("cap");
        let cfg = ProcessManagerConfig::default().with_max_concurrent_jobs(2);
        let pm = LocalProcessManager::open(root.path(), cfg).unwrap();
        let (_tx, cancel) = watch::channel(false);

        for idx in 0..2 {
            let res = pm
                .start_job(
                    StartJobRequest {
                        command: "sleep 30".to_owned(),
                        cwd_rel: SkillRelPath::parse(".").unwrap(),
                        wait: Duration::ZERO,
                        timeout: Some(Duration::from_secs(60)),
                        daemon: false,
                        allowlisted_env: Vec::new(),
                        max_output_bytes: 0,
                    },
                    cancel.clone(),
                )
                .await
                .expect("job within cap should start");
            assert!(
                matches!(res, StartJobOutcome::Backgrounded(_)),
                "job {idx} should background immediately"
            );
        }

        let err = pm
            .start_job(
                StartJobRequest {
                    command: "sleep 30".to_owned(),
                    cwd_rel: SkillRelPath::parse(".").unwrap(),
                    wait: Duration::ZERO,
                    timeout: Some(Duration::from_secs(60)),
                    daemon: false,
                    allowlisted_env: Vec::new(),
                    max_output_bytes: 0,
                },
                cancel,
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            ProcessManagerError::ConcurrencyLimitReached { limit: 2 }
        ));

        let stopped = pm.shutdown_all().await;
        assert_eq!(stopped, 2);
    }

    #[test]
    fn drop_preserves_caller_supplied_temp_log_dir_and_stream_buffer_keeps_tail_utf8_safe() {
        // 1. Caller-supplied temp_log_dir MUST survive LocalProcessManager::drop intact.
        let ws = tempfile::tempdir().unwrap();
        let caller_logs = tempfile::tempdir().unwrap();
        let sentinel = caller_logs.path().join("important-caller-file.txt");
        std::fs::write(&sentinel, "do not delete").unwrap();
        {
            let cfg = ProcessManagerConfig {
                temp_log_dir: Some(caller_logs.path().to_path_buf()),
                ..ProcessManagerConfig::default()
            };
            let _pm = LocalProcessManager::open(ws.path(), cfg).unwrap();
        }
        assert!(caller_logs.path().is_dir());
        assert_eq!(std::fs::read_to_string(&sentinel).unwrap(), "do not delete");

        // 2. Small-cap StreamBuffer (< 512 and < 64 bytes) never emits UTF-8 replacement chars.
        let mut buf = StreamBuffer::new(128);
        let payload = format!("{}TAIL-日本語-END", "🚀".repeat(50));
        buf.push(payload.as_bytes());
        let (rendered, truncated) = buf.render_string();
        assert!(truncated);
        assert!(rendered.contains("TAIL-日本語-END"));
        assert!(!rendered.contains('\u{fffd}'));

        let mut tiny = StreamBuffer::new(8);
        tiny.push("日本語".as_bytes()); // 9 bytes -> truncated to 8 bytes (len-4 lands mid-char!)
        let (tiny_rendered, tiny_trunc) = tiny.render_string();
        assert!(tiny_trunc);
        assert_eq!(tiny_rendered, "日本");
        assert!(!tiny_rendered.contains('\u{fffd}'));
    }

    #[tokio::test]
    async fn concurrent_start_job_enforces_max_concurrent_jobs_atomically() {
        let ws = tempfile::tempdir().unwrap();
        let cfg = ProcessManagerConfig {
            max_concurrent_jobs: 1,
            ..ProcessManagerConfig::default()
        };
        let pm = Arc::new(LocalProcessManager::open(ws.path(), cfg).unwrap());
        let (_tx, cancel) = watch::channel(false);

        let make_req = || StartJobRequest {
            command: "sleep 0.25".to_owned(),
            cwd_rel: SkillRelPath::parse(".").unwrap(),
            wait: Duration::from_secs(2),
            timeout: Some(Duration::from_secs(10)),
            daemon: false,
            allowlisted_env: Vec::new(),
            max_output_bytes: 0,
        };

        let (r1, r2) = tokio::join!(
            pm.start_job(make_req(), cancel.clone()),
            pm.start_job(make_req(), cancel)
        );
        let ok_count = usize::from(r1.is_ok()) + usize::from(r2.is_ok());
        let limit_err_count = usize::from(matches!(
            r1,
            Err(ProcessManagerError::ConcurrencyLimitReached { limit: 1 })
        )) + usize::from(matches!(
            r2,
            Err(ProcessManagerError::ConcurrencyLimitReached { limit: 1 })
        ));
        assert_eq!(ok_count, 1);
        assert_eq!(limit_err_count, 1);
    }
}
