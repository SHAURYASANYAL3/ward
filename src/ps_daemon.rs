//! Persistent warm PowerShell daemon and NDJSON stdio transport.
//!
//! Spawns a long-lived background PowerShell host (`pwsh` preferred, falling
//! back to `powershell.exe`) and communicates over line-delimited JSON (NDJSON)
//! via stdin/stdout. Paying the .NET / PowerShell cold-start cost once keeps
//! variables, runspace state, and imported modules hot in RAM across calls.
//!
//! Also provides [`DaemonEndpoint`] configuration helpers for future or
//! out-of-process cross-invocation reuse over TCP loopback or named pipes.
//!
//! Zero external dependencies beyond `std`.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

/// Windows `CREATE_NO_WINDOW` creation flag so background hosts never flash a console.
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Default per-request timeout in milliseconds (30 seconds).
pub const DEFAULT_TIMEOUT_MS: u64 = 30_000;

/// Default startup timeout while waiting for the daemon's ready frame.
pub const DEFAULT_STARTUP_TIMEOUT_MS: u64 = 15_000;

/// Default TCP loopback port helper for cross-invocation daemon reuse.
pub const DEFAULT_TCP_PORT: u16 = 47_815;

/// Maximum bytes retained from the child process's stderr for diagnostics.
const STDERR_CAP_BYTES: usize = 8 * 1024;

/// Maximum nesting depth permitted by the self-contained JSON parser.
const MAX_JSON_DEPTH: usize = 128;

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

/// Errors produced by [`PsDaemon`] lifecycle and RPC operations.
#[derive(Debug)]
pub enum PsDaemonError {
    /// No PowerShell executable (`pwsh` or `powershell.exe`) was found.
    HostNotFound(String),
    /// Spawning or communicating with the child process failed.
    Io(io::Error),
    /// A request or startup exceeded its timeout; the host is terminated to avoid desync.
    Timeout {
        /// Operation that timed out (e.g. `"startup"`, `"exec"`).
        op: String,
        /// Configured timeout in milliseconds.
        timeout_ms: u64,
    },
    /// The daemon process exited or closed stdout unexpectedly.
    Disconnected(String),
    /// Invalid JSON or unexpected protocol envelope received from the host.
    Protocol(String),
    /// Invalid caller input (e.g. malformed `args_json` or empty module name).
    InvalidInput(String),
    /// The daemon has already been shut down or terminated.
    Stopped,
}

impl fmt::Display for PsDaemonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HostNotFound(msg) => write!(f, "PowerShell host not found: {msg}"),
            Self::Io(err) => write!(f, "PowerShell daemon I/O error: {err}"),
            Self::Timeout { op, timeout_ms } => {
                write!(
                    f,
                    "PowerShell daemon timed out during '{op}' after {timeout_ms} ms"
                )
            }
            Self::Disconnected(msg) => write!(f, "PowerShell daemon disconnected: {msg}"),
            Self::Protocol(msg) => write!(f, "PowerShell daemon protocol error: {msg}"),
            Self::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            Self::Stopped => write!(f, "PowerShell daemon is stopped"),
        }
    }
}

impl std::error::Error for PsDaemonError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for PsDaemonError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

// ---------------------------------------------------------------------------
// Endpoint & daemon configuration
// ---------------------------------------------------------------------------

/// Transport endpoint descriptor for a PowerShell daemon.
///
/// [`PsDaemon::start`] executes directly over [`DaemonEndpoint::Stdio`].
/// [`DaemonEndpoint::TcpLoopback`] and [`DaemonEndpoint::NamedPipe`] provide
/// validated configuration helpers for cross-invocation daemon reuse.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum DaemonEndpoint {
    /// Direct parent-child NDJSON over stdin/stdout (default).
    #[default]
    Stdio,
    /// Loopback TCP address (always restricted to localhost / `127.0.0.1` / `::1`).
    TcpLoopback {
        /// Loopback host string (`127.0.0.1`, `localhost`, or `::1`).
        host: String,
        /// TCP port (non-zero).
        port: u16,
    },
    /// OS named pipe (Windows `\\.\pipe\<name>`) or Unix domain socket path.
    NamedPipe {
        /// Full pipe or socket path.
        path: String,
    },
}

impl DaemonEndpoint {
    /// Creates a loopback TCP endpoint bound to `127.0.0.1:<port>`.
    pub fn tcp_loopback(port: u16) -> Result<Self, PsDaemonError> {
        if port == 0 {
            return Err(PsDaemonError::InvalidInput(
                "TCP loopback port must be non-zero".to_string(),
            ));
        }
        Ok(Self::TcpLoopback {
            host: "127.0.0.1".to_string(),
            port,
        })
    }

    /// Creates a platform-appropriate default named-pipe / socket endpoint for `session`.
    ///
    /// - Windows: `\\.\pipe\ward-ps-<session>`
    /// - Unix: `<temp_dir>/ward-ps-<session>.sock`
    pub fn named_pipe_for_session(session: &str) -> Result<Self, PsDaemonError> {
        let trimmed = session.trim();
        if trimmed.is_empty()
            || !trimmed
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(PsDaemonError::InvalidInput(format!(
                "invalid session name '{session}': use ASCII alphanumeric, '-', or '_'"
            )));
        }

        #[cfg(windows)]
        let path = format!(r"\\.\pipe\ward-ps-{trimmed}");
        #[cfg(not(windows))]
        let path = std::env::temp_dir()
            .join(format!("ward-ps-{trimmed}.sock"))
            .to_string_lossy()
            .into_owned();

        Ok(Self::NamedPipe { path })
    }

    /// Formats the endpoint as a canonical URI string.
    pub fn as_uri(&self) -> String {
        match self {
            Self::Stdio => "stdio://".to_string(),
            Self::TcpLoopback { host, port } => {
                if host.contains(':') {
                    format!("tcp://[{host}]:{port}")
                } else {
                    format!("tcp://{host}:{port}")
                }
            }
            Self::NamedPipe { path } => format!("pipe://{path}"),
        }
    }

    /// Parses a canonical endpoint URI (`stdio://`, `tcp://127.0.0.1:47815`, `pipe://...`).
    ///
    /// Rejects non-loopback TCP hosts so credentials and commands are never exposed on LAN.
    pub fn parse(uri: &str) -> Result<Self, PsDaemonError> {
        let trimmed = uri.trim();
        if trimmed == "stdio://" || trimmed == "stdio" {
            return Ok(Self::Stdio);
        }
        if let Some(rest) = trimmed.strip_prefix("tcp://") {
            let (host, port_str) = if let Some(after_open) = rest.strip_prefix('[') {
                let Some((h, after_close)) = after_open.split_once("]:") else {
                    return Err(PsDaemonError::InvalidInput(format!(
                        "invalid IPv6 endpoint '{uri}'"
                    )));
                };
                (h, after_close)
            } else {
                let Some((h, p)) = rest.rsplit_once(':') else {
                    return Err(PsDaemonError::InvalidInput(format!(
                        "missing port in TCP endpoint '{uri}'"
                    )));
                };
                (h, p)
            };

            if host != "127.0.0.1" && host != "localhost" && host != "::1" {
                return Err(PsDaemonError::InvalidInput(format!(
                    "TCP endpoint must be loopback, got '{host}'"
                )));
            }
            let port: u16 = port_str.parse().map_err(|_| {
                PsDaemonError::InvalidInput(format!("invalid port '{port_str}' in '{uri}'"))
            })?;
            if port == 0 {
                return Err(PsDaemonError::InvalidInput(
                    "TCP loopback port must be non-zero".to_string(),
                ));
            }
            return Ok(Self::TcpLoopback {
                host: host.to_string(),
                port,
            });
        }
        if let Some(path) = trimmed.strip_prefix("pipe://") {
            if path.is_empty() {
                return Err(PsDaemonError::InvalidInput(
                    "named pipe path must not be empty".to_string(),
                ));
            }
            return Ok(Self::NamedPipe {
                path: path.to_string(),
            });
        }
        Err(PsDaemonError::InvalidInput(format!(
            "unsupported endpoint URI '{uri}'"
        )))
    }
}

/// Configuration used to spawn a [`PsDaemon`].
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    /// Explicit path to `pwsh` / `powershell.exe`. When `None`, auto-detects.
    pub shell: Option<PathBuf>,
    /// Transport endpoint configuration.
    pub endpoint: DaemonEndpoint,
    /// Optional PowerShell initialization script executed before accepting requests
    /// (for example, configuring a restricted runspace / capability firewall).
    pub init_script: Option<String>,
    /// Working directory for the daemon process.
    pub cwd: Option<PathBuf>,
    /// Pass `-NoProfile` to PowerShell (recommended for fast, predictable startup).
    pub no_profile: bool,
    /// Timeout while waiting for the host's initial ready frame.
    pub startup_timeout_ms: u64,
    /// Default request timeout in milliseconds.
    pub default_timeout_ms: u64,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            shell: None,
            endpoint: DaemonEndpoint::Stdio,
            init_script: None,
            cwd: None,
            no_profile: true,
            startup_timeout_ms: DEFAULT_STARTUP_TIMEOUT_MS,
            default_timeout_ms: DEFAULT_TIMEOUT_MS,
        }
    }
}

// ---------------------------------------------------------------------------
// Response types
// ---------------------------------------------------------------------------

/// Result of a [`PsDaemon::ping`] health check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PingInfo {
    /// Whether the daemon reported healthy status.
    pub ok: bool,
    /// OS process ID of the PowerShell host.
    pub pid: u32,
    /// Reported `$PSVersionTable.PSVersion.ToString()`.
    pub ps_version: String,
    /// Reported `$PSVersionTable.PSEdition` (`Core` or `Desktop`).
    pub edition: String,
    /// Round-trip latency measured on the Rust side in microseconds.
    pub round_trip_us: u128,
}

/// Result of executing a PowerShell script, module import, or cmdlet call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PsExecResult {
    /// Whether execution succeeded without terminating/non-terminating error.
    pub ok: bool,
    /// Captured formatted output (`stdout`).
    pub stdout: String,
    /// Captured error output (`stderr` / exception message).
    pub stderr: String,
    /// Exit code (`0` on success, non-zero on failure or `$LASTEXITCODE`).
    pub exit_code: i32,
    /// Round-trip duration measured on the Rust side in microseconds.
    pub elapsed_us: u128,
}

// ---------------------------------------------------------------------------
// PsDaemon implementation
// ---------------------------------------------------------------------------

/// Persistent warm PowerShell host communicating over NDJSON stdio.
///
/// Automatically sends `shutdown` (or terminates and reaps the child process)
/// when dropped so no orphaned PowerShell processes remain.
pub struct PsDaemon {
    child: Option<Child>,
    stdin: Option<ChildStdin>,
    rx: Option<Receiver<io::Result<String>>>,
    reader_thread: Option<JoinHandle<()>>,
    stderr_buf: Arc<Mutex<Vec<u8>>>,
    stderr_thread: Option<JoinHandle<()>>,
    shell_path: PathBuf,
    pid: u32,
    ps_version: String,
    edition: String,
    next_id: u64,
    default_timeout_ms: u64,
    alive: bool,
}

impl PsDaemon {
    /// Starts a warm daemon with [`DaemonConfig::default`].
    pub fn start_default() -> Result<Self, PsDaemonError> {
        Self::start(DaemonConfig::default())
    }

    /// Spawns a persistent warm PowerShell host and waits for its ready frame.
    ///
    /// Currently [`DaemonEndpoint::Stdio`] is supported for direct host startup.
    pub fn start(config: DaemonConfig) -> Result<Self, PsDaemonError> {
        if config.endpoint != DaemonEndpoint::Stdio {
            return Err(PsDaemonError::InvalidInput(format!(
                "PsDaemon::start only supports stdio transport directly; got {}",
                config.endpoint.as_uri()
            )));
        }

        let shell_path = match config.shell {
            Some(path) => path,
            None => detect_powershell()?,
        };

        let has_init = config.init_script.is_some();
        let bootstrap = build_bootstrap_script(has_init);
        let bootstrap_b64 = base64_encode(bootstrap.as_bytes());
        // Pass a tiny loader on the command line so the server loop never hits
        // Windows' 32 KB CreateProcess limit.
        let loader = "$u=New-Object System.Text.UTF8Encoding($false);[Console]::InputEncoding=$u;[Console]::OutputEncoding=$u;$OutputEncoding=$u;$b=[Console]::In.ReadLine();if($b){.([scriptblock]::Create($u.GetString([Convert]::FromBase64String($b))))}";
        let encoded = encode_powershell_command(loader);

        let mut cmd = Command::new(&shell_path);
        cmd.arg("-NoLogo").arg("-NonInteractive");
        if config.no_profile {
            cmd.arg("-NoProfile");
        }
        cmd.arg("-EncodedCommand")
            .arg(encoded)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        if let Some(ref cwd) = config.cwd {
            cmd.current_dir(cwd);
        }

        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);

        let mut child = cmd.spawn().map_err(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                PsDaemonError::HostNotFound(format!("{}", shell_path.display()))
            } else {
                PsDaemonError::Io(err)
            }
        })?;

        let pid = child.id();
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| PsDaemonError::Disconnected("failed to capture child stdin".into()))?;
        stdin
            .write_all(bootstrap_b64.as_bytes())
            .and_then(|()| stdin.write_all(b"\n"))
            .and_then(|()| stdin.flush())?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| PsDaemonError::Disconnected("failed to capture child stdout".into()))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| PsDaemonError::Disconnected("failed to capture child stderr".into()))?;

        let (tx, rx) = mpsc::channel();
        let reader_thread = thread::Builder::new()
            .name(format!("ward-ps-stdout-{pid}"))
            .spawn(move || {
                let mut reader = BufReader::new(stdout);
                let mut line = String::new();
                loop {
                    line.clear();
                    match reader.read_line(&mut line) {
                        Ok(0) => break,
                        Ok(_) => {
                            let trimmed = line.trim_end_matches(['\r', '\n']).to_string();
                            if tx.send(Ok(trimmed)).is_err() {
                                break;
                            }
                        }
                        Err(err) => {
                            let _ = tx.send(Err(err));
                            break;
                        }
                    }
                }
            })?;

        let stderr_buf = Arc::new(Mutex::new(Vec::new()));
        let stderr_buf_clone = Arc::clone(&stderr_buf);
        let stderr_thread = thread::Builder::new()
            .name(format!("ward-ps-stderr-{pid}"))
            .spawn(move || {
                use std::io::Read;
                let mut reader = stderr;
                let mut chunk = [0u8; 1024];
                loop {
                    match reader.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if let Ok(mut buf) = stderr_buf_clone.lock() {
                                let avail = STDERR_CAP_BYTES.saturating_sub(buf.len());
                                if avail > 0 {
                                    let take = n.min(avail);
                                    buf.extend_from_slice(&chunk[..take]);
                                }
                            }
                        }
                    }
                }
            })?;

        let mut daemon = Self {
            child: Some(child),
            stdin: Some(stdin),
            rx: Some(rx),
            reader_thread: Some(reader_thread),
            stderr_buf,
            stderr_thread: Some(stderr_thread),
            shell_path,
            pid,
            ps_version: String::new(),
            edition: String::new(),
            next_id: 1,
            default_timeout_ms: config.default_timeout_ms,
            alive: true,
        };

        // Wait for the initial ready frame (`id == 0`). When `init_script` is configured,
        // the host emits `awaiting_init: true` first so arbitrarily large init scripts
        // (e.g. capability firewall policies) are sent over stdin without hitting the
        // Windows 32 KB command-line length limit.
        let startup_deadline = Instant::now() + Duration::from_millis(config.startup_timeout_ms);
        let first_frame = match daemon.read_frame_for_id(0, config.startup_timeout_ms, "startup") {
            Ok(frame) => frame,
            Err(err) => {
                daemon.force_kill();
                return Err(err);
            }
        };

        let ready_frame = if first_frame.get_bool("awaiting_init").unwrap_or(false) {
            let init_script = config.init_script.as_deref().unwrap_or("");
            let req = format!(
                r#"{{"id":0,"op":"init","script":{}}}"#,
                json_quote(init_script)
            );
            let remaining_ms = startup_deadline
                .saturating_duration_since(Instant::now())
                .as_millis()
                .min(u128::from(u64::MAX)) as u64;
            match daemon.send_and_recv(0, &req, remaining_ms, "startup_init") {
                Ok(frame) => frame,
                Err(err) => {
                    daemon.force_kill();
                    return Err(err);
                }
            }
        } else {
            first_frame
        };

        if !ready_frame.get_bool("ok").unwrap_or(false) {
            let msg = ready_frame
                .get_str("stderr")
                .unwrap_or("daemon init failed")
                .to_string();
            daemon.force_kill();
            return Err(PsDaemonError::Disconnected(msg));
        }
        daemon.ps_version = ready_frame.get_str("ps_version").unwrap_or("").to_string();
        daemon.edition = ready_frame.get_str("edition").unwrap_or("").to_string();
        Ok(daemon)
    }

    /// Returns the resolved PowerShell executable path.
    pub fn shell_path(&self) -> &Path {
        &self.shell_path
    }

    /// Returns the OS process ID of the warm PowerShell host.
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Returns the PowerShell version string reported at startup.
    pub fn ps_version(&self) -> &str {
        &self.ps_version
    }

    /// Returns the PowerShell edition (`Core` or `Desktop`) reported at startup.
    pub fn edition(&self) -> &str {
        &self.edition
    }

    /// Returns `true` if the daemon is believed alive and has not exited.
    pub fn is_alive(&mut self) -> bool {
        if !self.alive {
            return false;
        }
        if let Some(child) = self.child.as_mut() {
            match child.try_wait() {
                Ok(None) => true,
                Ok(Some(_)) | Err(_) => {
                    self.alive = false;
                    false
                }
            }
        } else {
            self.alive = false;
            false
        }
    }

    /// Sends a lightweight `ping` RPC and returns host metadata and measured latency.
    pub fn ping(&mut self) -> Result<PingInfo, PsDaemonError> {
        let id = self.alloc_id();
        let req = format!(r#"{{"id":{id},"op":"ping"}}"#);
        let started = Instant::now();
        let frame = self.send_and_recv(id, &req, self.default_timeout_ms, "ping")?;
        let elapsed_us = started.elapsed().as_micros();

        Ok(PingInfo {
            ok: frame.get_bool("ok").unwrap_or(false),
            pid: frame
                .get_i64("pid")
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(self.pid),
            ps_version: frame
                .get_str("ps_version")
                .unwrap_or(&self.ps_version)
                .to_string(),
            edition: frame
                .get_str("edition")
                .unwrap_or(&self.edition)
                .to_string(),
            round_trip_us: elapsed_us,
        })
    }

    /// Executes a PowerShell script inside the persistent warm runspace.
    ///
    /// Variables and modules created/imported in previous calls remain hot.
    pub fn exec(&mut self, script: &str, timeout_ms: u64) -> Result<PsExecResult, PsDaemonError> {
        let id = self.alloc_id();
        let req = format!(
            r#"{{"id":{id},"op":"exec","script":{}}}"#,
            json_quote(script)
        );
        let started = Instant::now();
        let frame = self.send_and_recv(id, &req, timeout_ms, "exec")?;
        Ok(parse_exec_result(&frame, started.elapsed().as_micros()))
    }

    /// Imports a PowerShell module globally into the warm runspace so subsequent calls reuse it.
    pub fn import_module(
        &mut self,
        name: &str,
        timeout_ms: u64,
    ) -> Result<PsExecResult, PsDaemonError> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(PsDaemonError::InvalidInput(
                "module name must not be empty".to_string(),
            ));
        }
        crate::ps_firewall::validate_identifier(trimmed).map_err(PsDaemonError::InvalidInput)?;
        let id = self.alloc_id();
        let req = format!(
            r#"{{"id":{id},"op":"import_module","name":{}}}"#,
            json_quote(trimmed)
        );
        let started = Instant::now();
        let frame = self.send_and_recv(id, &req, timeout_ms, "import_module")?;
        Ok(parse_exec_result(&frame, started.elapsed().as_micros()))
    }

    /// Invokes a cmdlet or function with JSON-encoded parameters.
    ///
    /// `args_json` may be:
    /// - empty / whitespace or `"null"`: invoke with no arguments
    /// - JSON object (e.g. `{"Path": ".", "Force": true}`): hashtable splatting (`& $name @params`)
    /// - JSON array (e.g. `["hello", 42]`): positional array splatting (`& $name @args`)
    pub fn call_cmdlet(
        &mut self,
        name: &str,
        args_json: &str,
        timeout_ms: u64,
    ) -> Result<PsExecResult, PsDaemonError> {
        let trimmed_name = name.trim();
        if trimmed_name.is_empty() {
            return Err(PsDaemonError::InvalidInput(
                "cmdlet name must not be empty".to_string(),
            ));
        }

        let trimmed_args = args_json.trim();
        let args_fragment = if trimmed_args.is_empty() || trimmed_args == "null" {
            "null".to_string()
        } else {
            // Validate JSON shape before forwarding to PowerShell.
            let parsed = JsonValue::parse(trimmed_args)
                .map_err(|e| PsDaemonError::InvalidInput(format!("invalid args_json: {e}")))?;
            match parsed {
                JsonValue::Object(_) | JsonValue::Array(_) | JsonValue::Null => {
                    compact_json(&parsed)
                }
                _ => {
                    return Err(PsDaemonError::InvalidInput(
                        "args_json must be a JSON object, array, or null".to_string(),
                    ));
                }
            }
        };

        let id = self.alloc_id();
        let req = format!(
            r#"{{"id":{id},"op":"call_cmdlet","name":{},"args":{args_fragment}}}"#,
            json_quote(trimmed_name)
        );
        let started = Instant::now();
        let frame = self.send_and_recv(id, &req, timeout_ms, "call_cmdlet")?;
        Ok(parse_exec_result(&frame, started.elapsed().as_micros()))
    }

    /// Returns the names of modules currently loaded in the warm PowerShell session.
    pub fn loaded_modules(&mut self) -> Result<Vec<String>, PsDaemonError> {
        let id = self.alloc_id();
        let req = format!(r#"{{"id":{id},"op":"loaded_modules"}}"#);
        let frame = self.send_and_recv(id, &req, self.default_timeout_ms, "loaded_modules")?;
        if !frame.get_bool("ok").unwrap_or(false) {
            return Err(PsDaemonError::Protocol(
                frame
                    .get_str("stderr")
                    .unwrap_or("loaded_modules failed")
                    .to_string(),
            ));
        }
        let Some(JsonValue::Array(items)) = frame.get("modules") else {
            return Err(PsDaemonError::Protocol(
                "loaded_modules response missing 'modules' array".to_string(),
            ));
        };
        Ok(items
            .iter()
            .filter_map(|v| match v {
                JsonValue::String(s) => Some(s.clone()),
                _ => None,
            })
            .collect())
    }

    /// Gracefully shuts down the warm PowerShell host and reaps the child process.
    pub fn shutdown(&mut self) -> Result<(), PsDaemonError> {
        if !self.alive && self.child.is_none() {
            return Ok(());
        }

        if self.alive {
            let id = self.alloc_id();
            let req = format!(r#"{{"id":{id},"op":"shutdown"}}"#);
            let _ = self.send_and_recv(id, &req, 3_000, "shutdown");
        }

        self.stdin.take();
        self.alive = false;

        if let Some(mut child) = self.child.take() {
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                match child.try_wait() {
                    Ok(Some(_)) => break,
                    Ok(None) if Instant::now() < deadline => {
                        thread::sleep(Duration::from_millis(15));
                    }
                    _ => {
                        let _ = child.kill();
                        let _ = child.wait();
                        break;
                    }
                }
            }
        }

        self.rx.take();
        if let Some(handle) = self.reader_thread.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.stderr_thread.take() {
            let _ = handle.join();
        }

        Ok(())
    }

    fn alloc_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        id
    }

    fn send_and_recv(
        &mut self,
        expected_id: u64,
        json_line: &str,
        timeout_ms: u64,
        op: &str,
    ) -> Result<JsonValue, PsDaemonError> {
        if !self.alive {
            return Err(PsDaemonError::Stopped);
        }

        let write_result = {
            let Some(stdin) = self.stdin.as_mut() else {
                return Err(PsDaemonError::Stopped);
            };
            stdin
                .write_all(json_line.as_bytes())
                .and_then(|()| stdin.write_all(b"\n"))
                .and_then(|()| stdin.flush())
        };

        if let Err(err) = write_result {
            let detail = self.stderr_snapshot();
            self.force_kill();
            return if detail.is_empty() {
                Err(PsDaemonError::Io(err))
            } else {
                Err(PsDaemonError::Disconnected(format!("{err}: {detail}")))
            };
        }

        self.read_frame_for_id(expected_id, timeout_ms, op)
    }

    fn read_frame_for_id(
        &mut self,
        expected_id: u64,
        timeout_ms: u64,
        op: &str,
    ) -> Result<JsonValue, PsDaemonError> {
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                self.force_kill();
                return Err(PsDaemonError::Timeout {
                    op: op.to_string(),
                    timeout_ms,
                });
            }

            let msg = {
                let Some(rx) = self.rx.as_ref() else {
                    return Err(PsDaemonError::Stopped);
                };
                rx.recv_timeout(remaining)
            };

            match msg {
                Ok(Ok(line)) => {
                    let trimmed = line.trim().trim_start_matches('\u{feff}');
                    if trimmed.is_empty() {
                        continue;
                    }
                    let Ok(val) = JsonValue::parse(trimmed) else {
                        // Ignore stray non-JSON diagnostic lines (e.g. engine banners).
                        continue;
                    };
                    if let Some(id) = val.get_i64("id") {
                        if u64::try_from(id).ok() == Some(expected_id) {
                            return Ok(val);
                        }
                    }
                }
                Ok(Err(err)) => {
                    let detail = self.stderr_snapshot();
                    self.force_kill();
                    return if detail.is_empty() {
                        Err(PsDaemonError::Io(err))
                    } else {
                        Err(PsDaemonError::Disconnected(format!("{err}: {detail}")))
                    };
                }
                Err(RecvTimeoutError::Timeout) => {
                    self.force_kill();
                    return Err(PsDaemonError::Timeout {
                        op: op.to_string(),
                        timeout_ms,
                    });
                }
                Err(RecvTimeoutError::Disconnected) => {
                    let detail = self.stderr_snapshot();
                    self.force_kill();
                    return Err(PsDaemonError::Disconnected(if detail.is_empty() {
                        "child stdout closed".to_string()
                    } else {
                        detail
                    }));
                }
            }
        }
    }

    fn stderr_snapshot(&self) -> String {
        self.stderr_buf
            .lock()
            .map(|buf| String::from_utf8_lossy(&buf).trim().to_string())
            .unwrap_or_default()
    }

    fn force_kill(&mut self) {
        self.alive = false;
        self.stdin.take();
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.rx.take();
        if let Some(handle) = self.reader_thread.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.stderr_thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for PsDaemon {
    fn drop(&mut self) {
        if self.alive || self.child.is_some() {
            // Fast best-effort graceful shutdown without blocking long in Drop.
            if self.alive {
                let id = self.alloc_id();
                if let Some(stdin) = self.stdin.as_mut() {
                    let _ = stdin.write_all(format!(r#"{{"id":{id},"op":"shutdown"}}"#).as_bytes());
                    let _ = stdin.write_all(b"\n");
                    let _ = stdin.flush();
                }
            }
            self.stdin.take();
            self.alive = false;

            if let Some(mut child) = self.child.take() {
                let deadline = Instant::now() + Duration::from_millis(250);
                loop {
                    match child.try_wait() {
                        Ok(Some(_)) => break,
                        Ok(None) if Instant::now() < deadline => {
                            thread::sleep(Duration::from_millis(10));
                        }
                        _ => {
                            let _ = child.kill();
                            let _ = child.wait();
                            break;
                        }
                    }
                }
            }

            self.rx.take();
            if let Some(handle) = self.reader_thread.take() {
                let _ = handle.join();
            }
            if let Some(handle) = self.stderr_thread.take() {
                let _ = handle.join();
            }
        }
    }
}

fn parse_exec_result(frame: &JsonValue, elapsed_us: u128) -> PsExecResult {
    let ok = frame.get_bool("ok").unwrap_or(false);
    let stdout = frame.get_str("stdout").unwrap_or("").to_string();
    let stderr = frame.get_str("stderr").unwrap_or("").to_string();
    let exit_code = frame
        .get_i64("exit_code")
        .and_then(|v| i32::try_from(v).ok())
        .unwrap_or(if ok { 0 } else { 1 });

    PsExecResult {
        ok,
        stdout,
        stderr,
        exit_code,
        elapsed_us,
    }
}

// ---------------------------------------------------------------------------
// PowerShell discovery & bootstrap script
// ---------------------------------------------------------------------------

/// Detects the preferred PowerShell executable (`pwsh` first, then `powershell.exe`).
pub fn detect_powershell() -> Result<PathBuf, PsDaemonError> {
    let candidates: &[&str] = if cfg!(windows) {
        &["pwsh.exe", "pwsh", "powershell.exe"]
    } else {
        &["pwsh", "powershell"]
    };

    for name in candidates {
        if let Some(found) = find_in_path(name) {
            return Ok(found);
        }
    }

    #[cfg(windows)]
    {
        let fallbacks = [
            r"C:\Program Files\PowerShell\7\pwsh.exe",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        ];
        for path in fallbacks {
            let pb = PathBuf::from(path);
            if pb.is_file() {
                return Ok(pb);
            }
        }
    }

    Err(PsDaemonError::HostNotFound(
        "neither pwsh nor powershell.exe found in PATH".to_string(),
    ))
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Builds the PowerShell NDJSON server loop compatible with both `pwsh` 7+ and PS 5.1.
fn build_bootstrap_script(has_init: bool) -> String {
    let has_init_ps = if has_init { "$true" } else { "$false" };
    format!(
        r#"$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$__utf8 = New-Object System.Text.UTF8Encoding($false)
[Console]::InputEncoding = $__utf8
[Console]::OutputEncoding = $__utf8
$OutputEncoding = $__utf8
$__hasInit = {has_init_ps}
$runspace = $null

function __WardSendJson([hashtable]$Obj) {{
    $json = $Obj | ConvertTo-Json -Compress -Depth 8
    [Console]::Out.WriteLine($json)
    [Console]::Out.Flush()
}}

function __WardToHashtable($Val) {{
    if ($null -eq $Val) {{ return $null }}
    if ($Val -is [System.Management.Automation.PSCustomObject]) {{
        $ht = @{{}}
        foreach ($prop in $Val.PSObject.Properties) {{
            $ht[$prop.Name] = __WardToHashtable $prop.Value
        }}
        return $ht
    }}
    if ($Val -is [System.Collections.IList]) {{
        $arr = New-Object System.Collections.ArrayList
        foreach ($item in $Val) {{
            [void]$arr.Add((__WardToHashtable $item))
        }}
        return ,$arr.ToArray()
    }}
    return $Val
}}

function __WardFormatOutput($Items) {{
    if ($null -eq $Items) {{ return '' }}
    $str = ($Items | Out-String -Width 4096)
    return $str.TrimEnd("`r", "`n")
}}

try {{
    if ($__hasInit) {{
        __WardSendJson @{{
            id = 0
            ok = $true
            ready = $false
            awaiting_init = $true
        }}
        $__initLine = [Console]::In.ReadLine()
        if ($null -eq $__initLine) {{
            throw "stdin closed while awaiting init script"
        }}
        $__initReq = $__initLine | ConvertFrom-Json
        if ([string]$__initReq.op -ne 'init') {{
            throw ("expected init op, got: " + [string]$__initReq.op)
        }}
        $__initSb = [scriptblock]::Create([string]$__initReq.script)
        . $__initSb
    }}
    __WardSendJson @{{
        id = 0
        ok = $true
        ready = $true
        pid = $PID
        ps_version = $PSVersionTable.PSVersion.ToString()
        edition = [string]$PSVersionTable.PSEdition
    }}
}} catch {{
    __WardSendJson @{{
        id = 0
        ok = $false
        ready = $false
        stderr = ($_.Exception.Message)
    }}
    exit 1
}}

while ($true) {{
    $__line = [Console]::In.ReadLine()
    if ($null -eq $__line) {{ break }}
    $__line = $__line.Trim()
    if ($__line.Length -eq 0) {{ continue }}

    $__id = 0
    try {{
        $__req = $__line | ConvertFrom-Json
        if ($null -ne $__req.id) {{ $__id = [int64]$__req.id }}
        $__op = [string]$__req.op
    }} catch {{
        __WardSendJson @{{
            id = $__id
            ok = $false
            stdout = ''
            stderr = ("invalid request JSON: " + $_.Exception.Message)
            exit_code = 2
        }}
        continue
    }}

    switch ($__op) {{
        'ping' {{
            __WardSendJson @{{
                id = $__id
                ok = $true
                pid = $PID
                ps_version = $PSVersionTable.PSVersion.ToString()
                edition = [string]$PSVersionTable.PSEdition
            }}
        }}
        'exec' {{
            $__stdout = ''
            $__stderr = ''
            $__ok = $true
            $__code = 0
            try {{
                if ($null -ne $runspace) {{
                    $__ps = [powershell]::Create()
                    $__ps.Runspace = $runspace
                    try {{
                        [void]$__ps.AddScript([string]$__req.script)
                        $__raw = @($__ps.Invoke())
                        $__outItems = New-Object System.Collections.ArrayList
                        $__errItems = New-Object System.Collections.ArrayList
                        foreach ($__item in $__raw) {{
                            [void]$__outItems.Add($__item)
                        }}
                        foreach ($__info in $__ps.Streams.Information) {{
                            [void]$__outItems.Add($__info.MessageData)
                        }}
                        foreach ($__err in $__ps.Streams.Error) {{
                            [void]$__errItems.Add($__err.ToString())
                        }}
                        $__stdout = __WardFormatOutput $__outItems
                        if ($__errItems.Count -gt 0) {{
                            $__stderr = ($__errItems -join "`n")
                            $__ok = $false
                            $__code = 1
                        }}
                    }} finally {{
                        $__ps.Dispose()
                    }}
                }} else {{
                    $global:LASTEXITCODE = 0
                    $Error.Clear()
                    $__sb = [scriptblock]::Create([string]$__req.script)
                    $__raw = @(. $__sb 2>&1 6>&1)
                    $__outItems = New-Object System.Collections.ArrayList
                    $__errItems = New-Object System.Collections.ArrayList
                    foreach ($__item in $__raw) {{
                        if ($__item -is [System.Management.Automation.ErrorRecord]) {{
                            [void]$__errItems.Add($__item.ToString())
                        }} else {{
                            [void]$__outItems.Add($__item)
                        }}
                    }}
                    $__stdout = __WardFormatOutput $__outItems
                    if ($__errItems.Count -gt 0) {{
                        $__stderr = ($__errItems -join "`n")
                        $__ok = $false
                        $__code = 1
                    }} elseif ($null -ne $global:LASTEXITCODE -and [int]$global:LASTEXITCODE -ne 0) {{
                        $__code = [int]$global:LASTEXITCODE
                        $__ok = $false
                    }}
                }}
            }} catch {{
                $__ok = $false
                $__stderr = $_.Exception.Message
                $__code = 1
            }}
            __WardSendJson @{{
                id = $__id
                ok = $__ok
                stdout = $__stdout
                stderr = $__stderr
                exit_code = $__code
            }}
        }}
        'import_module' {{
            $__stdout = ''
            $__stderr = ''
            $__ok = $true
            $__code = 0
            try {{
                $__modName = [string]$__req.name
                if ($__modName -notmatch '^[A-Za-z0-9._-]+$') {{
                    throw ("invalid module identifier: " + $__modName)
                }}
                if ($null -ne $runspace) {{
                    $__ps = [powershell]::Create()
                    $__ps.Runspace = $runspace
                    try {{
                        [void]$__ps.AddCommand('Import-Module').AddParameter('Name', $__modName).AddParameter('Global', $true).AddParameter('PassThru', $true).AddParameter('ErrorAction', 'Stop')
                        $__raw = @($__ps.Invoke())
                        if ($__ps.Streams.Error.Count -gt 0) {{
                            $__ok = $false
                            $__code = 1
                            $__stderr = (($__ps.Streams.Error | ForEach-Object {{ $_.ToString() }}) -join "`n")
                        }} else {{
                            $__stdout = __WardFormatOutput ($__raw | ForEach-Object {{ "$($_.Name) $($_.Version)" }})
                        }}
                    }} finally {{
                        $__ps.Dispose()
                    }}
                }} else {{
                    $__mod = Import-Module -Name $__modName -Global -PassThru -ErrorAction Stop
                    $__stdout = __WardFormatOutput ($__mod | ForEach-Object {{ "$($_.Name) $($_.Version)" }})
                }}
            }} catch {{
                $__ok = $false
                $__stderr = $_.Exception.Message
                $__code = 1
            }}
            __WardSendJson @{{
                id = $__id
                ok = $__ok
                stdout = $__stdout
                stderr = $__stderr
                exit_code = $__code
            }}
        }}
        'call_cmdlet' {{
            $__stdout = ''
            $__stderr = ''
            $__ok = $true
            $__code = 0
            try {{
                $__name = [string]$__req.name
                $__args = $__req.args
                if ($null -ne $runspace) {{
                    $__ps = [powershell]::Create()
                    $__ps.Runspace = $runspace
                    try {{
                        [void]$__ps.AddCommand($__name)
                        if ($null -ne $__args) {{
                            if ($__args -is [System.Collections.IList]) {{
                                $__arr = __WardToHashtable $__args
                                foreach ($__a in $__arr) {{
                                    [void]$__ps.AddArgument($__a)
                                }}
                            }} else {{
                                $__params = __WardToHashtable $__args
                                foreach ($__k in $__params.Keys) {{
                                    [void]$__ps.AddParameter($__k, $__params[$__k])
                                }}
                            }}
                        }}
                        $__raw = @($__ps.Invoke())
                        $__outItems = New-Object System.Collections.ArrayList
                        $__errItems = New-Object System.Collections.ArrayList
                        foreach ($__item in $__raw) {{
                            [void]$__outItems.Add($__item)
                        }}
                        foreach ($__info in $__ps.Streams.Information) {{
                            [void]$__outItems.Add($__info.MessageData)
                        }}
                        foreach ($__err in $__ps.Streams.Error) {{
                            [void]$__errItems.Add($__err.ToString())
                        }}
                        $__stdout = __WardFormatOutput $__outItems
                        if ($__errItems.Count -gt 0) {{
                            $__stderr = ($__errItems -join "`n")
                            $__ok = $false
                            $__code = 1
                        }}
                    }} finally {{
                        $__ps.Dispose()
                    }}
                }} else {{
                    $global:LASTEXITCODE = 0
                    if ($null -eq $__args) {{
                        $__raw = @(& $__name 2>&1 6>&1)
                    }} elseif ($__args -is [System.Collections.IList]) {{
                        $__arr = __WardToHashtable $__args
                        $__raw = @(& $__name @__arr 2>&1 6>&1)
                    }} else {{
                        $__params = __WardToHashtable $__args
                        $__raw = @(& $__name @__params 2>&1 6>&1)
                    }}
                    $__outItems = New-Object System.Collections.ArrayList
                    $__errItems = New-Object System.Collections.ArrayList
                    foreach ($__item in $__raw) {{
                        if ($__item -is [System.Management.Automation.ErrorRecord]) {{
                            [void]$__errItems.Add($__item.ToString())
                        }} else {{
                            [void]$__outItems.Add($__item)
                        }}
                    }}
                    $__stdout = __WardFormatOutput $__outItems
                    if ($__errItems.Count -gt 0) {{
                        $__stderr = ($__errItems -join "`n")
                        $__ok = $false
                        $__code = 1
                    }} elseif ($null -ne $global:LASTEXITCODE -and [int]$global:LASTEXITCODE -ne 0) {{
                        $__code = [int]$global:LASTEXITCODE
                        $__ok = $false
                    }}
                }}
            }} catch {{
                $__ok = $false
                $__stderr = $_.Exception.Message
                $__code = 1
            }}
            __WardSendJson @{{
                id = $__id
                ok = $__ok
                stdout = $__stdout
                stderr = $__stderr
                exit_code = $__code
            }}
        }}
        'loaded_modules' {{
            try {{
                if ($null -ne $runspace) {{
                    $__mods = @($runspace.InitialSessionState.Modules | ForEach-Object {{ [string]$_.Name }})
                }} else {{
                    $__mods = @(Get-Module | ForEach-Object {{ [string]$_.Name }})
                }}
                __WardSendJson @{{
                    id = $__id
                    ok = $true
                    modules = $__mods
                }}
            }} catch {{
                __WardSendJson @{{
                    id = $__id
                    ok = $false
                    stderr = $_.Exception.Message
                    modules = @()
                }}
            }}
        }}
        'shutdown' {{
            __WardSendJson @{{
                id = $__id
                ok = $true
                stdout = 'bye'
                exit_code = 0
            }}
            break
        }}
        default {{
            __WardSendJson @{{
                id = $__id
                ok = $false
                stdout = ''
                stderr = ("unknown op: " + $__op)
                exit_code = 2
            }}
        }}
    }}
}}
"#
    )
}

/// Encodes a PowerShell script as UTF-16LE Base64 for `-EncodedCommand`.
pub fn encode_powershell_command(script: &str) -> String {
    let mut bytes = Vec::with_capacity(script.len() * 2);
    for unit in script.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    base64_encode(&bytes)
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = u32::from(input[i]);
        let b1 = if i + 1 < input.len() {
            u32::from(input[i + 1])
        } else {
            0
        };
        let b2 = if i + 2 < input.len() {
            u32::from(input[i + 2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if i + 1 < input.len() {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < input.len() {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

// ---------------------------------------------------------------------------
// Minimal self-contained zero-dependency JSON helpers
// ---------------------------------------------------------------------------

/// Escapes a string for embedding inside JSON double quotes.
pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str(r#"\""#),
            '\\' => out.push_str(r"\\"),
            '\u{08}' => out.push_str(r"\b"),
            '\u{0c}' => out.push_str(r"\f"),
            '\n' => out.push_str(r"\n"),
            '\r' => out.push_str(r"\r"),
            '\t' => out.push_str(r"\t"),
            c if (c as u32) < 0x20 => {
                use fmt::Write as _;
                let _ = write!(out, r"\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Returns a JSON-quoted string literal.
pub fn json_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    out.push_str(&json_escape(s));
    out.push('"');
    out
}

/// Minimal JSON DOM value used for NDJSON framing and `args_json` validation.
#[derive(Debug, Clone, PartialEq)]
enum JsonValue {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    fn parse(input: &str) -> Result<Self, String> {
        let mut p = JsonParser::new(input);
        let value = p.parse_value()?;
        p.skip_ws();
        if !p.is_eof() {
            return Err(format!("trailing characters at byte {}", p.pos));
        }
        Ok(value)
    }

    fn get(&self, key: &str) -> Option<&JsonValue> {
        match self {
            Self::Object(map) => map.get(key),
            _ => None,
        }
    }

    fn get_str(&self, key: &str) -> Option<&str> {
        match self.get(key) {
            Some(Self::String(s)) => Some(s.as_str()),
            _ => None,
        }
    }

    fn get_bool(&self, key: &str) -> Option<bool> {
        match self.get(key) {
            Some(Self::Bool(b)) => Some(*b),
            _ => None,
        }
    }

    fn get_i64(&self, key: &str) -> Option<i64> {
        match self.get(key) {
            Some(Self::Number(n)) => n.parse::<i64>().ok(),
            _ => None,
        }
    }
}

fn compact_json(value: &JsonValue) -> String {
    let mut out = String::new();
    write_compact_json(value, &mut out);
    out
}

fn write_compact_json(value: &JsonValue, out: &mut String) {
    match value {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(true) => out.push_str("true"),
        JsonValue::Bool(false) => out.push_str("false"),
        JsonValue::Number(n) => out.push_str(n),
        JsonValue::String(s) => {
            out.push('"');
            out.push_str(&json_escape(s));
            out.push('"');
        }
        JsonValue::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_compact_json(item, out);
            }
            out.push(']');
        }
        JsonValue::Object(map) => {
            out.push('{');
            for (i, (k, v)) in map.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push('"');
                out.push_str(&json_escape(k));
                out.push_str("\":");
                write_compact_json(v, out);
            }
            out.push('}');
        }
    }
}

struct JsonParser<'a> {
    src: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            src: input.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.src.len()
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn next_byte(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos += 1;
        }
    }

    fn expect(&mut self, expected: u8) -> Result<(), String> {
        match self.next_byte() {
            Some(b) if b == expected => Ok(()),
            Some(b) => Err(format!(
                "expected '{}' at byte {}, got '{}'",
                expected as char,
                self.pos - 1,
                b as char
            )),
            None => Err(format!("unexpected EOF waiting for '{}'", expected as char)),
        }
    }

    fn parse_value(&mut self) -> Result<JsonValue, String> {
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err("unexpected EOF".to_string());
        };
        match b {
            b'"' => Ok(JsonValue::String(self.parse_string()?)),
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b't' => self.parse_keyword(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_keyword(b"false", JsonValue::Bool(false)),
            b'n' => self.parse_keyword(b"null", JsonValue::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(format!("unexpected byte '{}' at {}", b as char, self.pos)),
        }
    }

    fn parse_keyword(&mut self, kw: &[u8], val: JsonValue) -> Result<JsonValue, String> {
        if self.src[self.pos..].starts_with(kw) {
            self.pos += kw.len();
            Ok(val)
        } else {
            Err(format!("invalid literal at byte {}", self.pos))
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, String> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(format!("JSON nesting exceeds max depth {MAX_JSON_DEPTH}"));
        }
        self.expect(b'{')?;
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            self.expect(b':')?;
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws();
            match self.next_byte() {
                Some(b',') => continue,
                Some(b'}') => {
                    self.depth -= 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => return Err(format!("expected ',' or '}}' at byte {}", self.pos)),
            }
        }
    }

    fn parse_array(&mut self) -> Result<JsonValue, String> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(format!("JSON nesting exceeds max depth {MAX_JSON_DEPTH}"));
        }
        self.expect(b'[')?;
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.next_byte() {
                Some(b',') => continue,
                Some(b']') => {
                    self.depth -= 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(format!("expected ',' or ']' at byte {}", self.pos)),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out = String::new();
        let mut utf8_start = self.pos;

        while let Some(b) = self.peek() {
            match b {
                b'"' => {
                    self.flush_utf8(utf8_start, self.pos, &mut out)?;
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.flush_utf8(utf8_start, self.pos, &mut out)?;
                    self.pos += 1;
                    let esc = self
                        .next_byte()
                        .ok_or_else(|| "unterminated escape sequence".to_string())?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                // UTF-16 surrogate pair
                                self.expect(b'\\')?;
                                self.expect(b'u')?;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err("invalid low surrogate in \\u escape".to_string());
                                }
                                let scalar = 0x10000
                                    + ((u32::from(code) - 0xD800) << 10)
                                    + (u32::from(low) - 0xDC00);
                                let ch = char::from_u32(scalar)
                                    .ok_or_else(|| "invalid Unicode scalar value".to_string())?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err("unpaired low surrogate in \\u escape".to_string());
                            } else {
                                let ch = char::from_u32(u32::from(code))
                                    .ok_or_else(|| "invalid Unicode scalar value".to_string())?;
                                out.push(ch);
                            }
                        }
                        other => {
                            return Err(format!("invalid escape '\\{}'", other as char));
                        }
                    }
                    utf8_start = self.pos;
                }
                c if c < 0x20 => {
                    return Err(format!("unescaped control byte 0x{c:02x} in string"));
                }
                _ => {
                    self.pos += 1;
                }
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn flush_utf8(&self, start: usize, end: usize, out: &mut String) -> Result<(), String> {
        if start < end {
            let s = std::str::from_utf8(&self.src[start..end])
                .map_err(|_| "invalid UTF-8 in JSON string".to_string())?;
            out.push_str(s);
        }
        Ok(())
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.src.len() {
            return Err("truncated \\uXXXX escape".to_string());
        }
        let s = std::str::from_utf8(&self.src[self.pos..self.pos + 4])
            .map_err(|_| "invalid \\uXXXX escape".to_string())?;
        self.pos += 4;
        u16::from_str_radix(s, 16).map_err(|_| format!("invalid hex escape '\\u{s}'"))
    }

    fn parse_number(&mut self) -> Result<JsonValue, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digits_start = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        if self.pos == digits_start {
            return Err(format!("invalid number at byte {start}"));
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            let frac_start = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == frac_start {
                return Err(format!("invalid fraction in number at byte {start}"));
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == exp_start {
                return Err(format!("invalid exponent in number at byte {start}"));
            }
        }
        let raw = std::str::from_utf8(&self.src[start..self.pos])
            .map_err(|_| "invalid UTF-8 in number".to_string())?;
        Ok(JsonValue::Number(raw.to_string()))
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_escape_and_quote_roundtrip() {
        let raw = "hello \"world\"\nline2\t\\path\u{0007}\u{001f}😀";
        let quoted = json_quote(raw);
        let parsed = JsonValue::parse(&quoted).expect("valid JSON");
        assert_eq!(parsed, JsonValue::String(raw.to_string()));
    }

    #[test]
    fn json_parse_surrogate_pair_and_nested() {
        let input = r#"{"id":42,"ok":true,"modules":["Microsoft.PowerShell.Utility","A"],"emoji":"\uD83D\uDE00","n":-12.5e2}"#;
        let val = JsonValue::parse(input).expect("parse nested");
        assert_eq!(val.get_i64("id"), Some(42));
        assert_eq!(val.get_bool("ok"), Some(true));
        assert_eq!(val.get_str("emoji"), Some("😀"));
        assert!(val.get("n").is_some());
        assert_eq!(
            compact_json(&JsonValue::parse(r#"{ "b": 1, "a": 2 }"#).unwrap()),
            r#"{"a":2,"b":1}"#
        );
    }

    #[test]
    fn json_parse_rejects_malformed() {
        assert!(JsonValue::parse("").is_err());
        assert!(JsonValue::parse(r#"{"a":1} trailing"#).is_err());
        assert!(JsonValue::parse(r#""unterminated"#).is_err());
        assert!(JsonValue::parse(r#""\uD800""#).is_err());
        assert!(JsonValue::parse(r#"[1, 2,]"#).is_err());
        assert!(JsonValue::parse("1.").is_err());
        let deep = format!(
            "{}{}",
            "[".repeat(MAX_JSON_DEPTH + 1),
            "]".repeat(MAX_JSON_DEPTH + 1)
        );
        assert!(JsonValue::parse(&deep).is_err());
    }

    #[test]
    fn base64_encode_known_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        // UTF-16LE for "1" is [0x31, 0x00] -> "MQA="
        assert_eq!(encode_powershell_command("1"), "MQA=");
    }

    #[test]
    fn endpoint_uri_roundtrip_and_validation() {
        assert_eq!(
            DaemonEndpoint::parse("stdio://").unwrap(),
            DaemonEndpoint::Stdio
        );
        assert_eq!(DaemonEndpoint::Stdio.as_uri(), "stdio://");

        let tcp = DaemonEndpoint::tcp_loopback(DEFAULT_TCP_PORT).unwrap();
        let uri = tcp.as_uri();
        assert_eq!(uri, format!("tcp://127.0.0.1:{DEFAULT_TCP_PORT}"));
        assert_eq!(DaemonEndpoint::parse(&uri).unwrap(), tcp);

        assert!(DaemonEndpoint::tcp_loopback(0).is_err());
        assert!(DaemonEndpoint::parse("tcp://0.0.0.0:1234").is_err());
        assert!(DaemonEndpoint::parse("tcp://example.com:1234").is_err());
        assert!(DaemonEndpoint::parse("tcp://[::1]:47815").is_ok());
        assert!(DaemonEndpoint::parse("tcp://[::1]:0").is_err());

        let pipe = DaemonEndpoint::named_pipe_for_session("dev_01").unwrap();
        assert_eq!(DaemonEndpoint::parse(&pipe.as_uri()).unwrap(), pipe);
        assert!(DaemonEndpoint::named_pipe_for_session("bad/name").is_err());
        assert!(DaemonEndpoint::named_pipe_for_session("").is_err());
    }

    #[test]
    #[ignore = "requires pwsh on PATH"]
    fn live_daemon_lifecycle_and_state_persistence() {
        let mut daemon = PsDaemon::start_default().expect("failed to start warm PowerShell daemon");
        assert!(daemon.is_alive());
        assert!(daemon.pid() > 0);
        assert!(!daemon.ps_version().is_empty());

        let ping = daemon.ping().expect("ping failed");
        assert!(ping.ok);
        assert_eq!(ping.pid, daemon.pid());

        // Variable persists across separate exec calls in the warm runspace.
        let r1 = daemon
            .exec("$global:wardTestVal = 21 * 2", 10_000)
            .expect("exec 1 failed");
        assert!(r1.ok, "stderr: {}", r1.stderr);

        let r2 = daemon
            .exec("$global:wardTestVal", 10_000)
            .expect("exec 2 failed");
        assert!(r2.ok, "stderr: {}", r2.stderr);
        assert_eq!(r2.stdout.trim(), "42");

        // Error handling stays isolated; daemon remains healthy afterward.
        let r_err = daemon
            .exec("throw 'boom'", 10_000)
            .expect("exec throw failed");
        assert!(!r_err.ok);
        assert!(r_err.stderr.contains("boom"));
        assert!(daemon.is_alive());

        // Cmdlet call with object splatting, array/no-args, and validation errors.
        let c1 = daemon
            .call_cmdlet("Write-Output", r#"{"InputObject":"ward-splat"}"#, 10_000)
            .expect("call_cmdlet object failed");
        assert!(c1.ok, "stderr: {}", c1.stderr);
        assert_eq!(c1.stdout.trim(), "ward-splat");

        let c2 = daemon
            .call_cmdlet("Get-Date", r#"{"Format":"yyyy"}"#, 10_000)
            .expect("call_cmdlet Get-Date failed");
        assert!(c2.ok, "stderr: {}", c2.stderr);
        assert_eq!(c2.stdout.trim().len(), 4);

        assert!(daemon.call_cmdlet("", "{}", 1_000).is_err());
        assert!(daemon.call_cmdlet("Write-Output", "{bad", 1_000).is_err());
        assert!(daemon.call_cmdlet("Write-Output", "42", 1_000).is_err());

        // Module import + loaded_modules.
        let imp = daemon
            .import_module("Microsoft.PowerShell.Utility", 10_000)
            .expect("import_module failed");
        assert!(imp.ok, "stderr: {}", imp.stderr);
        assert!(daemon.import_module("   ", 1_000).is_err());
        assert!(daemon.import_module(r"C:\evil.psm1", 1_000).is_err());
        assert!(daemon.import_module("./evil.psm1", 1_000).is_err());
        assert!(daemon.import_module("/tmp/evil.psd1", 1_000).is_err());
        assert!(daemon.import_module("Foo;whoami", 1_000).is_err());

        let mods = daemon.loaded_modules().expect("loaded_modules failed");
        assert!(
            mods.iter()
                .any(|m| m.eq_ignore_ascii_case("Microsoft.PowerShell.Utility")),
            "loaded modules: {mods:?}"
        );

        daemon.shutdown().expect("shutdown failed");
        assert!(!daemon.is_alive());
        assert!(matches!(daemon.ping(), Err(PsDaemonError::Stopped)));
    }

    #[test]
    #[ignore = "requires pwsh on PATH"]
    fn live_daemon_init_script_and_timeout() {
        let cfg = DaemonConfig {
            init_script: Some("$global:wardInitMarker = 'ready-marker'".to_string()),
            ..DaemonConfig::default()
        };
        let mut daemon = PsDaemon::start(cfg).expect("start with init_script failed");
        let r = daemon
            .exec("$global:wardInitMarker", 10_000)
            .expect("exec failed");
        assert!(r.ok);
        assert_eq!(r.stdout.trim(), "ready-marker");

        // Trigger timeout: daemon must return Timeout and clean up the child process.
        let err = daemon
            .exec("Start-Sleep -Seconds 5", 200)
            .expect_err("expected timeout");
        assert!(matches!(err, PsDaemonError::Timeout { .. }), "got {err:?}");
        assert!(!daemon.is_alive());
    }

    #[test]
    #[ignore = "requires pwsh on PATH"]
    fn live_daemon_large_init_script_and_stream_edge_cases() {
        // Larger than Windows 32 KB command-line limit once UTF-16LE Base64-encoded.
        let big_init = format!("# {}\n$global:wardBigInit = 99", "x".repeat(24_000));
        let cfg = DaemonConfig {
            init_script: Some(big_init),
            ..DaemonConfig::default()
        };
        let mut daemon = PsDaemon::start(cfg).expect("large init_script should not hit cmd limit");
        let r = daemon
            .exec("$global:wardBigInit", 10_000)
            .expect("exec failed");
        assert!(r.ok && r.stdout.trim() == "99");

        // Write-Host must be captured in stdout instead of leaking CLIXML to stderr.
        let wh = daemon
            .exec("Write-Host 'hello-host'", 10_000)
            .expect("Write-Host failed");
        assert!(wh.ok && wh.stdout.contains("hello-host"), "got {wh:?}");
        assert!(
            daemon.stderr_snapshot().is_empty(),
            "stderr polluted: {}",
            daemon.stderr_snapshot()
        );

        // Write-Error (non-terminating) reports ok=false without killing the daemon.
        let we = daemon
            .exec("Write-Error 'non-term'", 10_000)
            .expect("Write-Error failed");
        assert!(!we.ok && we.stderr.contains("non-term"));

        // LASTEXITCODE resets on subsequent exec.
        let e1 = daemon
            .exec("$global:LASTEXITCODE = 7", 10_000)
            .expect("exitcode exec");
        assert!(!e1.ok && e1.exit_code == 7);
        let e2 = daemon.exec("'recovered'", 10_000).expect("recovered exec");
        assert!(e2.ok && e2.exit_code == 0 && e2.stdout.trim() == "recovered");

        // Array, empty, nested array, and switch splatting.
        let _ = daemon
            .exec(
                "function global:WardEcho { param([string]$A, [string]$B) \"A=$A|B=$B\" }; \
                 function global:WardArr { param([string[]]$Items) \"N=$($Items.Count)\" }; \
                 function global:WardSw { param([switch]$Flag) \"F=$($Flag.IsPresent)\" }; \
                 function global:WardZero { 'Z' }",
                10_000,
            )
            .unwrap();
        assert_eq!(
            daemon
                .call_cmdlet("WardZero", "", 10_000)
                .unwrap()
                .stdout
                .trim(),
            "Z"
        );
        assert_eq!(
            daemon
                .call_cmdlet("WardZero", "null", 10_000)
                .unwrap()
                .stdout
                .trim(),
            "Z"
        );
        assert_eq!(
            daemon
                .call_cmdlet("WardZero", "{}", 10_000)
                .unwrap()
                .stdout
                .trim(),
            "Z"
        );
        assert_eq!(
            daemon
                .call_cmdlet("WardZero", "[]", 10_000)
                .unwrap()
                .stdout
                .trim(),
            "Z"
        );
        assert_eq!(
            daemon
                .call_cmdlet("WardEcho", r#"["x","y"]"#, 10_000)
                .unwrap()
                .stdout
                .trim(),
            "A=x|B=y"
        );
        assert_eq!(
            daemon
                .call_cmdlet("WardArr", r#"{"Items":["only"]}"#, 10_000)
                .unwrap()
                .stdout
                .trim(),
            "N=1"
        );
        assert_eq!(
            daemon
                .call_cmdlet("WardArr", r#"{"Items":[]}"#, 10_000)
                .unwrap()
                .stdout
                .trim(),
            "N=0"
        );
        assert_eq!(
            daemon
                .call_cmdlet("WardSw", r#"{"Flag":false}"#, 10_000)
                .unwrap()
                .stdout
                .trim(),
            "F=False"
        );

        // Failing init_script returns Disconnected with error message.
        let bad_init = DaemonConfig {
            shell: Some(daemon.shell_path().to_path_buf()),
            init_script: Some("throw 'init-boom'".to_string()),
            ..DaemonConfig::default()
        };
        let err = match PsDaemon::start(bad_init) {
            Ok(_) => panic!("expected init error"),
            Err(e) => e,
        };
        assert!(matches!(err, PsDaemonError::Disconnected(ref m) if m.contains("init-boom")));

        daemon.shutdown().expect("shutdown failed");
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "requires powershell 5.1 on Windows"]
    fn live_powershell_51_fallback_smoke_and_timing() {
        let ps51 = PathBuf::from(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
        if !ps51.is_file() {
            return;
        }
        let cfg = DaemonConfig {
            shell: Some(ps51),
            init_script: Some("$global:wardPs51 = 42".to_string()),
            startup_timeout_ms: 45_000,
            ..DaemonConfig::default()
        };
        let mut daemon = PsDaemon::start(cfg).expect("PS 5.1 start failed");
        assert_eq!(daemon.edition(), "Desktop");
        let r = daemon
            .exec("$global:wardPs51 + 1", 10_000)
            .expect("PS 5.1 exec failed");
        assert!(r.ok && r.stdout.trim() == "43", "got {r:?}");
        let wh = daemon
            .exec("Write-Host 'ps51-host'", 10_000)
            .expect("PS 5.1 Write-Host");
        assert!(wh.ok && wh.stdout.contains("ps51-host"), "got {wh:?}");
        let _ = daemon.exec("1+1", 10_000).unwrap();
        let mut samples = Vec::new();
        for _ in 0..10 {
            let t0 = Instant::now();
            let res = daemon.exec("1+1", 10_000).unwrap();
            assert!(res.ok && res.stdout.trim() == "2");
            samples.push(t0.elapsed().as_secs_f64() * 1000.0);
        }
        samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
        eprintln!(
            "TIMING ps51 version={} warm_median_ms={:.2}",
            daemon.ps_version(),
            samples[samples.len() / 2]
        );
        daemon.shutdown().expect("PS 5.1 shutdown failed");
    }

    #[test]
    #[ignore = "requires pwsh on PATH"]
    fn live_warm_vs_cold_latency_measurement() {
        let shell = detect_powershell().expect("PowerShell required");

        // Measure cold invocations (3 samples, median).
        let mut cold_ms = Vec::new();
        for _ in 0..3 {
            let t0 = Instant::now();
            let mut cmd = Command::new(&shell);
            cmd.args([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "1+1",
            ]);
            #[cfg(windows)]
            cmd.creation_flags(CREATE_NO_WINDOW);
            let out = cmd.output().expect("cold invocation failed");
            assert!(out.status.success());
            cold_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
        }
        cold_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let cold_median_ms = cold_ms[1];

        // Start warm daemon and measure 10 warm exec calls (median).
        let mut daemon = PsDaemon::start_default().expect("warm daemon start failed");
        let _ = daemon.exec("1+1", 10_000).expect("warmup failed");

        let mut warm_ms = Vec::new();
        for _ in 0..10 {
            let t0 = Instant::now();
            let res = daemon.exec("1+1", 10_000).expect("warm exec failed");
            assert!(res.ok && res.stdout.trim() == "2");
            warm_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
        }
        warm_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let warm_median_ms = warm_ms[warm_ms.len() / 2];

        eprintln!(
            "TIMING shell={} version={} cold_median_ms={:.2} warm_median_ms={:.2} speedup={:.1}x",
            shell.display(),
            daemon.ps_version(),
            cold_median_ms,
            warm_median_ms,
            cold_median_ms / warm_median_ms.max(0.001)
        );

        daemon.shutdown().expect("shutdown failed");
    }

    #[test]
    #[ignore = "requires pwsh or powershell on PATH"]
    fn live_daemon_executes_inside_restricted_constrained_runspace() {
        let policy = crate::ps_firewall::PsPolicy {
            allow_modules: vec![],
            allow_cmdlets: vec!["Get-Date".to_string()],
            allow_full_language: false,
            dry_run: false,
        };
        let cfg = DaemonConfig {
            init_script: Some(policy.build_runspace_bootstrap().unwrap()),
            ..DaemonConfig::default()
        };
        let mut daemon = PsDaemon::start(cfg).expect("start restricted daemon failed");

        let ok = daemon
            .call_cmdlet("Get-Date", r#"{"Format":"yyyy"}"#, 10_000)
            .expect("call_cmdlet Get-Date failed");
        assert!(ok.ok, "stderr: {}", ok.stderr);
        assert_eq!(ok.stdout.trim().len(), 4);

        let blocked = daemon
            .call_cmdlet("Remove-Item", r#"{"Path":"nonexistent"}"#, 10_000)
            .expect("call_cmdlet Remove-Item RPC failed");
        assert!(!blocked.ok, "Remove-Item must be blocked inside $runspace");

        let lm = daemon
            .exec("$ExecutionContext.SessionState.LanguageMode", 10_000)
            .expect("exec LanguageMode failed");
        assert!(lm.ok, "stderr: {}", lm.stderr);
        assert_eq!(lm.stdout.trim(), "ConstrainedLanguage");

        let blocked_iex = daemon
            .exec("Invoke-Expression '1+1'", 10_000)
            .expect("exec iex RPC failed");
        assert!(
            !blocked_iex.ok,
            "Invoke-Expression must be blocked inside $runspace"
        );

        daemon.shutdown().expect("shutdown failed");
    }
}
