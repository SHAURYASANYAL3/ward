use std::collections::HashSet;
use std::env;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use crate::ast::{Cap, CapDecl, WardError};

const MAX_HTTP_BYTES: u64 = 4 * 1024 * 1024;
const MAX_HTTP_REDIRECTS: usize = 10;
pub const DEFAULT_MAX_EXEC_OUTPUT_BYTES: u64 = 4 * 1024 * 1024;
pub const DEFAULT_MAX_FILE_READ_BYTES: u64 = 16 * 1024 * 1024;
const HTTP_TIMEOUT_SECS: u64 = 15;

fn dry_run_empty_list_note(call: &str) -> String {
    format!(
        "[dry-run] {} -> [] (mocked empty; loop-body side effects not previewed)",
        call
    )
}

pub struct FileStat {
    pub is_file: bool,
    pub is_dir: bool,
    pub size: i64,
}

pub struct ExecOutput {
    pub ok: bool,
    pub code: i64,
    pub stdout: String,
    pub stderr: String,
}

/// Single trust-boundary gate for all side effects (fs, env, net, exec).
pub struct Effects {
    fs_read: Vec<PathBuf>,
    fs_write: Vec<PathBuf>,
    env_read: HashSet<String>,
    env_pass: HashSet<String>,
    net_get: HashSet<String>,
    net_serve: HashSet<u16>,
    proc_read: bool,
    proc_kill: bool,
    exec_bins: HashSet<String>,
    ps_cmdlets: Vec<String>,
    #[cfg_attr(not(feature = "ps-host"), allow(dead_code))]
    ps_modules: Vec<String>,
    #[cfg(feature = "ps-host")]
    ps_daemon: std::sync::Mutex<Option<crate::ps_daemon::PsDaemon>>,
    exec_timeout: Duration,
    max_file_read_bytes: u64,
    max_exec_output_bytes: u64,
    appcontainer: bool,
    unix_sandbox: bool,
    pub dry_run: bool,
    /// Suppresses `[dry-run]` log lines (used by `ward test` automatic effect mocking).
    pub silent_mock: bool,
    /// When set (with dry_run), every capability gate is open (used by ward test mocks).
    mock_all: bool,
}

impl Effects {
    pub fn from_decls(
        decls: &[CapDecl],
        dry_run: bool,
        exec_timeout_ms: u64,
    ) -> Result<Self, WardError> {
        Self::from_decls_with_limits(
            decls,
            dry_run,
            exec_timeout_ms,
            DEFAULT_MAX_FILE_READ_BYTES,
            DEFAULT_MAX_EXEC_OUTPUT_BYTES,
        )
    }

    pub fn from_decls_with_limits(
        decls: &[CapDecl],
        dry_run: bool,
        exec_timeout_ms: u64,
        max_file_read_bytes: u64,
        max_exec_output_bytes: u64,
    ) -> Result<Self, WardError> {
        let mut fs_read = Vec::new();
        let mut fs_write = Vec::new();
        let mut env_read = HashSet::new();
        let mut env_pass = HashSet::new();
        let mut net_get = HashSet::new();
        let mut net_serve = HashSet::new();
        let mut proc_read = false;
        let mut proc_kill = false;
        let mut exec_bins = HashSet::new();
        let mut ps_cmdlets = Vec::new();
        let mut ps_modules = Vec::new();

        for d in decls {
            match &d.cap {
                Cap::FsRead(p) => fs_read.push(normalize_for_policy(Path::new(p))?),
                Cap::FsWrite(p) => fs_write.push(normalize_for_policy(Path::new(p))?),
                Cap::EnvRead(k) => {
                    env_read.insert(k.clone());
                }
                Cap::EnvPass(k) => {
                    env_pass.insert(k.clone());
                }
                Cap::NetGet(h) => {
                    net_get.insert(h.to_ascii_lowercase());
                }
                Cap::NetServe(p) => {
                    let port = p.parse::<u16>().map_err(|_| {
                        WardError::runtime("cap", format!("invalid net.serve port '{}'", p))
                    })?;
                    net_serve.insert(port);
                }
                Cap::ProcRead => proc_read = true,
                Cap::ProcKill => proc_kill = true,
                Cap::Exec(b) => {
                    exec_bins.insert(b.clone());
                }
                Cap::PsCmdlet(c) => {
                    #[cfg(feature = "ps-host")]
                    crate::ps_firewall::validate_pattern(c)
                        .map_err(|e| WardError::runtime("cap", e))?;
                    ps_cmdlets.push(c.clone());
                }
                Cap::PsModule(m) => {
                    #[cfg(feature = "ps-host")]
                    crate::ps_firewall::validate_pattern(m)
                        .map_err(|e| WardError::runtime("cap", e))?;
                    ps_modules.push(m.clone());
                }
            }
        }

        Ok(Self {
            fs_read,
            fs_write,
            env_read,
            env_pass,
            net_get,
            net_serve,
            proc_read,
            proc_kill,
            exec_bins,
            ps_cmdlets,
            ps_modules,
            #[cfg(feature = "ps-host")]
            ps_daemon: std::sync::Mutex::new(None),
            exec_timeout: Duration::from_millis(exec_timeout_ms),
            max_file_read_bytes: max_file_read_bytes.max(1),
            max_exec_output_bytes: max_exec_output_bytes.max(1),
            appcontainer: false,
            unix_sandbox: false,
            dry_run,
            silent_mock: false,
            mock_all: false,
        })
    }

    /// Builds an all-permissive mock effect set for ward test (no real effects run).
    pub fn mock_all(dry_run: bool) -> Self {
        Self {
            fs_read: Vec::new(),
            fs_write: Vec::new(),
            env_read: HashSet::new(),
            env_pass: HashSet::new(),
            net_get: HashSet::new(),
            net_serve: HashSet::new(),
            proc_read: false,
            proc_kill: false,
            exec_bins: HashSet::new(),
            ps_cmdlets: Vec::new(),
            ps_modules: Vec::new(),
            #[cfg(feature = "ps-host")]
            ps_daemon: std::sync::Mutex::new(None),
            exec_timeout: Duration::from_millis(30_000),
            max_file_read_bytes: DEFAULT_MAX_FILE_READ_BYTES,
            max_exec_output_bytes: DEFAULT_MAX_EXEC_OUTPUT_BYTES,
            appcontainer: false,
            unix_sandbox: false,
            dry_run,
            silent_mock: true,
            mock_all: true,
        }
    }

    fn path_allowed(
        &self,
        allowed: &[PathBuf],
        raw: &str,
        cap_name: &str,
    ) -> Result<PathBuf, WardError> {
        if self.mock_all && self.dry_run {
            return normalize_for_policy(Path::new(raw));
        }
        Self::check_path_allowed(allowed, raw, cap_name)
    }

    /// Enables Windows AppContainer isolation for child processes spawned via `exec`.
    pub fn set_appcontainer(&mut self, enabled: bool) {
        self.appcontainer = enabled;
    }

    pub fn exec_timeout_ms(&self) -> u64 {
        self.exec_timeout.as_millis() as u64
    }

    /// Enables macOS Seatbelt / Linux bubblewrap wrapping for `exec` children.
    /// The run fails closed if the requested backend is unavailable.
    pub fn set_unix_sandbox(&mut self, enabled: bool) {
        self.unix_sandbox = enabled;
    }

    /// Verifies that every requested OS isolation backend is actually
    /// available on this host. Callers must fail closed when this errors
    /// rather than silently running `exec` without the requested sandbox.
    pub fn validate_requested_isolation(&self) -> Result<(), WardError> {
        if self.unix_sandbox {
            #[cfg(target_os = "macos")]
            {
                if !crate::unix_sandbox::seatbelt_available() {
                    return Err(WardError::runtime(
                        "limit",
                        "--unix-sandbox requested but macOS sandbox-exec is unavailable",
                    ));
                }
            }
            #[cfg(target_os = "linux")]
            {
                if !crate::unix_sandbox::bwrap_available() {
                    return Err(WardError::runtime(
                        "limit",
                        "--unix-sandbox requested but bubblewrap (bwrap) is not installed",
                    ));
                }
            }
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            {
                return Err(WardError::runtime(
                    "limit",
                    "--unix-sandbox is only supported on Linux (bwrap) and macOS (sandbox-exec)",
                ));
            }
        }
        if self.appcontainer {
            #[cfg(windows)]
            {
                if !crate::win_sandbox::appcontainer_available() {
                    return Err(WardError::runtime(
                        "limit",
                        "--appcontainer requested but Windows AppContainer is unavailable",
                    ));
                }
            }
            #[cfg(not(windows))]
            {
                return Err(WardError::runtime(
                    "limit",
                    "--appcontainer is only supported on Windows",
                ));
            }
        }
        Ok(())
    }

    /// Silences dry-run tracing while keeping mock (no-op) effect semantics.
    pub fn set_silent_mock(&mut self, enabled: bool) {
        self.silent_mock = enabled;
    }

    fn check_path_allowed(
        allowed: &[PathBuf],
        raw: &str,
        cap_name: &str,
    ) -> Result<PathBuf, WardError> {
        if raw.is_empty() {
            return Err(WardError::runtime(
                "cap",
                format!("{} path must not be empty", cap_name),
            ));
        }
        let target = normalize_for_policy(Path::new(raw))?;
        if allowed.iter().any(|prefix| target.starts_with(prefix)) {
            Ok(target)
        } else {
            Err(WardError::runtime(
                "cap",
                format!("{} denied for path '{}'", cap_name, raw),
            ))
        }
    }

    pub fn fs_read(&self, raw: &str) -> Result<String, WardError> {
        let target = self.path_allowed(&self.fs_read, raw, "fs.read")?;
        if self.dry_run {
            if !self.silent_mock {
                println!("[dry-run] fs.read(\"{}\")", raw);
            }
            return Ok(String::new());
        }
        let f = fs::File::open(&target)
            .map_err(|e| WardError::runtime("io", format!("fs.read('{}') failed: {}", raw, e)))?;
        let limit = self.max_file_read_bytes;
        let mut buf = Vec::new();
        f.take(limit + 1)
            .read_to_end(&mut buf)
            .map_err(|e| WardError::runtime("io", format!("fs.read('{}') failed: {}", raw, e)))?;
        if (buf.len() as u64) > limit {
            return Err(WardError::runtime(
                "limit",
                format!("fs.read('{}') exceeded limit ({} bytes)", raw, limit),
            ));
        }
        String::from_utf8(buf).map_err(|e| {
            WardError::runtime("io", format!("fs.read('{}') invalid UTF-8: {}", raw, e))
        })
    }

    pub fn fs_read_chunk(&self, raw: &str, offset: i64, length: i64) -> Result<Vec<u8>, WardError> {
        let target = self.path_allowed(&self.fs_read, raw, "fs.read")?;
        if offset < 0 {
            return Err(WardError::runtime(
                "value",
                "fs.read_chunk offset must be >= 0",
            ));
        }
        if length < 0 {
            return Err(WardError::runtime(
                "value",
                "fs.read_chunk length must be >= 0",
            ));
        }
        let len = length as u64;
        if len > self.max_file_read_bytes {
            return Err(WardError::runtime(
                "limit",
                format!(
                    "fs.read_chunk('{}') requested {} bytes, exceeding limit ({} bytes)",
                    raw, len, self.max_file_read_bytes
                ),
            ));
        }
        if self.dry_run {
            println!(
                "[dry-run] fs.read_chunk(\"{}\", {}, {})",
                raw, offset, length
            );
            return Ok(Vec::new());
        }
        let mut f = fs::File::open(&target).map_err(|e| {
            WardError::runtime("io", format!("fs.read_chunk('{}') failed: {}", raw, e))
        })?;
        f.seek(SeekFrom::Start(offset as u64)).map_err(|e| {
            WardError::runtime("io", format!("fs.read_chunk('{}') seek failed: {}", raw, e))
        })?;
        let mut buf = Vec::new();
        f.take(len).read_to_end(&mut buf).map_err(|e| {
            WardError::runtime("io", format!("fs.read_chunk('{}') failed: {}", raw, e))
        })?;
        Ok(buf)
    }

    pub fn fs_write_bytes(&self, raw: &str, data: &[u8]) -> Result<(), WardError> {
        let target = self.path_allowed(&self.fs_write, raw, "fs.write")?;
        if self.dry_run {
            println!(
                "[dry-run] fs.write_bytes(\"{}\", {} bytes)",
                raw,
                data.len()
            );
            return Ok(());
        }
        if let Some(parent) = target.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| {
                    WardError::runtime(
                        "io",
                        format!("fs.write_bytes('{}') mkdir failed: {}", raw, e),
                    )
                })?;
            }
        }
        fs::write(&target, data).map_err(|e| {
            WardError::runtime("io", format!("fs.write_bytes('{}') failed: {}", raw, e))
        })
    }

    pub fn fs_exists(&self, raw: &str) -> Result<bool, WardError> {
        let target = self.path_allowed(&self.fs_read, raw, "fs.read")?;
        if self.dry_run {
            if !self.silent_mock {
                println!("[dry-run] fs.exists(\"{}\")", raw);
            }
            return Ok(false);
        }
        Ok(target.exists())
    }

    pub fn fs_list(&self, raw: &str) -> Result<Vec<String>, WardError> {
        let target = self.path_allowed(&self.fs_read, raw, "fs.read")?;
        if self.dry_run {
            if !self.silent_mock {
                println!(
                    "{}",
                    dry_run_empty_list_note(&format!("fs.list(\"{}\")", raw))
                );
            }
            return Ok(Vec::new());
        }
        let entries = fs::read_dir(&target)
            .map_err(|e| WardError::runtime("io", format!("fs.list('{}') failed: {}", raw, e)))?;
        let mut out = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| {
                WardError::runtime("io", format!("fs.list('{}') entry failed: {}", raw, e))
            })?;
            out.push(strip_win_extended_prefix(&entry.path()));
        }
        out.sort();
        Ok(out)
    }

    pub fn fs_write(&self, raw: &str, content: &str) -> Result<(), WardError> {
        let target = self.path_allowed(&self.fs_write, raw, "fs.write")?;
        if self.dry_run {
            if !self.silent_mock {
                println!("[dry-run] fs.write(\"{}\", {} bytes)", raw, content.len());
            }
            return Ok(());
        }
        if let Some(parent) = target.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| {
                    WardError::runtime("io", format!("fs.write('{}') mkdir failed: {}", raw, e))
                })?;
            }
        }
        fs::write(&target, content)
            .map_err(|e| WardError::runtime("io", format!("fs.write('{}') failed: {}", raw, e)))
    }

    pub fn fs_mkdir(&self, raw: &str) -> Result<(), WardError> {
        let target = self.path_allowed(&self.fs_write, raw, "fs.write")?;
        if self.dry_run {
            if !self.silent_mock {
                println!("[dry-run] fs.mkdir(\"{}\")", raw);
            }
            return Ok(());
        }
        fs::create_dir_all(&target)
            .map_err(|e| WardError::runtime("io", format!("fs.mkdir('{}') failed: {}", raw, e)))
    }

    pub fn fs_copy(&self, src_raw: &str, dst_raw: &str) -> Result<(), WardError> {
        let src = self.path_allowed(&self.fs_read, src_raw, "fs.read")?;
        let dst = self.path_allowed(&self.fs_write, dst_raw, "fs.write")?;
        if self.dry_run {
            if !self.silent_mock {
                println!("[dry-run] fs.copy(\"{}\", \"{}\")", src_raw, dst_raw);
            }
            return Ok(());
        }
        if !src.exists() {
            return Err(WardError::runtime(
                "io",
                format!(
                    "fs.copy('{}', '{}') failed: source does not exist",
                    src_raw, dst_raw
                ),
            ));
        }
        if let Some(parent) = dst.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| {
                    WardError::runtime("io", format!("fs.copy mkdir '{}' failed: {}", dst_raw, e))
                })?;
            }
        }
        fs::copy(&src, &dst).map(|_| ()).map_err(|e| {
            WardError::runtime(
                "io",
                format!("fs.copy('{}', '{}') failed: {}", src_raw, dst_raw, e),
            )
        })
    }

    pub fn fs_move(&self, src_raw: &str, dst_raw: &str) -> Result<(), WardError> {
        let src = self.path_allowed(&self.fs_write, src_raw, "fs.write")?;
        let dst = self.path_allowed(&self.fs_write, dst_raw, "fs.write")?;
        if self.dry_run {
            if !self.silent_mock {
                println!("[dry-run] fs.move(\"{}\", \"{}\")", src_raw, dst_raw);
            }
            return Ok(());
        }
        if let Some(parent) = dst.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| {
                    WardError::runtime("io", format!("fs.move mkdir '{}' failed: {}", dst_raw, e))
                })?;
            }
        }
        fs::rename(&src, &dst).map_err(|e| {
            WardError::runtime(
                "io",
                format!("fs.move('{}', '{}') failed: {}", src_raw, dst_raw, e),
            )
        })
    }

    pub fn fs_delete(&self, raw: &str) -> Result<(), WardError> {
        let target = self.path_allowed(&self.fs_write, raw, "fs.write")?;
        if self.dry_run {
            if !self.silent_mock {
                println!("[dry-run] fs.delete(\"{}\")", raw);
            }
            return Ok(());
        }
        let meta = fs::symlink_metadata(&target)
            .map_err(|e| WardError::runtime("io", format!("fs.delete('{}') failed: {}", raw, e)))?;
        if meta.is_dir() {
            fs::remove_dir_all(&target)
        } else {
            fs::remove_file(&target)
        }
        .map_err(|e| WardError::runtime("io", format!("fs.delete('{}') failed: {}", raw, e)))
    }

    pub fn fs_append(&self, raw: &str, content: &str) -> Result<(), WardError> {
        let target = self.path_allowed(&self.fs_write, raw, "fs.write")?;
        if self.dry_run {
            if !self.silent_mock {
                println!("[dry-run] fs.append(\"{}\", {} bytes)", raw, content.len());
            }
            return Ok(());
        }
        if let Some(parent) = target.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| {
                    WardError::runtime("io", format!("fs.append('{}') mkdir failed: {}", raw, e))
                })?;
            }
        }
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&target)
            .map_err(|e| WardError::runtime("io", format!("fs.append('{}') failed: {}", raw, e)))?;
        f.write_all(content.as_bytes()).map_err(|e| {
            WardError::runtime("io", format!("fs.append('{}') write failed: {}", raw, e))
        })
    }

    pub fn fs_stat(&self, raw: &str) -> Result<FileStat, WardError> {
        let target = self.path_allowed(&self.fs_read, raw, "fs.read")?;
        if self.dry_run {
            if !self.silent_mock {
                println!("[dry-run] fs.stat(\"{}\")", raw);
            }
            return Ok(FileStat {
                is_file: false,
                is_dir: false,
                size: 0,
            });
        }
        let meta = fs::metadata(&target)
            .map_err(|e| WardError::runtime("io", format!("fs.stat('{}') failed: {}", raw, e)))?;
        Ok(FileStat {
            is_file: meta.is_file(),
            is_dir: meta.is_dir(),
            size: meta.len() as i64,
        })
    }

    pub fn fs_glob(&self, dir_raw: &str, pattern: &str) -> Result<Vec<String>, WardError> {
        let root = self.path_allowed(&self.fs_read, dir_raw, "fs.read")?;
        if self.dry_run {
            if !self.silent_mock {
                println!(
                    "{}",
                    dry_run_empty_list_note(&format!("fs.glob(\"{}\", \"{}\")", dir_raw, pattern))
                );
            }
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        walk_glob(&root, &root, pattern, &mut out)?;
        out.sort();
        Ok(out)
    }

    pub fn env_get(&self, key: &str) -> Result<Option<String>, WardError> {
        if !self.mock_all && !self.env_read.contains(key) {
            return Err(WardError::runtime(
                "cap",
                format!("env.read denied for key '{}'", key),
            ));
        }
        if self.dry_run {
            if !self.silent_mock {
                println!("[dry-run] env.get(\"{}\")", key);
            }
            return Ok(None);
        }
        Ok(env::var(key).ok())
    }

    pub fn http_get(&self, url: &str) -> Result<ExecOutput, WardError> {
        self.http_request("GET", url, "", "")
    }

    pub fn http_request(
        &self,
        method: &str,
        url: &str,
        body: &str,
        content_type: &str,
    ) -> Result<ExecOutput, WardError> {
        self.http_request_with_timeout(method, url, body, content_type, None)
    }

    pub fn http_request_with_timeout(
        &self,
        method: &str,
        url: &str,
        body: &str,
        content_type: &str,
        timeout_override_ms: Option<u64>,
    ) -> Result<ExecOutput, WardError> {
        self.http_request_with_headers(method, url, body, content_type, &[], timeout_override_ms)
    }

    pub fn http_request_with_headers(
        &self,
        method: &str,
        url: &str,
        body: &str,
        content_type: &str,
        headers: &[(&str, &str)],
        timeout_override_ms: Option<u64>,
    ) -> Result<ExecOutput, WardError> {
        let mut method_up = method.to_ascii_uppercase();
        if !matches!(
            method_up.as_str(),
            "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE"
        ) {
            return Err(WardError::runtime(
                "net",
                format!("unsupported HTTP method '{}'", method),
            ));
        }
        if content_type.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(WardError::runtime(
                "net",
                "content-type must not contain control characters or CRLF",
            ));
        }
        let mut extra_headers: Vec<(String, String)> = Vec::with_capacity(headers.len());
        for (name, value) in headers {
            validate_http_header(name, value)?;
            extra_headers.push((name.to_string(), value.to_string()));
        }

        let base_timeout = Duration::from_secs(HTTP_TIMEOUT_SECS);
        let timeout = timeout_override_ms
            .map(Duration::from_millis)
            .map(|t| t.min(base_timeout))
            .unwrap_or(base_timeout);
        let deadline = Instant::now().checked_add(timeout);

        let mut current = parse_http_url(url)?;
        let mut current_body = body.to_string();
        let mut current_ctype = content_type.to_string();

        for hop in 0..=MAX_HTTP_REDIRECTS {
            let host_lc = current.host.to_ascii_lowercase();
            if !self.mock_all && !self.net_get.contains(&host_lc) {
                return Err(WardError::runtime(
                    "cap",
                    format!("net.get denied for host '{}'", current.host),
                ));
            }
            if self.dry_run {
                if !self.silent_mock {
                    println!("[dry-run] http.get(\"{}\")", current.to_url());
                }
                return Ok(ExecOutput {
                    ok: true,
                    code: 200,
                    stdout: String::new(),
                    stderr: String::new(),
                });
            }

            let stream = connect_checked_tcp(&current.host, current.port, deadline, timeout)?;
            let io_timeout = remaining_deadline(deadline, timeout)?;
            let _ = stream.set_read_timeout(Some(io_timeout));
            let _ = stream.set_write_timeout(Some(io_timeout));

            let req = build_http_request(
                &method_up,
                &current,
                &current_body,
                &current_ctype,
                &extra_headers,
            );
            let raw_buf = if current.scheme == "https" {
                send_https_request(
                    stream,
                    &current.host,
                    req.as_bytes(),
                    MAX_HTTP_BYTES,
                    deadline,
                    timeout,
                )?
            } else {
                send_http_request(stream, req.as_bytes(), MAX_HTTP_BYTES, deadline, timeout)?
            };

            let resp = parse_http_response(&raw_buf.0, MAX_HTTP_BYTES, &method_up, raw_buf.1)?;

            if matches!(resp.code, 301 | 302 | 303 | 307 | 308) {
                if let Some(location) = find_header_value(&resp.headers, "location") {
                    if hop == MAX_HTTP_REDIRECTS {
                        return Err(WardError::runtime(
                            "net",
                            format!("too many HTTP redirects (>{})", MAX_HTTP_REDIRECTS),
                        ));
                    }
                    let next = resolve_redirect_url(&current, location)?;
                    validate_redirect_security(&current, &next)?;
                    // Strip all custom headers on cross-origin redirects to avoid
                    // leaking Authorization, Cookie, X-Api-Key, or other secrets.
                    if next.scheme != current.scheme
                        || !next.host.eq_ignore_ascii_case(&current.host)
                        || next.port != current.port
                    {
                        extra_headers.clear();
                    }
                    if resp.code == 303 || (matches!(resp.code, 301 | 302) && method_up == "POST") {
                        method_up = "GET".to_string();
                        current_body.clear();
                        current_ctype.clear();
                        extra_headers.retain(|(k, _)| {
                            !k.eq_ignore_ascii_case("content-type")
                                && !k.eq_ignore_ascii_case("transfer-encoding")
                        });
                    }
                    current = next;
                    continue;
                }
            }

            return Ok(ExecOutput {
                ok: (200..300).contains(&resp.code),
                code: resp.code,
                stdout: resp.body,
                stderr: String::new(),
            });
        }

        Err(WardError::runtime(
            "net",
            format!("too many HTTP redirects (>{})", MAX_HTTP_REDIRECTS),
        ))
    }

    /// Loopback-only static file server guarded by allow fs.read(dir) and allow net.serve(port).
    pub fn http_serve(&self, raw_dir: &str, port: u16) -> Result<(), WardError> {
        let root = self.path_allowed(&self.fs_read, raw_dir, "fs.read")?;
        if !self.mock_all && !self.net_serve.contains(&port) {
            return Err(WardError::runtime(
                "cap",
                format!("net.serve denied for port '{}'", port),
            ));
        }
        if self.dry_run {
            println!(
                "[dry-run] http.serve(\"{}\", {}) -> http://127.0.0.1:{}/",
                raw_dir, port, port
            );
            return Ok(());
        }
        let listener = std::net::TcpListener::bind(("127.0.0.1", port)).map_err(|e| {
            WardError::runtime("net", format!("failed to bind 127.0.0.1:{}: {}", port, e))
        })?;
        println!("serving {} at http://127.0.0.1:{}/", raw_dir, port);
        for conn in listener.incoming() {
            let mut stream = match conn {
                Ok(s) => s,
                Err(_) => continue,
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut req_buf = [0u8; 4096];
            let n = match stream.read(&mut req_buf) {
                Ok(n) if n > 0 => n,
                _ => continue,
            };
            let req_line = String::from_utf8_lossy(&req_buf[..n])
                .lines()
                .next()
                .unwrap_or("")
                .to_string();
            let mut parts = req_line.split_whitespace();
            let method = parts.next().unwrap_or("");
            let raw_path = parts.next().unwrap_or("/");
            if method != "GET" && method != "HEAD" {
                let _ = stream.write_all(
                    b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                continue;
            }
            let rel = raw_path
                .split('?')
                .next()
                .unwrap_or("/")
                .trim_start_matches('/');
            let rel = if rel.is_empty() { "index.html" } else { rel };
            let candidate = root.join(rel);
            let resolved = match normalize_for_policy(&candidate) {
                Ok(p) if p.starts_with(&root) => p,
                _ => {
                    let _ = stream.write_all(
                        b"HTTP/1.1 403 Forbidden\r\nContent-Length: 9\r\nConnection: close\r\n\r\nForbidden",
                    );
                    continue;
                }
            };
            let meta = match fs::symlink_metadata(&resolved) {
                Ok(m) if !m.file_type().is_symlink() && m.is_file() => m,
                _ => {
                    let _ = stream.write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found",
                    );
                    continue;
                }
            };
            if meta.len() > MAX_HTTP_BYTES {
                let _ = stream.write_all(
                    b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                continue;
            }
            let body = match fs::read(&resolved) {
                Ok(b) => b,
                Err(_) => {
                    let _ = stream.write_all(
                        b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                    continue;
                }
            };
            let ctype = match resolved.extension().and_then(|e| e.to_str()).unwrap_or("") {
                "html" | "htm" => "text/html; charset=utf-8",
                "css" => "text/css; charset=utf-8",
                "js" => "application/javascript; charset=utf-8",
                "json" => "application/json; charset=utf-8",
                "txt" | "md" | "ward" => "text/plain; charset=utf-8",
                "svg" => "image/svg+xml",
                "png" => "image/png",
                "jpg" | "jpeg" => "image/jpeg",
                "webp" => "image/webp",
                _ => "application/octet-stream",
            };
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
                ctype,
                body.len()
            );
            let _ = stream.write_all(hdr.as_bytes());
            if method == "GET" {
                let _ = stream.write_all(&body);
            }
        }
        Ok(())
    }

    pub fn proc_list(&self) -> Result<Vec<(i64, String)>, WardError> {
        if !self.mock_all && !self.proc_read {
            return Err(WardError::runtime("cap", "proc.list denied"));
        }
        if self.dry_run {
            if !self.silent_mock {
                println!("[dry-run] proc.list()");
            }
            return Ok(Vec::new());
        }
        #[cfg(windows)]
        let mut cmd = {
            let mut c = Command::new("tasklist");
            c.args(["/FO", "CSV", "/NH"]);
            c
        };
        #[cfg(not(windows))]
        let mut cmd = {
            let mut c = Command::new("ps");
            c.args(["-e", "-o", "pid=,comm="]);
            c
        };
        let out = cmd
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .map_err(|e| WardError::runtime("exec", format!("proc.list failed: {}", e)))?;
        let text = String::from_utf8_lossy(&out.stdout);
        let mut procs = Vec::new();
        for line in text.lines() {
            let t = line.trim();
            if t.is_empty() {
                continue;
            }
            #[cfg(windows)]
            {
                let mut fields = t.split(',');
                let name = fields.next().unwrap_or("").trim_matches('"').to_string();
                let pid = fields
                    .next()
                    .unwrap_or("")
                    .trim_matches('"')
                    .parse::<i64>()
                    .ok();
                if let Some(pid) = pid {
                    procs.push((pid, name));
                }
            }
            #[cfg(not(windows))]
            {
                let mut parts = t.split_whitespace();
                let pid = parts.next().and_then(|s| s.parse::<i64>().ok());
                let name = parts.collect::<Vec<_>>().join(" ");
                if let Some(pid) = pid {
                    procs.push((pid, name));
                }
            }
        }
        Ok(procs)
    }

    pub fn ps_call(&self, cmdlet: &str, args_json: &str) -> Result<ExecOutput, WardError> {
        #[cfg(feature = "ps-host")]
        {
            let policy = crate::ps_firewall::PsPolicy {
                allow_modules: self.ps_modules.clone(),
                allow_cmdlets: self.ps_cmdlets.clone(),
                allow_full_language: false,
                dry_run: self.dry_run,
            };
            if !(self.mock_all && self.dry_run) {
                policy
                    .check_cmdlet(cmdlet)
                    .map_err(|e| WardError::runtime("cap", e))?;
            }
            if self.dry_run {
                if !self.silent_mock {
                    println!(
                        "[dry-run] ps.call({:?}, {:?})",
                        cmdlet,
                        if args_json.is_empty() {
                            "{}"
                        } else {
                            args_json
                        }
                    );
                }
                return Ok(ExecOutput {
                    ok: true,
                    code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                });
            }
            let mut guard = self
                .ps_daemon
                .lock()
                .map_err(|_| WardError::runtime("runtime", "ps daemon mutex poisoned"))?;
            if guard.is_none() {
                let bootstrap = policy
                    .build_runspace_bootstrap()
                    .map_err(|e| WardError::runtime("cap", e))?;
                let cfg = crate::ps_daemon::DaemonConfig {
                    init_script: Some(bootstrap),
                    default_timeout_ms: self.exec_timeout_ms(),
                    ..crate::ps_daemon::DaemonConfig::default()
                };
                let daemon = crate::ps_daemon::PsDaemon::start(cfg)
                    .map_err(|e| WardError::runtime("runtime", e.to_string()))?;
                *guard = Some(daemon);
            }
            let daemon = guard.as_mut().expect("daemon initialized");
            let res = daemon
                .call_cmdlet(cmdlet, args_json, self.exec_timeout_ms())
                .map_err(|e| WardError::runtime("runtime", e.to_string()))?;
            Ok(ExecOutput {
                ok: res.ok,
                code: i64::from(res.exit_code),
                stdout: res.stdout,
                stderr: res.stderr,
            })
        }
        #[cfg(not(feature = "ps-host"))]
        {
            if !(self.mock_all && self.dry_run) {
                let allowed = self
                    .ps_cmdlets
                    .iter()
                    .any(|c| c.eq_ignore_ascii_case(cmdlet));
                if !allowed {
                    return Err(WardError::runtime(
                        "cap",
                        format!("ps capability denied: cmdlet '{}' is not allowed", cmdlet),
                    ));
                }
            }
            if self.dry_run {
                if !self.silent_mock {
                    println!(
                        "[dry-run] ps.call({:?}, {:?})",
                        cmdlet,
                        if args_json.is_empty() {
                            "{}"
                        } else {
                            args_json
                        }
                    );
                }
                return Ok(ExecOutput {
                    ok: true,
                    code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                });
            }
            Err(WardError::runtime(
                "cap",
                "ps.call requires building ward with --features ps-host",
            ))
        }
    }

    pub fn proc_kill(&self, pid: i64) -> Result<bool, WardError> {
        if !self.mock_all && !self.proc_kill {
            return Err(WardError::runtime("cap", "proc.kill denied"));
        }
        if pid <= 0 {
            return Err(WardError::runtime(
                "bounds",
                format!("proc.kill pid must be > 0, got {}", pid),
            ));
        }
        if self.dry_run {
            if !self.silent_mock {
                println!("[dry-run] proc.kill({})", pid);
            }
            return Ok(true);
        }
        #[cfg(windows)]
        let status = Command::new("taskkill")
            .args(["/T", "/F", "/PID", &pid.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        #[cfg(not(windows))]
        let status = Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        Ok(status.map(|s| s.success()).unwrap_or(false))
    }

    pub fn exec(&self, bin: &str, args: &[String]) -> Result<ExecOutput, WardError> {
        self.exec_with_timeout(bin, args, None)
    }

    pub fn exec_with_timeout(
        &self,
        bin: &str,
        args: &[String],
        timeout_override_ms: Option<u64>,
    ) -> Result<ExecOutput, WardError> {
        let timeout = timeout_override_ms
            .map(Duration::from_millis)
            .unwrap_or(self.exec_timeout);
        if bin.is_empty() || bin.contains('\0') {
            return Err(WardError::runtime(
                "cap",
                "exec binary name must be non-empty and valid",
            ));
        }
        if !self.mock_all && !self.exec_bins.contains(bin) {
            return Err(WardError::runtime(
                "cap",
                format!("exec denied for binary '{}'", bin),
            ));
        }
        // Fail closed before even the dry-run shortcut: requesting a sandbox
        // that cannot be enforced is a configuration error.
        self.validate_requested_isolation()?;
        if self.dry_run {
            if !self.silent_mock {
                println!("[dry-run] exec(\"{}\", {:?})", bin, args);
            }
            return Ok(ExecOutput {
                ok: true,
                code: 0,
                stdout: String::new(),
                stderr: String::new(),
            });
        }

        #[cfg(windows)]
        if self.appcontainer {
            return self.exec_appcontainer(bin, args, None, None, timeout);
        }

        let allow_net = !self.net_get.is_empty() || !self.net_serve.is_empty();
        let mut cmd = if self.unix_sandbox {
            match crate::unix_sandbox::wrap_command(
                bin,
                args,
                &self.fs_read,
                &self.fs_write,
                allow_net,
            ) {
                Some(c) => c,
                None => {
                    return Err(WardError::runtime(
                        "limit",
                        format!(
                            "--unix-sandbox requested but no sandbox backend is available on this host for exec('{}')",
                            bin
                        ),
                    ));
                }
            }
        } else {
            let mut c = Command::new(bin);
            c.args(args);
            c
        };
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            // Put the child in its own process group so a timeout can kill the
            // whole descendant tree instead of only the direct child.
            cmd.process_group(0);
        }
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        cmd.env_clear();
        for key in minimal_os_env_keys() {
            if let Ok(val) = env::var(key) {
                cmd.env(key, val);
            }
        }
        cmd.env("PYTHONIOENCODING", "utf-8");
        cmd.env("PYTHONUTF8", "1");
        for key in &self.env_pass {
            if let Ok(val) = env::var(key) {
                cmd.env(key, val);
            }
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| WardError::runtime("exec", format!("exec('{}') failed: {}", bin, e)))?;

        #[cfg(windows)]
        let job = crate::win_sandbox::JobObject::new_kill_on_close();
        #[cfg(windows)]
        if let Some(ref j) = job {
            let _ = j.assign(&child);
        }

        // Drain stdout/stderr on threads with hard byte caps; flag overflow to kill immediately.
        let out_limit = self.max_exec_output_bytes;
        let out_pipe = child.stdout.take().unwrap();
        let err_pipe = child.stderr.take().unwrap();
        let overflowed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let out_rx = spawn_pipe_drain(out_pipe, out_limit, Arc::clone(&overflowed));
        let err_rx = spawn_pipe_drain(err_pipe, out_limit, Arc::clone(&overflowed));

        let start = Instant::now();
        let status = loop {
            if overflowed.load(std::sync::atomic::Ordering::Relaxed) {
                #[cfg(windows)]
                if let Some(ref j) = job {
                    let _ = j.terminate(1);
                }
                kill_process_tree(&mut child);
                let _ = child.wait();
                let _ = recv_drain(&out_rx);
                let _ = recv_drain(&err_rx);
                return Err(WardError::runtime(
                    "limit",
                    format!(
                        "exec('{}') output exceeded limit ({} bytes)",
                        bin, out_limit
                    ),
                ));
            }
            match child.try_wait() {
                Ok(Some(s)) => break s,
                Ok(None) => {
                    if start.elapsed() >= timeout {
                        #[cfg(windows)]
                        if let Some(ref j) = job {
                            let _ = j.terminate(1);
                        }
                        kill_process_tree(&mut child);
                        let _ = child.wait();
                        let _ = recv_drain(&out_rx);
                        let _ = recv_drain(&err_rx);
                        return Err(WardError::runtime(
                            "exec",
                            format!("exec('{}') timed out after {} ms", bin, timeout.as_millis()),
                        ));
                    }
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) => {
                    kill_process_tree(&mut child);
                    let _ = child.wait();
                    let _ = recv_drain(&out_rx);
                    let _ = recv_drain(&err_rx);
                    return Err(WardError::runtime(
                        "exec",
                        format!("exec('{}') wait failed: {}", bin, e),
                    ));
                }
            }
        };

        // The direct child has exited; terminate any descendants that still
        // belong to its job/process group so they cannot keep pipes open.
        #[cfg(windows)]
        if let Some(ref j) = job {
            let _ = j.terminate(1);
        }
        #[cfg(not(windows))]
        kill_process_tree(&mut child);
        let (stdout, out_trunc) = recv_drain(&out_rx);
        let (stderr, err_trunc) = recv_drain(&err_rx);
        if out_trunc || err_trunc {
            return Err(WardError::runtime(
                "limit",
                format!(
                    "exec('{}') output exceeded limit ({} bytes)",
                    bin, out_limit
                ),
            ));
        }
        let code = status.code().unwrap_or(-1) as i64;
        Ok(ExecOutput {
            ok: status.success(),
            code,
            stdout: String::from_utf8_lossy(&stdout).into_owned(),
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
        })
    }

    #[cfg(windows)]
    fn exec_appcontainer(
        &self,
        bin: &str,
        args: &[String],
        cancel: Option<&std::sync::atomic::AtomicBool>,
        deadline: Option<Instant>,
        timeout: Duration,
    ) -> Result<ExecOutput, WardError> {
        let mut env_vars = Vec::new();
        for key in minimal_os_env_keys() {
            if let Ok(val) = env::var(key) {
                env_vars.push((key.to_string(), val));
            }
        }
        env_vars.push(("PYTHONIOENCODING".to_string(), "utf-8".to_string()));
        env_vars.push(("PYTHONUTF8".to_string(), "1".to_string()));
        for key in &self.env_pass {
            if let Ok(val) = env::var(key) {
                if let Some((_, existing)) = env_vars
                    .iter_mut()
                    .find(|(k, _)| k.eq_ignore_ascii_case(key))
                {
                    *existing = val;
                } else {
                    env_vars.push((key.clone(), val));
                }
            }
        }
        let allow_net = !self.net_get.is_empty();
        let mut child = crate::win_sandbox::spawn_in_appcontainer(
            bin,
            args,
            &env_vars,
            &self.fs_read,
            &self.fs_write,
            allow_net,
        )
        .map_err(|e| WardError::runtime("exec", e))?;

        let out_limit = self.max_exec_output_bytes;
        let out_pipe = child.stdout.take().unwrap();
        let err_pipe = child.stderr.take().unwrap();
        let overflowed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let out_rx = spawn_pipe_drain(out_pipe, out_limit, Arc::clone(&overflowed));
        let err_rx = spawn_pipe_drain(err_pipe, out_limit, Arc::clone(&overflowed));

        let start = Instant::now();
        let code = loop {
            if overflowed.load(std::sync::atomic::Ordering::Relaxed) {
                child.kill();
                let _ = child.wait();
                let _ = recv_drain(&out_rx);
                let _ = recv_drain(&err_rx);
                return Err(WardError::runtime(
                    "limit",
                    format!(
                        "exec('{}') output exceeded {} bytes cap",
                        bin, self.max_exec_output_bytes
                    ),
                ));
            }
            if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
                child.kill();
                let _ = child.wait();
                let _ = recv_drain(&out_rx);
                let _ = recv_drain(&err_rx);
                return Err(WardError::runtime("par", "task cancelled"));
            }
            if let Some(code) = child.try_wait() {
                break code;
            }
            if start.elapsed() >= timeout || deadline.is_some_and(|d| Instant::now() >= d) {
                child.kill();
                let _ = child.wait();
                let _ = recv_drain(&out_rx);
                let _ = recv_drain(&err_rx);
                return Err(WardError::runtime(
                    "exec",
                    format!("exec('{}') timed out after {} ms", bin, timeout.as_millis()),
                ));
            }
            thread::sleep(Duration::from_millis(5));
        };

        child.kill();
        let (stdout_b, out_trunc) = recv_drain(&out_rx);
        let (stderr_b, err_trunc) = recv_drain(&err_rx);
        if out_trunc || err_trunc {
            return Err(WardError::runtime(
                "limit",
                format!(
                    "exec('{}') output exceeded {} bytes cap",
                    bin, self.max_exec_output_bytes
                ),
            ));
        }
        Ok(ExecOutput {
            ok: code == 0,
            code: code as i64,
            stdout: String::from_utf8_lossy(&stdout_b).into_owned(),
            stderr: String::from_utf8_lossy(&stderr_b).into_owned(),
        })
    }
}

fn spawn_pipe_drain<R: Read + Send + 'static>(
    mut pipe: R,
    limit: u64,
    overflowed: Arc<std::sync::atomic::AtomicBool>,
) -> mpsc::Receiver<(Vec<u8>, bool)> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut b = Vec::new();
        let _ = Read::take(&mut pipe, limit + 1).read_to_end(&mut b);
        let truncated = (b.len() as u64) > limit;
        if truncated {
            overflowed.store(true, std::sync::atomic::Ordering::Relaxed);
            b.truncate(limit as usize);
        }
        let _ = tx.send((b, truncated));
    });
    rx
}

/// Waits a bounded amount of time for a pipe-drain thread. If an escaped
/// descendant still holds the write end open, we detach instead of hanging
/// forever.
fn recv_drain(rx: &mpsc::Receiver<(Vec<u8>, bool)>) -> (Vec<u8>, bool) {
    rx.recv_timeout(Duration::from_millis(750))
        .unwrap_or_default()
}

#[cfg(unix)]
extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
}

fn kill_process_tree(child: &mut std::process::Child) {
    #[cfg(windows)]
    {
        let ok = Command::new("taskkill")
            .args(["/T", "/F", "/PID", &child.id().to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok {
            let _ = child.kill();
        }
    }
    #[cfg(unix)]
    {
        // The child was started in its own process group (`process_group(0)`),
        // so signal the whole group first, then the direct child as fallback.
        let pid = child.id() as i32;
        if pid > 1 {
            unsafe {
                let _ = kill(-pid, 9);
                let _ = kill(pid, 9);
            }
        }
        let _ = child.kill();
    }
}

#[cfg(windows)]
fn minimal_os_env_keys() -> &'static [&'static str] {
    &[
        "PATH",
        "SystemRoot",
        "WINDIR",
        "PATHEXT",
        "COMSPEC",
        "TEMP",
        "TMP",
    ]
}

#[cfg(not(windows))]
fn minimal_os_env_keys() -> &'static [&'static str] {
    &["PATH", "HOME", "TMPDIR", "LANG", "LC_ALL"]
}

fn is_disallowed_ssrf_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            let is_cgnat = o[0] == 100 && (64..=127).contains(&o[1]);
            let is_benchmark = o[0] == 198 && (o[1] == 18 || o[1] == 19);
            let is_reserved = o[0] >= 240
                || o[0] == 0
                || (o[0] == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2))
                || (o[0] == 198 && o[1] == 51 && o[2] == 100)
                || (o[0] == 203 && o[1] == 0 && o[2] == 113);
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || is_cgnat
                || is_benchmark
                || is_reserved
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_disallowed_ssrf_ip(std::net::IpAddr::V4(v4));
            }
            let segs = v6.segments();
            let is_nat64 = segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0];
            if is_nat64 {
                let embedded = std::net::Ipv4Addr::new(
                    (segs[6] >> 8) as u8,
                    (segs[6] & 0xff) as u8,
                    (segs[7] >> 8) as u8,
                    (segs[7] & 0xff) as u8,
                );
                return is_disallowed_ssrf_ip(std::net::IpAddr::V4(embedded));
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
        }
    }
}

fn walk_glob(
    root: &Path,
    dir: &Path,
    pattern: &str,
    out: &mut Vec<String>,
) -> Result<(), WardError> {
    let entries = fs::read_dir(dir).map_err(|e| {
        WardError::runtime("io", format!("fs.glob('{}') failed: {}", dir.display(), e))
    })?;
    for entry in entries {
        let entry =
            entry.map_err(|e| WardError::runtime("io", format!("fs.glob entry failed: {}", e)))?;
        let p = entry.path();
        // Never follow symlinks during recursive globbing to prevent boundary escape.
        let meta = match fs::symlink_metadata(&p) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            walk_glob(root, &p, pattern, out)?;
        } else {
            let rel = p
                .strip_prefix(root)
                .unwrap_or(&p)
                .to_string_lossy()
                .replace('\\', "/");
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let matched = if pattern.contains('/') {
                glob_match(pattern, &rel)
            } else {
                glob_match(pattern, &name)
            };
            if matched {
                out.push(strip_win_extended_prefix(&p));
            }
        }
    }
    Ok(())
}

/// Simple `*` and `?` wildcard matcher (pure Rust, no regex crate).
fn glob_match(pat: &str, text: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut match_i) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            pi += 1;
            match_i = ti;
        } else if let Some(s) = star {
            pi = s + 1;
            match_i += 1;
            ti = match_i;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

pub fn which_bin(bin: &str) -> Option<String> {
    if bin.is_empty() {
        return None;
    }
    let path_var = env::var_os("PATH")?;
    #[cfg(windows)]
    let exts: Vec<String> = env::var("PATHEXT")
        .unwrap_or_else(|_| ".EXE;.CMD;.BAT;.COM".to_string())
        .split(';')
        .map(|s| s.to_string())
        .collect();

    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(bin);
        if candidate.is_file() {
            return Some(strip_win_extended_prefix(&candidate));
        }
        #[cfg(windows)]
        {
            for ext in &exts {
                let c = dir.join(format!("{}{}", bin, ext));
                if c.is_file() {
                    return Some(strip_win_extended_prefix(&c));
                }
            }
        }
    }
    None
}

fn strip_win_extended_prefix(path: &Path) -> String {
    let s = path.to_string_lossy();
    #[cfg(windows)]
    {
        if let Some(stripped) = s.strip_prefix(r"\\?\") {
            return stripped.to_string();
        }
    }
    s.into_owned()
}

/// Canonicalizes a path for policy checks, even if leaf files/dirs do not yet exist.
/// Resolves both live and dangling symlinks (bounded hops) so broken links cannot escape policy.
pub fn normalize_for_policy(path: &Path) -> Result<PathBuf, WardError> {
    let mut current = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir()
            .map_err(|e| WardError::runtime("io", format!("cannot resolve cwd: {}", e)))?
            .join(path)
    };

    'hops: for _hop in 0..16 {
        let mut cleaned = PathBuf::new();
        for comp in current.components() {
            match comp {
                Component::CurDir => {}
                Component::ParentDir => {
                    if !cleaned.pop() {
                        return Err(WardError::runtime(
                            "cap",
                            format!("invalid path traversal: '{}'", path.display()),
                        ));
                    }
                }
                other => cleaned.push(other.as_os_str()),
            }
        }

        let mut probe = cleaned.as_path();
        let mut tail: Vec<std::ffi::OsString> = Vec::new();
        loop {
            if let Ok(meta) = fs::symlink_metadata(probe) {
                if meta.file_type().is_symlink() {
                    if let Ok(link_target) = fs::read_link(probe) {
                        let resolved = if link_target.is_absolute() {
                            link_target
                        } else {
                            probe
                                .parent()
                                .unwrap_or_else(|| Path::new("."))
                                .join(link_target)
                        };
                        let mut next = resolved;
                        for part in tail.into_iter().rev() {
                            next.push(part);
                        }
                        current = next;
                        continue 'hops;
                    }
                }
                if probe.exists() {
                    let mut base = fs::canonicalize(probe).map_err(|e| {
                        WardError::runtime(
                            "io",
                            format!("cannot canonicalize '{}': {}", probe.display(), e),
                        )
                    })?;
                    for part in tail.into_iter().rev() {
                        base.push(part);
                    }
                    return Ok(base);
                }
            }
            match probe.file_name() {
                Some(name) => {
                    tail.push(name.to_os_string());
                    probe = match probe.parent() {
                        Some(p) => p,
                        None => return Ok(cleaned),
                    };
                }
                None => return Ok(cleaned),
            }
        }
    }
    Err(WardError::runtime(
        "cap",
        format!("symlink loop detected for path '{}'", path.display()),
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedUrl {
    scheme: String,
    host: String,
    host_port: String,
    port: u16,
    path: String,
}

impl ParsedUrl {
    fn to_url(&self) -> String {
        format!("{}://{}{}", self.scheme, self.host_port, self.path)
    }
}

fn strip_scheme_prefix<'a>(url: &'a str, scheme: &str) -> Option<&'a str> {
    if url.len() >= scheme.len() && url[..scheme.len()].eq_ignore_ascii_case(scheme) {
        Some(&url[scheme.len()..])
    } else {
        None
    }
}

fn has_uri_scheme(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_alphabetic() {
        return false;
    }
    for &b in &bytes[1..] {
        if b == b':' {
            return true;
        }
        if !(b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.') {
            return false;
        }
    }
    false
}

fn parse_http_url(url: &str) -> Result<ParsedUrl, WardError> {
    if url.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(WardError::runtime(
            "net",
            "URL must not contain control characters or CRLF",
        ));
    }
    let (scheme, default_port, rest) = if let Some(r) = strip_scheme_prefix(url, "http://") {
        ("http", 80u16, r)
    } else if let Some(r) = strip_scheme_prefix(url, "https://") {
        ("https", 443u16, r)
    } else {
        return Err(WardError::runtime("net", format!("invalid URL '{}'", url)));
    };

    let (host_port, raw_path) = match rest.find(['/', '?', '#']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let path_no_frag = raw_path.split('#').next().unwrap_or("/");
    let path = if path_no_frag.is_empty() {
        "/".to_string()
    } else if path_no_frag.starts_with('?') {
        format!("/{}", path_no_frag)
    } else {
        path_no_frag.to_string()
    };
    if host_port.is_empty() {
        return Err(WardError::runtime("net", format!("invalid URL '{}'", url)));
    }
    if host_port.contains('@') {
        return Err(WardError::runtime(
            "net",
            "URL userinfo (user:pass@host) is not allowed",
        ));
    }
    let (host, port) = if let Some(after_bracket) = host_port.strip_prefix('[') {
        let (h, tail) = after_bracket.split_once(']').ok_or_else(|| {
            WardError::runtime("net", format!("invalid IPv6 host '{}'", host_port))
        })?;
        let p = if tail.is_empty() {
            default_port
        } else if let Some(ps) = tail.strip_prefix(':') {
            ps.parse::<u16>()
                .map_err(|_| WardError::runtime("net", format!("invalid port '{}'", ps)))?
        } else {
            return Err(WardError::runtime(
                "net",
                format!("invalid host '{}'", host_port),
            ));
        };
        (h, p)
    } else {
        match host_port.rsplit_once(':') {
            Some((h, p)) => (
                h,
                p.parse::<u16>()
                    .map_err(|_| WardError::runtime("net", format!("invalid port '{}'", p)))?,
            ),
            None => (host_port, default_port),
        }
    };
    if host.is_empty() {
        return Err(WardError::runtime(
            "net",
            format!("invalid host '{}'", host_port),
        ));
    }
    Ok(ParsedUrl {
        scheme: scheme.to_string(),
        host: host.to_string(),
        host_port: host_port.to_string(),
        port,
        path,
    })
}

fn validate_redirect_security(current: &ParsedUrl, next: &ParsedUrl) -> Result<(), WardError> {
    if current.scheme == "https" && next.scheme == "http" {
        return Err(WardError::runtime(
            "net",
            format!(
                "refused insecure HTTPS->HTTP redirect to '{}'",
                next.to_url()
            ),
        ));
    }
    Ok(())
}

fn resolve_redirect_url(base: &ParsedUrl, location: &str) -> Result<ParsedUrl, WardError> {
    let loc = location.trim();
    if loc.is_empty() || loc.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(WardError::runtime(
            "net",
            "invalid redirect Location header",
        ));
    }
    if strip_scheme_prefix(loc, "http://").is_some()
        || strip_scheme_prefix(loc, "https://").is_some()
    {
        return parse_http_url(loc);
    }
    if loc.starts_with("//") {
        return parse_http_url(&format!("{}:{}", base.scheme, loc));
    }
    if loc.contains("://") || has_uri_scheme(loc) {
        return Err(WardError::runtime(
            "net",
            format!("unsupported redirect scheme in '{}'", loc),
        ));
    }
    let next_path = if loc.starts_with('/') {
        loc.to_string()
    } else if loc.starts_with('?') {
        let bare = base.path.split('?').next().unwrap_or("/");
        format!("{}{}", bare, loc)
    } else {
        let bare = base.path.split('?').next().unwrap_or("/");
        let dir = match bare.rfind('/') {
            Some(i) => &bare[..=i],
            None => "/",
        };
        format!("{}{}", dir, loc)
    };
    parse_http_url(&format!(
        "{}://{}{}",
        base.scheme, base.host_port, next_path
    ))
}

fn validate_http_header(name: &str, value: &str) -> Result<(), WardError> {
    if name.is_empty() || name.bytes().any(|b| b <= 0x20 || b >= 0x7f || b == b':') {
        return Err(WardError::runtime(
            "net",
            format!("invalid HTTP header name '{}'", name),
        ));
    }
    if value.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(WardError::runtime(
            "net",
            format!(
                "HTTP header '{}' value must not contain control characters or CRLF",
                name
            ),
        ));
    }
    Ok(())
}

fn find_header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn remaining_deadline(
    deadline: Option<Instant>,
    fallback: Duration,
) -> Result<Duration, WardError> {
    match deadline {
        Some(dl) => match dl.checked_duration_since(Instant::now()) {
            Some(rem) if !rem.is_zero() => Ok(rem),
            _ => Err(WardError::runtime(
                "limit",
                "http request exceeded wall-clock timeout",
            )),
        },
        None => Ok(fallback),
    }
}

fn connect_checked_tcp(
    host: &str,
    port: u16,
    deadline: Option<Instant>,
    fallback_timeout: Duration,
) -> Result<TcpStream, WardError> {
    let literal_ip = host.parse::<std::net::IpAddr>().ok();
    let addrs = (host, port).to_socket_addrs().map_err(|e| {
        WardError::runtime("net", format!("DNS lookup failed for '{}': {}", host, e))
    })?;
    let mut last_err = None;
    for addr in addrs {
        let ip = addr.ip();
        // Block private/loopback/link-local SSRF targets unless that exact literal IP was explicitly allowed.
        if is_disallowed_ssrf_ip(ip) && literal_ip != Some(ip) {
            return Err(WardError::runtime(
                "cap",
                format!(
                    "net.get blocked restricted resolved IP '{}' for host '{}'",
                    ip, host
                ),
            ));
        }
        let remaining = remaining_deadline(deadline, fallback_timeout)?;
        match TcpStream::connect_timeout(&addr, remaining) {
            Ok(s) => return Ok(s),
            Err(e) => last_err = Some(e),
        }
    }
    Err(WardError::runtime(
        "net",
        format!(
            "connect failed for '{}:{}': {}",
            host,
            port,
            last_err.map(|e| e.to_string()).unwrap_or_default()
        ),
    ))
}

fn build_http_request(
    method_up: &str,
    url: &ParsedUrl,
    body: &str,
    content_type: &str,
    extra_headers: &[(String, String)],
) -> String {
    let has_body =
        !body.is_empty() || method_up == "POST" || method_up == "PUT" || method_up == "PATCH";
    let has_header = |target: &str| {
        extra_headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case(target))
    };

    let mut req = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
        method_up, url.path, url.host_port
    );
    if !has_header("accept-encoding") {
        req.push_str("Accept-Encoding: identity\r\n");
    }
    if !has_header("user-agent") {
        req.push_str(&format!(
            "User-Agent: ward/{}\r\n",
            env!("CARGO_PKG_VERSION")
        ));
    }
    for (k, v) in extra_headers {
        if k.eq_ignore_ascii_case("host")
            || k.eq_ignore_ascii_case("connection")
            || k.eq_ignore_ascii_case("content-length")
            || k.eq_ignore_ascii_case("transfer-encoding")
        {
            continue;
        }
        req.push_str(&format!("{}: {}\r\n", k, v));
    }
    if has_body {
        if !has_header("content-type") {
            let ctype = if content_type.is_empty() {
                "text/plain; charset=utf-8"
            } else {
                content_type
            };
            req.push_str(&format!("Content-Type: {}\r\n", ctype));
        }
        req.push_str(&format!("Content-Length: {}\r\n\r\n{}", body.len(), body));
    } else {
        req.push_str("\r\n");
    }
    req
}

fn tls_client_config() -> Result<Arc<rustls::ClientConfig>, WardError> {
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    if let Some(cfg) = CONFIG.get() {
        return Ok(Arc::clone(cfg));
    }
    let root_store = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    // Intentionally use ring over aws-lc-rs so builds stay free of cmake/nasm on all OSes.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| WardError::runtime("net", format!("TLS init failed: {}", e)))?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    let arc = Arc::new(cfg);
    let _ = CONFIG.set(Arc::clone(&arc));
    Ok(arc)
}

fn send_http_request(
    mut stream: TcpStream,
    req_bytes: &[u8],
    max_bytes: u64,
    deadline: Option<Instant>,
    fallback_timeout: Duration,
) -> Result<(Vec<u8>, bool), WardError> {
    let write_timeout = remaining_deadline(deadline, fallback_timeout)?;
    let _ = stream.set_write_timeout(Some(write_timeout));
    stream
        .write_all(req_bytes)
        .map_err(|e| WardError::runtime("net", format!("request write failed: {}", e)))?;
    read_http_response_bytes(
        &mut stream,
        max_bytes,
        deadline,
        fallback_timeout,
        |s, t| {
            let _ = s.set_read_timeout(Some(t));
        },
    )
}

fn send_https_request(
    stream: TcpStream,
    host: &str,
    req_bytes: &[u8],
    max_bytes: u64,
    deadline: Option<Instant>,
    fallback_timeout: Duration,
) -> Result<(Vec<u8>, bool), WardError> {
    let cfg = tls_client_config()?;
    let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|_| WardError::runtime("net", format!("invalid TLS server name '{}'", host)))?;
    let conn = rustls::ClientConnection::new(cfg, server_name)
        .map_err(|e| WardError::runtime("net", format!("TLS handshake setup failed: {}", e)))?;
    let mut tls = rustls::StreamOwned::new(conn, stream);
    let write_timeout = remaining_deadline(deadline, fallback_timeout)?;
    let _ = tls.sock.set_write_timeout(Some(write_timeout));
    let _ = tls.sock.set_read_timeout(Some(write_timeout));
    tls.write_all(req_bytes)
        .map_err(|e| WardError::runtime("net", format!("HTTPS request write failed: {}", e)))?;
    let _ = tls.flush();
    read_http_response_bytes(&mut tls, max_bytes, deadline, fallback_timeout, |s, t| {
        let _ = s.sock.set_read_timeout(Some(t));
    })
}

fn read_http_response_bytes<R: Read>(
    reader: &mut R,
    max_bytes: u64,
    deadline: Option<Instant>,
    fallback_timeout: Duration,
    mut set_timeout: impl FnMut(&mut R, Duration),
) -> Result<(Vec<u8>, bool), WardError> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut saw_unexpected_eof = false;
    loop {
        let rem = remaining_deadline(deadline, fallback_timeout)?;
        set_timeout(reader, rem);
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if (buf.len() as u64).saturating_add(n as u64) > max_bytes {
                    return Err(WardError::runtime(
                        "limit",
                        format!("http.get response exceeded limit ({} bytes)", max_bytes),
                    ));
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            // Some HTTPS servers close TCP without TLS close_notify after sending the full body.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                if find_header_end(&buf).is_some() {
                    saw_unexpected_eof = true;
                    break;
                }
                return Err(WardError::runtime(
                    "net",
                    format!("response read failed: {}", e),
                ));
            }
            Err(e) => {
                return Err(WardError::runtime(
                    "net",
                    format!("response read failed: {}", e),
                ));
            }
        }
    }
    Ok((buf, saw_unexpected_eof))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn decode_chunked(body: &[u8], max_bytes: u64) -> Result<Vec<u8>, WardError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let rest = &body[pos..];
        let line_end = rest.windows(2).position(|w| w == b"\r\n").ok_or_else(|| {
            WardError::runtime("net", "malformed chunked HTTP body: missing CRLF")
        })?;
        let size_line = std::str::from_utf8(&rest[..line_end]).map_err(|_| {
            WardError::runtime("net", "malformed chunked HTTP body: invalid UTF-8 size")
        })?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16).map_err(|_| {
            WardError::runtime(
                "net",
                format!(
                    "malformed chunked HTTP body: invalid chunk size '{}'",
                    size_hex
                ),
            )
        })?;
        pos += line_end + 2;
        if chunk_len == 0 {
            break;
        }
        if chunk_len > body.len().saturating_sub(pos) {
            return Err(WardError::runtime(
                "net",
                "malformed chunked HTTP body: truncated chunk",
            ));
        }
        if (out.len() as u64).saturating_add(chunk_len as u64) > max_bytes {
            return Err(WardError::runtime(
                "limit",
                format!("http.get response exceeded limit ({} bytes)", max_bytes),
            ));
        }
        out.extend_from_slice(&body[pos..pos + chunk_len]);
        pos += chunk_len;
        if body[pos..].starts_with(b"\r\n") {
            pos += 2;
        } else {
            return Err(WardError::runtime(
                "net",
                "malformed chunked HTTP body: missing trailing CRLF",
            ));
        }
    }
    Ok(out)
}

struct ParsedHttpResponse {
    code: i64,
    headers: Vec<(String, String)>,
    body: String,
}

fn parse_http_response(
    buf: &[u8],
    max_bytes: u64,
    method_up: &str,
    saw_unexpected_eof: bool,
) -> Result<ParsedHttpResponse, WardError> {
    let (head_bytes, raw_body) = match find_header_end(buf) {
        Some(idx) => (&buf[..idx], &buf[idx + 4..]),
        None => (buf, &[][..]),
    };
    let head = String::from_utf8_lossy(head_bytes);
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0);

    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }

    let no_body = method_up.eq_ignore_ascii_case("HEAD")
        || matches!(code, 204 | 304)
        || (100..200).contains(&code);
    let body_bytes = if no_body {
        Vec::new()
    } else {
        let is_chunked = headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        });
        if is_chunked {
            decode_chunked(raw_body, max_bytes)?
        } else {
            let _ = saw_unexpected_eof;
            if let Some(cl) = find_header_value(&headers, "content-length") {
                if let Ok(expected_len) = cl.trim().parse::<u64>() {
                    if (raw_body.len() as u64) < expected_len {
                        return Err(WardError::runtime(
                            "net",
                            format!(
                                "truncated HTTP response: got {} of {} bytes",
                                raw_body.len(),
                                expected_len
                            ),
                        ));
                    }
                }
            }
            raw_body.to_vec()
        }
    };
    Ok(ParsedHttpResponse {
        code,
        headers,
        body: String::from_utf8_lossy(&body_bytes).into_owned(),
    })
}

#[cfg(test)]
mod http_tests {
    use super::*;

    #[test]
    fn parse_url_http_https_and_ipv6() {
        let u1 = parse_http_url("https://api.example.com/v1?x=1#frag").unwrap();
        assert_eq!(u1.scheme, "https");
        assert_eq!(u1.host, "api.example.com");
        assert_eq!(u1.port, 443);
        assert_eq!(u1.path, "/v1?x=1");

        let u2 = parse_http_url("http://[::1]:8080").unwrap();
        assert_eq!(u2.scheme, "http");
        assert_eq!(u2.host, "::1");
        assert_eq!(u2.port, 8080);
        assert_eq!(u2.path, "/");

        assert!(parse_http_url("ftp://example.com/").is_err());
        assert!(parse_http_url("https://user:pass@example.com/").is_err());
        assert!(parse_http_url("https://example.com/\r\nX: 1").is_err());
    }

    #[test]
    fn resolve_redirects_handles_relative_and_rejects_bad_schemes() {
        let base = parse_http_url("https://example.com/a/b?q=1").unwrap();
        assert_eq!(
            resolve_redirect_url(&base, "/c").unwrap().to_url(),
            "https://example.com/c"
        );
        assert_eq!(
            resolve_redirect_url(&base, "next").unwrap().to_url(),
            "https://example.com/a/next"
        );
        assert_eq!(
            resolve_redirect_url(&base, "//cdn.example.com/file.js")
                .unwrap()
                .to_url(),
            "https://cdn.example.com/file.js"
        );
        assert!(resolve_redirect_url(&base, "file:///etc/passwd").is_err());
        assert!(resolve_redirect_url(&base, "/bad\r\nHeader: 1").is_err());
    }

    #[test]
    fn decode_chunked_and_parse_response() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX-Test: ok\r\n\r\n5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let resp = parse_http_response(raw, 1024, "GET", false).unwrap();
        assert_eq!(resp.code, 200);
        assert_eq!(find_header_value(&resp.headers, "x-test"), Some("ok"));
        assert_eq!(resp.body, "hello world");

        assert!(decode_chunked(b"5\r\nhi", 1024).is_err());
        assert!(decode_chunked(b"5\r\nhello\r\n0\r\n\r\n", 4).is_err());
        assert!(decode_chunked(b"ffffffffffffffff\r\nx", 1024).is_err());
    }

    #[test]
    fn parse_response_head_and_truncated_eof() {
        let head_chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        let resp = parse_http_response(head_chunked, 1024, "HEAD", true).unwrap();
        assert_eq!(resp.code, 200);
        assert_eq!(resp.body, "");

        let no_content = b"HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n";
        let resp204 = parse_http_response(no_content, 1024, "GET", false).unwrap();
        assert_eq!(resp204.code, 204);
        assert_eq!(resp204.body, "");

        let complete = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        assert_eq!(
            parse_http_response(complete, 1024, "GET", true)
                .unwrap()
                .body,
            "hello"
        );

        let truncated = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort";
        assert!(parse_http_response(truncated, 1024, "GET", true).is_err());
        assert!(parse_http_response(truncated, 1024, "GET", false).is_err());
    }

    #[test]
    fn build_request_blocks_transfer_encoding_smuggling() {
        let url = parse_http_url("https://example.com/submit").unwrap();
        let req = build_http_request(
            "POST",
            &url,
            "abc",
            "text/plain",
            &[
                ("Transfer-Encoding".to_string(), "chunked".to_string()),
                ("Content-Length".to_string(), "999".to_string()),
                ("X-Ok".to_string(), "1".to_string()),
            ],
        );
        let lower = req.to_ascii_lowercase();
        assert!(
            !lower.contains("transfer-encoding:"),
            "smuggled TE header: {req}"
        );
        assert!(lower.contains("content-length: 3\r\n"), "wrong CL: {req}");
        assert!(lower.contains("x-ok: 1\r\n"), "missing safe header: {req}");
    }

    #[test]
    fn parse_url_and_redirect_case_insensitive_scheme_and_block_non_http() {
        let u = parse_http_url("HTTPS://example.com/path").unwrap();
        assert_eq!(u.scheme, "https");
        assert_eq!(u.port, 443);

        assert_eq!(
            resolve_redirect_url(&u, "HTTP://example.com/next")
                .unwrap()
                .to_url(),
            "http://example.com/next"
        );
        assert!(resolve_redirect_url(&u, "MAILTO:a@b.com").is_err());
        assert!(resolve_redirect_url(&u, "JAVASCRIPT:alert(1)").is_err());
        assert!(resolve_redirect_url(&u, "http:relative").is_err());
    }

    #[test]
    fn http_redirect_303_strips_content_type_from_extra_headers() {
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            for i in 0..2 {
                let (mut s, _) = listener.accept().unwrap();
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).unwrap();
                let req = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                if i == 0 {
                    assert!(req.starts_with("post "));
                    let resp = "HTTP/1.1 303 See Other\r\nLocation: /done\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    s.write_all(resp.as_bytes()).unwrap();
                } else {
                    assert!(req.starts_with("get "));
                    assert!(
                        !req.contains("content-type:"),
                        "content-type leaked on 303 GET: {req}"
                    );
                    let resp =
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                    s.write_all(resp.as_bytes()).unwrap();
                }
            }
        });

        let decls = vec![CapDecl {
            cap: Cap::NetGet("127.0.0.1".to_string()),
        }];
        let fx = Effects::from_decls(&decls, false, 5000).unwrap();
        let res = fx
            .http_request_with_headers(
                "POST",
                &format!("http://127.0.0.1:{}/submit", port),
                "{\"a\":1}",
                "",
                &[("Content-Type", "application/json")],
                Some(5000),
            )
            .unwrap();
        handle.join().unwrap();
        assert!(res.ok);
        assert_eq!(res.stdout, "ok");
    }

    #[test]
    fn http_slow_trickle_respects_wall_clock_deadline() {
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n");
            for _ in 0..20 {
                thread::sleep(Duration::from_millis(80));
                if s.write_all(b"x").is_err() {
                    break;
                }
            }
        });

        let decls = vec![CapDecl {
            cap: Cap::NetGet("127.0.0.1".to_string()),
        }];
        let fx = Effects::from_decls(&decls, false, 5000).unwrap();
        let start = Instant::now();
        let err = fx
            .http_request_with_timeout(
                "GET",
                &format!("http://127.0.0.1:{}/slow", port),
                "",
                "",
                Some(250),
            )
            .err()
            .expect("slow trickle must time out at wall-clock deadline");
        assert!(start.elapsed() < Duration::from_millis(1200));
        assert!(matches!(err.kind, "limit" | "net"));
        handle.join().unwrap();
    }

    #[test]
    fn header_validation_rejects_crlf_and_bad_names() {
        assert!(validate_http_header("X-Custom", "value").is_ok());
        assert!(validate_http_header("X-Bad\r\nName", "v").is_err());
        assert!(validate_http_header("X-Bad:Name", "v").is_err());
        assert!(validate_http_header("X-Ok", "bad\r\nInjected: 1").is_err());
        assert!(validate_http_header("", "v").is_err());
    }

    #[test]
    fn http_client_follows_redirect_and_checks_cap_on_target_host() {
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            for i in 0..2 {
                let (mut s, _) = listener.accept().unwrap();
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf);
                if i == 0 {
                    let resp = "HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    s.write_all(resp.as_bytes()).unwrap();
                } else {
                    let resp = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n7\r\narrived\r\n0\r\n\r\n";
                    s.write_all(resp.as_bytes()).unwrap();
                }
            }
        });

        let decls = vec![CapDecl {
            cap: Cap::NetGet("127.0.0.1".to_string()),
        }];
        let fx = Effects::from_decls(&decls, false, 5000).unwrap();
        let res = fx
            .http_request_with_headers(
                "GET",
                &format!("http://127.0.0.1:{}/start", port),
                "",
                "",
                &[("X-Ward-Test", "1")],
                Some(5000),
            )
            .unwrap();
        handle.join().unwrap();
        assert!(res.ok);
        assert_eq!(res.code, 200);
        assert_eq!(res.stdout, "arrived");
    }

    #[test]
    fn http_redirect_denies_ungranted_target_host() {
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf);
            let resp = "HTTP/1.1 302 Found\r\nLocation: https://evil.example.com/secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            s.write_all(resp.as_bytes()).unwrap();
        });

        let decls = vec![CapDecl {
            cap: Cap::NetGet("127.0.0.1".to_string()),
        }];
        let fx = Effects::from_decls(&decls, false, 5000).unwrap();
        let err = fx
            .http_get(&format!("http://127.0.0.1:{}/bounce", port))
            .err()
            .expect("redirect to ungranted host must fail");
        handle.join().unwrap();
        assert_eq!(err.kind, "cap");
        assert!(err.message.contains("evil.example.com"));
    }

    #[test]
    fn http_redirect_strips_sensitive_headers_cross_origin() {
        use std::net::TcpListener;

        let target_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let target_port = target_listener.local_addr().unwrap().port();
        let origin_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin_port = origin_listener.local_addr().unwrap().port();

        let origin_handle = thread::spawn(move || {
            let (mut s, _) = origin_listener.accept().unwrap();
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf);
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{}/dest\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                target_port
            );
            s.write_all(resp.as_bytes()).unwrap();
        });

        let target_handle = thread::spawn(move || {
            let (mut s, _) = target_listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let n = s.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
            assert!(!req.contains("authorization:"), "auth header leaked: {req}");
            assert!(!req.contains("cookie:"), "cookie header leaked: {req}");
            assert!(!req.contains("x-api-key:"), "api key header leaked: {req}");
            assert!(
                !req.contains("x-keep:"),
                "custom header leaked cross-origin: {req}"
            );
            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
            s.write_all(resp.as_bytes()).unwrap();
        });

        let decls = vec![CapDecl {
            cap: Cap::NetGet("127.0.0.1".to_string()),
        }];
        let fx = Effects::from_decls(&decls, false, 5000).unwrap();
        let res = fx
            .http_request_with_headers(
                "GET",
                &format!("http://127.0.0.1:{}/start", origin_port),
                "",
                "",
                &[
                    ("Authorization", "Bearer secret"),
                    ("Cookie", "sid=abc"),
                    ("X-Api-Key", "sk-live-secret"),
                    ("X-Keep", "yes"),
                ],
                Some(5000),
            )
            .unwrap();
        origin_handle.join().unwrap();
        target_handle.join().unwrap();
        assert!(res.ok);
        assert_eq!(res.stdout, "ok");
    }

    #[test]
    fn http_redirect_refuses_https_to_http_downgrade() {
        let https_origin = parse_http_url("https://api.example.com/v1/resource").unwrap();
        let http_target =
            resolve_redirect_url(&https_origin, "http://api.example.com/v1/plain").unwrap();
        let err = validate_redirect_security(&https_origin, &http_target).unwrap_err();
        assert!(
            err.message
                .contains("refused insecure HTTPS->HTTP redirect"),
            "unexpected error: {}",
            err.message
        );
        let cross_host_http =
            resolve_redirect_url(&https_origin, "http://other.example.com/x").unwrap();
        assert!(validate_redirect_security(&https_origin, &cross_host_http).is_err());

        let https_target =
            resolve_redirect_url(&https_origin, "https://other.example.com/ok").unwrap();
        assert!(validate_redirect_security(&https_origin, &https_target).is_ok());

        let http_origin = parse_http_url("http://127.0.0.1:8080/a").unwrap();
        assert!(validate_redirect_security(&http_origin, &https_target).is_ok());
        assert!(validate_redirect_security(&http_origin, &http_target).is_ok());
    }

    #[test]
    fn tls_config_initializes_with_webpki_roots() {
        let cfg = tls_client_config();
        assert!(cfg.is_ok());
    }

    #[test]
    fn dry_run_empty_list_note_warns_about_loop_bodies() {
        let note = dry_run_empty_list_note("fs.list(\".\")");
        assert!(note.contains("[dry-run] fs.list(\".\")"));
        assert!(note.contains("[]"));
        assert!(note.contains("mocked empty"));
        assert!(note.contains("loop-body side effects not previewed"));

        let glob_note = dry_run_empty_list_note("fs.glob(\".\", \"*.tmp\")");
        assert!(glob_note.contains("[dry-run] fs.glob(\".\", \"*.tmp\")"));
        assert!(glob_note.contains("loop-body side effects not previewed"));
    }
}
