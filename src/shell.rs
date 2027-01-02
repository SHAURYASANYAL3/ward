//! Interactive shell engine for Ward's REPL mode (zero external dependencies).
//!
//! Supports:
//! - Pipelines (`|`), redirections (`>`, `>>`, `<`, `2>`, `2>>`, `2>&1`)
//! - Command chaining (`;`, `&&`, `||`) and exit-code variables (`$?`, `$LASTEXITCODE`)
//! - Quoting (`'...'`, `"..."`), escaping, `$env:VAR` / `$VAR` expansion, globbing (`*`, `?`, `**`)
//! - Safe handling of Windows paths with spaces and literal brackets (e.g. `[videoId]`)
//! - Arbitrary executables on PATH (with interactive TUI passthrough when unpiped)
//! - Structured object pipeline (`Where-Object`, `Select-Object`, `Sort-Object`, `Format-Table`,
//!   `ConvertFrom-Json`, `ConvertTo-Json`)
//! - Windows admin primitives (`sysinfo`, `ps`, `services`, `tasks`, `eventlog`, `reg-get`,
//!   `ports`, `drives`, `acl`, `cim`) wrapping native OS tools via direct argv
//! - Aliases, opt-in startup profile (`WARD_PROFILE=1` loads `~/.ward_profile`, or an
//!   explicit path; skipped by default), persistent history (`~/.ward_history`, mode 0600
//!   on Unix), background jobs (`&`, `jobs`, `kill`, `fg`, `wait`), and `.ps1` interop.
//!
//! Note: Interactive shell commands execute with the user's OS privileges, just like
//! PowerShell or bash. Capability headers and `--dry-run` apply to Ward scripts (`ward run`/`eval`).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use crate::effects::which_bin;
use crate::json;
use crate::vm::Value;

const MAX_CMD_SUBST_DEPTH: usize = 8;

#[derive(Clone, Debug)]
enum RedirKind {
    StdoutTrunc,
    StdoutAppend,
    Stdin,
    Heredoc,
    StderrTrunc,
    StderrAppend,
    StderrToStdout,
}

#[derive(Clone, Debug)]
struct Redir {
    kind: RedirKind,
    target: String,
}

#[derive(Clone, Debug)]
struct SimpleCmd {
    args: Vec<String>,
    redirs: Vec<Redir>,
}

#[derive(Clone, Debug)]
struct Pipeline {
    cmds: Vec<SimpleCmd>,
    background: bool,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum ChainOp {
    Seq,
    And,
    Or,
}

#[derive(Clone, Debug)]
struct RawToken {
    text: String,
    quoted: bool,
}

pub struct Job {
    pub id: usize,
    pub pid: u32,
    pub command: String,
    pub stopped: bool,
    child: Child,
}

pub struct ShellState {
    pub last_exit_code: i32,
    pub last_ok: bool,
    pub pipe_status: Vec<i32>,
    pub color: bool,
    pub aliases: HashMap<String, String>,
    pub completions: HashMap<String, Vec<String>>,
    pub history: Vec<String>,
    pub jobs: Vec<Job>,
    next_job_id: usize,
    cmd_subst_depth: usize,
    history_path: Option<PathBuf>,
    profile_path: Option<PathBuf>,
}

fn default_completions() -> HashMap<String, Vec<String>> {
    let mut m = HashMap::new();
    m.insert(
        "git".to_string(),
        vec![
            "add",
            "branch",
            "checkout",
            "clone",
            "commit",
            "diff",
            "fetch",
            "init",
            "log",
            "merge",
            "pull",
            "push",
            "rebase",
            "remote",
            "reset",
            "restore",
            "show",
            "stash",
            "status",
            "switch",
            "tag",
            "--help",
            "--version",
        ]
        .into_iter()
        .map(String::from)
        .collect(),
    );
    m.insert(
        "cargo".to_string(),
        vec![
            "add",
            "bench",
            "build",
            "check",
            "clean",
            "clippy",
            "doc",
            "fmt",
            "init",
            "install",
            "new",
            "publish",
            "run",
            "search",
            "test",
            "update",
            "--release",
            "--all-targets",
            "--help",
            "--version",
        ]
        .into_iter()
        .map(String::from)
        .collect(),
    );
    m.insert(
        "docker".to_string(),
        vec![
            "build",
            "compose",
            "exec",
            "images",
            "inspect",
            "logs",
            "network",
            "ps",
            "pull",
            "push",
            "restart",
            "rm",
            "rmi",
            "run",
            "start",
            "stop",
            "system",
            "volume",
            "--help",
            "--version",
        ]
        .into_iter()
        .map(String::from)
        .collect(),
    );
    m
}

impl ShellState {
    pub fn new(color: bool) -> Self {
        let home = env::var_os("USERPROFILE")
            .or_else(|| env::var_os("HOME"))
            .map(PathBuf::from);
        let history_path = home.as_ref().map(|h| h.join(".ward_history"));
        let profile_path = home.as_ref().map(|h| h.join(".ward_profile"));
        let mut history = Vec::new();
        if let Some(ref hp) = history_path {
            if let Ok(content) = fs::read_to_string(hp) {
                for line in content.lines() {
                    if !line.trim().is_empty() {
                        history.push(line.to_string());
                    }
                }
            }
        }
        Self {
            last_exit_code: 0,
            last_ok: true,
            pipe_status: Vec::new(),
            color,
            aliases: HashMap::new(),
            completions: default_completions(),
            history,
            jobs: Vec::new(),
            next_job_id: 1,
            cmd_subst_depth: 0,
            history_path,
            profile_path,
        }
    }

    /// Loads the interactive startup profile. Profile execution is opt-in:
    /// set `WARD_PROFILE=1` to run `~/.ward_profile`, or set `WARD_PROFILE` to
    /// an explicit path. Without it no file is executed on startup.
    pub fn load_profile(&mut self) {
        let Some(flag) = env::var_os("WARD_PROFILE") else {
            return;
        };
        let flag_s = flag.to_string_lossy();
        let flag_trim = flag_s.trim();
        if flag_trim.is_empty()
            || matches!(
                flag_trim.to_ascii_lowercase().as_str(),
                "0" | "false" | "no" | "off"
            )
        {
            return;
        }
        let path = if matches!(
            flag_trim.to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        ) {
            let Some(path) = self.profile_path.clone() else {
                return;
            };
            path
        } else {
            PathBuf::from(flag_trim)
        };
        if let Ok(text) = fs::read_to_string(&path) {
            for line in text.trim_start_matches('\u{feff}').lines() {
                let t = line.trim();
                if t.is_empty() || t.starts_with('#') {
                    continue;
                }
                let _ = self.exec_line(t);
            }
        }
    }

    pub fn record_history(&mut self, line: &str) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return;
        }
        if self.history.last().is_some_and(|l| l == trimmed) {
            return;
        }
        self.history.push(trimmed.to_string());
        if self.history.len() > 2000 {
            let drain = self.history.len() - 2000;
            self.history.drain(0..drain);
        }
        if let Some(ref hp) = self.history_path {
            let mut opts = fs::OpenOptions::new();
            opts.create(true).append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            if let Ok(mut f) = opts.open(hp) {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
                }
                let _ = writeln!(f, "{trimmed}");
            }
        }
    }

    pub fn err(&self, msg: &dyn std::fmt::Display) {
        if self.color {
            eprintln!("\x1b[1;31merror:\x1b[0m {msg}");
        } else {
            eprintln!("error: {msg}");
        }
    }

    /// Completes a command name, alias, registered subcommand/flag, or filesystem path prefix.
    pub fn complete(&self, prefix: &str) -> Vec<String> {
        let mut out = Vec::new();
        let has_space = prefix.contains(' ');
        if !has_space {
            for name in BUILTIN_NAMES {
                if name.starts_with(prefix) {
                    out.push((*name).to_string());
                }
            }
            for k in self.aliases.keys() {
                if k.starts_with(prefix) {
                    out.push(k.clone());
                }
            }
        }
        let target = if has_space {
            prefix.rsplit(' ').next().unwrap_or("")
        } else {
            prefix
        };
        if has_space {
            if let Some(cmd) = prefix.split_whitespace().next() {
                if let Some(items) = self.completions.get(&cmd.to_ascii_lowercase()) {
                    for item in items {
                        if item.starts_with(target) {
                            out.push(item.clone());
                        }
                    }
                }
            }
        }
        let (dir_str, file_prefix) = match target.rfind(['/', '\\']) {
            Some(i) => (&target[..=i], &target[i + 1..]),
            None => (".", target),
        };
        if let Ok(entries) = fs::read_dir(dir_str) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name
                    .to_ascii_lowercase()
                    .starts_with(&file_prefix.to_ascii_lowercase())
                {
                    let full = if dir_str == "." {
                        name
                    } else {
                        format!("{dir_str}{name}")
                    };
                    out.push(full);
                }
            }
        }
        out.sort();
        out.dedup();
        out
    }

    /// Returns matching history entries (most recent first).
    pub fn search_history(&self, query: &str) -> Vec<String> {
        let q = query.to_ascii_lowercase();
        self.history
            .iter()
            .rev()
            .filter(|h| h.to_ascii_lowercase().contains(&q))
            .take(20)
            .cloned()
            .collect()
    }

    /// Reaps any completed background jobs and reports their exit status.
    pub fn reap_jobs(&mut self) {
        let mut still_running = Vec::new();
        for mut job in self.jobs.drain(..) {
            match job.child.try_wait() {
                Ok(Some(status)) => {
                    println!(
                        "[job {}] done (exit {}): {}",
                        job.id,
                        status.code().unwrap_or(-1),
                        job.command
                    );
                }
                Ok(None) => still_running.push(job),
                Err(_) => {}
            }
        }
        self.jobs = still_running;
    }

    /// Reaps finished background jobs and terminates/reaps any still-running ones.
    /// Returns the number of active jobs that were terminated.
    pub fn cleanup_jobs(&mut self) -> usize {
        let mut killed = 0;
        for mut job in self.jobs.drain(..) {
            match job.child.try_wait() {
                Ok(Some(_)) => {}
                _ => {
                    terminate_job(&mut job);
                    killed += 1;
                }
            }
        }
        killed
    }

    /// Executes a shell line. Returns `Ok(true)` if handled as a shell command/pipeline,
    /// or `Ok(false)` if the line looks like a Ward expression/statement (no shell operators
    /// and first word is not a shell builtin, alias, or executable on PATH).
    pub fn exec_line(&mut self, line: &str) -> Result<bool, String> {
        self.reap_jobs();
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return Ok(true);
        }

        // Fast check: let caller handle Ward statements unless shell operators are present
        // or command matches a shell builtin/alias/external executable.
        if !self.should_handle_as_shell(trimmed) {
            return Ok(false);
        }

        let (header, mut heredocs) = extract_heredocs(trimmed)?;
        let segments = split_chain_segments(&header)?;
        if segments.is_empty() {
            return Ok(true);
        }

        for (prev_op, seg) in segments {
            let should_run = match prev_op {
                None | Some(ChainOp::Seq) => true,
                Some(ChainOp::And) => self.last_ok,
                Some(ChainOp::Or) => !self.last_ok,
            };
            if !should_run {
                let skipped_heredocs = scan_heredoc_specs(&seg).len();
                for _ in 0..skipped_heredocs {
                    let _ = heredocs.pop_front();
                }
                continue;
            }
            for item in parse_segment_pipelines(&seg, &mut heredocs, self)? {
                self.exec_pipeline(item)?;
            }
        }
        Ok(true)
    }

    fn should_handle_as_shell(&self, trimmed: &str) -> bool {
        if trimmed.starts_with("let ")
            || trimmed.starts_with("mut ")
            || trimmed.starts_with("fn ")
            || trimmed.starts_with("if ")
            || trimmed.starts_with("for ")
            || trimmed.starts_with("while ")
            || trimmed.starts_with("try ")
            || trimmed.starts_with("allow ")
            || trimmed.starts_with("import ")
            || trimmed.starts_with("return ")
            || trimmed.starts_with("print(")
        {
            return false;
        }
        let first = first_word(trimmed);
        if first.is_empty() {
            return false;
        }
        let lc = first.to_ascii_lowercase();
        let is_builtin = BUILTIN_NAMES.iter().any(|b| b.eq_ignore_ascii_case(&lc));
        let is_alias = self.aliases.contains_key(first);
        let is_known_shell_cmd = is_builtin
            || is_alias
            || (first.ends_with(".ps1") && Path::new(first).exists())
            || first.starts_with('$')
            || which_bin(first).is_some()
            || Path::new(first).is_file();

        // Grammar-first routing: attempt to parse as Ward before falling back to shell.
        if let Some(is_bare_var) = classify_ward_parse(trimmed) {
            if is_bare_var {
                return is_known_shell_cmd;
            }
            // Allow simple `<builtin> (> | >> | <) <target>` redirects like `ls > out.txt`.
            if is_builtin && is_simple_builtin_redir(trimmed) {
                return true;
            }
            return false;
        }

        if has_unquoted_shell_op(trimmed) {
            return true;
        }
        is_known_shell_cmd
    }

    fn set_status(&mut self, code: i32) {
        self.last_exit_code = code;
        self.last_ok = code == 0;
        self.pipe_status = vec![code];
    }

    fn set_pipeline_status(&mut self, statuses: Vec<i32>) {
        let code = statuses.last().copied().unwrap_or(0);
        self.last_exit_code = code;
        self.last_ok = code == 0;
        self.pipe_status = statuses;
    }

    fn exec_capture_stdout(&mut self, cmd: &str) -> Result<String, String> {
        if self.cmd_subst_depth >= MAX_CMD_SUBST_DEPTH {
            return Err(format!(
                "command substitution nesting exceeds limit ({MAX_CMD_SUBST_DEPTH})"
            ));
        }
        let saved_code = self.last_exit_code;
        let saved_ok = self.last_ok;
        let saved_pipe = std::mem::take(&mut self.pipe_status);
        self.cmd_subst_depth += 1;

        let result = (|| -> Result<String, String> {
            let (header, mut heredocs) = extract_heredocs(cmd)?;
            let segments = split_chain_segments(&header)?;
            let mut captured = Vec::new();
            for (prev_op, seg) in segments {
                let should_run = match prev_op {
                    None | Some(ChainOp::Seq) => true,
                    Some(ChainOp::And) => self.last_ok,
                    Some(ChainOp::Or) => !self.last_ok,
                };
                if !should_run {
                    let skipped_heredocs = scan_heredoc_specs(&seg).len();
                    for _ in 0..skipped_heredocs {
                        let _ = heredocs.pop_front();
                    }
                    continue;
                }
                for pipeline in parse_segment_pipelines(&seg, &mut heredocs, self)? {
                    let mut stage_in = Vec::new();
                    let n = pipeline.cmds.len();
                    for (idx, scmd) in pipeline.cmds.iter().enumerate() {
                        if scmd.args.is_empty() {
                            continue;
                        }
                        let mut cur_in = std::mem::take(&mut stage_in);
                        for r in &scmd.redirs {
                            match r.kind {
                                RedirKind::Stdin => {
                                    cur_in = fs::read(&r.target).map_err(|e| {
                                        format!("cannot open '{}' for input: {}", r.target, e)
                                    })?;
                                }
                                RedirKind::Heredoc => {
                                    cur_in = r.target.as_bytes().to_vec();
                                }
                                _ => {}
                            }
                        }
                        let merge_stderr = scmd
                            .redirs
                            .iter()
                            .any(|r| matches!(r.kind, RedirKind::StderrToStdout));
                        let (_code, mut out, mut err) =
                            self.exec_stage(&scmd.args, &cur_in, false)?;
                        if merge_stderr {
                            out.extend_from_slice(&err);
                            err.clear();
                        }
                        let mut stdout_redirected = false;
                        let mut stderr_redirected = false;
                        for r in &scmd.redirs {
                            match r.kind {
                                RedirKind::StdoutTrunc => {
                                    write_target(&r.target, &out, false)?;
                                    stdout_redirected = true;
                                }
                                RedirKind::StdoutAppend => {
                                    write_target(&r.target, &out, true)?;
                                    stdout_redirected = true;
                                }
                                RedirKind::StderrTrunc => {
                                    write_target(&r.target, &err, false)?;
                                    stderr_redirected = true;
                                }
                                RedirKind::StderrAppend => {
                                    write_target(&r.target, &err, true)?;
                                    stderr_redirected = true;
                                }
                                RedirKind::Stdin
                                | RedirKind::Heredoc
                                | RedirKind::StderrToStdout => {}
                            }
                        }
                        if !stderr_redirected && !err.is_empty() {
                            let _ = io::stderr().write_all(&err);
                            let _ = io::stderr().flush();
                        }
                        if !stdout_redirected {
                            if idx + 1 < n {
                                stage_in = out;
                            } else {
                                captured.extend_from_slice(&out);
                            }
                        }
                    }
                }
            }
            let s = String::from_utf8_lossy(&captured).into_owned();
            Ok(s.trim_end_matches(['\r', '\n']).to_string())
        })();

        self.cmd_subst_depth -= 1;
        self.last_exit_code = saved_code;
        self.last_ok = saved_ok;
        self.pipe_status = saved_pipe;
        result
    }

    fn exec_pipeline(&mut self, pipeline: Pipeline) -> Result<(), String> {
        if pipeline.cmds.is_empty() {
            return Ok(());
        }

        // Single unpiped command with background `&`
        if pipeline.background && pipeline.cmds.len() == 1 {
            let cmd = &pipeline.cmds[0];
            if cmd.args.is_empty() {
                return Ok(());
            }
            let expanded = self.expand_alias(&cmd.args);
            let bin = &expanded[0];
            let args = &expanded[1..];
            let mut proc_cmd = build_external_command(bin, args);
            proc_cmd
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            #[cfg(unix)]
            {
                use std::os::unix::process::CommandExt;
                proc_cmd.process_group(0);
            }
            let child = proc_cmd
                .spawn()
                .map_err(|e| format!("failed to spawn background '{bin}': {e}"))?;
            let id = self.next_job_id;
            self.next_job_id += 1;
            let pid = child.id();
            let desc = expanded.join(" ");
            println!("[job {id}] started (pid {pid}): {desc}");
            self.jobs.push(Job {
                id,
                pid,
                command: desc,
                stopped: false,
                child,
            });
            self.set_status(0);
            return Ok(());
        }

        // Single unpiped command with NO redirections: allow interactive TUI passthrough for external bins.
        if pipeline.cmds.len() == 1 && pipeline.cmds[0].redirs.is_empty() {
            let cmd = &pipeline.cmds[0];
            if cmd.args.is_empty() {
                return Ok(());
            }
            if let Some(code) = self.try_run_builtin_in_place(&cmd.args)? {
                self.set_status(code);
                return Ok(());
            }
            let expanded = self.expand_alias(&cmd.args);
            let status = build_external_command(&expanded[0], &expanded[1..])
                .stdin(Stdio::inherit())
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit())
                .status()
                .map_err(|e| format!("{}: {}", expanded[0], e))?;
            self.set_status(status.code().unwrap_or(1));
            return Ok(());
        }

        // Single external command with redirections: stream directly via OS handles (no full buffering).
        if pipeline.cmds.len() == 1 && !pipeline.cmds[0].args.is_empty() {
            let cmd = &pipeline.cmds[0];
            let expanded = self.expand_alias(&cmd.args);
            let lc = expanded[0].to_ascii_lowercase();
            let is_builtin = BUILTIN_NAMES.iter().any(|b| b.eq_ignore_ascii_case(&lc));
            if !is_builtin {
                let code =
                    exec_single_external_streaming(&expanded[0], &expanded[1..], &cmd.redirs)?;
                self.set_status(code);
                return Ok(());
            }
        }

        // Multi-stage external-only pipeline: stream via kernel OS pipes (no full buffering).
        if pipeline.cmds.len() > 1 {
            let expanded_stages: Vec<(Vec<String>, &[Redir])> = pipeline
                .cmds
                .iter()
                .filter(|c| !c.args.is_empty())
                .map(|c| (self.expand_alias(&c.args), c.redirs.as_slice()))
                .collect();
            let last_stage = expanded_stages.len().saturating_sub(1);
            let all_external = !expanded_stages.is_empty()
                && expanded_stages
                    .iter()
                    .enumerate()
                    .all(|(i, (args, redirs))| {
                        let lc = args[0].to_ascii_lowercase();
                        !BUILTIN_NAMES.iter().any(|b| b.eq_ignore_ascii_case(&lc))
                            && !redirs.iter().any(|r| {
                                i < last_stage
                                    && matches!(
                                        r.kind,
                                        RedirKind::StdoutTrunc | RedirKind::StdoutAppend
                                    )
                            })
                    })
                && expanded_stages.iter().skip(1).all(|(_, redirs)| {
                    !redirs
                        .iter()
                        .any(|r| matches!(r.kind, RedirKind::Stdin | RedirKind::Heredoc))
                });
            if all_external {
                let statuses = exec_external_pipeline_streaming(&expanded_stages)?;
                self.set_pipeline_status(statuses);
                return Ok(());
            }
        }

        // General pipeline and/or redirection path: pass stdout buffer between stages.
        let mut stdin_data: Vec<u8> = Vec::new();
        let mut statuses: Vec<i32> = Vec::with_capacity(pipeline.cmds.len());
        let n = pipeline.cmds.len();
        for (idx, cmd) in pipeline.cmds.iter().enumerate() {
            if cmd.args.is_empty() {
                continue;
            }
            let is_last = idx + 1 == n;

            // Input redirection or heredoc overrides piped stdin.
            let mut stage_in = std::mem::take(&mut stdin_data);
            for r in &cmd.redirs {
                match r.kind {
                    RedirKind::Stdin => {
                        stage_in = fs::read(&r.target)
                            .map_err(|e| format!("cannot open '{}' for input: {}", r.target, e))?;
                    }
                    RedirKind::Heredoc => {
                        stage_in = r.target.as_bytes().to_vec();
                    }
                    _ => {}
                }
            }

            let merge_stderr = cmd
                .redirs
                .iter()
                .any(|r| matches!(r.kind, RedirKind::StderrToStdout));

            let (code, mut out, err) = self.exec_stage(&cmd.args, &stage_in, false)?;
            statuses.push(code);
            self.last_exit_code = code;
            self.last_ok = code == 0;

            let mut stderr_buf = err;
            if merge_stderr {
                out.extend_from_slice(&stderr_buf);
                stderr_buf.clear();
            }

            let mut stdout_redirected = false;
            let mut stderr_redirected = false;

            for r in &cmd.redirs {
                match r.kind {
                    RedirKind::StdoutTrunc => {
                        write_target(&r.target, &out, false)?;
                        stdout_redirected = true;
                    }
                    RedirKind::StdoutAppend => {
                        write_target(&r.target, &out, true)?;
                        stdout_redirected = true;
                    }
                    RedirKind::StderrTrunc => {
                        write_target(&r.target, &stderr_buf, false)?;
                        stderr_redirected = true;
                    }
                    RedirKind::StderrAppend => {
                        write_target(&r.target, &stderr_buf, true)?;
                        stderr_redirected = true;
                    }
                    RedirKind::Stdin | RedirKind::Heredoc | RedirKind::StderrToStdout => {}
                }
            }

            if !stderr_redirected && !stderr_buf.is_empty() {
                let _ = io::stderr().write_all(&stderr_buf);
                let _ = io::stderr().flush();
            }

            if is_last {
                if !stdout_redirected && !out.is_empty() {
                    let _ = io::stdout().write_all(&out);
                    let _ = io::stdout().flush();
                }
            } else if stdout_redirected {
                stdin_data.clear();
            } else {
                // Fast path: stream directly into the final external stage so huge
                // stdout/stderr never buffer in memory across a builtin -> external pipe.
                let next_args = &pipeline.cmds[idx + 1].args;
                let next_is_final_external = idx + 2 == n
                    && !next_args.is_empty()
                    && !BUILTIN_NAMES
                        .iter()
                        .any(|b| b.eq_ignore_ascii_case(&next_args[0]))
                    && !pipeline.cmds[idx + 1].redirs.iter().any(|r| {
                        matches!(
                            r.kind,
                            RedirKind::Stdin
                                | RedirKind::Heredoc
                                | RedirKind::StdoutTrunc
                                | RedirKind::StdoutAppend
                                | RedirKind::StderrTrunc
                                | RedirKind::StderrAppend
                                | RedirKind::StderrToStdout
                        )
                    });
                if next_is_final_external {
                    let mut child_cmd = Command::new(&next_args[0]);
                    child_cmd
                        .args(&next_args[1..])
                        .stdin(Stdio::piped())
                        .stdout(Stdio::inherit())
                        .stderr(Stdio::inherit());
                    if let Ok(mut child) = child_cmd.spawn() {
                        if let Some(mut cin) = child.stdin.take() {
                            let _ = cin.write_all(&out);
                        }
                        let st = child.wait().map_err(|e| format!("wait failed: {e}"))?;
                        let code = st.code().unwrap_or(1);
                        statuses.push(code);
                        self.set_pipeline_status(statuses);
                        return Ok(());
                    }
                }
                stdin_data = out;
            }
        }
        if !statuses.is_empty() {
            self.set_pipeline_status(statuses);
        }
        Ok(())
    }

    fn exec_stage(
        &mut self,
        args: &[String],
        stdin_data: &[u8],
        use_color: bool,
    ) -> Result<(i32, Vec<u8>, Vec<u8>), String> {
        let expanded = self.expand_alias(args);
        let cmd_name = expanded[0].as_str();
        let rest = &expanded[1..];
        let lc = cmd_name.to_ascii_lowercase();

        // Try pure/captured builtins first.
        match lc.as_str() {
            "echo" => {
                let mut s = rest.join(" ");
                s.push('\n');
                return Ok((0, s.into_bytes(), Vec::new()));
            }
            "pwd" => {
                return match env::current_dir() {
                    Ok(d) => Ok((0, format!("{}\n", d.display()).into_bytes(), Vec::new())),
                    Err(e) => Ok((1, Vec::new(), format!("{e}\n").into_bytes())),
                };
            }
            "ls" | "dir" => {
                let target = if rest.is_empty() { "." } else { &rest[0] };
                return Ok(builtin_ls(target, use_color));
            }
            "cat" | "type" => {
                if rest.is_empty() {
                    return Ok((0, stdin_data.to_vec(), Vec::new()));
                }
                let mut out = Vec::new();
                for path in rest {
                    match fs::read(path) {
                        Ok(bytes) => out.extend_from_slice(&bytes),
                        Err(e) => {
                            return Ok((1, out, format!("cat: {path}: {e}\n").into_bytes()));
                        }
                    }
                }
                return Ok((0, out, Vec::new()));
            }
            "head" => {
                let n = parse_count_flag(rest, 10);
                let text = String::from_utf8_lossy(stdin_data);
                let input = if let Some(file) = first_non_flag_arg(rest) {
                    fs::read_to_string(file).map_err(|e| format!("head: {file}: {e}"))?
                } else {
                    text.into_owned()
                };
                let mut out = String::new();
                for line in input.lines().take(n) {
                    out.push_str(line);
                    out.push('\n');
                }
                return Ok((0, out.into_bytes(), Vec::new()));
            }
            "tail" => {
                let n = parse_count_flag(rest, 10);
                let text = String::from_utf8_lossy(stdin_data);
                let input = if let Some(file) = first_non_flag_arg(rest) {
                    fs::read_to_string(file).map_err(|e| format!("tail: {file}: {e}"))?
                } else {
                    text.into_owned()
                };
                let lines: Vec<&str> = input.lines().collect();
                let start = lines.len().saturating_sub(n);
                let mut out = String::new();
                for line in &lines[start..] {
                    out.push_str(line);
                    out.push('\n');
                }
                return Ok((0, out.into_bytes(), Vec::new()));
            }
            "grep" | "findstr" => {
                let case_insensitive = rest.iter().any(|a| a == "-i" || a == "/i");
                let pos: Vec<&String> = rest.iter().filter(|a| !a.starts_with('-')).collect();
                if pos.is_empty() {
                    return Ok((
                        1,
                        Vec::new(),
                        b"usage: grep [-i] <pattern> [file]\n".to_vec(),
                    ));
                }
                let pat = if case_insensitive {
                    pos[0].to_ascii_lowercase()
                } else {
                    pos[0].clone()
                };
                let input = if pos.len() > 1 {
                    fs::read_to_string(pos[1]).map_err(|e| format!("grep: {}: {e}", pos[1]))?
                } else {
                    String::from_utf8_lossy(stdin_data).into_owned()
                };
                let mut out = String::new();
                for line in input.lines() {
                    let hay = if case_insensitive {
                        line.to_ascii_lowercase()
                    } else {
                        line.to_string()
                    };
                    if hay.contains(&pat) {
                        out.push_str(line);
                        out.push('\n');
                    }
                }
                let code = if out.is_empty() { 1 } else { 0 };
                return Ok((code, out.into_bytes(), Vec::new()));
            }
            "wc" => {
                let input = if let Some(file) = first_non_flag_arg(rest) {
                    fs::read_to_string(file).map_err(|e| format!("wc: {file}: {e}"))?
                } else {
                    String::from_utf8_lossy(stdin_data).into_owned()
                };
                let lines = input.lines().count();
                let words = input.split_whitespace().count();
                let bytes = input.len();
                let s = if rest.iter().any(|a| a == "-l") {
                    format!("{lines}\n")
                } else if rest.iter().any(|a| a == "-w") {
                    format!("{words}\n")
                } else {
                    format!("{lines:>8} {words:>8} {bytes:>8}\n")
                };
                return Ok((0, s.into_bytes(), Vec::new()));
            }
            "sort" => {
                let desc = rest.iter().any(|a| a == "-r");
                let input = String::from_utf8_lossy(stdin_data);
                let mut lines: Vec<&str> = input.lines().collect();
                lines.sort_by_key(|a| a.to_ascii_lowercase());
                if desc {
                    lines.reverse();
                }
                let mut out = lines.join("\n");
                if !lines.is_empty() {
                    out.push('\n');
                }
                return Ok((0, out.into_bytes(), Vec::new()));
            }
            "uniq" => {
                let input = String::from_utf8_lossy(stdin_data);
                let mut out = String::new();
                let mut prev: Option<&str> = None;
                for line in input.lines() {
                    if prev != Some(line) {
                        out.push_str(line);
                        out.push('\n');
                        prev = Some(line);
                    }
                }
                return Ok((0, out.into_bytes(), Vec::new()));
            }
            "which" => {
                if rest.is_empty() {
                    return Ok((1, Vec::new(), b"usage: which <cmd>\n".to_vec()));
                }
                return match which_bin(&rest[0]) {
                    Some(p) => Ok((0, format!("{p}\n").into_bytes(), Vec::new())),
                    None => Ok((
                        1,
                        Vec::new(),
                        format!("which: '{}' not found in PATH\n", rest[0]).into_bytes(),
                    )),
                };
            }
            "env" => {
                let mut vars: Vec<(String, String)> = env::vars().collect();
                vars.sort_by(|a, b| a.0.cmp(&b.0));
                let mut out = String::new();
                for (k, v) in vars {
                    out.push_str(&format!("{k}={v}\n"));
                }
                return Ok((0, out.into_bytes(), Vec::new()));
            }
            "convertfrom-json" | "from-json" => {
                let input = String::from_utf8_lossy(stdin_data);
                return match json::parse(input.trim()) {
                    Ok(val) => Ok((
                        0,
                        format!("{}\n", json::stringify(&val)).into_bytes(),
                        Vec::new(),
                    )),
                    Err(e) => Ok((1, Vec::new(), format!("{e}\n").into_bytes())),
                };
            }
            "convertto-json" | "to-json" => {
                let input = String::from_utf8_lossy(stdin_data);
                let trimmed = input.trim();
                if let Ok(val) = json::parse(trimmed) {
                    return Ok((
                        0,
                        format!("{}\n", json::stringify(&val)).into_bytes(),
                        Vec::new(),
                    ));
                }
                let lines: Vec<Value> = input.lines().map(|l| Value::Str(l.to_string())).collect();
                return Ok((
                    0,
                    format!("{}\n", json::stringify(&Value::List(lines))).into_bytes(),
                    Vec::new(),
                ));
            }
            "where-object" | "where-obj" => {
                return Ok(builtin_where_object(stdin_data, rest));
            }
            "select-object" | "select-obj" => {
                return Ok(builtin_select_object(stdin_data, rest));
            }
            "sort-object" | "sort-obj" => {
                return Ok(builtin_sort_object(stdin_data, rest));
            }
            "format-table" | "ft" => {
                return Ok(builtin_format_table(stdin_data));
            }
            "history" => {
                let mut out = String::new();
                for (i, h) in self.history.iter().enumerate() {
                    out.push_str(&format!("{:>4}  {h}\n", i + 1));
                }
                return Ok((0, out.into_bytes(), Vec::new()));
            }
            "search" => {
                let q = rest.join(" ");
                let mut out = String::new();
                for h in self.search_history(&q) {
                    out.push_str(&h);
                    out.push('\n');
                }
                return Ok((0, out.into_bytes(), Vec::new()));
            }
            "complete" => {
                if rest.first().map(|s| s.as_str()) == Some("--set") {
                    if rest.len() < 3 || rest[1].trim().is_empty() {
                        return Ok((
                            1,
                            Vec::new(),
                            b"usage: complete --set <cmd> <word1> [word2 ...]\n".to_vec(),
                        ));
                    }
                    let cmd = rest[1].to_ascii_lowercase();
                    let words: Vec<String> = rest[2..].to_vec();
                    self.completions.insert(cmd, words);
                    return Ok((0, Vec::new(), Vec::new()));
                }
                if rest.first().map(|s| s.as_str()) == Some("--list") {
                    let mut keys: Vec<&String> = self.completions.keys().collect();
                    keys.sort();
                    let mut out = String::new();
                    for k in keys {
                        out.push_str(&format!("{k}: {}\n", self.completions[k].join(" ")));
                    }
                    return Ok((0, out.into_bytes(), Vec::new()));
                }
                let pref = if rest.len() == 1
                    && self.completions.contains_key(&rest[0].to_ascii_lowercase())
                {
                    format!("{} ", rest[0])
                } else {
                    rest.join(" ")
                };
                let mut out = String::new();
                for c in self.complete(&pref) {
                    out.push_str(&c);
                    out.push('\n');
                }
                return Ok((0, out.into_bytes(), Vec::new()));
            }
            "sysinfo" | "ps" | "get-process" | "services" | "get-service" | "tasks"
            | "get-scheduledtask" | "eventlog" | "reg-get" | "reg-list" | "ports" | "drives"
            | "get-psdrive" | "acl" | "cim" | "wmi" => {
                return Ok(run_os_primitive(&lc, rest));
            }
            "help" => {
                return Ok((0, help_text().into_bytes(), Vec::new()));
            }
            "man" => {
                let topic = rest.first().map(|s| s.as_str()).unwrap_or("");
                return Ok((0, man_text(topic).into_bytes(), Vec::new()));
            }
            _ => {}
        }

        // Fall back to external executable with piped stdio.
        let mut proc_cmd = build_external_command(cmd_name, rest);
        proc_cmd
            .stdin(if stdin_data.is_empty() {
                Stdio::null()
            } else {
                Stdio::piped()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = proc_cmd.spawn().map_err(|e| format!("{cmd_name}: {e}"))?;
        if !stdin_data.is_empty() {
            if let Some(mut child_in) = child.stdin.take() {
                let _ = child_in.write_all(stdin_data);
            }
        }
        let out_h = child.stdout.take().map(|mut s| {
            std::thread::spawn(move || {
                let mut b = Vec::new();
                let _ = s.read_to_end(&mut b);
                b
            })
        });
        let err_h = child.stderr.take().map(|mut s| {
            std::thread::spawn(move || {
                let mut b = Vec::new();
                let _ = s.read_to_end(&mut b);
                b
            })
        });
        let out = out_h.and_then(|h| h.join().ok()).unwrap_or_default();
        let err = err_h.and_then(|h| h.join().ok()).unwrap_or_default();
        let status = child.wait().map_err(|e| format!("{cmd_name}: {e}"))?;
        Ok((status.code().unwrap_or(1), out, err))
    }

    fn try_run_builtin_in_place(&mut self, args: &[String]) -> Result<Option<i32>, String> {
        let expanded = self.expand_alias(args);
        let cmd = expanded[0].as_str();
        let rest = &expanded[1..];
        let lc = cmd.to_ascii_lowercase();

        match lc.as_str() {
            "cd" => {
                let dest = if rest.is_empty() {
                    env::var("USERPROFILE")
                        .or_else(|_| env::var("HOME"))
                        .unwrap_or_else(|_| ".".to_string())
                } else {
                    rest.join(" ")
                };
                if let Err(e) = env::set_current_dir(&dest) {
                    self.err(&e);
                    return Ok(Some(1));
                }
                Ok(Some(0))
            }
            "mkdir" => {
                if rest.is_empty() {
                    self.err(&"usage: mkdir <dir>");
                    return Ok(Some(1));
                }
                for d in rest {
                    if let Err(e) = fs::create_dir_all(d) {
                        self.err(&e);
                        return Ok(Some(1));
                    }
                }
                Ok(Some(0))
            }
            "touch" => {
                if rest.is_empty() {
                    self.err(&"usage: touch <file>");
                    return Ok(Some(1));
                }
                for f in rest {
                    if let Err(e) = fs::OpenOptions::new().create(true).append(true).open(f) {
                        self.err(&e);
                        return Ok(Some(1));
                    }
                }
                Ok(Some(0))
            }
            "rm" => {
                let recursive = rest.iter().any(|a| a == "-r" || a == "-rf" || a == "-R");
                let targets: Vec<&String> = rest.iter().filter(|a| !a.starts_with('-')).collect();
                if targets.is_empty() {
                    self.err(&"usage: rm [-r] <path>");
                    return Ok(Some(1));
                }
                for t in targets {
                    let p = Path::new(t);
                    let res = match fs::symlink_metadata(p) {
                        Ok(m) if m.is_dir() && recursive => fs::remove_dir_all(p),
                        Ok(m) if m.is_dir() => {
                            Err(io::Error::other("target is a directory (use: rm -r <dir>)"))
                        }
                        Ok(_) => fs::remove_file(p),
                        Err(e) => Err(e),
                    };
                    if let Err(e) = res {
                        self.err(&e);
                        return Ok(Some(1));
                    }
                }
                Ok(Some(0))
            }
            "cp" => {
                if rest.len() != 2 {
                    self.err(&"usage: cp <src> <dst>");
                    return Ok(Some(1));
                }
                if let Err(e) = fs::copy(&rest[0], &rest[1]) {
                    self.err(&e);
                    return Ok(Some(1));
                }
                Ok(Some(0))
            }
            "mv" => {
                if rest.len() != 2 {
                    self.err(&"usage: mv <src> <dst>");
                    return Ok(Some(1));
                }
                if let Err(e) = fs::rename(&rest[0], &rest[1]) {
                    self.err(&e);
                    return Ok(Some(1));
                }
                Ok(Some(0))
            }
            "export" | "set" => {
                if rest.is_empty() {
                    let (code, out, err) =
                        self.exec_stage(&["env".to_string()], &[], self.color)?;
                    let _ = io::stdout().write_all(&out);
                    let _ = io::stderr().write_all(&err);
                    return Ok(Some(code));
                }
                let joined = rest.join(" ");
                if let Some((k, v)) = joined.split_once('=') {
                    let key = k.trim();
                    let val = v.trim();
                    let key_ok = !key.is_empty()
                        && !key.contains('=')
                        && !key.contains('\0')
                        && !key.chars().any(|c| c.is_whitespace());
                    if key_ok && !val.contains('\0') {
                        env::set_var(key, val);
                        return Ok(Some(0));
                    }
                    self.err(&"invalid environment variable name or NUL byte in value");
                    return Ok(Some(1));
                }
                self.err(&"usage: export KEY=VALUE");
                Ok(Some(1))
            }
            "alias" => {
                if rest.is_empty() {
                    let mut keys: Vec<&String> = self.aliases.keys().collect();
                    keys.sort();
                    for k in keys {
                        println!("alias {}='{}'", k, self.aliases[k]);
                    }
                    return Ok(Some(0));
                }
                let joined = rest.join(" ");
                if let Some((k, v)) = joined.split_once('=') {
                    let key = k.trim().to_string();
                    let val = v.trim().to_string();
                    if !key.is_empty() {
                        self.aliases.insert(key, val);
                        return Ok(Some(0));
                    }
                }
                self.err(&"usage: alias name=value");
                Ok(Some(1))
            }
            "unalias" => {
                if rest.is_empty() {
                    self.err(&"usage: unalias <name>");
                    return Ok(Some(1));
                }
                self.aliases.remove(&rest[0]);
                Ok(Some(0))
            }
            "source" | "." => {
                if rest.is_empty() {
                    self.err(&"usage: source <file>");
                    return Ok(Some(1));
                }
                let text = fs::read_to_string(&rest[0])
                    .map_err(|e| format!("source: {}: {e}", rest[0]))?;
                for line in text.trim_start_matches('\u{feff}').lines() {
                    let t = line.trim();
                    if !t.is_empty() && !t.starts_with('#') {
                        let _ = self.exec_line(t);
                    }
                }
                Ok(Some(self.last_exit_code))
            }
            "jobs" => {
                if self.jobs.is_empty() {
                    println!("(no active background jobs)");
                } else {
                    for j in &self.jobs {
                        let state = if j.stopped { "stopped" } else { "running" };
                        println!("[{}] pid {}  {}  {}", j.id, j.pid, state, j.command);
                    }
                }
                Ok(Some(0))
            }
            "bg" => {
                if self.jobs.is_empty() {
                    return Ok(Some(0));
                }
                let target_idx = if let Some(id_s) = rest.first() {
                    let id = id_s.trim_start_matches('%').parse::<usize>().unwrap_or(0);
                    self.jobs.iter().position(|j| j.id == id)
                } else {
                    self.jobs
                        .iter()
                        .rposition(|j| j.stopped)
                        .or_else(|| Some(self.jobs.len() - 1))
                };
                let Some(pos) = target_idx else {
                    self.err(&"no such job");
                    return Ok(Some(1));
                };
                #[cfg(unix)]
                {
                    let job = &mut self.jobs[pos];
                    if job.pid > 0 && job.pid <= i32::MAX as u32 {
                        extern "C" {
                            fn kill(pid: i32, sig: i32) -> i32;
                        }
                        unsafe {
                            kill(-(job.pid as i32), UNIX_SIGCONT);
                        }
                    }
                    job.stopped = false;
                    println!("[{}] pid {}  running  {}", job.id, job.pid, job.command);
                    Ok(Some(0))
                }
                #[cfg(not(unix))]
                {
                    let _ = pos;
                    self.err(&"bg requires Unix TTY job control");
                    Ok(Some(1))
                }
            }
            "kill" => {
                if rest.is_empty() {
                    self.err(&"usage: kill <jobId|pid>");
                    return Ok(Some(1));
                }
                let target = rest[0].trim_start_matches('%');
                let num = match target.parse::<usize>() {
                    Ok(n) => n,
                    Err(_) => {
                        self.err(&"invalid job id or pid");
                        return Ok(Some(1));
                    }
                };
                if let Some(pos) = self.jobs.iter().position(|j| j.id == num) {
                    let mut job = self.jobs.remove(pos);
                    terminate_job(&mut job);
                    println!("[job {}] killed (pid {})", job.id, job.pid);
                    return Ok(Some(0));
                }
                #[cfg(windows)]
                let ok = Command::new("taskkill")
                    .args(["/T", "/F", "/PID", &num.to_string()])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                #[cfg(not(windows))]
                let ok = Command::new("kill")
                    .args(["-TERM", &num.to_string()])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                Ok(Some(if ok { 0 } else { 1 }))
            }
            "wait" | "fg" => {
                if self.jobs.is_empty() {
                    return Ok(Some(0));
                }
                if let Some(id_s) = rest.first() {
                    let id = id_s.trim_start_matches('%').parse::<usize>().unwrap_or(0);
                    if let Some(pos) = self.jobs.iter().position(|j| j.id == id) {
                        let mut job = self.jobs.remove(pos);
                        #[cfg(unix)]
                        let code = wait_foreground_unix(&mut job)?;
                        #[cfg(not(unix))]
                        let code = job
                            .child
                            .wait()
                            .map_err(|e| e.to_string())?
                            .code()
                            .unwrap_or(1);
                        return Ok(Some(code));
                    }
                } else {
                    let mut last = 0;
                    for mut job in self.jobs.drain(..) {
                        #[cfg(unix)]
                        {
                            last = wait_foreground_unix(&mut job)?;
                        }
                        #[cfg(not(unix))]
                        {
                            let st = job.child.wait().map_err(|e| e.to_string())?;
                            last = st.code().unwrap_or(1);
                        }
                    }
                    return Ok(Some(last));
                }
                Ok(Some(0))
            }
            "echo" | "pwd" | "ls" | "dir" | "cat" | "type" | "head" | "tail" | "grep"
            | "findstr" | "wc" | "sort" | "uniq" | "which" | "env" | "convertfrom-json"
            | "from-json" | "convertto-json" | "to-json" | "where-object" | "where-obj"
            | "select-object" | "select-obj" | "sort-object" | "sort-obj" | "format-table"
            | "ft" | "history" | "search" | "complete" | "sysinfo" | "ps" | "get-process"
            | "services" | "get-service" | "tasks" | "get-scheduledtask" | "eventlog"
            | "reg-get" | "reg-list" | "ports" | "drives" | "get-psdrive" | "acl" | "cim"
            | "wmi" | "help" | "man" => {
                let (code, out, err) = self.exec_stage(&expanded, &[], self.color)?;
                if !out.is_empty() {
                    let _ = io::stdout().write_all(&out);
                    let _ = io::stdout().flush();
                }
                if !err.is_empty() {
                    let _ = io::stderr().write_all(&err);
                    let _ = io::stderr().flush();
                }
                Ok(Some(code))
            }
            _ => Ok(None),
        }
    }

    fn expand_alias(&self, args: &[String]) -> Vec<String> {
        if args.is_empty() {
            return Vec::new();
        }
        if let Some(target) = self.aliases.get(&args[0]) {
            let mut out: Vec<String> = target.split_whitespace().map(|s| s.to_string()).collect();
            out.extend_from_slice(&args[1..]);
            out
        } else {
            args.to_vec()
        }
    }
}

const BUILTIN_NAMES: &[&str] = &[
    "ls",
    "dir",
    "cd",
    "pwd",
    "mkdir",
    "cat",
    "type",
    "touch",
    "rm",
    "cp",
    "mv",
    "echo",
    "head",
    "tail",
    "grep",
    "findstr",
    "wc",
    "sort",
    "uniq",
    "which",
    "env",
    "export",
    "set",
    "alias",
    "unalias",
    "source",
    "history",
    "search",
    "complete",
    "jobs",
    "kill",
    "fg",
    "bg",
    "wait",
    "ConvertFrom-Json",
    "from-json",
    "ConvertTo-Json",
    "to-json",
    "Where-Object",
    "where-obj",
    "Select-Object",
    "select-obj",
    "Sort-Object",
    "sort-obj",
    "Format-Table",
    "ft",
    "sysinfo",
    "ps",
    "Get-Process",
    "services",
    "Get-Service",
    "tasks",
    "Get-ScheduledTask",
    "eventlog",
    "reg-get",
    "reg-list",
    "ports",
    "drives",
    "Get-PSDrive",
    "acl",
    "cim",
    "wmi",
    "help",
    "man",
];

fn exec_single_external_streaming(
    bin: &str,
    args: &[String],
    redirs: &[Redir],
) -> Result<i32, String> {
    let mut cmd = build_external_command(bin, args);
    let mut stdin_stdio = Stdio::inherit();
    let mut heredoc_body: Option<Vec<u8>> = None;
    let mut stdout_file: Option<fs::File> = None;
    let mut stderr_file: Option<fs::File> = None;
    let mut stdout_null = false;
    let mut stderr_null = false;
    let mut merge_stderr = false;

    for r in redirs {
        match r.kind {
            RedirKind::Stdin => {
                let f = fs::File::open(&r.target)
                    .map_err(|e| format!("cannot open '{}' for input: {}", r.target, e))?;
                stdin_stdio = Stdio::from(f);
                heredoc_body = None;
            }
            RedirKind::Heredoc => {
                heredoc_body = Some(r.target.as_bytes().to_vec());
            }
            RedirKind::StdoutTrunc | RedirKind::StdoutAppend => {
                let lc = r.target.to_ascii_lowercase();
                if lc == "nul" || lc == "/dev/null" {
                    stdout_null = true;
                    stdout_file = None;
                } else {
                    stdout_null = false;
                    stdout_file = Some(open_target_file(
                        &r.target,
                        matches!(r.kind, RedirKind::StdoutAppend),
                    )?);
                }
            }
            RedirKind::StderrTrunc | RedirKind::StderrAppend => {
                let lc = r.target.to_ascii_lowercase();
                if lc == "nul" || lc == "/dev/null" {
                    stderr_null = true;
                    stderr_file = None;
                } else {
                    stderr_null = false;
                    stderr_file = Some(open_target_file(
                        &r.target,
                        matches!(r.kind, RedirKind::StderrAppend),
                    )?);
                }
            }
            RedirKind::StderrToStdout => {
                merge_stderr = true;
            }
        }
    }

    let stderr_stdio = if merge_stderr {
        if let Some(ref f) = stdout_file {
            Stdio::from(f.try_clone().map_err(|e| format!("dup stdout: {e}"))?)
        } else if stdout_null {
            Stdio::null()
        } else {
            Stdio::inherit()
        }
    } else if let Some(f) = stderr_file {
        Stdio::from(f)
    } else if stderr_null {
        Stdio::null()
    } else {
        Stdio::inherit()
    };

    let stdout_stdio = if let Some(f) = stdout_file {
        Stdio::from(f)
    } else if stdout_null {
        Stdio::null()
    } else {
        Stdio::inherit()
    };

    let mut writer_handle: Option<std::thread::JoinHandle<()>> = None;
    if let Some(body) = heredoc_body {
        let (reader, mut writer) = std::io::pipe().map_err(|e| format!("pipe: {e}"))?;
        stdin_stdio = Stdio::from(reader);
        writer_handle = Some(std::thread::spawn(move || {
            let _ = writer.write_all(&body);
        }));
    }

    let status = cmd
        .stdin(stdin_stdio)
        .stdout(stdout_stdio)
        .stderr(stderr_stdio)
        .status()
        .map_err(|e| format!("{bin}: {e}"))?;
    if let Some(h) = writer_handle {
        let _ = h.join();
    }
    Ok(status.code().unwrap_or(1))
}

fn reap_children(children: &mut Vec<Child>) {
    for mut c in children.drain(..) {
        let _ = c.kill();
        let _ = c.wait();
    }
}

fn cleanup_pipeline(
    children: &mut Vec<Child>,
    writer_handles: &mut Vec<std::thread::JoinHandle<()>>,
) {
    reap_children(children);
    for h in writer_handles.drain(..) {
        let _ = h.join();
    }
}

fn exec_external_pipeline_streaming(
    stages: &[(Vec<String>, &[Redir])],
) -> Result<Vec<i32>, String> {
    let mut children: Vec<Child> = Vec::with_capacity(stages.len());
    let mut writer_handles: Vec<std::thread::JoinHandle<()>> = Vec::new();
    let mut prev_stdin: Option<Stdio> = None;
    let last_idx = stages.len() - 1;

    for (idx, (args, redirs)) in stages.iter().enumerate() {
        let mut cmd = build_external_command(&args[0], &args[1..]);
        let mut stdin_stdio = match prev_stdin.take() {
            Some(s) => s,
            None => Stdio::inherit(),
        };
        let mut heredoc_body: Option<Vec<u8>> = None;
        let mut stdout_file: Option<fs::File> = None;
        let mut stdout_null = false;
        let mut stderr_file: Option<fs::File> = None;
        let mut stderr_null = false;
        let mut merge_stderr = false;

        for r in *redirs {
            match r.kind {
                RedirKind::Stdin => match fs::File::open(&r.target) {
                    Ok(f) => {
                        stdin_stdio = Stdio::from(f);
                        heredoc_body = None;
                    }
                    Err(e) => {
                        cleanup_pipeline(&mut children, &mut writer_handles);
                        return Err(format!("cannot open '{}' for input: {}", r.target, e));
                    }
                },
                RedirKind::Heredoc => {
                    heredoc_body = Some(r.target.as_bytes().to_vec());
                }
                RedirKind::StdoutTrunc | RedirKind::StdoutAppend if idx == last_idx => {
                    let lc = r.target.to_ascii_lowercase();
                    if lc == "nul" || lc == "/dev/null" {
                        stdout_null = true;
                        stdout_file = None;
                    } else {
                        match open_target_file(&r.target, matches!(r.kind, RedirKind::StdoutAppend))
                        {
                            Ok(f) => {
                                stdout_null = false;
                                stdout_file = Some(f);
                            }
                            Err(e) => {
                                cleanup_pipeline(&mut children, &mut writer_handles);
                                return Err(e);
                            }
                        }
                    }
                }
                RedirKind::StderrTrunc | RedirKind::StderrAppend => {
                    let lc = r.target.to_ascii_lowercase();
                    if lc == "nul" || lc == "/dev/null" {
                        stderr_null = true;
                        stderr_file = None;
                    } else {
                        match open_target_file(&r.target, matches!(r.kind, RedirKind::StderrAppend))
                        {
                            Ok(f) => {
                                stderr_null = false;
                                stderr_file = Some(f);
                            }
                            Err(e) => {
                                cleanup_pipeline(&mut children, &mut writer_handles);
                                return Err(e);
                            }
                        }
                    }
                }
                RedirKind::StderrToStdout => {
                    merge_stderr = true;
                }
                _ => {}
            }
        }

        let mut next_stdin: Option<Stdio> = None;
        let (stdout_stdio, stderr_stdio) = if idx < last_idx {
            if merge_stderr {
                match std::io::pipe() {
                    Ok((reader, writer)) => match writer.try_clone() {
                        Ok(writer_err) => {
                            next_stdin = Some(Stdio::from(reader));
                            (Stdio::from(writer), Stdio::from(writer_err))
                        }
                        Err(e) => {
                            cleanup_pipeline(&mut children, &mut writer_handles);
                            return Err(format!("dup pipe: {e}"));
                        }
                    },
                    Err(e) => {
                        cleanup_pipeline(&mut children, &mut writer_handles);
                        return Err(format!("pipe: {e}"));
                    }
                }
            } else {
                let err_io = if let Some(f) = stderr_file {
                    Stdio::from(f)
                } else if stderr_null {
                    Stdio::null()
                } else {
                    Stdio::inherit()
                };
                (Stdio::piped(), err_io)
            }
        } else {
            let err_io = if merge_stderr {
                if let Some(ref f) = stdout_file {
                    match f.try_clone() {
                        Ok(c) => Stdio::from(c),
                        Err(e) => {
                            cleanup_pipeline(&mut children, &mut writer_handles);
                            return Err(format!("dup stdout: {e}"));
                        }
                    }
                } else if stdout_null {
                    Stdio::null()
                } else {
                    Stdio::inherit()
                }
            } else if let Some(f) = stderr_file {
                Stdio::from(f)
            } else if stderr_null {
                Stdio::null()
            } else {
                Stdio::inherit()
            };
            let out_io = if let Some(f) = stdout_file {
                Stdio::from(f)
            } else if stdout_null {
                Stdio::null()
            } else {
                Stdio::inherit()
            };
            (out_io, err_io)
        };

        if let Some(body) = heredoc_body {
            match std::io::pipe() {
                Ok((reader, mut writer)) => {
                    stdin_stdio = Stdio::from(reader);
                    writer_handles.push(std::thread::spawn(move || {
                        let _ = writer.write_all(&body);
                    }));
                }
                Err(e) => {
                    drop(stdout_stdio);
                    drop(stderr_stdio);
                    drop(next_stdin);
                    cleanup_pipeline(&mut children, &mut writer_handles);
                    return Err(format!("pipe: {e}"));
                }
            }
        }

        let mut child = match cmd
            .stdin(stdin_stdio)
            .stdout(stdout_stdio)
            .stderr(stderr_stdio)
            .spawn()
        {
            Ok(c) => c,
            Err(e) => {
                // Drop `cmd` first so any heredoc pipe read end held by it closes,
                // unblocking writer threads before we join them.
                drop(cmd);
                cleanup_pipeline(&mut children, &mut writer_handles);
                return Err(format!("{}: {e}", args[0]));
            }
        };

        if idx < last_idx {
            prev_stdin = next_stdin.or_else(|| child.stdout.take().map(Stdio::from));
        }
        children.push(child);
    }

    let mut statuses = Vec::with_capacity(children.len());
    for (idx, mut child) in children.into_iter().enumerate() {
        match child.wait() {
            Ok(status) => {
                statuses.push(status.code().unwrap_or(1));
            }
            Err(e) => {
                if idx == last_idx {
                    for h in writer_handles {
                        let _ = h.join();
                    }
                    return Err(format!("pipeline wait failed: {e}"));
                }
                statuses.push(1);
            }
        }
    }
    for h in writer_handles {
        let _ = h.join();
    }
    Ok(statuses)
}

fn open_target_file(target: &str, append: bool) -> Result<fs::File, String> {
    let mut opts = fs::OpenOptions::new();
    opts.create(true).write(true);
    if append {
        opts.append(true);
    } else {
        opts.truncate(true);
    }
    opts.open(target)
        .map_err(|e| format!("cannot open '{target}': {e}"))
}

fn build_external_command(bin: &str, args: &[String]) -> Command {
    let mut c = if bin.to_ascii_lowercase().ends_with(".ps1") {
        let ps = which_bin("pwsh").unwrap_or_else(|| "powershell".to_string());
        let mut x = Command::new(ps);
        // Respect the system's PowerShell execution policy instead of
        // forcibly bypassing it.
        x.args(["-NoProfile", "-File", bin]);
        x.args(args);
        x
    } else {
        let resolved = which_bin(bin).unwrap_or_else(|| bin.to_string());
        let mut x = Command::new(resolved);
        x.args(args);
        x
    };
    if env::var_os("PYTHONIOENCODING").is_none() {
        c.env("PYTHONIOENCODING", "utf-8");
    }
    if env::var_os("PYTHONUTF8").is_none() {
        c.env("PYTHONUTF8", "1");
    }
    c
}

fn write_target(target: &str, data: &[u8], append: bool) -> Result<(), String> {
    let lc = target.to_ascii_lowercase();
    if lc == "nul" || lc == "/dev/null" {
        return Ok(());
    }
    let mut opts = fs::OpenOptions::new();
    opts.create(true).write(true);
    if append {
        opts.append(true);
    } else {
        opts.truncate(true);
    }
    let mut f = opts
        .open(target)
        .map_err(|e| format!("cannot open '{target}': {e}"))?;
    f.write_all(data)
        .map_err(|e| format!("write failed for '{target}': {e}"))
}

fn first_word(s: &str) -> &str {
    let s = s.trim_start();
    if let Some(rest) = s.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            return &rest[..end];
        }
    } else if let Some(rest) = s.strip_prefix('\'') {
        if let Some(end) = rest.find('\'') {
            return &rest[..end];
        }
    }
    s.split_whitespace().next().unwrap_or("")
}

/// Attempts to parse `s` using Ward's lexer and parser.
/// Returns `Some(true)` if `s` is a single bare variable (`Expr::Var`),
/// `Some(false)` for any other valid Ward program/expression,
/// or `None` if `s` does not parse as Ward.
fn classify_ward_parse(s: &str) -> Option<bool> {
    let tokens = crate::lexer::tokenize(s).ok()?;
    let prog = crate::parser::parse(tokens).ok()?;
    if !prog.caps.is_empty() || prog.stmts.len() != 1 {
        return None;
    }
    let is_bare_var = matches!(
        prog.stmts.as_slice(),
        [crate::ast::Stmt::Expr(crate::ast::Expr::Var(_, _))]
    );
    Some(is_bare_var)
}

/// Returns true only for simple `<builtin> [-flag|--flag]* (> | >> | <) <target>`
/// forms without Ward operators (`+`, `(`, `[`, `&&`, `||`).
fn is_simple_builtin_redir(s: &str) -> bool {
    let parts: Vec<&str> = s.split_whitespace().collect();
    if parts.len() < 3 {
        return false;
    }
    let op = parts[parts.len() - 2];
    let target = parts[parts.len() - 1];
    if !matches!(op, ">" | ">>" | "<") || target.contains("$(") {
        return false;
    }
    parts[1..parts.len() - 2].iter().all(|tok| {
        tok.starts_with('-')
            && tok.len() > 1
            && tok
                .trim_start_matches('-')
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    })
}

fn has_unquoted_shell_op(s: &str) -> bool {
    let mut quote: Option<char> = None;
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let ch = bytes[i] as char;
        match quote {
            Some(q) => {
                if ch == '\\' && q == '"' {
                    i += 1;
                } else if ch == q {
                    quote = None;
                }
            }
            None => {
                if ch == '\\' {
                    i += 2;
                    continue;
                }
                if ch == '\'' || ch == '"' {
                    quote = Some(ch);
                } else if matches!(ch, '|' | '>' | '<' | ';')
                    || (ch == '&'
                        && (i + 1 < bytes.len() && bytes[i + 1] == b'&' || i + 1 == bytes.len()))
                {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

/// Splits a shell header line on top-level unquoted `&&`, `||`, and `;`
/// so that each segment is tokenized (and `$(...)` expanded) only when its
/// short-circuit condition actually passes.
fn split_chain_segments(header: &str) -> Result<Vec<(Option<ChainOp>, String)>, String> {
    let chars: Vec<char> = header.chars().collect();
    let mut segments = Vec::new();
    let mut cur = String::new();
    let mut prev_op: Option<ChainOp> = None;
    let mut quote: Option<char> = None;
    let mut i = 0;

    while i < chars.len() {
        let c = chars[i];
        if let Some(q) = quote {
            if c == '$' && q == '"' && i + 1 < chars.len() && chars[i + 1] == '(' {
                let (_, next_i) = extract_cmd_subst(&chars, i)?;
                cur.extend(&chars[i..next_i]);
                i = next_i;
                continue;
            }
            cur.push(c);
            if c == '\\' && q == '"' && i + 1 < chars.len() {
                cur.push(chars[i + 1]);
                i += 2;
                continue;
            }
            if c == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if c == '\\' && i + 1 < chars.len() {
            cur.push(c);
            cur.push(chars[i + 1]);
            i += 2;
            continue;
        }
        if c == '$' && i + 1 < chars.len() && chars[i + 1] == '(' {
            let (_, next_i) = extract_cmd_subst(&chars, i)?;
            cur.extend(&chars[i..next_i]);
            i = next_i;
            continue;
        }
        match c {
            '\'' | '"' => {
                quote = Some(c);
                cur.push(c);
                i += 1;
            }
            ';' => {
                let seg = cur.trim();
                if !seg.is_empty() {
                    segments.push((prev_op, seg.to_string()));
                }
                cur.clear();
                prev_op = Some(ChainOp::Seq);
                i += 1;
            }
            '&' if i + 1 < chars.len() && chars[i + 1] == '&' => {
                let seg = cur.trim();
                if !seg.is_empty() {
                    segments.push((prev_op, seg.to_string()));
                }
                cur.clear();
                prev_op = Some(ChainOp::And);
                i += 2;
            }
            '|' if i + 1 < chars.len() && chars[i + 1] == '|' => {
                let seg = cur.trim();
                if !seg.is_empty() {
                    segments.push((prev_op, seg.to_string()));
                }
                cur.clear();
                prev_op = Some(ChainOp::Or);
                i += 2;
            }
            _ => {
                cur.push(c);
                i += 1;
            }
        }
    }
    let tail = cur.trim();
    if !tail.is_empty() {
        segments.push((prev_op, tail.to_string()));
    }
    Ok(segments)
}

fn parse_segment_pipelines(
    segment: &str,
    heredocs: &mut VecDeque<String>,
    state: &mut ShellState,
) -> Result<Vec<Pipeline>, String> {
    let tokens = tokenize_shell(segment, state)?;
    let mut pipelines = Vec::new();
    let mut cur_cmds = Vec::new();
    let mut cur_args: Vec<String> = Vec::new();
    let mut cur_redirs: Vec<Redir> = Vec::new();
    let mut i = 0;

    while i < tokens.len() {
        let tok = &tokens[i];
        if !tok.quoted {
            match tok.text.as_str() {
                "|" => {
                    if !cur_args.is_empty() || !cur_redirs.is_empty() {
                        cur_cmds.push(SimpleCmd {
                            args: std::mem::take(&mut cur_args),
                            redirs: std::mem::take(&mut cur_redirs),
                        });
                    }
                    i += 1;
                    continue;
                }
                "&" => {
                    if !cur_args.is_empty() || !cur_redirs.is_empty() {
                        cur_cmds.push(SimpleCmd {
                            args: std::mem::take(&mut cur_args),
                            redirs: std::mem::take(&mut cur_redirs),
                        });
                    }
                    if !cur_cmds.is_empty() {
                        pipelines.push(Pipeline {
                            cmds: std::mem::take(&mut cur_cmds),
                            background: true,
                        });
                    }
                    i += 1;
                    continue;
                }
                "2>&1" => {
                    cur_redirs.push(Redir {
                        kind: RedirKind::StderrToStdout,
                        target: String::new(),
                    });
                    i += 1;
                    continue;
                }
                "<<" | "<<-" => {
                    i += 1;
                    let delim = tokens
                        .get(i)
                        .ok_or_else(|| format!("missing delimiter after '{}'", tok.text))?;
                    let raw_body = heredocs
                        .pop_front()
                        .ok_or_else(|| format!("unterminated heredoc for '{}'", delim.text))?;
                    let body = if delim.quoted {
                        raw_body
                    } else {
                        expand_heredoc_body(&raw_body, state)
                    };
                    cur_redirs.push(Redir {
                        kind: RedirKind::Heredoc,
                        target: body,
                    });
                    i += 1;
                    continue;
                }
                ">" | ">>" | "<" | "2>" | "2>>" => {
                    let kind = match tok.text.as_str() {
                        ">" => RedirKind::StdoutTrunc,
                        ">>" => RedirKind::StdoutAppend,
                        "<" => RedirKind::Stdin,
                        "2>" => RedirKind::StderrTrunc,
                        _ => RedirKind::StderrAppend,
                    };
                    i += 1;
                    let target = tokens
                        .get(i)
                        .ok_or_else(|| format!("missing target after '{}'", tok.text))?
                        .text
                        .clone();
                    cur_redirs.push(Redir { kind, target });
                    i += 1;
                    continue;
                }
                _ => {}
            }
        }

        // Unquoted glob expansion (*, ?, **), preserving literal [brackets].
        if !tok.quoted && (tok.text.contains('*') || tok.text.contains('?')) {
            let expanded = expand_glob(&tok.text);
            if expanded.is_empty() {
                cur_args.push(tok.text.clone());
            } else {
                cur_args.extend(expanded);
            }
        } else {
            cur_args.push(tok.text.clone());
        }
        i += 1;
    }

    if !cur_args.is_empty() || !cur_redirs.is_empty() {
        cur_cmds.push(SimpleCmd {
            args: cur_args,
            redirs: cur_redirs,
        });
    }
    if !cur_cmds.is_empty() {
        pipelines.push(Pipeline {
            cmds: cur_cmds,
            background: false,
        });
    }
    Ok(pipelines)
}

/// Scans `input` (potentially multi-line) and returns any heredoc delimiters
/// whose closing delimiter line has not yet appeared in `input`.
pub fn pending_heredoc_delims(input: &str) -> Vec<(String, bool)> {
    let mut lines = input.lines();
    let Some(first) = lines.next() else {
        return Vec::new();
    };
    let specs = scan_heredoc_specs(first);
    if specs.is_empty() {
        return Vec::new();
    }
    let mut pending = VecDeque::from(specs);
    for line in lines {
        if let Some((delim, strip_tabs)) = pending.front() {
            let cmp = if *strip_tabs {
                line.trim_start_matches('\t')
            } else {
                line
            };
            if cmp == delim.as_str() {
                pending.pop_front();
                if pending.is_empty() {
                    break;
                }
            }
        }
    }
    pending.into_iter().collect()
}

fn scan_heredoc_specs(line: &str) -> Vec<(String, bool)> {
    let chars: Vec<char> = line.chars().collect();
    let mut specs = Vec::new();
    let mut i = 0;
    let mut quote: Option<char> = None;
    while i < chars.len() {
        let c = chars[i];
        if let Some(q) = quote {
            if c == '\\' && q == '"' && i + 1 < chars.len() {
                i += 2;
                continue;
            }
            if c == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if c == '#' && (i == 0 || chars[i - 1].is_whitespace()) {
            break;
        }
        if c == '\\' && i + 1 < chars.len() {
            i += 2;
            continue;
        }
        if c == '\'' || c == '"' {
            quote = Some(c);
            i += 1;
            continue;
        }
        if c == '<' && i + 1 < chars.len() && chars[i + 1] == '<' {
            i += 2;
            let strip_tabs = if i < chars.len() && chars[i] == '-' {
                i += 1;
                true
            } else {
                false
            };
            while i < chars.len() && chars[i].is_whitespace() {
                i += 1;
            }
            let mut delim = String::new();
            let mut dq: Option<char> = None;
            while i < chars.len() {
                let dc = chars[i];
                if let Some(q) = dq {
                    if dc == q {
                        dq = None;
                    } else if dc == '\\' && q == '"' && i + 1 < chars.len() {
                        delim.push(chars[i + 1]);
                        i += 2;
                        continue;
                    } else {
                        delim.push(dc);
                    }
                    i += 1;
                } else if dc == '\\' && i + 1 < chars.len() {
                    delim.push(chars[i + 1]);
                    i += 2;
                } else if dc == '\'' || dc == '"' {
                    dq = Some(dc);
                    i += 1;
                } else if dc.is_whitespace() || matches!(dc, '|' | ';' | '>' | '<' | '&') {
                    break;
                } else {
                    delim.push(dc);
                    i += 1;
                }
            }
            if !delim.is_empty() {
                specs.push((delim, strip_tabs));
            }
            continue;
        }
        i += 1;
    }
    specs
}

fn extract_heredocs(input: &str) -> Result<(String, VecDeque<String>), String> {
    let mut lines = input.split('\n');
    let Some(first_raw) = lines.next() else {
        return Ok((String::new(), VecDeque::new()));
    };
    let first = first_raw.trim_end_matches('\r');
    let specs = scan_heredoc_specs(first);
    if specs.is_empty() {
        return Ok((input.to_string(), VecDeque::new()));
    }
    let mut bodies = VecDeque::with_capacity(specs.len());
    for (delim, strip_tabs) in specs {
        let mut body = String::new();
        let mut closed = false;
        for raw_line in lines.by_ref() {
            let line = raw_line.trim_end_matches('\r');
            let cmp = if strip_tabs {
                line.trim_start_matches('\t')
            } else {
                line
            };
            if cmp == delim {
                closed = true;
                break;
            }
            body.push_str(cmp);
            body.push('\n');
        }
        if !closed {
            return Err(format!("unterminated heredoc (missing '{delim}')"));
        }
        bodies.push_back(body);
    }
    Ok((first.to_string(), bodies))
}

fn expand_heredoc_body(body: &str, state: &ShellState) -> String {
    let chars: Vec<char> = body.chars().collect();
    let mut out = String::with_capacity(body.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' && i + 1 < chars.len() && matches!(chars[i + 1], '$' | '\\') {
            out.push(chars[i + 1]);
            i += 2;
            continue;
        }
        if c == '$' && i + 1 < chars.len() {
            let (expanded, next_i) = expand_var(&chars, i, state);
            out.push_str(&expanded);
            i = next_i;
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

fn extract_cmd_subst(chars: &[char], start: usize) -> Result<(String, usize), String> {
    // Expects chars[start] == '$' && chars[start + 1] == '('
    let mut i = start + 2;
    let mut depth = 1usize;
    let mut quote: Option<char> = None;
    let mut inner = String::new();
    while i < chars.len() {
        let c = chars[i];
        if let Some(q) = quote {
            if q == '"' && c == '$' && chars.get(i + 1) == Some(&'(') {
                let (nested, next_i) = extract_cmd_subst(chars, i)?;
                inner.push_str("$(");
                inner.push_str(&nested);
                inner.push(')');
                i = next_i;
                continue;
            }
            inner.push(c);
            if c == '\\' && q == '"' && i + 1 < chars.len() {
                inner.push(chars[i + 1]);
                i += 2;
                continue;
            }
            if c == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if c == '\\' && i + 1 < chars.len() {
            inner.push(c);
            inner.push(chars[i + 1]);
            i += 2;
            continue;
        }
        match c {
            '\'' | '"' => {
                quote = Some(c);
                inner.push(c);
                i += 1;
            }
            '(' => {
                depth += 1;
                inner.push(c);
                i += 1;
            }
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Ok((inner, i + 1));
                }
                inner.push(c);
                i += 1;
            }
            _ => {
                inner.push(c);
                i += 1;
            }
        }
    }
    Err("unclosed command substitution '$('".into())
}

fn tokenize_shell(input: &str, state: &mut ShellState) -> Result<Vec<RawToken>, String> {
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    let mut tokens = Vec::new();

    while i < chars.len() {
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }

        // Operators (a leading backslash makes the next char a literal argument).
        if chars[i] != '\\' {
            if i + 4 <= chars.len()
                && chars[i] == '2'
                && chars[i + 1] == '>'
                && chars[i + 2] == '&'
                && chars[i + 3] == '1'
            {
                tokens.push(RawToken {
                    text: "2>&1".into(),
                    quoted: false,
                });
                i += 4;
                continue;
            }
            if i + 3 <= chars.len() && chars[i] == '2' && chars[i + 1] == '>' && chars[i + 2] == '>'
            {
                tokens.push(RawToken {
                    text: "2>>".into(),
                    quoted: false,
                });
                i += 3;
                continue;
            }
            if i + 3 <= chars.len() && chars[i] == '<' && chars[i + 1] == '<' && chars[i + 2] == '-'
            {
                tokens.push(RawToken {
                    text: "<<-".into(),
                    quoted: false,
                });
                i += 3;
                continue;
            }
            if i + 2 <= chars.len() {
                let two: String = [chars[i], chars[i + 1]].iter().collect();
                if matches!(two.as_str(), "&&" | "||" | ">>" | "2>" | "<<") {
                    tokens.push(RawToken {
                        text: two,
                        quoted: false,
                    });
                    i += 2;
                    continue;
                }
                if matches!(two.as_str(), ">=" | "<=") {
                    tokens.push(RawToken {
                        text: two,
                        quoted: true,
                    });
                    i += 2;
                    continue;
                }
            }
            if matches!(chars[i], '|' | ';' | '>' | '<' | '&') {
                tokens.push(RawToken {
                    text: chars[i].to_string(),
                    quoted: false,
                });
                i += 1;
                continue;
            }
        }

        let mut buf = String::new();
        let mut quoted = false;
        while i < chars.len() && !chars[i].is_whitespace() {
            let c = chars[i];
            if c == '\\' && i + 1 < chars.len() {
                quoted = true;
                buf.push(chars[i + 1]);
                i += 2;
                continue;
            }
            if matches!(c, '|' | ';' | '>' | '<' | '&') {
                break;
            }
            match c {
                '\'' => {
                    quoted = true;
                    i += 1;
                    while i < chars.len() && chars[i] != '\'' {
                        buf.push(chars[i]);
                        i += 1;
                    }
                    if i >= chars.len() {
                        return Err("unclosed single quote".into());
                    }
                    i += 1;
                }
                '"' => {
                    // Preserve literal quotes inside unquoted JSON payloads like `[{"n":"b"}]`.
                    let is_json_word = buf.starts_with('{') || buf.starts_with('[');
                    if is_json_word {
                        buf.push('"');
                        i += 1;
                        while i < chars.len() && chars[i] != '"' {
                            if chars[i] == '\\' && i + 1 < chars.len() {
                                buf.push(chars[i]);
                                buf.push(chars[i + 1]);
                                i += 2;
                                continue;
                            }
                            buf.push(chars[i]);
                            i += 1;
                        }
                        if i >= chars.len() {
                            return Err("unclosed double quote".into());
                        }
                        buf.push('"');
                        i += 1;
                    } else {
                        quoted = true;
                        i += 1;
                        while i < chars.len() && chars[i] != '"' {
                            if chars[i] == '\\' && i + 1 < chars.len() {
                                let next = chars[i + 1];
                                if matches!(next, '"' | '\\' | '$') {
                                    buf.push(next);
                                    i += 2;
                                    continue;
                                }
                            }
                            if chars[i] == '$' {
                                if i + 1 < chars.len() && chars[i + 1] == '(' {
                                    let (inner, next_i) = extract_cmd_subst(&chars, i)?;
                                    let out = state.exec_capture_stdout(&inner)?;
                                    buf.push_str(&out);
                                    i = next_i;
                                    continue;
                                }
                                let (val, next_i) = expand_var(&chars, i, state);
                                buf.push_str(&val);
                                i = next_i;
                                continue;
                            }
                            buf.push(chars[i]);
                            i += 1;
                        }
                        if i >= chars.len() {
                            return Err("unclosed double quote".into());
                        }
                        i += 1;
                    }
                }
                '$' => {
                    if i + 1 < chars.len() && chars[i + 1] == '(' {
                        let (inner, next_i) = extract_cmd_subst(&chars, i)?;
                        let out = state.exec_capture_stdout(&inner)?;
                        buf.push_str(&out);
                        i = next_i;
                    } else {
                        let (val, next_i) = expand_var(&chars, i, state);
                        buf.push_str(&val);
                        i = next_i;
                    }
                }
                _ => {
                    buf.push(c);
                    i += 1;
                }
            }
        }
        tokens.push(RawToken { text: buf, quoted });
    }
    Ok(tokens)
}

fn expand_var(chars: &[char], start: usize, state: &ShellState) -> (String, usize) {
    let mut i = start + 1;
    if i >= chars.len() {
        return ("$".to_string(), i);
    }
    if chars[i] == '?' {
        return (
            if state.last_ok { "true" } else { "false" }.to_string(),
            i + 1,
        );
    }
    if chars[i] == '{' {
        let mut j = i + 1;
        while j < chars.len() && chars[j] != '}' {
            j += 1;
        }
        if j < chars.len() {
            let expr: String = chars[i + 1..j].iter().collect();
            if let Some(rest) = expr.strip_prefix("PIPESTATUS[") {
                if let Some(idx_s) = rest.strip_suffix(']') {
                    if let Ok(idx) = idx_s.trim().parse::<usize>() {
                        let v = state
                            .pipe_status
                            .get(idx)
                            .map(|c| c.to_string())
                            .unwrap_or_default();
                        return (v, j + 1);
                    }
                }
            }
            if expr == "?" {
                return (
                    if state.last_ok { "true" } else { "false" }.to_string(),
                    j + 1,
                );
            }
            if expr == "PIPESTATUS" || expr == "PIPESTATUS[@]" || expr == "PIPESTATUS[*]" {
                let s = state
                    .pipe_status
                    .iter()
                    .map(|c| c.to_string())
                    .collect::<Vec<_>>()
                    .join(" ");
                return (s, j + 1);
            }
            if expr.eq_ignore_ascii_case("LASTEXITCODE") {
                return (state.last_exit_code.to_string(), j + 1);
            }
            let key = expr
                .strip_prefix("env:")
                .or_else(|| expr.strip_prefix("ENV:"))
                .unwrap_or(expr.as_str());
            return (env::var(key).unwrap_or_default(), j + 1);
        }
    }
    let name_start = i;
    while i < chars.len()
        && (chars[i].is_ascii_alphanumeric() || chars[i] == '_' || chars[i] == ':')
    {
        i += 1;
    }
    if i == name_start {
        return ("$".to_string(), i);
    }
    let raw: String = chars[name_start..i].iter().collect();
    if raw == "PIPESTATUS" {
        let s = state
            .pipe_status
            .iter()
            .map(|c| c.to_string())
            .collect::<Vec<_>>()
            .join(" ");
        return (s, i);
    }
    if raw.eq_ignore_ascii_case("LASTEXITCODE") {
        return (state.last_exit_code.to_string(), i);
    }
    let key = if let Some(rest) = raw
        .strip_prefix("env:")
        .or_else(|| raw.strip_prefix("ENV:"))
    {
        rest
    } else {
        raw.as_str()
    };
    let val = env::var(key).unwrap_or_default();
    (val, i)
}

fn expand_glob(pattern: &str) -> Vec<String> {
    let norm = pattern.replace('\\', "/");
    let (base, pat) = if norm.starts_with("**/") {
        (".", norm.as_str())
    } else if let Some(pos) = norm.find(['*', '?']) {
        let prefix = &norm[..pos];
        match prefix.rfind('/') {
            Some(slash) => {
                let d = if slash == 0 { "/" } else { &norm[..slash] };
                (d, &norm[slash + 1..])
            }
            None => (".", norm.as_str()),
        }
    } else {
        return vec![pattern.to_string()];
    };
    let recursive = pat.contains("**");
    let mut out = Vec::new();
    let root = Path::new(base);
    collect_glob(root, root, pat, recursive, &mut out);
    out.sort();
    out
}

fn collect_glob(root: &Path, dir: &Path, pat: &str, recursive: bool, out: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let meta = fs::symlink_metadata(&p).ok();
        let is_dir = meta.as_ref().is_some_and(|m| m.is_dir());
        let is_symlink = meta.as_ref().is_some_and(|m| m.file_type().is_symlink());
        let rel = p
            .strip_prefix(root)
            .unwrap_or(&p)
            .to_string_lossy()
            .replace('\\', "/");
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let matches = if pat.contains('/') {
            match_glob_pat(pat, &rel)
        } else {
            match_glob_pat(pat, &name)
        };
        if matches {
            let s = if root == Path::new(".") {
                rel
            } else {
                p.to_string_lossy().into_owned()
            };
            out.push(s);
        }
        if recursive && is_dir && !is_symlink {
            collect_glob(root, &p, pat, true, out);
        }
    }
}

/// Wildcard matcher supporting `*`, `?`, and `**`. Does NOT interpret `[brackets]`
/// as character classes so Windows paths like `[videoId].mp4` stay literal.
fn match_glob_pat(pat: &str, text: &str) -> bool {
    let pat_lc = pat.to_ascii_lowercase();
    let text_lc = text.to_ascii_lowercase();
    let p: Vec<char> = pat_lc.chars().collect();
    let t: Vec<char> = text_lc.chars().collect();
    let (mut pi, mut ti) = (0, 0);
    let (mut star, mut match_i) = (None, 0);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            while pi + 1 < p.len() && p[pi + 1] == '*' {
                pi += 1;
            }
            if pi + 1 < p.len() && p[pi + 1] == '/' {
                // `**/` matches zero or more path segments.
                star = Some(pi);
                match_i = ti;
                pi += 2;
            } else {
                star = Some(pi);
                match_i = ti;
                pi += 1;
            }
        } else if let Some(s) = star {
            pi = s + 1;
            match_i += 1;
            ti = match_i;
        } else {
            return false;
        }
    }
    while pi < p.len() && (p[pi] == '*' || (p[pi] == '/' && pi > 0 && p[pi - 1] == '*')) {
        pi += 1;
    }
    pi == p.len()
}

fn builtin_ls(target: &str, color: bool) -> (i32, Vec<u8>, Vec<u8>) {
    let entries = match fs::read_dir(target) {
        Ok(e) => e,
        Err(e) => return (1, Vec::new(), format!("{e}\n").into_bytes()),
    };
    let mut rows: Vec<(bool, String, u64)> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let meta = fs::symlink_metadata(entry.path()).ok();
        let is_dir = meta.as_ref().is_some_and(|m| m.is_dir());
        let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
        rows.push((is_dir, name, size));
    }
    rows.sort_by_key(|a| (!a.0, a.1.to_lowercase()));
    let mut out = String::new();
    for (is_dir, name, size) in rows {
        if is_dir {
            if color {
                out.push_str(&format!("  \x1b[1;38;5;75m{name}/\x1b[0m\n"));
            } else {
                out.push_str(&format!("  {name}/\n"));
            }
        } else {
            let sz = if size < 1024 {
                format!("{size} B")
            } else if size < 1024 * 1024 {
                format!("{:.1} KB", size as f64 / 1024.0)
            } else {
                format!("{:.1} MB", size as f64 / (1024.0 * 1024.0))
            };
            if color {
                out.push_str(&format!("  {name:<32} \x1b[2m{sz}\x1b[0m\n"));
            } else {
                out.push_str(&format!("  {name:<32} {sz}\n"));
            }
        }
    }
    (0, out.into_bytes(), Vec::new())
}

fn parse_count_flag(rest: &[String], default: usize) -> usize {
    let mut i = 0;
    while i < rest.len() {
        if rest[i] == "-n" {
            if let Some(v) = rest.get(i + 1).and_then(|s| s.parse::<usize>().ok()) {
                return v;
            }
        } else if let Some(v) = rest[i]
            .strip_prefix("-n")
            .and_then(|s| s.parse::<usize>().ok())
        {
            return v;
        }
        i += 1;
    }
    default
}

fn first_non_flag_arg(rest: &[String]) -> Option<&str> {
    let mut skip = false;
    for a in rest {
        if skip {
            skip = false;
            continue;
        }
        if a == "-n" {
            skip = true;
            continue;
        }
        if a.starts_with('-') {
            continue;
        }
        return Some(a.as_str());
    }
    None
}

fn parse_json_array_input(stdin_data: &[u8]) -> Result<Vec<Value>, String> {
    let text = String::from_utf8_lossy(stdin_data);
    let val = json::parse(text.trim()).map_err(|e| format!("expected JSON input: {e}"))?;
    match val {
        Value::List(items) => Ok(items),
        other => Ok(vec![other]),
    }
}

fn builtin_where_object(stdin_data: &[u8], rest: &[String]) -> (i32, Vec<u8>, Vec<u8>) {
    if rest.len() < 3 {
        return (
            1,
            Vec::new(),
            b"usage: Where-Object <field> <==|!=|contains|>|<|>=|<=> <value>\n".to_vec(),
        );
    }
    let items = match parse_json_array_input(stdin_data) {
        Ok(i) => i,
        Err(e) => return (1, Vec::new(), format!("{e}\n").into_bytes()),
    };
    let field = &rest[0];
    let op = rest[1].as_str();
    let rhs = rest[2..].join(" ");
    let filtered: Vec<Value> = items
        .into_iter()
        .filter(|v| match v {
            Value::Map(m) => {
                let Some(fv) = m.get(field) else {
                    return false;
                };
                let fstr = fv.to_string();
                match op {
                    "==" | "-eq" => fstr == rhs,
                    "!=" | "-ne" => fstr != rhs,
                    "contains" | "-like" => fstr
                        .to_ascii_lowercase()
                        .contains(&rhs.to_ascii_lowercase()),
                    ">" | "-gt" => fstr
                        .parse::<f64>()
                        .ok()
                        .zip(rhs.parse::<f64>().ok())
                        .is_some_and(|(a, b)| a > b),
                    "<" | "-lt" => fstr
                        .parse::<f64>()
                        .ok()
                        .zip(rhs.parse::<f64>().ok())
                        .is_some_and(|(a, b)| a < b),
                    ">=" | "-ge" => fstr
                        .parse::<f64>()
                        .ok()
                        .zip(rhs.parse::<f64>().ok())
                        .is_some_and(|(a, b)| a >= b),
                    "<=" | "-le" => fstr
                        .parse::<f64>()
                        .ok()
                        .zip(rhs.parse::<f64>().ok())
                        .is_some_and(|(a, b)| a <= b),
                    _ => false,
                }
            }
            _ => false,
        })
        .collect();
    (
        0,
        format!("{}\n", json::stringify(&Value::List(filtered))).into_bytes(),
        Vec::new(),
    )
}

fn builtin_select_object(stdin_data: &[u8], rest: &[String]) -> (i32, Vec<u8>, Vec<u8>) {
    if rest.is_empty() {
        return (
            1,
            Vec::new(),
            b"usage: Select-Object <field1,field2,...>\n".to_vec(),
        );
    }
    let items = match parse_json_array_input(stdin_data) {
        Ok(i) => i,
        Err(e) => return (1, Vec::new(), format!("{e}\n").into_bytes()),
    };
    let fields: Vec<String> = rest
        .join(",")
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let projected: Vec<Value> = items
        .into_iter()
        .map(|v| match v {
            Value::Map(m) => {
                let mut out = BTreeMap::new();
                for f in &fields {
                    if let Some(val) = m.get(f) {
                        out.insert(f.clone(), val.clone());
                    }
                }
                Value::Map(out)
            }
            other => other,
        })
        .collect();
    (
        0,
        format!("{}\n", json::stringify(&Value::List(projected))).into_bytes(),
        Vec::new(),
    )
}

fn builtin_sort_object(stdin_data: &[u8], rest: &[String]) -> (i32, Vec<u8>, Vec<u8>) {
    if rest.is_empty() {
        return (
            1,
            Vec::new(),
            b"usage: Sort-Object <field> [-desc]\n".to_vec(),
        );
    }
    let mut items = match parse_json_array_input(stdin_data) {
        Ok(i) => i,
        Err(e) => return (1, Vec::new(), format!("{e}\n").into_bytes()),
    };
    let field = &rest[0];
    let desc = rest
        .iter()
        .any(|a| a.eq_ignore_ascii_case("-desc") || a.eq_ignore_ascii_case("-descending"));
    items.sort_by(|a, b| {
        let av = match a {
            Value::Map(m) => m.get(field),
            _ => None,
        };
        let bv = match b {
            Value::Map(m) => m.get(field),
            _ => None,
        };
        match (av, bv) {
            (Some(Value::Int(x)), Some(Value::Int(y))) => x.cmp(y),
            (Some(Value::Float(x)), Some(Value::Float(y))) => {
                x.partial_cmp(y).unwrap_or(std::cmp::Ordering::Equal)
            }
            (Some(Value::Int(x)), Some(Value::Float(y))) => (*x as f64)
                .partial_cmp(y)
                .unwrap_or(std::cmp::Ordering::Equal),
            (Some(Value::Float(x)), Some(Value::Int(y))) => x
                .partial_cmp(&(*y as f64))
                .unwrap_or(std::cmp::Ordering::Equal),
            _ => av
                .map(|v| v.to_string().to_ascii_lowercase())
                .unwrap_or_default()
                .cmp(
                    &bv.map(|v| v.to_string().to_ascii_lowercase())
                        .unwrap_or_default(),
                ),
        }
    });
    if desc {
        items.reverse();
    }
    (
        0,
        format!("{}\n", json::stringify(&Value::List(items))).into_bytes(),
        Vec::new(),
    )
}

fn builtin_format_table(stdin_data: &[u8]) -> (i32, Vec<u8>, Vec<u8>) {
    let items = match parse_json_array_input(stdin_data) {
        Ok(i) => i,
        Err(e) => return (1, Vec::new(), format!("{e}\n").into_bytes()),
    };
    let mut cols: Vec<String> = Vec::new();
    for item in &items {
        if let Value::Map(m) = item {
            for k in m.keys() {
                if !cols.contains(k) {
                    cols.push(k.clone());
                }
            }
        }
    }
    if cols.is_empty() {
        let mut out = String::new();
        for item in items {
            out.push_str(&item.to_string());
            out.push('\n');
        }
        return (0, out.into_bytes(), Vec::new());
    }
    let mut widths: Vec<usize> = cols.iter().map(|c| c.len()).collect();
    let mut rows: Vec<Vec<String>> = Vec::new();
    for item in &items {
        if let Value::Map(m) = item {
            let mut row = Vec::new();
            for (idx, c) in cols.iter().enumerate() {
                let s = m.get(c).map(|v| v.to_string()).unwrap_or_default();
                widths[idx] = widths[idx].max(s.len().min(60));
                row.push(s);
            }
            rows.push(row);
        }
    }
    let mut out = String::new();
    for (idx, c) in cols.iter().enumerate() {
        out.push_str(&format!("{:<w$}  ", c, w = widths[idx]));
    }
    out.push('\n');
    for w in &widths {
        out.push_str(&format!("{}  ", "-".repeat(*w)));
    }
    out.push('\n');
    for row in rows {
        for (idx, val) in row.iter().enumerate() {
            out.push_str(&format!("{:<w$}  ", val, w = widths[idx]));
        }
        out.push('\n');
    }
    (0, out.into_bytes(), Vec::new())
}

#[cfg(windows)]
fn translate_reg_path(raw: &str) -> String {
    if let Some(rest) = raw
        .strip_prefix("HKCU:\\")
        .or_else(|| raw.strip_prefix("hkcu:\\"))
    {
        format!("HKCU\\{rest}")
    } else if let Some(rest) = raw
        .strip_prefix("HKLM:\\")
        .or_else(|| raw.strip_prefix("hklm:\\"))
    {
        format!("HKLM\\{rest}")
    } else if let Some(rest) = raw
        .strip_prefix("HKCR:\\")
        .or_else(|| raw.strip_prefix("hkcr:\\"))
    {
        format!("HKCR\\{rest}")
    } else {
        raw.to_string()
    }
}

fn run_os_primitive(cmd: &str, rest: &[String]) -> (i32, Vec<u8>, Vec<u8>) {
    #[cfg(windows)]
    {
        // Fast native Win32 paths (no subprocess spawn for services and single reg values).
        if cmd == "services" || cmd == "get-service" {
            return match crate::win_os::list_services() {
                Ok(list) => {
                    let mut out = String::from(
                        "NAME                           STATE          DISPLAY_NAME\n",
                    );
                    for s in list {
                        out.push_str(&format!(
                            "{:<30} {:<14} {}\n",
                            s.name, s.state, s.display_name
                        ));
                    }
                    (0, out.into_bytes(), Vec::new())
                }
                Err(e) => (1, Vec::new(), format!("{e}\n").into_bytes()),
            };
        }
        if cmd == "reg-get" && rest.len() == 2 {
            return match crate::win_os::reg_get(&rest[0], &rest[1]) {
                Ok(crate::win_os::RegValue::Str(s)) => {
                    (0, format!("{s}\n").into_bytes(), Vec::new())
                }
                Ok(crate::win_os::RegValue::Dword(n)) => {
                    (0, format!("{n}\n").into_bytes(), Vec::new())
                }
                Ok(crate::win_os::RegValue::Qword(n)) => {
                    (0, format!("{n}\n").into_bytes(), Vec::new())
                }
                Ok(crate::win_os::RegValue::Binary(b)) => {
                    (0, format!("{b:?}\n").into_bytes(), Vec::new())
                }
                Err(e) => (1, Vec::new(), format!("{e}\n").into_bytes()),
            };
        }

        let mut c = match cmd {
            "sysinfo" => {
                let mut x = Command::new("systeminfo");
                x.arg("/FO").arg("LIST");
                x
            }
            "ps" | "get-process" => {
                let mut x = Command::new("tasklist");
                x.args(["/FO", "TABLE"]);
                x
            }
            "services" | "get-service" => {
                let mut x = Command::new("sc");
                x.args(["query", "type=", "service", "state=", "all"]);
                x
            }
            "tasks" | "get-scheduledtask" => {
                let mut x = Command::new("schtasks");
                x.args(["/Query", "/FO", "TABLE"]);
                x
            }
            "eventlog" => {
                let log = rest.first().map(|s| s.as_str()).unwrap_or("System");
                let count = rest.get(1).map(|s| s.as_str()).unwrap_or("20");
                let count_arg = format!("/c:{count}");
                let mut x = Command::new("wevtutil");
                x.args(["qe", log, &count_arg, "/rd:true", "/f:text"]);
                x
            }
            "reg-get" | "reg-list" => {
                if rest.is_empty() {
                    return (
                        1,
                        Vec::new(),
                        b"usage: reg-get <HKCU:\\...|HKLM:\\...> [valueName]\n".to_vec(),
                    );
                }
                let path = translate_reg_path(&rest[0]);
                let mut x = Command::new("reg");
                x.arg("query").arg(path);
                if let Some(val) = rest.get(1) {
                    x.arg("/v").arg(val);
                }
                x
            }
            "ports" => {
                let mut x = Command::new("netstat");
                x.args(["-ano"]);
                x
            }
            "drives" | "get-psdrive" => {
                let ps = which_bin("pwsh").unwrap_or_else(|| "powershell".to_string());
                let mut x = Command::new(ps);
                x.args([
                    "-NoProfile",
                    "-Command",
                    "Get-PSDrive -PSProvider FileSystem",
                ]);
                x
            }
            "acl" => {
                if rest.is_empty() {
                    return (1, Vec::new(), b"usage: acl <path>\n".to_vec());
                }
                let mut x = Command::new("icacls");
                x.arg(&rest[0]);
                x
            }
            "cim" | "wmi" => {
                if rest.is_empty() {
                    return (1, Vec::new(), b"usage: cim <ClassName>\n".to_vec());
                }
                let cls = &rest[0];
                if !cls
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
                {
                    return (1, Vec::new(), b"error: invalid CIM class name\n".to_vec());
                }
                let ps = which_bin("pwsh").unwrap_or_else(|| "powershell".to_string());
                let mut x = Command::new(ps);
                x.args([
                    "-NoProfile",
                    "-Command",
                    &format!("Get-CimInstance -ClassName {cls}"),
                ]);
                x
            }
            _ => return (1, Vec::new(), b"unknown OS primitive\n".to_vec()),
        };
        match c.output() {
            Ok(out) => (out.status.code().unwrap_or(1), out.stdout, out.stderr),
            Err(e) => (1, Vec::new(), format!("{cmd}: {e}\n").into_bytes()),
        }
    }
    #[cfg(not(windows))]
    {
        let _ = rest;
        let msg = format!("{cmd}: Windows OS primitive not supported on this platform\n");
        (1, Vec::new(), msg.into_bytes())
    }
}

fn help_text() -> String {
    [
        "  Shell:    ls [dir]  cd [dir]  pwd  mkdir <dir>  cat <file>  touch <f>",
        "            rm [-r] <p>  cp <a> <b>  mv <a> <b>  echo <txt>  which <cmd>",
        "  Text:     head [-n N]  tail [-n N]  grep [-i] <pat>  wc  sort  uniq",
        "  Syntax:   | (pipe)  > >> < 2> 2>&1  ; && ||  & (bg)  $env:VAR  $?  $LASTEXITCODE",
        "            'literal'  \"$expand\"  *.glob  **  any PATH binary  script.ps1",
        "  Objects:  ConvertFrom-Json | Where-Object <f> <op> <v> | Select-Object <a,b>",
        "            | Sort-Object <f> [-desc] | Format-Table | ConvertTo-Json",
        "  Win OS:   sysinfo  ps  services  tasks  eventlog  reg-get  ports  drives  acl  cim",
        "  Session:  alias  unalias  export  env  source  history  search  complete",
        "  Jobs:     jobs  kill <id|pid>  fg <id>  wait [id]",
        "  REPL:     clear/cls  version  help  man <topic>  exit/quit",
        "  Ward:     enter any pure Ward statement (e.g. print(1 + 2))",
    ]
    .join("\n")
        + "\n"
}

#[cfg(unix)]
const UNIX_SIGCONT: i32 = if cfg!(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
)) {
    19
} else {
    18
};

#[cfg(unix)]
fn wait_foreground_unix(job: &mut Job) -> Result<i32, String> {
    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
        fn tcsetpgrp(fd: i32, pgrp: i32) -> i32;
        fn getpgrp() -> i32;
    }
    let shell_pgrp = unsafe { getpgrp() };
    let pgid = job.pid as i32;
    if pgid > 0 {
        unsafe {
            let _ = tcsetpgrp(0, pgid);
            let _ = kill(-pgid, UNIX_SIGCONT);
        }
    }
    job.stopped = false;
    let res = job.child.wait().map_err(|e| e.to_string());
    if shell_pgrp > 0 {
        unsafe {
            let _ = tcsetpgrp(0, shell_pgrp);
        }
    }
    Ok(res?.code().unwrap_or(1))
}

fn terminate_job(job: &mut Job) {
    #[cfg(unix)]
    if job.pid > 0 && job.pid <= i32::MAX as u32 {
        extern "C" {
            fn kill(pid: i32, sig: i32) -> i32;
        }
        const SIGHUP: i32 = 1;
        const SIGTERM: i32 = 15;
        let pgid = -(job.pid as i32);
        unsafe {
            kill(pgid, SIGHUP);
            kill(pgid, SIGTERM);
        }
    }
    #[cfg(windows)]
    if job.pid > 0 {
        let _ = Command::new("taskkill")
            .args(["/T", "/F", "/PID", &job.pid.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = job.child.kill();
    let _ = job.child.wait();
}

impl Drop for ShellState {
    fn drop(&mut self) {
        self.cleanup_jobs();
    }
}

fn man_text(topic: &str) -> String {
    match topic.to_ascii_lowercase().as_str() {
        "pipe" | "pipes" => "Pipes (|): chain builtins, JSON object commands, and PATH executables.\nExample: ls | head -n 5\nExample: echo '[{\"a\":2},{\"a\":1}]' | Sort-Object a | Format-Table\n".into(),
        "redir" | "redirect" => "Redirections: > (truncate), >> (append), < (stdin), 2> (stderr), 2>> (append stderr), 2>&1 (merge).\nExample: echo hi > nul\n".into(),
        "jobs" => "Jobs: append & to run in background. Manage with: jobs, kill <id|pid>, fg <id>, wait [id].\n".into(),
        "win" | "windows" => "Windows primitives wrap native tools via direct argv:\n  sysinfo, ps, services, tasks, eventlog, reg-get HKCU:\\..., ports, drives, acl, cim\n".into(),
        _ => help_text(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleanup_jobs_terminates_active_background_job() {
        let mut sh = ShellState::new(false);
        #[cfg(windows)]
        let mut cmd = {
            let mut c = Command::new("cmd");
            c.args(["/C", "ping", "-n", "30", "127.0.0.1"]);
            c
        };
        #[cfg(not(windows))]
        let mut cmd = {
            let mut c = Command::new("sleep");
            c.arg("30");
            c
        };
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        let child = cmd.spawn().expect("spawn sleeper");
        let pid = child.id();
        sh.jobs.push(Job {
            id: 1,
            pid,
            command: "sleep 30".to_string(),
            stopped: false,
            child,
        });
        assert_eq!(sh.jobs.len(), 1);
        let killed = sh.cleanup_jobs();
        assert_eq!(killed, 1);
        assert!(sh.jobs.is_empty());
        // Calling cleanup_jobs a second time is a no-op.
        assert_eq!(sh.cleanup_jobs(), 0);
    }

    #[test]
    fn heredoc_expands_vars_only_when_unquoted() {
        let mut sh = ShellState::new(false);
        let key = "WARD_HEREDOC_TEST_WHO";
        std::env::set_var(key, "ward");

        let unquoted =
            "cat <<EOF\nhello $WARD_HEREDOC_TEST_WHO\nliteral \\$WARD_HEREDOC_TEST_WHO\nEOF";
        let (hdr, mut bodies) = extract_heredocs(unquoted).unwrap();
        let pipelines = parse_segment_pipelines(&hdr, &mut bodies, &mut sh).unwrap();
        assert_eq!(
            pipelines[0].cmds[0].redirs[0].target,
            "hello ward\nliteral $WARD_HEREDOC_TEST_WHO\n"
        );

        let quoted = "cat <<'EOF'\nhello $WARD_HEREDOC_TEST_WHO\nEOF";
        let (hdr2, mut bodies2) = extract_heredocs(quoted).unwrap();
        let pipelines2 = parse_segment_pipelines(&hdr2, &mut bodies2, &mut sh).unwrap();
        assert_eq!(
            pipelines2[0].cmds[0].redirs[0].target,
            "hello $WARD_HEREDOC_TEST_WHO\n"
        );

        std::env::remove_var(key);
    }

    #[test]
    fn extract_cmd_subst_tracks_nested_double_quotes() {
        let s = r#"$(echo "$(echo "hi (there)")")"#;
        let chars: Vec<char> = s.chars().collect();
        let (inner, next) = extract_cmd_subst(&chars, 0).unwrap();
        assert_eq!(next, chars.len());
        assert_eq!(inner, r#"echo "$(echo "hi (there)")""#);
    }

    #[test]
    fn default_completions_cover_git_docker_cargo() {
        let c = default_completions();
        assert!(c
            .get("git")
            .is_some_and(|v| v.iter().any(|w| w == "status")));
        assert!(c.get("docker").is_some_and(|v| v.iter().any(|w| w == "ps")));
        assert!(c
            .get("cargo")
            .is_some_and(|v| v.iter().any(|w| w == "test")));
    }

    #[test]
    fn bg_builtin_registered_and_handles_empty_jobs() {
        assert!(BUILTIN_NAMES.contains(&"bg"));
        let mut sh = ShellState::new(false);
        let res = sh.try_run_builtin_in_place(&["bg".to_string()]).unwrap();
        assert_eq!(res, Some(0));
    }
}
