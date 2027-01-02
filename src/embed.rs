use std::collections::HashSet;
use std::path::{Path, PathBuf};

use crate::ast::{Cap, CapDecl, Program, WardError};
use crate::{checker, effects, lexer, parser, vm};

/// Capability policy for embedding Ward inside a host Rust application.
/// Defaults to deny-all (zero filesystem, env, network, process, or exec access).
#[derive(Clone, Debug)]
pub struct Policy {
    pub allow_all: bool,
    pub fs_read: Vec<PathBuf>,
    pub fs_write: Vec<PathBuf>,
    pub env_read: HashSet<String>,
    pub env_pass: HashSet<String>,
    pub net_get: HashSet<String>,
    pub net_serve: HashSet<u16>,
    pub proc_read: bool,
    pub proc_kill: bool,
    pub exec: HashSet<String>,
    pub ps_cmdlet: HashSet<String>,
    pub ps_module: HashSet<String>,
    pub dry_run: bool,
    pub exec_timeout_ms: u64,
    pub max_file_read_bytes: u64,
    pub max_exec_output_bytes: u64,
    pub appcontainer: bool,
    pub mock_effects: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            allow_all: false,
            fs_read: Vec::new(),
            fs_write: Vec::new(),
            env_read: HashSet::new(),
            env_pass: HashSet::new(),
            net_get: HashSet::new(),
            net_serve: HashSet::new(),
            proc_read: false,
            proc_kill: false,
            exec: HashSet::new(),
            ps_cmdlet: HashSet::new(),
            ps_module: HashSet::new(),
            dry_run: false,
            exec_timeout_ms: 30_000,
            max_file_read_bytes: effects::DEFAULT_MAX_FILE_READ_BYTES,
            max_exec_output_bytes: effects::DEFAULT_MAX_EXEC_OUTPUT_BYTES,
            appcontainer: false,
            mock_effects: false,
        }
    }
}

impl Policy {
    /// Strict deny-by-default policy (no capabilities granted).
    pub fn deny_all() -> Self {
        Self::default()
    }

    pub fn allow_all(mut self) -> Self {
        self.allow_all = true;
        self
    }

    pub fn allow_fs_read(mut self, path: impl AsRef<Path>) -> Result<Self, WardError> {
        self.fs_read
            .push(effects::normalize_for_policy(path.as_ref())?);
        Ok(self)
    }

    pub fn allow_fs_write(mut self, path: impl AsRef<Path>) -> Result<Self, WardError> {
        self.fs_write
            .push(effects::normalize_for_policy(path.as_ref())?);
        Ok(self)
    }

    pub fn allow_env_read(mut self, key: impl Into<String>) -> Self {
        self.env_read.insert(key.into());
        self
    }

    pub fn allow_exec(mut self, bin: impl Into<String>) -> Self {
        self.exec.insert(bin.into());
        self
    }

    pub fn dry_run(mut self, enabled: bool) -> Self {
        self.dry_run = enabled;
        self
    }

    pub fn mock_effects(mut self, enabled: bool) -> Self {
        self.mock_effects = enabled;
        self
    }

    pub fn is_granted(&self, cap: &Cap) -> Result<bool, WardError> {
        if self.allow_all {
            return Ok(true);
        }
        Ok(match cap {
            Cap::FsRead(p) => {
                let want = effects::normalize_for_policy(Path::new(p))?;
                self.fs_read.iter().any(|g| want.starts_with(g))
            }
            Cap::FsWrite(p) => {
                let want = effects::normalize_for_policy(Path::new(p))?;
                self.fs_write.iter().any(|g| want.starts_with(g))
            }
            Cap::EnvRead(k) => self.env_read.contains(k),
            Cap::EnvPass(k) => self.env_pass.contains(k),
            Cap::NetGet(h) => self.net_get.contains(&h.to_ascii_lowercase()),
            Cap::NetServe(p) => {
                let port = p.parse::<u16>().map_err(|_| {
                    WardError::runtime("cap", format!("invalid net.serve port '{}'", p))
                })?;
                self.net_serve.contains(&port)
            }
            Cap::ProcRead => self.proc_read,
            Cap::ProcKill => self.proc_kill,
            Cap::Exec(b) => self.exec.contains(b),
            Cap::PsCmdlet(c) => self.ps_cmdlet.iter().any(|g| g.eq_ignore_ascii_case(c)),
            Cap::PsModule(m) => self.ps_module.iter().any(|g| g.eq_ignore_ascii_case(m)),
        })
    }
}

/// Structured result returned by [`eval_with_policy`].
#[derive(Clone, Debug)]
pub struct EvalReport {
    pub exit_code: i32,
    pub caps_declared: Vec<Cap>,
}

fn check_policy(decls: &[CapDecl], policy: &Policy) -> Result<(), WardError> {
    let mut missing = Vec::new();
    for d in decls {
        if !policy.is_granted(&d.cap)? {
            missing.push(d.cap.to_string());
        }
    }
    if !missing.is_empty() {
        return Err(WardError::runtime(
            "cap",
            format!("ungranted capabilities: {}", missing.join(", ")),
        ));
    }
    Ok(())
}

/// Parses, checks, verifies compilation, enforces `policy`, and executes Ward source code.
///
/// Designed for embedding Ward inside host Rust applications, CI runners, and AI-agent harnesses.
pub fn eval_with_policy(
    src: &str,
    policy: &Policy,
    args: &[String],
) -> Result<EvalReport, WardError> {
    let tokens = lexer::tokenize(src)?;
    let program: Program = parser::parse(tokens)?;
    checker::check(&program)?;
    vm::check_compile(&program)?;
    if !policy.dry_run && !policy.mock_effects {
        check_policy(&program.caps, policy)?;
    }
    let mut eff = effects::Effects::from_decls_with_limits(
        &program.caps,
        policy.dry_run || policy.mock_effects,
        policy.exec_timeout_ms,
        policy.max_file_read_bytes,
        policy.max_exec_output_bytes,
    )?;
    eff.set_appcontainer(policy.appcontainer);
    let exit_code = match vm::eval_program(&program, &eff, args) {
        Ok(()) => 0,
        Err(e) => {
            if let Some(code) = e.exit_code {
                code
            } else {
                return Err(e);
            }
        }
    };
    Ok(EvalReport {
        exit_code,
        caps_declared: program.caps.into_iter().map(|d| d.cap).collect(),
    })
}
