use std::env;

/// Honest summary of what Ward enforces vs. what requires OS-level isolation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxReport {
    pub os: &'static str,
    pub arch: &'static str,
    pub os_isolation_backend: &'static str,
    pub os_isolation_enforced: bool,
    pub language_guards: &'static [&'static str],
}

/// Detects host platform and reports actual sandbox enforcement status.
pub fn detect() -> SandboxReport {
    let (backend, enforced) = if cfg!(target_os = "linux") {
        if crate::unix_sandbox::bwrap_available() {
            (
                "bubblewrap (bwrap) available (opt-in via --unix-sandbox; fails closed if unavailable)",
                false,
            )
        } else if crate::unix_sandbox::linux_landlock_present() {
            (
                "kernel Landlock LSM present (direct syscall wrapper not yet implemented; install bwrap for child isolation; --unix-sandbox fails closed)",
                false,
            )
        } else {
            (
                "none (install bubblewrap/bwrap for Linux child isolation; --unix-sandbox fails closed)",
                false,
            )
        }
    } else if cfg!(target_os = "windows") {
        let jobs = crate::win_sandbox::job_objects_available();
        let ac = crate::win_sandbox::appcontainer_available();
        if ac && jobs {
            (
                "AppContainer + Job Objects (opt-in via --appcontainer, fails closed if unavailable; Job Objects always active)",
                false,
            )
        } else if jobs {
            (
                "partial (Job Objects kill-on-close active; AppContainer unavailable, --appcontainer fails closed)",
                false,
            )
        } else {
            (
                "none (AppContainer/Job Objects unavailable; --appcontainer fails closed)",
                false,
            )
        }
    } else if cfg!(target_os = "macos") {
        if crate::unix_sandbox::seatbelt_available() {
            (
                "Seatbelt (sandbox-exec) available (opt-in via --unix-sandbox; fails closed if unavailable)",
                false,
            )
        } else {
            (
                "none (Seatbelt sandbox-exec unavailable; --unix-sandbox fails closed)",
                false,
            )
        }
    } else {
        (
            "none (unsupported OS isolation target; sandbox flags fail closed)",
            false,
        )
    };

    SandboxReport {
        os: env::consts::OS,
        arch: env::consts::ARCH,
        os_isolation_backend: backend,
        os_isolation_enforced: enforced,
        language_guards: &[
            "deny-by-default capability headers + CLI grants",
            "dry-run interception for side-effecting builtins",
            "component-wise path normalization + dangling symlink resolution",
            "fs.read capped at 16 MB by default (--max-fs-read-mb configurable); exec stdout/stderr capped at 4 MB by default (--max-exec-output-mb configurable)",
            "http.get/request SSRF IP validation (loopback, private, link-local, IPv4-mapped IPv6, NAT64)",
            "exec clears child environment (minimal OS vars + allow env.pass)",
            "exec uses direct argv spawning (no shell interpolation)",
            "shared absolute step + wall-clock budget across callbacks and par.* workers (--max-steps, --max-wall-ms)",
            "parser depth limit (128), value depth limit (128), callback re-entry limit (16), nested par.* rejected",
            "bytecode cache entries HMAC-SHA256 authenticated with a per-user key; capabilities re-derived from source before cache use",
            "package lockfile paths must be relative/normal and stay under the project root, vendored SHA-256 verified before import; imported modules cannot declare allow capabilities",
            "REPL startup profile is opt-in via WARD_PROFILE; persistent history file mode 0600 on Unix",
            #[cfg(windows)]
            "Windows Job Object (KILL_ON_JOB_CLOSE) attached to exec child processes",
            #[cfg(windows)]
            "Windows AppContainer (--appcontainer) grants FS ACLs only for declared paths and internetClient only when allow net.get is present",
        ],
    }
}

pub fn format_report(report: &SandboxReport) -> String {
    let mut s = String::new();
    s.push_str(&format!("platform: {}/{}\n", report.os, report.arch));
    s.push_str(&format!(
        "os-level child isolation: {}\n",
        if report.os_isolation_enforced {
            "enforced"
        } else {
            "NOT enforced"
        }
    ));
    s.push_str(&format!("backend: {}\n", report.os_isolation_backend));
    s.push_str("language-level guards (active):\n");
    for g in report.language_guards {
        s.push_str(&format!("  - {}\n", g));
    }
    s
}
