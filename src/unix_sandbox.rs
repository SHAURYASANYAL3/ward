//! Cross-OS child-process sandbox backends for Linux and macOS (zero crates).
//!
//! - macOS: uses `/usr/bin/sandbox-exec` with a `(version 1) (deny default)` Seatbelt profile.
//! - Linux: uses `bwrap` (bubblewrap) when installed, plus reports kernel Landlock LSM presence.
//!
//! Never claims OS isolation is active when the underlying tool/kernel support is absent.

use std::path::PathBuf;
use std::process::Command;

/// Reports whether macOS Seatbelt (`sandbox-exec`) is available.
pub fn seatbelt_available() -> bool {
    #[cfg(target_os = "macos")]
    {
        std::path::Path::new("/usr/bin/sandbox-exec").is_file()
    }
    #[cfg(not(target_os = "macos"))]
    {
        false
    }
}

/// Reports whether Linux bubblewrap (`bwrap`) is available.
pub fn bwrap_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        std::env::var_os("PATH")
            .is_some_and(|paths| std::env::split_paths(&paths).any(|d| d.join("bwrap").is_file()))
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Checks if the Linux kernel reports `landlock` in `/sys/kernel/security/lsm`.
pub fn linux_landlock_present() -> bool {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string("/sys/kernel/security/lsm")
            .is_ok_and(|s| s.split(',').any(|m| m.trim() == "landlock"))
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Builds a Seatbelt (SBPL) profile allowing only system read/exec paths,
/// explicitly granted `fs_read`/`fs_write` subtrees, and network only if `allow_net`.
pub fn build_seatbelt_profile(
    fs_read: &[PathBuf],
    fs_write: &[PathBuf],
    allow_net: bool,
) -> String {
    let mut s = String::from(
        "(version 1)\n\
(deny default)\n\
(allow process-exec)\n\
(allow process-fork)\n\
(allow sysctl-read)\n\
(allow file-read* (subpath \"/usr\") (subpath \"/bin\") (subpath \"/sbin\") (subpath \"/System\") (subpath \"/Library\") (literal \"/dev/null\") (literal \"/dev/urandom\"))\n",
    );
    for p in fs_read {
        let esc = p
            .to_string_lossy()
            .replace('\\', "\\\\")
            .replace('"', "\\\"");
        s.push_str(&format!("(allow file-read* (subpath \"{esc}\"))\n"));
    }
    for p in fs_write {
        let esc = p
            .to_string_lossy()
            .replace('\\', "\\\\")
            .replace('"', "\\\"");
        s.push_str(&format!(
            "(allow file-read* file-write* (subpath \"{esc}\"))\n"
        ));
    }
    if allow_net {
        s.push_str("(allow network-outbound)\n");
    }
    s
}

/// Wraps a `Command` inside macOS Seatbelt or Linux bubblewrap when available.
pub fn wrap_command(
    bin: &str,
    args: &[String],
    fs_read: &[PathBuf],
    fs_write: &[PathBuf],
    allow_net: bool,
) -> Option<Command> {
    #[cfg(target_os = "macos")]
    if seatbelt_available() {
        let profile = build_seatbelt_profile(fs_read, fs_write, allow_net);
        let mut cmd = Command::new("/usr/bin/sandbox-exec");
        cmd.arg("-p").arg(profile).arg(bin).args(args);
        return Some(cmd);
    }

    #[cfg(target_os = "linux")]
    if bwrap_available() {
        let mut cmd = Command::new("bwrap");
        cmd.args([
            "--ro-bind",
            "/usr",
            "/usr",
            "--ro-bind",
            "/bin",
            "/bin",
            "--ro-bind",
            "/lib",
            "/lib",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--die-with-parent",
        ]);
        if std::path::Path::new("/lib64").exists() {
            cmd.args(["--ro-bind", "/lib64", "/lib64"]);
        }
        if !allow_net {
            cmd.arg("--unshare-net");
        } else {
            for net_cfg in ["/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf"] {
                if std::path::Path::new(net_cfg).exists() {
                    cmd.args(["--ro-bind", net_cfg, net_cfg]);
                }
            }
        }
        for p in fs_read {
            if p.exists() {
                cmd.arg("--ro-bind").arg(p).arg(p);
            }
        }
        for p in fs_write {
            if p.exists() {
                cmd.arg("--bind").arg(p).arg(p);
            }
        }
        cmd.arg("--").arg(bin).args(args);
        return Some(cmd);
    }

    let _ = (bin, args, fs_read, fs_write, allow_net);
    None
}
