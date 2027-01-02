//! Optional in-process CoreCLR `hostfxr` loader for hosting `System.Management.Automation`.
//!
//! Default builds keep the dynamic loader compiled out behind `#[cfg(feature = "ps-host")]`
//! so `ward` stays dependency-free, small, and safe on every platform.
//!
//! Discovery probes:
//! - `DOTNET_ROOT` environment variable
//! - Standard .NET install roots (`Program Files/dotnet` on Windows,
//!   `/usr/share/dotnet`, `/usr/local/share/dotnet`, and `$HOME/.dotnet` on Unix)
//! - Installed `pwsh` directory (including self-contained PowerShell 7 installs that bundle
//!   `hostfxr`, `pwsh.runtimeconfig.json`, and `System.Management.Automation.dll`)
//!
//! When the `ps-host` feature is disabled, or when `.NET` / `System.Management.Automation.dll`
//! is missing, every loader entry point fails closed with an actionable [`HostfxrError`].

use std::cmp::Ordering;
use std::env;
use std::error::Error;
use std::ffi::{c_int, c_void};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

/// Native character type used by the official .NET `hostfxr` C ABI.
///
/// UTF-16 (`u16`) on Windows, UTF-8 (`std::ffi::c_char`) on Unix.
#[cfg(windows)]
pub type CharT = u16;
#[cfg(not(windows))]
pub type CharT = std::ffi::c_char;

/// Opaque handle returned by `hostfxr_initialize_for_runtime_config`.
pub type HostfxrHandle = *mut c_void;

/// Sentinel `delegate_type_name` for `[UnmanagedCallersOnly]` managed entry points.
pub const UNMANAGEDCALLERSONLY_METHOD: *const CharT = (-1isize) as *const CharT;

/// Platform filename for the `hostfxr` shared library.
#[cfg(windows)]
pub const HOSTFXR_LIB_NAME: &str = "hostfxr.dll";
#[cfg(target_os = "macos")]
pub const HOSTFXR_LIB_NAME: &str = "libhostfxr.dylib";
#[cfg(not(any(windows, target_os = "macos")))]
pub const HOSTFXR_LIB_NAME: &str = "libhostfxr.so";

/// Filename for PowerShell's CoreCLR runtime configuration.
pub const PWSH_RUNTIME_CONFIG_NAME: &str = "pwsh.runtimeconfig.json";

/// Filename for the PowerShell engine assembly.
pub const SMA_ASSEMBLY_NAME: &str = "System.Management.Automation.dll";

/// Official .NET `hostfxr_initialize_parameters` struct.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct HostfxrInitializeParameters {
    pub size: usize,
    pub host_path: *const CharT,
    pub dotnet_root: *const CharT,
}

/// Official .NET `hostfxr_delegate_type` enumeration.
#[repr(i32)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HostfxrDelegateType {
    ComActivation = 0,
    LoadInMemoryAssembly = 1,
    WinrtActivation = 2,
    ComRegister = 3,
    ComUnregister = 4,
    LoadAssemblyAndGetFunctionPointer = 5,
    GetFunctionPointer = 6,
    LoadAssembly = 7,
    LoadAssemblyBytes = 8,
}

/// Exact C ABI signature for `hostfxr_initialize_for_runtime_config`.
pub type HostfxrInitializeForRuntimeConfigFn = unsafe extern "C" fn(
    runtime_config_path: *const CharT,
    parameters: *const HostfxrInitializeParameters,
    host_context_handle: *mut HostfxrHandle,
) -> i32;

/// Exact C ABI signature for `hostfxr_get_runtime_delegate`.
pub type HostfxrGetRuntimeDelegateFn = unsafe extern "C" fn(
    host_context_handle: HostfxrHandle,
    delegate_type: c_int,
    delegate: *mut *mut c_void,
) -> i32;

/// Exact C ABI signature for `hostfxr_close`.
pub type HostfxrCloseFn = unsafe extern "C" fn(host_context_handle: HostfxrHandle) -> i32;

/// Exact C ABI signature for `load_assembly_and_get_function_pointer_fn`.
///
/// Uses `extern "system"` to match `CORECLR_DELEGATE_CALLTYPE` (`__stdcall` on
/// 32-bit Windows, C ABI on x64 and Unix).
pub type LoadAssemblyAndGetFunctionPointerFn = unsafe extern "system" fn(
    assembly_path: *const CharT,
    type_name: *const CharT,
    method_name: *const CharT,
    delegate_type_name: *const CharT,
    reserved: *mut c_void,
    delegate: *mut *mut c_void,
) -> c_int;

/// Translate .NET `hostfxr` status codes (from `error_codes.h`) into human-readable messages.
pub fn hostfxr_status_message(status: i32) -> &'static str {
    match status as u32 {
        0 => "Success",
        1 => "Success_HostAlreadyInitialized",
        2 => "Success_DifferentRuntimeProperties",
        0x8000_8080 => "InvalidArgFailure",
        0x8000_8081 => "CoreHostLibLoadFailure",
        0x8000_8082 => "CoreHostLibMissingFailure",
        0x8000_8083 => "CoreHostEntryPointFailure",
        0x8000_8084 => "CoreHostCurHostFindFailure",
        0x8000_8088 => "CoreClrResolveFailure",
        0x8000_8089 => "CoreClrBindFailure",
        0x8000_808a => "CoreClrInitFailure",
        0x8000_808b => "CoreClrExeFailure",
        0x8000_808c => "ResolverInitFailure",
        0x8000_808d => "ResolverResolveFailure",
        0x8000_808e => "LibHostCurExeFindFailure",
        0x8000_808f => "LibHostInitFailure",
        0x8000_8092 => "LibHostInvalidArgs",
        0x8000_8093 => "InvalidConfigFile",
        0x8000_8094 => "AppArgNotRunnable",
        0x8000_8095 => "AppHostExeNotBoundFailure",
        0x8000_8096 => "FrameworkMissingFailure",
        0x8000_8097 => "HostApiFailed",
        0x8000_8098 => "HostApiBufferTooSmall",
        0x8000_8099 => "LibHostUnknownCommand",
        0x8000_809a => "LibHostAppRootFindFailure",
        0x8000_809b => "SdkResolverResolveFailure",
        0x8000_809c => "FrameworkCompatFailure",
        0x8000_809d => "FrameworkCompatRetry",
        0x8000_80a0 => "HostIncompatibleConfig",
        0x8000_80a1 => "HostApiUnsupportedVersion",
        0x8000_80a2 => "HostInvalidState",
        0x8000_80a3 => "HostPropertyNotFound",
        0x8000_80a4 => "CoreHostIncompatibleConfig",
        0x8000_80a5 => "HostApiUnsupportedScenario",
        0x8000_80a6 => "HostFeatureDisabled",
        _ if status >= 0 => "Success",
        _ => "HostfxrFailure",
    }
}

/// Errors produced by `hostfxr` discovery, dynamic loading, or CoreCLR initialization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostfxrError {
    FeatureDisabled,
    NotFound {
        component: &'static str,
        detail: String,
    },
    InvalidPath {
        label: &'static str,
        detail: String,
    },
    LibraryLoadFailed {
        path: PathBuf,
        detail: String,
    },
    SymbolMissing {
        symbol: &'static str,
        detail: String,
    },
    RuntimeCallFailed {
        operation: &'static str,
        status: i32,
        detail: &'static str,
    },
    AlreadyClosed,
}

impl fmt::Display for HostfxrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FeatureDisabled => write!(
                f,
                "in-process CoreCLR host is disabled in this build; rebuild with `--features ps-host` or use the warm PowerShell daemon"
            ),
            Self::NotFound { component, detail } => {
                write!(f, "missing CoreCLR component `{component}`: {detail}")
            }
            Self::InvalidPath { label, detail } => {
                write!(f, "invalid {label}: {detail}")
            }
            Self::LibraryLoadFailed { path, detail } => {
                write!(f, "failed to load `{}`: {detail}", path.display())
            }
            Self::SymbolMissing { symbol, detail } => {
                write!(f, "missing hostfxr symbol `{symbol}`: {detail}")
            }
            Self::RuntimeCallFailed {
                operation,
                status,
                detail,
            } => write!(
                f,
                "hostfxr `{operation}` failed with 0x{:08x} ({detail})",
                *status as u32
            ),
            Self::AlreadyClosed => write!(f, "hostfxr runtime handle is already closed"),
        }
    }
}

impl Error for HostfxrError {}

/// Diagnostic report describing whether in-process CoreCLR hosting is available.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostfxrProbe {
    pub feature_enabled: bool,
    pub hostfxr_path: Option<PathBuf>,
    pub hostfxr_version: Option<String>,
    pub dotnet_root: Option<PathBuf>,
    pub runtime_config_path: Option<PathBuf>,
    pub sma_assembly_path: Option<PathBuf>,
    pub searched_paths: Vec<PathBuf>,
    pub errors: Vec<String>,
}

impl HostfxrProbe {
    /// Returns `true` only when the `ps-host` feature is enabled and all required artifacts exist.
    pub fn is_ready(&self) -> bool {
        self.feature_enabled
            && self.hostfxr_path.is_some()
            && self.runtime_config_path.is_some()
            && self.sma_assembly_path.is_some()
    }

    /// Names of missing requirements preventing in-process CoreCLR hosting.
    pub fn missing_components(&self) -> Vec<&'static str> {
        let mut missing = Vec::new();
        if !self.feature_enabled {
            missing.push("feature:ps-host");
        }
        if self.hostfxr_path.is_none() {
            missing.push(HOSTFXR_LIB_NAME);
        }
        if self.runtime_config_path.is_none() {
            missing.push(PWSH_RUNTIME_CONFIG_NAME);
        }
        if self.sma_assembly_path.is_none() {
            missing.push(SMA_ASSEMBLY_NAME);
        }
        missing
    }

    /// Multi-line human-readable probe report with actionable remediation hints.
    pub fn diagnostic_report(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "ps-host feature: {}\n",
            if self.feature_enabled {
                "enabled"
            } else {
                "disabled (rebuild with --features ps-host)"
            }
        ));
        match (&self.hostfxr_path, &self.hostfxr_version) {
            (Some(p), Some(v)) => out.push_str(&format!("hostfxr: {} (v{v})\n", p.display())),
            (Some(p), None) => out.push_str(&format!("hostfxr: {} (bundled)\n", p.display())),
            (None, _) => out.push_str(&format!("hostfxr: not found ({HOSTFXR_LIB_NAME})\n")),
        }
        if let Some(root) = &self.dotnet_root {
            out.push_str(&format!("dotnet root: {}\n", root.display()));
        } else {
            out.push_str("dotnet root: not found (set DOTNET_ROOT)\n");
        }
        match &self.runtime_config_path {
            Some(p) => out.push_str(&format!("runtimeconfig: {}\n", p.display())),
            None => out.push_str(&format!(
                "runtimeconfig: not found ({PWSH_RUNTIME_CONFIG_NAME})\n"
            )),
        }
        match &self.sma_assembly_path {
            Some(p) => out.push_str(&format!("System.Management.Automation: {}\n", p.display())),
            None => out.push_str(&format!(
                "System.Management.Automation: not found ({SMA_ASSEMBLY_NAME})\n"
            )),
        }
        if !self.errors.is_empty() {
            out.push_str("notes:\n");
            for err in &self.errors {
                out.push_str(&format!("  - {err}\n"));
            }
        }
        out.push_str(&format!(
            "status: {}",
            if self.is_ready() {
                "ready"
            } else {
                "unavailable (fail-closed)"
            }
        ));
        out
    }
}

/// Parsed semver-like version used to order `host/fxr/<version>` directories.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FxrVersion {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub prerelease: Option<String>,
    pub raw: String,
}

impl FxrVersion {
    /// Parse a directory name like `"8.0.11"` or `"9.0.0-preview.7.24405.7"`.
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        let (core, prerelease) = match trimmed.split_once('-') {
            Some((c, pre)) => {
                if pre.is_empty() {
                    return None;
                }
                (c, Some(pre.to_string()))
            }
            None => (trimmed, None),
        };
        let mut parts = core.split('.');
        let major = parts.next()?.parse::<u64>().ok()?;
        let minor = parts.next()?.parse::<u64>().ok()?;
        let patch = parts.next()?.parse::<u64>().ok()?;
        if parts.next().is_some() {
            return None;
        }
        Some(Self {
            major,
            minor,
            patch,
            prerelease,
            raw: trimmed.to_string(),
        })
    }
}

impl Ord for FxrVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (&self.prerelease, &other.prerelease) {
                (None, None) => Ordering::Equal,
                // Stable release ranks above prerelease of the same major.minor.patch.
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(a), Some(b)) => a.cmp(b),
            })
    }
}

impl PartialOrd for FxrVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Build the prioritized, deduplicated list of `.NET` root directories to inspect.
pub fn candidate_dotnet_roots(
    env_dotnet_root: Option<&Path>,
    env_program_files: Option<&Path>,
    env_home: Option<&Path>,
    is_windows: bool,
) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if !p.as_os_str().is_empty() && !roots.contains(&p) {
            roots.push(p);
        }
    };

    if let Some(root) = env_dotnet_root {
        push_unique(root.to_path_buf());
    }

    if is_windows {
        if let Some(pf) = env_program_files {
            push_unique(join_with_sep(pf, "dotnet", '\\'));
        } else {
            push_unique(PathBuf::from(r"C:\Program Files\dotnet"));
        }
    } else {
        push_unique(PathBuf::from("/usr/share/dotnet"));
        push_unique(PathBuf::from("/usr/local/share/dotnet"));
        if let Some(home) = env_home {
            push_unique(join_with_sep(home, ".dotnet", '/'));
        }
    }

    roots
}

fn join_with_sep(base: &Path, child: &str, sep: char) -> PathBuf {
    let s = base.to_string_lossy();
    let trimmed = s.trim_end_matches(['\\', '/']);
    PathBuf::from(format!("{trimmed}{sep}{child}"))
}

/// Find the highest-versioned `<fxr_root>/<version>/<lib_name>` file.
pub fn latest_fxr_in_dir(fxr_root: &Path, lib_name: &str) -> Option<(PathBuf, FxrVersion)> {
    let entries = fs::read_dir(fxr_root).ok()?;
    let mut best: Option<(PathBuf, FxrVersion)> = None;

    for entry in entries.flatten() {
        let dir_path = entry.path();
        if !dir_path.is_dir() {
            continue;
        }
        let Some(name) = entry.file_name().into_string().ok() else {
            continue;
        };
        let Some(version) = FxrVersion::parse(&name) else {
            continue;
        };
        let candidate = dir_path.join(lib_name);
        if !candidate.is_file() {
            continue;
        }
        if best.as_ref().is_none_or(|(_, v)| version > *v) {
            best = Some((candidate, version));
        }
    }

    best
}

/// Locate a `pwsh` installation directory from the current `PATH` or known locations.
fn discover_pwsh_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if !dirs.contains(&p) {
            dirs.push(p);
        }
    };

    let exe_name = if cfg!(windows) { "pwsh.exe" } else { "pwsh" };
    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            let candidate = dir.join(exe_name);
            if candidate.is_file() {
                if let Ok(resolved) = fs::canonicalize(&candidate) {
                    if let Some(parent) = resolved.parent() {
                        push_unique(parent.to_path_buf());
                    }
                }
                push_unique(dir);
            }
        }
    }

    #[cfg(windows)]
    {
        if let Some(pf) = env::var_os("ProgramFiles") {
            let ps_root = PathBuf::from(pf).join("PowerShell");
            if let Ok(entries) = fs::read_dir(&ps_root) {
                let mut versions: Vec<(FxrVersion, PathBuf)> = entries
                    .flatten()
                    .filter_map(|e| {
                        let p = e.path();
                        if !p.is_dir() {
                            return None;
                        }
                        let name = e.file_name().into_string().ok()?;
                        // Windows MSI installs use `7` or `7.4.6`.
                        let v = FxrVersion::parse(&name).or_else(|| {
                            name.parse::<u64>().ok().map(|maj| FxrVersion {
                                major: maj,
                                minor: 0,
                                patch: 0,
                                prerelease: None,
                                raw: name,
                            })
                        })?;
                        Some((v, p))
                    })
                    .collect();
                versions.sort_by(|a, b| b.0.cmp(&a.0));
                for (_, p) in versions {
                    push_unique(p);
                }
            }
        }
        // Store / MSIX installs live under Program Files\WindowsApps\Microsoft.PowerShell_*.
        if let Ok(entries) = fs::read_dir(r"C:\Program Files\WindowsApps") {
            let mut apps: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.is_dir()
                        && p.file_name()
                            .and_then(|n| n.to_str())
                            .is_some_and(|n| n.starts_with("Microsoft.PowerShell_"))
                })
                .collect();
            apps.sort();
            apps.reverse();
            for p in apps {
                push_unique(p);
            }
        }
    }

    #[cfg(not(windows))]
    {
        for p in [
            "/opt/microsoft/powershell/7",
            "/usr/local/microsoft/powershell/7",
            "/snap/powershell/current/opt/powershell",
        ] {
            let pb = PathBuf::from(p);
            if pb.is_dir() {
                push_unique(pb);
            }
        }
    }

    dirs
}

/// Probe the local system for `hostfxr`, `pwsh.runtimeconfig.json`, and `System.Management.Automation.dll`.
pub fn discover_hostfxr() -> HostfxrProbe {
    let env_dotnet_root = env::var_os("DOTNET_ROOT").map(PathBuf::from);
    let env_program_files = env::var_os("ProgramFiles").map(PathBuf::from);
    let env_home = env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .map(PathBuf::from);
    let roots = candidate_dotnet_roots(
        env_dotnet_root.as_deref(),
        env_program_files.as_deref(),
        env_home.as_deref(),
        cfg!(windows),
    );
    let pwsh_dirs = discover_pwsh_dirs();
    discover_hostfxr_with(&roots, &pwsh_dirs, HOSTFXR_LIB_NAME)
}

/// Deterministic discovery routine parameterized for unit testing.
pub fn discover_hostfxr_with(
    dotnet_roots: &[PathBuf],
    pwsh_dirs: &[PathBuf],
    lib_name: &str,
) -> HostfxrProbe {
    let mut probe = HostfxrProbe {
        feature_enabled: cfg!(feature = "ps-host"),
        hostfxr_path: None,
        hostfxr_version: None,
        dotnet_root: None,
        runtime_config_path: None,
        sma_assembly_path: None,
        searched_paths: Vec::new(),
        errors: Vec::new(),
    };

    for dir in pwsh_dirs {
        probe.searched_paths.push(dir.clone());
        let rc = dir.join(PWSH_RUNTIME_CONFIG_NAME);
        let sma = dir.join(SMA_ASSEMBLY_NAME);
        let bundled = dir.join(lib_name);
        if probe.runtime_config_path.is_none() && rc.is_file() {
            probe.runtime_config_path = Some(rc.clone());
        }
        if probe.sma_assembly_path.is_none() && sma.is_file() {
            probe.sma_assembly_path = Some(sma);
        }
        // Self-contained PowerShell 7 bundles a matching hostfxr directly beside
        // pwsh.runtimeconfig.json; prefer it over a potentially mismatched system dotnet.
        if probe.hostfxr_path.is_none() && bundled.is_file() {
            probe.hostfxr_path = Some(bundled);
            probe.dotnet_root = Some(dir.clone());
        }
    }

    if probe.hostfxr_path.is_none() {
        for root in dotnet_roots {
            let fxr_dir = root.join("host").join("fxr");
            probe.searched_paths.push(fxr_dir.clone());
            if let Some((path, version)) = latest_fxr_in_dir(&fxr_dir, lib_name) {
                probe.hostfxr_path = Some(path);
                probe.hostfxr_version = Some(version.raw);
                probe.dotnet_root = Some(root.clone());
                break;
            }
        }
    }

    if !probe.feature_enabled {
        probe
            .errors
            .push("compiled without `--features ps-host`".to_string());
    }
    if probe.hostfxr_path.is_none() {
        probe.errors.push(format!(
            "no `{lib_name}` found in DOTNET_ROOT, standard dotnet roots, or pwsh directories"
        ));
    }
    if probe.runtime_config_path.is_none() {
        probe.errors.push(format!(
            "no `{PWSH_RUNTIME_CONFIG_NAME}` found; install PowerShell 7 (pwsh)"
        ));
    }
    if probe.sma_assembly_path.is_none() {
        probe.errors.push(format!(
            "no `{SMA_ASSEMBLY_NAME}` found; install PowerShell 7 (pwsh)"
        ));
    }

    probe
}

#[cfg(feature = "ps-host")]
mod imp {
    use super::*;

    #[cfg(windows)]
    mod sys {
        use super::*;
        use std::ffi::{CString, OsStr};
        use std::os::windows::ffi::OsStrExt;

        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn LoadLibraryW(lp_lib_file_name: *const u16) -> *mut c_void;
            fn GetProcAddress(
                h_module: *mut c_void,
                lp_proc_name: *const std::ffi::c_char,
            ) -> *mut c_void;
            fn FreeLibrary(h_module: *mut c_void) -> i32;
            fn GetLastError() -> u32;
        }

        pub struct DynLib(*mut c_void);

        impl DynLib {
            pub fn open(path: &Path) -> Result<Self, HostfxrError> {
                let wide = encode_path(path, "library path")?;
                let handle = unsafe { LoadLibraryW(wide.as_ptr()) };
                if handle.is_null() {
                    let err = unsafe { GetLastError() };
                    let detail = if err == 5
                        && path
                            .to_string_lossy()
                            .to_ascii_lowercase()
                            .contains("windowsapps")
                    {
                        "Win32 error 5 (Access Denied: Microsoft Store/MSIX WindowsApps packages block direct LoadLibraryW; install PowerShell 7 MSI/ZIP or use the warm PowerShell daemon)".to_string()
                    } else {
                        format!("Win32 error {err}")
                    };
                    return Err(HostfxrError::LibraryLoadFailed {
                        path: path.to_path_buf(),
                        detail,
                    });
                }
                Ok(Self(handle))
            }

            pub unsafe fn symbol(&self, name: &'static str) -> Result<*mut c_void, HostfxrError> {
                let c_name = CString::new(name).map_err(|_| HostfxrError::SymbolMissing {
                    symbol: name,
                    detail: "symbol name contains interior NUL".to_string(),
                })?;
                let ptr = unsafe { GetProcAddress(self.0, c_name.as_ptr()) };
                if ptr.is_null() {
                    let err = unsafe { GetLastError() };
                    return Err(HostfxrError::SymbolMissing {
                        symbol: name,
                        detail: format!("Win32 error {err}"),
                    });
                }
                Ok(ptr)
            }
        }

        impl Drop for DynLib {
            fn drop(&mut self) {
                if !self.0.is_null() {
                    unsafe {
                        let _ = FreeLibrary(self.0);
                    }
                    self.0 = std::ptr::null_mut();
                }
            }
        }

        pub fn encode_path(path: &Path, label: &'static str) -> Result<Vec<u16>, HostfxrError> {
            let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
            if wide.contains(&0) {
                return Err(HostfxrError::InvalidPath {
                    label,
                    detail: "path contains interior NUL".to_string(),
                });
            }
            wide.push(0);
            Ok(wide)
        }

        pub fn encode_str(s: &str, label: &'static str) -> Result<Vec<u16>, HostfxrError> {
            let mut wide: Vec<u16> = OsStr::new(s).encode_wide().collect();
            if wide.contains(&0) {
                return Err(HostfxrError::InvalidPath {
                    label,
                    detail: "string contains interior NUL".to_string(),
                });
            }
            wide.push(0);
            Ok(wide)
        }
    }

    #[cfg(unix)]
    mod sys {
        use super::*;
        use std::ffi::{CStr, CString};
        use std::os::unix::ffi::OsStrExt;

        const RTLD_NOW: c_int = 2;

        #[cfg_attr(any(target_os = "linux", target_os = "macos"), link(name = "dl"))]
        unsafe extern "C" {
            fn dlopen(filename: *const std::ffi::c_char, flags: c_int) -> *mut c_void;
            fn dlsym(handle: *mut c_void, symbol: *const std::ffi::c_char) -> *mut c_void;
            fn dlclose(handle: *mut c_void) -> c_int;
            fn dlerror() -> *const std::ffi::c_char;
        }

        fn last_dlerror() -> String {
            let ptr = unsafe { dlerror() };
            if ptr.is_null() {
                "unknown dlerror".to_string()
            } else {
                unsafe { CStr::from_ptr(ptr) }
                    .to_string_lossy()
                    .into_owned()
            }
        }

        pub struct DynLib(*mut c_void);

        impl DynLib {
            pub fn open(path: &Path) -> Result<Self, HostfxrError> {
                let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
                    HostfxrError::InvalidPath {
                        label: "library path",
                        detail: "path contains interior NUL".to_string(),
                    }
                })?;
                let handle = unsafe { dlopen(c_path.as_ptr(), RTLD_NOW) };
                if handle.is_null() {
                    return Err(HostfxrError::LibraryLoadFailed {
                        path: path.to_path_buf(),
                        detail: last_dlerror(),
                    });
                }
                Ok(Self(handle))
            }

            pub unsafe fn symbol(&self, name: &'static str) -> Result<*mut c_void, HostfxrError> {
                let c_name = CString::new(name).map_err(|_| HostfxrError::SymbolMissing {
                    symbol: name,
                    detail: "symbol name contains interior NUL".to_string(),
                })?;
                let ptr = unsafe { dlsym(self.0, c_name.as_ptr()) };
                if ptr.is_null() {
                    return Err(HostfxrError::SymbolMissing {
                        symbol: name,
                        detail: last_dlerror(),
                    });
                }
                Ok(ptr)
            }
        }

        impl Drop for DynLib {
            fn drop(&mut self) {
                if !self.0.is_null() {
                    unsafe {
                        let _ = dlclose(self.0);
                    }
                    self.0 = std::ptr::null_mut();
                }
            }
        }

        pub fn encode_path(
            path: &Path,
            label: &'static str,
        ) -> Result<Vec<std::ffi::c_char>, HostfxrError> {
            let c = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
                HostfxrError::InvalidPath {
                    label,
                    detail: "path contains interior NUL".to_string(),
                }
            })?;
            Ok(c.into_bytes_with_nul()
                .into_iter()
                .map(|b| b as std::ffi::c_char)
                .collect())
        }

        pub fn encode_str(
            s: &str,
            label: &'static str,
        ) -> Result<Vec<std::ffi::c_char>, HostfxrError> {
            let c = CString::new(s).map_err(|_| HostfxrError::InvalidPath {
                label,
                detail: "string contains interior NUL".to_string(),
            })?;
            Ok(c.into_bytes_with_nul()
                .into_iter()
                .map(|b| b as std::ffi::c_char)
                .collect())
        }
    }

    /// Dynamically loaded `hostfxr` library exposing the exact official C ABI entry points.
    pub struct HostfxrLibrary {
        lib: std::mem::ManuallyDrop<sys::DynLib>,
        unload_on_drop: bool,
        path: PathBuf,
        pub initialize_for_runtime_config: HostfxrInitializeForRuntimeConfigFn,
        pub get_runtime_delegate: HostfxrGetRuntimeDelegateFn,
        pub close: HostfxrCloseFn,
    }

    impl Drop for HostfxrLibrary {
        fn drop(&mut self) {
            if self.unload_on_drop {
                unsafe { std::mem::ManuallyDrop::drop(&mut self.lib) };
            }
        }
    }

    impl HostfxrLibrary {
        /// Load `hostfxr` from `path` and resolve the required C ABI symbols.
        pub fn load(path: &Path) -> Result<Self, HostfxrError> {
            if !path.is_file() {
                return Err(HostfxrError::NotFound {
                    component: HOSTFXR_LIB_NAME,
                    detail: format!("file does not exist: {}", path.display()),
                });
            }
            let lib = sys::DynLib::open(path)?;
            let init_ptr = unsafe { lib.symbol("hostfxr_initialize_for_runtime_config")? };
            let delegate_ptr = unsafe { lib.symbol("hostfxr_get_runtime_delegate")? };
            let close_ptr = unsafe { lib.symbol("hostfxr_close")? };

            // SAFETY: function pointer signatures match the official .NET hostfxr.h ABI.
            Ok(Self {
                lib: std::mem::ManuallyDrop::new(lib),
                unload_on_drop: true,
                path: path.to_path_buf(),
                initialize_for_runtime_config: unsafe {
                    std::mem::transmute::<*mut c_void, HostfxrInitializeForRuntimeConfigFn>(
                        init_ptr,
                    )
                },
                get_runtime_delegate: unsafe {
                    std::mem::transmute::<*mut c_void, HostfxrGetRuntimeDelegateFn>(delegate_ptr)
                },
                close: unsafe { std::mem::transmute::<*mut c_void, HostfxrCloseFn>(close_ptr) },
            })
        }

        pub fn path(&self) -> &Path {
            &self.path
        }

        /// Prevent `FreeLibrary`/`dlclose` on drop once CoreCLR has initialized in-process.
        fn keep_loaded(&mut self) {
            self.unload_on_drop = false;
        }
    }

    /// Initialized CoreCLR runtime context backed by a loaded `hostfxr` library.
    pub struct HostfxrRuntime {
        lib: HostfxrLibrary,
        handle: HostfxrHandle,
        closed: bool,
    }

    impl HostfxrRuntime {
        /// Initialize CoreCLR from `hostfxr_path` and `runtime_config_path`.
        pub fn initialize(
            hostfxr_path: &Path,
            runtime_config_path: &Path,
            dotnet_root: Option<&Path>,
        ) -> Result<Self, HostfxrError> {
            if !runtime_config_path.is_file() {
                return Err(HostfxrError::NotFound {
                    component: PWSH_RUNTIME_CONFIG_NAME,
                    detail: format!("file does not exist: {}", runtime_config_path.display()),
                });
            }
            let mut lib = HostfxrLibrary::load(hostfxr_path)?;
            let rc_encoded = sys::encode_path(runtime_config_path, "runtimeconfig path")?;
            let root_encoded = match dotnet_root {
                Some(r) => Some(sys::encode_path(r, "dotnet_root path")?),
                None => None,
            };
            let params = HostfxrInitializeParameters {
                size: std::mem::size_of::<HostfxrInitializeParameters>(),
                host_path: std::ptr::null(),
                dotnet_root: root_encoded
                    .as_ref()
                    .map_or(std::ptr::null(), |v| v.as_ptr()),
            };

            let mut handle: HostfxrHandle = std::ptr::null_mut();
            let status = unsafe {
                (lib.initialize_for_runtime_config)(rc_encoded.as_ptr(), &params, &mut handle)
            };
            if status < 0 || handle.is_null() {
                return Err(HostfxrError::RuntimeCallFailed {
                    operation: "hostfxr_initialize_for_runtime_config",
                    status,
                    detail: hostfxr_status_message(status),
                });
            }

            // CoreCLR cannot be safely unloaded from the process once initialized.
            lib.keep_loaded();

            Ok(Self {
                lib,
                handle,
                closed: false,
            })
        }

        /// Initialize CoreCLR using a validated [`HostfxrProbe`].
        pub fn from_probe(probe: &HostfxrProbe) -> Result<Self, HostfxrError> {
            let hostfxr_path =
                probe
                    .hostfxr_path
                    .as_deref()
                    .ok_or_else(|| HostfxrError::NotFound {
                        component: HOSTFXR_LIB_NAME,
                        detail: probe.diagnostic_report(),
                    })?;
            let runtime_config_path =
                probe
                    .runtime_config_path
                    .as_deref()
                    .ok_or_else(|| HostfxrError::NotFound {
                        component: PWSH_RUNTIME_CONFIG_NAME,
                        detail: probe.diagnostic_report(),
                    })?;
            if probe.sma_assembly_path.is_none() {
                return Err(HostfxrError::NotFound {
                    component: SMA_ASSEMBLY_NAME,
                    detail: probe.diagnostic_report(),
                });
            }
            Self::initialize(
                hostfxr_path,
                runtime_config_path,
                probe.dotnet_root.as_deref(),
            )
        }

        /// Retrieve the `load_assembly_and_get_function_pointer_fn` runtime delegate.
        pub fn get_load_assembly_fn(
            &self,
        ) -> Result<LoadAssemblyAndGetFunctionPointerFn, HostfxrError> {
            if self.closed {
                return Err(HostfxrError::AlreadyClosed);
            }
            let mut delegate: *mut c_void = std::ptr::null_mut();
            let status = unsafe {
                (self.lib.get_runtime_delegate)(
                    self.handle,
                    HostfxrDelegateType::LoadAssemblyAndGetFunctionPointer as c_int,
                    &mut delegate,
                )
            };
            if status < 0 || delegate.is_null() {
                return Err(HostfxrError::RuntimeCallFailed {
                    operation: "hostfxr_get_runtime_delegate",
                    status,
                    detail: hostfxr_status_message(status),
                });
            }
            Ok(unsafe {
                std::mem::transmute::<*mut c_void, LoadAssemblyAndGetFunctionPointerFn>(delegate)
            })
        }

        /// Load a managed assembly and return a pointer to the requested method.
        pub fn load_assembly_function(
            &self,
            assembly_path: &Path,
            type_name: &str,
            method_name: &str,
            delegate_type_name: Option<&str>,
        ) -> Result<*mut c_void, HostfxrError> {
            if !assembly_path.is_file() {
                return Err(HostfxrError::NotFound {
                    component: "managed assembly",
                    detail: format!("file does not exist: {}", assembly_path.display()),
                });
            }
            let loader = self.get_load_assembly_fn()?;
            let asm_enc = sys::encode_path(assembly_path, "assembly path")?;
            let type_enc = sys::encode_str(type_name, "type name")?;
            let method_enc = sys::encode_str(method_name, "method name")?;
            let delegate_enc = match delegate_type_name {
                Some(name) => Some(sys::encode_str(name, "delegate type name")?),
                None => None,
            };
            let mut fn_ptr: *mut c_void = std::ptr::null_mut();
            let status = unsafe {
                loader(
                    asm_enc.as_ptr(),
                    type_enc.as_ptr(),
                    method_enc.as_ptr(),
                    delegate_enc
                        .as_ref()
                        .map_or(std::ptr::null(), |v| v.as_ptr()),
                    std::ptr::null_mut(),
                    &mut fn_ptr,
                )
            };
            if status < 0 || fn_ptr.is_null() {
                return Err(HostfxrError::RuntimeCallFailed {
                    operation: "load_assembly_and_get_function_pointer",
                    status,
                    detail: hostfxr_status_message(status),
                });
            }
            Ok(fn_ptr)
        }

        /// Explicitly close the `hostfxr` context handle.
        pub fn close(mut self) -> Result<(), HostfxrError> {
            self.close_inner()
        }

        fn close_inner(&mut self) -> Result<(), HostfxrError> {
            if self.closed {
                return Ok(());
            }
            self.closed = true;
            let status = unsafe { (self.lib.close)(self.handle) };
            self.handle = std::ptr::null_mut();
            if status < 0 {
                return Err(HostfxrError::RuntimeCallFailed {
                    operation: "hostfxr_close",
                    status,
                    detail: hostfxr_status_message(status),
                });
            }
            Ok(())
        }
    }

    impl Drop for HostfxrRuntime {
        fn drop(&mut self) {
            let _ = self.close_inner();
        }
    }
}

#[cfg(not(feature = "ps-host"))]
mod imp {
    use super::*;

    /// Fail-closed stub when `ward` is built without `--features ps-host`.
    pub struct HostfxrLibrary;

    impl HostfxrLibrary {
        pub fn load(_path: &Path) -> Result<Self, HostfxrError> {
            Err(HostfxrError::FeatureDisabled)
        }

        pub fn path(&self) -> &Path {
            Path::new("")
        }
    }

    /// Fail-closed stub when `ward` is built without `--features ps-host`.
    pub struct HostfxrRuntime;

    impl HostfxrRuntime {
        pub fn initialize(
            _hostfxr_path: &Path,
            _runtime_config_path: &Path,
            _dotnet_root: Option<&Path>,
        ) -> Result<Self, HostfxrError> {
            Err(HostfxrError::FeatureDisabled)
        }

        pub fn from_probe(_probe: &HostfxrProbe) -> Result<Self, HostfxrError> {
            Err(HostfxrError::FeatureDisabled)
        }

        pub fn get_load_assembly_fn(
            &self,
        ) -> Result<LoadAssemblyAndGetFunctionPointerFn, HostfxrError> {
            Err(HostfxrError::FeatureDisabled)
        }

        pub fn load_assembly_function(
            &self,
            _assembly_path: &Path,
            _type_name: &str,
            _method_name: &str,
            _delegate_type_name: Option<&str>,
        ) -> Result<*mut c_void, HostfxrError> {
            Err(HostfxrError::FeatureDisabled)
        }

        pub fn close(self) -> Result<(), HostfxrError> {
            Err(HostfxrError::FeatureDisabled)
        }
    }
}

pub use imp::{HostfxrLibrary, HostfxrRuntime};

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos();
            let dir = env::temp_dir().join(format!(
                "ward_hostfxr_test_{prefix}_{}_{stamp}",
                std::process::id()
            ));
            fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn touch(path: &Path) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent");
        }
        fs::write(path, b"stub").expect("write stub");
    }

    #[test]
    fn fxr_version_parsing_and_sorting() {
        let mut versions: Vec<FxrVersion> = [
            "6.0.36",
            "10.0.0-preview.1",
            "8.0.11",
            "8.0.2",
            "9.0.0-rc.1",
            "9.0.0",
            "not-a-version",
            "7.0",
            "8.0.1.2",
            "9.0.0-",
        ]
        .iter()
        .filter_map(|s| FxrVersion::parse(s))
        .collect();

        versions.sort();
        let ordered: Vec<&str> = versions.iter().map(|v| v.raw.as_str()).collect();
        assert_eq!(
            ordered,
            vec![
                "6.0.36",
                "8.0.2",
                "8.0.11",
                "9.0.0-rc.1",
                "9.0.0",
                "10.0.0-preview.1",
            ]
        );
    }

    #[test]
    fn candidate_roots_windows_and_unix() {
        let win = candidate_dotnet_roots(
            Some(Path::new(r"D:\custom-dotnet")),
            Some(Path::new(r"C:\Program Files")),
            None,
            true,
        );
        assert_eq!(
            win,
            vec![
                PathBuf::from(r"D:\custom-dotnet"),
                PathBuf::from(r"C:\Program Files\dotnet"),
            ]
        );

        let unix = candidate_dotnet_roots(
            Some(Path::new("/usr/share/dotnet")),
            None,
            Some(Path::new("/home/dev")),
            false,
        );
        assert_eq!(
            unix,
            vec![
                PathBuf::from("/usr/share/dotnet"),
                PathBuf::from("/usr/local/share/dotnet"),
                PathBuf::from("/home/dev/.dotnet"),
            ]
        );
    }

    #[test]
    fn latest_fxr_picks_highest_version_with_library() {
        let tmp = TempDir::new("fxr");
        let fxr = tmp.path().join("host").join("fxr");
        touch(&fxr.join("6.0.36").join("hostfxr.dll"));
        touch(&fxr.join("8.0.11").join("hostfxr.dll"));
        // Higher version directory without the DLL must be ignored.
        fs::create_dir_all(fxr.join("9.0.0")).expect("create empty 9.0.0");
        // Non-version folder must be ignored.
        touch(&fxr.join("backup").join("hostfxr.dll"));

        let (found, ver) = latest_fxr_in_dir(&fxr, "hostfxr.dll").expect("should find hostfxr");
        assert_eq!(ver.raw, "8.0.11");
        assert_eq!(found, fxr.join("8.0.11").join("hostfxr.dll"));
    }

    #[test]
    fn discover_hostfxr_finds_dotnet_and_pwsh_artifacts() {
        let tmp = TempDir::new("discover");
        let dotnet_root = tmp.path().join("dotnet");
        let pwsh_dir = tmp.path().join("pwsh");
        touch(&dotnet_root.join("host/fxr/8.0.11/libhostfxr.so"));
        touch(&pwsh_dir.join(PWSH_RUNTIME_CONFIG_NAME));
        touch(&pwsh_dir.join(SMA_ASSEMBLY_NAME));

        let probe = discover_hostfxr_with(
            std::slice::from_ref(&dotnet_root),
            std::slice::from_ref(&pwsh_dir),
            "libhostfxr.so",
        );
        assert_eq!(
            probe.hostfxr_path,
            Some(dotnet_root.join("host/fxr/8.0.11/libhostfxr.so"))
        );
        assert_eq!(probe.hostfxr_version.as_deref(), Some("8.0.11"));
        assert_eq!(probe.dotnet_root, Some(dotnet_root));
        assert_eq!(
            probe.runtime_config_path,
            Some(pwsh_dir.join(PWSH_RUNTIME_CONFIG_NAME))
        );
        assert_eq!(
            probe.sma_assembly_path,
            Some(pwsh_dir.join(SMA_ASSEMBLY_NAME))
        );
        assert_eq!(probe.is_ready(), cfg!(feature = "ps-host"));

        let report = probe.diagnostic_report();
        assert!(report.contains("8.0.11"));
        assert!(report.contains(PWSH_RUNTIME_CONFIG_NAME));
        assert!(report.contains(SMA_ASSEMBLY_NAME));
    }

    #[test]
    fn discover_hostfxr_uses_bundled_pwsh_hostfxr_as_fallback() {
        let tmp = TempDir::new("bundled");
        let pwsh_dir = tmp.path().join("pwsh");
        touch(&pwsh_dir.join("hostfxr.dll"));
        touch(&pwsh_dir.join(PWSH_RUNTIME_CONFIG_NAME));
        touch(&pwsh_dir.join(SMA_ASSEMBLY_NAME));

        let probe = discover_hostfxr_with(&[], std::slice::from_ref(&pwsh_dir), "hostfxr.dll");
        assert_eq!(probe.hostfxr_path, Some(pwsh_dir.join("hostfxr.dll")));
        assert_eq!(probe.hostfxr_version, None);
        assert!(probe.diagnostic_report().contains("bundled"));
    }

    #[test]
    fn discover_hostfxr_reports_missing_components() {
        let tmp = TempDir::new("missing");
        let probe = discover_hostfxr_with(&[tmp.path().join("empty")], &[], HOSTFXR_LIB_NAME);
        assert!(!probe.is_ready());
        let missing = probe.missing_components();
        assert!(missing.contains(&HOSTFXR_LIB_NAME));
        assert!(missing.contains(&PWSH_RUNTIME_CONFIG_NAME));
        assert!(missing.contains(&SMA_ASSEMBLY_NAME));
        if !cfg!(feature = "ps-host") {
            assert!(missing.contains(&"feature:ps-host"));
        }
        assert!(probe
            .diagnostic_report()
            .contains("unavailable (fail-closed)"));
    }

    #[test]
    fn discover_hostfxr_prefers_bundled_pwsh_over_system_dotnet() {
        let tmp = TempDir::new("prefer_bundled");
        let dotnet_root = tmp.path().join("dotnet");
        let pwsh_dir = tmp.path().join("pwsh");
        touch(&dotnet_root.join("host/fxr/6.0.36/hostfxr.dll"));
        touch(&pwsh_dir.join("hostfxr.dll"));
        touch(&pwsh_dir.join(PWSH_RUNTIME_CONFIG_NAME));
        touch(&pwsh_dir.join(SMA_ASSEMBLY_NAME));

        let probe = discover_hostfxr_with(
            &[dotnet_root],
            std::slice::from_ref(&pwsh_dir),
            "hostfxr.dll",
        );
        assert_eq!(probe.hostfxr_path, Some(pwsh_dir.join("hostfxr.dll")));
        assert_eq!(probe.dotnet_root, Some(pwsh_dir));
        assert_eq!(probe.hostfxr_version, None);
    }

    #[test]
    fn status_messages_and_abi_constants() {
        assert_eq!(hostfxr_status_message(0), "Success");
        assert_eq!(hostfxr_status_message(1), "Success_HostAlreadyInitialized");
        assert_eq!(
            hostfxr_status_message(0x8000_8082u32 as i32),
            "CoreHostLibMissingFailure"
        );
        assert_eq!(
            hostfxr_status_message(0x8000_8083u32 as i32),
            "CoreHostEntryPointFailure"
        );
        assert_eq!(
            hostfxr_status_message(0x8000_808au32 as i32),
            "CoreClrInitFailure"
        );
        assert_eq!(
            hostfxr_status_message(0x8000_808bu32 as i32),
            "CoreClrExeFailure"
        );
        assert_eq!(
            hostfxr_status_message(0x8000_808cu32 as i32),
            "ResolverInitFailure"
        );
        assert_eq!(
            hostfxr_status_message(0x8000_8093u32 as i32),
            "InvalidConfigFile"
        );
        assert_eq!(
            hostfxr_status_message(0x8000_8096u32 as i32),
            "FrameworkMissingFailure"
        );
        assert_eq!(
            hostfxr_status_message(0x8000_80a2u32 as i32),
            "HostInvalidState"
        );
        assert_eq!(
            hostfxr_status_message(0x8000_80a3u32 as i32),
            "HostPropertyNotFound"
        );
        assert_eq!(
            hostfxr_status_message(0x8000_80a4u32 as i32),
            "CoreHostIncompatibleConfig"
        );
        assert_eq!(
            HostfxrDelegateType::LoadAssemblyAndGetFunctionPointer as i32,
            5
        );
        assert_eq!(UNMANAGEDCALLERSONLY_METHOD, (-1isize) as *const CharT);
        assert_eq!(
            std::mem::size_of::<HostfxrInitializeParameters>(),
            3 * std::mem::size_of::<usize>()
        );
    }

    #[cfg(not(feature = "ps-host"))]
    #[test]
    fn stub_api_fails_closed_without_panicking() {
        let missing = Path::new("does_not_exist.dll");
        assert_eq!(
            HostfxrLibrary::load(missing).err(),
            Some(HostfxrError::FeatureDisabled)
        );
        assert_eq!(
            HostfxrRuntime::initialize(missing, missing, None).err(),
            Some(HostfxrError::FeatureDisabled)
        );
        let probe = discover_hostfxr_with(&[], &[], HOSTFXR_LIB_NAME);
        assert_eq!(
            HostfxrRuntime::from_probe(&probe).err(),
            Some(HostfxrError::FeatureDisabled)
        );
        assert!(HostfxrError::FeatureDisabled
            .to_string()
            .contains("--features ps-host"));
    }

    #[cfg(feature = "ps-host")]
    #[test]
    fn ps_host_load_fails_closed_on_missing_file() {
        let missing = Path::new("definitely_missing_hostfxr_12345.dll");
        match HostfxrLibrary::load(missing) {
            Err(HostfxrError::NotFound { component, .. }) => {
                assert_eq!(component, HOSTFXR_LIB_NAME);
            }
            other => panic!("expected NotFound, got {}", other.is_ok()),
        }
    }

    #[cfg(feature = "ps-host")]
    #[test]
    fn ps_host_from_probe_fails_closed_when_incomplete() {
        let probe = discover_hostfxr_with(&[], &[], HOSTFXR_LIB_NAME);
        assert!(HostfxrRuntime::from_probe(&probe).is_err());
    }

    #[test]
    fn live_discover_hostfxr_does_not_panic() {
        let probe = discover_hostfxr();
        let report = probe.diagnostic_report();
        assert!(report.contains("ps-host feature:"));
        assert!(report.contains("status:"));
    }
}
