//! In-process CoreCLR (`hostfxr` / `Ward.PsHost.dll`) runspace bridge and
//! streaming pipeline contract for Ward's PowerShell host layer.
//!
//! This module is intentionally pure Rust with zero external dependencies and
//! zero `unsafe` in the public safe API. When compiled with a future `ps-host`
//! feature flag and a loaded `Ward.PsHost.dll`, the `#[repr(C)]` descriptors
//! here define the exact ABI boundary between Ward and CoreCLR.

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::fmt;

/// Current C-ABI contract version shared with `Ward.PsHost.dll`.
pub const WARD_PS_ABI_VERSION: u32 = 1;

/// Default maximum number of streamed objects accepted from a single invocation.
pub const DEFAULT_MAX_STREAM_ITEMS: usize = 10_000;

/// Default maximum estimated payload size (bytes) accepted from a single stream.
pub const DEFAULT_MAX_STREAM_BYTES: usize = 16 * 1024 * 1024;

/// PowerShell backend selection policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PsHostBackend {
    /// Prefer in-process CoreCLR when compiled and available, else fall back to daemon.
    #[default]
    Auto,
    /// Require in-process CoreCLR. Fails closed if `ps-host` or `hostfxr` is unavailable.
    InProcessOnly,
    /// Force the out-of-process warm PowerShell daemon.
    DaemonOnly,
}

/// Runtime and compile-time availability probe passed to [`PsHostBackend::resolve`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PsHostCapabilities {
    /// Whether this binary was compiled with the optional `ps-host` feature.
    pub ps_host_enabled: bool,
    /// Whether a compatible `hostfxr` runtime library was located at runtime.
    pub hostfxr_available: bool,
    /// Whether the warm out-of-process PowerShell daemon is available.
    pub daemon_available: bool,
}

impl PsHostCapabilities {
    /// Returns `true` when in-process CoreCLR hosting can be initialized.
    pub const fn can_run_in_process(&self) -> bool {
        self.ps_host_enabled && self.hostfxr_available
    }
}

/// Concrete backend chosen by [`PsHostBackend::resolve`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolvedBackend {
    InProcess,
    Daemon,
}

impl PsHostBackend {
    /// Resolve a backend policy against observed capabilities.
    ///
    /// `InProcessOnly` is strictly fail-closed: it never silently falls back to
    /// the daemon when either the `ps-host` build feature or `hostfxr` is missing.
    pub fn resolve(self, caps: PsHostCapabilities) -> Result<ResolvedBackend, PsBridgeError> {
        match self {
            PsHostBackend::InProcessOnly => {
                if !caps.ps_host_enabled {
                    return Err(PsBridgeError::InProcessUnavailable(
                        "in-process host requested (InProcessOnly) but binary was built without ps-host feature".into(),
                    ));
                }
                if !caps.hostfxr_available {
                    return Err(PsBridgeError::InProcessUnavailable(
                        "in-process host requested (InProcessOnly) but hostfxr runtime was not found".into(),
                    ));
                }
                Ok(ResolvedBackend::InProcess)
            }
            PsHostBackend::DaemonOnly => {
                if caps.daemon_available {
                    Ok(ResolvedBackend::Daemon)
                } else {
                    Err(PsBridgeError::DaemonUnavailable(
                        "daemon host requested (DaemonOnly) but warm PowerShell daemon is unavailable".into(),
                    ))
                }
            }
            PsHostBackend::Auto => {
                if caps.can_run_in_process() {
                    Ok(ResolvedBackend::InProcess)
                } else if caps.daemon_available {
                    Ok(ResolvedBackend::Daemon)
                } else {
                    Err(PsBridgeError::NoBackendAvailable(
                        "neither in-process hostfxr runtime nor warm PowerShell daemon is available".into(),
                    ))
                }
            }
        }
    }
}

/// Typed representation of a PowerShell pipeline value.
#[derive(Debug, Clone, PartialEq)]
pub enum PsValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Array(Vec<PsValue>),
    Object(BTreeMap<String, PsValue>),
}

impl PsValue {
    /// Conservative in-memory/serialized byte estimate for bounded streaming backpressure.
    pub fn estimated_bytes(&self) -> usize {
        match self {
            PsValue::Null => 4,
            PsValue::Bool(b) => {
                if *b {
                    4
                } else {
                    5
                }
            }
            PsValue::Int(_) => 8,
            PsValue::Float(_) => 8,
            PsValue::Str(s) => s.len(),
            PsValue::Array(items) => items.iter().fold(2usize, |acc, v| {
                acc.saturating_add(v.estimated_bytes()).saturating_add(1)
            }),
            PsValue::Object(map) => map.iter().fold(2usize, |acc, (k, v)| {
                acc.saturating_add(k.len())
                    .saturating_add(v.estimated_bytes())
                    .saturating_add(4)
            }),
        }
    }
}

/// A single streamed PowerShell object with optional .NET type metadata.
#[derive(Debug, Clone, PartialEq)]
pub struct PsObject {
    pub type_name: Option<String>,
    pub value: PsValue,
}

impl PsObject {
    /// Wrap any [`PsValue`] as an untyped pipeline object.
    pub fn from_value(value: PsValue) -> Self {
        Self {
            type_name: None,
            value,
        }
    }

    /// Wrap a [`PsValue`] with its .NET type name (e.g. `System.Diagnostics.Process`).
    pub fn with_type(type_name: impl Into<String>, value: PsValue) -> Self {
        Self {
            type_name: Some(type_name.into()),
            value,
        }
    }

    /// Look up a named property if this object wraps [`PsValue::Object`].
    pub fn get(&self, key: &str) -> Option<&PsValue> {
        match &self.value {
            PsValue::Object(map) => map.get(key),
            _ => None,
        }
    }

    /// Estimated byte footprint used by [`BoundedStreamSink`].
    pub fn estimated_bytes(&self) -> usize {
        let type_bytes = self.type_name.as_deref().map_or(0, str::len);
        type_bytes.saturating_add(self.value.estimated_bytes())
    }
}

/// Behavior when a streaming pipeline exceeds [`StreamLimits`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OverflowPolicy {
    /// Fail closed with [`PsBridgeError::StreamLimitExceeded`].
    #[default]
    Error,
    /// Stop accepting new items and report `truncated = true` in [`PsStreamStats`].
    Truncate,
}

/// Backpressure caps preventing unbounded PowerShell pipelines from OOMing Ward.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamLimits {
    pub max_items: usize,
    pub max_bytes: usize,
    pub overflow: OverflowPolicy,
}

impl Default for StreamLimits {
    fn default() -> Self {
        Self {
            max_items: DEFAULT_MAX_STREAM_ITEMS,
            max_bytes: DEFAULT_MAX_STREAM_BYTES,
            overflow: OverflowPolicy::Error,
        }
    }
}

/// Summary metrics returned by [`PsBackend::invoke_stream`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PsStreamStats {
    pub items_received: usize,
    pub items_delivered: usize,
    pub bytes_estimated: usize,
    pub truncated: bool,
    pub cancelled_by_consumer: bool,
    pub elapsed_us: u64,
}

/// Enforces [`StreamLimits`] around a consumer callback.
///
/// The consumer returns `true` to continue receiving items or `false` to cancel.
pub struct BoundedStreamSink<'a> {
    limits: StreamLimits,
    stats: PsStreamStats,
    on_item: &'a mut dyn FnMut(PsObject) -> bool,
}

impl<'a> BoundedStreamSink<'a> {
    pub fn new(limits: StreamLimits, on_item: &'a mut dyn FnMut(PsObject) -> bool) -> Self {
        Self {
            limits,
            stats: PsStreamStats::default(),
            on_item,
        }
    }

    /// Push a single object into the sink.
    ///
    /// Returns `Ok(true)` to keep streaming, `Ok(false)` to stop cleanly
    /// (consumer cancellation or `OverflowPolicy::Truncate`), or `Err` on
    /// fail-closed limit overflow.
    pub fn push(&mut self, item: PsObject) -> Result<bool, PsBridgeError> {
        if self.stats.truncated || self.stats.cancelled_by_consumer {
            return Ok(false);
        }

        self.stats.items_received = self.stats.items_received.saturating_add(1);

        if self.stats.items_received > self.limits.max_items {
            return match self.limits.overflow {
                OverflowPolicy::Error => Err(PsBridgeError::StreamLimitExceeded {
                    kind: "items",
                    limit: self.limits.max_items,
                    observed: self.stats.items_received,
                }),
                OverflowPolicy::Truncate => {
                    self.stats.truncated = true;
                    Ok(false)
                }
            };
        }

        let item_bytes = item.estimated_bytes();
        let next_bytes = self.stats.bytes_estimated.saturating_add(item_bytes);
        if next_bytes > self.limits.max_bytes {
            return match self.limits.overflow {
                OverflowPolicy::Error => Err(PsBridgeError::StreamLimitExceeded {
                    kind: "bytes",
                    limit: self.limits.max_bytes,
                    observed: next_bytes,
                }),
                OverflowPolicy::Truncate => {
                    self.stats.truncated = true;
                    Ok(false)
                }
            };
        }

        self.stats.bytes_estimated = next_bytes;
        self.stats.items_delivered = self.stats.items_delivered.saturating_add(1);

        if !(self.on_item)(item) {
            self.stats.cancelled_by_consumer = true;
            return Ok(false);
        }
        Ok(true)
    }

    /// Finalize and return collected stream metrics.
    pub fn finish(mut self, elapsed_us: u64) -> PsStreamStats {
        self.stats.elapsed_us = elapsed_us;
        self.stats
    }
}

/// Result of a buffered (non-streaming) PowerShell command invocation.
#[derive(Debug, Clone, PartialEq)]
pub struct PsInvokeResult {
    pub exit_code: i32,
    pub items: Vec<PsObject>,
    pub stdout: String,
    pub stderr: String,
    pub elapsed_us: u64,
    pub backend: &'static str,
    pub in_process: bool,
}

/// Errors produced by PowerShell bridge resolution and execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PsBridgeError {
    InProcessUnavailable(String),
    DaemonUnavailable(String),
    NoBackendAvailable(String),
    InvalidArgument(String),
    AccessDenied(String),
    ModuleImportFailed {
        module: String,
        message: String,
    },
    InvokeFailed {
        cmd: String,
        code: i32,
        message: String,
    },
    Timeout {
        cmd: String,
        timeout_ms: u64,
    },
    StreamLimitExceeded {
        kind: &'static str,
        limit: usize,
        observed: usize,
    },
    Utf8Error(String),
    AbiError(String),
}

impl fmt::Display for PsBridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PsBridgeError::InProcessUnavailable(msg) => {
                write!(f, "in-process PowerShell host unavailable: {msg}")
            }
            PsBridgeError::DaemonUnavailable(msg) => {
                write!(f, "PowerShell daemon unavailable: {msg}")
            }
            PsBridgeError::NoBackendAvailable(msg) => {
                write!(f, "no PowerShell backend available: {msg}")
            }
            PsBridgeError::InvalidArgument(msg) => write!(f, "invalid argument: {msg}"),
            PsBridgeError::AccessDenied(msg) => write!(f, "capability denied: {msg}"),
            PsBridgeError::ModuleImportFailed { module, message } => {
                write!(f, "failed to import module '{module}': {message}")
            }
            PsBridgeError::InvokeFailed { cmd, code, message } => {
                write!(f, "command '{cmd}' failed (exit {code}): {message}")
            }
            PsBridgeError::Timeout { cmd, timeout_ms } => {
                write!(f, "command '{cmd}' timed out after {timeout_ms}ms")
            }
            PsBridgeError::StreamLimitExceeded {
                kind,
                limit,
                observed,
            } => {
                write!(f, "stream {kind} limit exceeded ({observed} > {limit})")
            }
            PsBridgeError::Utf8Error(msg) => write!(f, "invalid UTF-8 from host: {msg}"),
            PsBridgeError::AbiError(msg) => write!(f, "host ABI error: {msg}"),
        }
    }
}

impl std::error::Error for PsBridgeError {}

/// Uniform execution interface implemented by both the warm daemon backend
/// (Phase 1) and the in-process CoreCLR `hostfxr` backend (Phase 2).
pub trait PsBackend {
    /// Human-readable backend identifier (e.g. `"ps-daemon"`, `"coreclr-inproc"`).
    fn backend_name(&self) -> &'static str;

    /// Returns `true` if PowerShell executes inside Ward's process via CoreCLR.
    fn is_in_process(&self) -> bool;

    /// Invoke a PowerShell command and return the buffered result.
    fn invoke(
        &self,
        cmd: &str,
        args_json: &str,
        timeout_ms: u64,
    ) -> Result<PsInvokeResult, PsBridgeError>;

    /// Invoke a PowerShell command and stream pipeline objects through `on_item`.
    ///
    /// Returning `false` from `on_item` signals cooperative cancellation.
    fn invoke_stream(
        &self,
        cmd: &str,
        args_json: &str,
        on_item: &mut dyn FnMut(PsObject) -> bool,
    ) -> Result<PsStreamStats, PsBridgeError>;

    /// Import a PowerShell module into the active runspace (subject to capability policy).
    fn import_module(&self, name: &str) -> Result<(), PsBridgeError>;
}

// ---------------------------------------------------------------------------
// C-ABI interop descriptors for managed `Ward.PsHost.dll`
// ---------------------------------------------------------------------------

/// Status codes returned across the Rust <-> `Ward.PsHost.dll` C ABI boundary.
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WardPsStatus {
    Ok = 0,
    ErrInvalidArg = 1,
    ErrNotInitialized = 2,
    ErrCmdFailed = 3,
    ErrTimeout = 4,
    ErrAccessDenied = 5,
    ErrCancelled = 6,
    ErrLimitExceeded = 7,
    ErrAbiMismatch = 8,
    ErrInternal = 9,
}

impl WardPsStatus {
    /// Convert a raw `i32` status code from managed code into [`WardPsStatus`].
    /// Unknown values fail closed to [`WardPsStatus::ErrInternal`].
    pub const fn from_raw(code: i32) -> Self {
        match code {
            0 => WardPsStatus::Ok,
            1 => WardPsStatus::ErrInvalidArg,
            2 => WardPsStatus::ErrNotInitialized,
            3 => WardPsStatus::ErrCmdFailed,
            4 => WardPsStatus::ErrTimeout,
            5 => WardPsStatus::ErrAccessDenied,
            6 => WardPsStatus::ErrCancelled,
            7 => WardPsStatus::ErrLimitExceeded,
            8 => WardPsStatus::ErrAbiMismatch,
            _ => WardPsStatus::ErrInternal,
        }
    }

    pub const fn as_raw(self) -> i32 {
        self as i32
    }
}

/// Non-owning UTF-8 byte slice passed across the C ABI boundary.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct Utf8Slice {
    pub ptr: *const u8,
    pub len: usize,
}

impl Utf8Slice {
    /// Empty slice (null pointer, zero length).
    pub const fn empty() -> Self {
        Self {
            ptr: std::ptr::null(),
            len: 0,
        }
    }

    /// Borrow a Rust `&str` as a [`Utf8Slice`] valid for the lifetime of `s`.
    pub const fn from_str(s: &str) -> Self {
        Self {
            ptr: s.as_ptr(),
            len: s.len(),
        }
    }

    /// Safely inspect the slice as `&str`.
    ///
    /// # Safety
    /// If `len > 0`, `ptr` must be valid for reads of `len` bytes for lifetime `'a`.
    pub unsafe fn as_str<'a>(&self) -> Result<&'a str, PsBridgeError> {
        if self.len == 0 {
            return Ok("");
        }
        if self.ptr.is_null() {
            return Err(PsBridgeError::AbiError(
                "null pointer with non-zero UTF-8 slice length".into(),
            ));
        }
        let bytes = std::slice::from_raw_parts(self.ptr, self.len);
        std::str::from_utf8(bytes).map_err(|e| PsBridgeError::Utf8Error(e.to_string()))
    }
}

/// Streaming callback signature invoked by `Ward.PsHost.dll` for each pipeline object.
///
/// Return `0` to continue streaming or any non-zero value to request cancellation.
pub type PsStreamCallback = Option<extern "C" fn(ctx: *mut c_void, item_json: Utf8Slice) -> i32>;

/// Initialization descriptor passed to `ward_ps_init`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct PsHostInitDesc {
    pub abi_version: u32,
    pub struct_size: u32,
    pub max_stream_items: u64,
    pub max_stream_bytes: u64,
    /// Non-zero enforces PowerShell ConstrainedLanguageMode.
    pub constrained_language: u8,
    pub _reserved: [u8; 7],
    pub allowed_cmdlets_json: Utf8Slice,
    pub allowed_modules_json: Utf8Slice,
}

impl PsHostInitDesc {
    pub fn new(
        limits: StreamLimits,
        constrained_language: bool,
        allowed_cmdlets_json: Utf8Slice,
        allowed_modules_json: Utf8Slice,
    ) -> Self {
        Self {
            abi_version: WARD_PS_ABI_VERSION,
            struct_size: std::mem::size_of::<Self>() as u32,
            max_stream_items: limits.max_items as u64,
            max_stream_bytes: limits.max_bytes as u64,
            constrained_language: if constrained_language { 1 } else { 0 },
            _reserved: [0; 7],
            allowed_cmdlets_json,
            allowed_modules_json,
        }
    }
}

/// Invocation request passed to `ward_ps_invoke`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct PsInvokeRequest {
    pub abi_version: u32,
    pub struct_size: u32,
    pub timeout_ms: u64,
    pub cmd: Utf8Slice,
    pub args_json: Utf8Slice,
    pub on_item: PsStreamCallback,
    pub callback_ctx: *mut c_void,
}

impl PsInvokeRequest {
    pub fn new(
        cmd: Utf8Slice,
        args_json: Utf8Slice,
        timeout_ms: u64,
        on_item: PsStreamCallback,
        callback_ctx: *mut c_void,
    ) -> Self {
        Self {
            abi_version: WARD_PS_ABI_VERSION,
            struct_size: std::mem::size_of::<Self>() as u32,
            timeout_ms,
            cmd,
            args_json,
            on_item,
            callback_ctx,
        }
    }
}

/// Invocation response populated by `ward_ps_invoke`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct PsInvokeResponse {
    pub abi_version: u32,
    pub struct_size: u32,
    pub status: i32,
    pub exit_code: i32,
    pub items_emitted: u64,
    pub elapsed_us: u64,
    pub output_json: Utf8Slice,
    pub error_message: Utf8Slice,
}

impl PsInvokeResponse {
    pub fn empty() -> Self {
        Self {
            abi_version: WARD_PS_ABI_VERSION,
            struct_size: std::mem::size_of::<Self>() as u32,
            status: WardPsStatus::Ok.as_raw(),
            exit_code: 0,
            items_emitted: 0,
            elapsed_us: 0,
            output_json: Utf8Slice::empty(),
            error_message: Utf8Slice::empty(),
        }
    }

    pub const fn status_enum(&self) -> WardPsStatus {
        WardPsStatus::from_raw(self.status)
    }
}

/// Managed entrypoint table resolved via `hostfxr_get_runtime_delegate`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct PsHostEntrypoints {
    pub init: Option<extern "C" fn(desc: *const PsHostInitDesc) -> i32>,
    pub invoke:
        Option<extern "C" fn(req: *const PsInvokeRequest, resp: *mut PsInvokeResponse) -> i32>,
    pub import_module: Option<extern "C" fn(module_name: Utf8Slice) -> i32>,
    pub shutdown: Option<extern "C" fn() -> i32>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, offset_of, size_of};

    #[test]
    fn policy_in_process_only_fails_closed_without_feature() {
        let caps = PsHostCapabilities {
            ps_host_enabled: false,
            hostfxr_available: true,
            daemon_available: true,
        };
        let err = PsHostBackend::InProcessOnly.resolve(caps).unwrap_err();
        assert!(matches!(err, PsBridgeError::InProcessUnavailable(_)));
        assert!(err.to_string().contains("ps-host"));
    }

    #[test]
    fn policy_in_process_only_fails_closed_without_hostfxr() {
        let caps = PsHostCapabilities {
            ps_host_enabled: true,
            hostfxr_available: false,
            daemon_available: true,
        };
        let err = PsHostBackend::InProcessOnly.resolve(caps).unwrap_err();
        assert!(matches!(err, PsBridgeError::InProcessUnavailable(_)));
        assert!(err.to_string().contains("hostfxr"));
    }

    #[test]
    fn policy_in_process_only_succeeds_when_both_present() {
        let caps = PsHostCapabilities {
            ps_host_enabled: true,
            hostfxr_available: true,
            daemon_available: false,
        };
        assert_eq!(
            PsHostBackend::InProcessOnly.resolve(caps),
            Ok(ResolvedBackend::InProcess)
        );
    }

    #[test]
    fn policy_auto_prefers_in_process_then_daemon() {
        assert_eq!(
            PsHostBackend::Auto.resolve(PsHostCapabilities {
                ps_host_enabled: true,
                hostfxr_available: true,
                daemon_available: true,
            }),
            Ok(ResolvedBackend::InProcess)
        );
        assert_eq!(
            PsHostBackend::Auto.resolve(PsHostCapabilities {
                ps_host_enabled: false,
                hostfxr_available: false,
                daemon_available: true,
            }),
            Ok(ResolvedBackend::Daemon)
        );
        assert!(matches!(
            PsHostBackend::Auto.resolve(PsHostCapabilities::default()),
            Err(PsBridgeError::NoBackendAvailable(_))
        ));
    }

    #[test]
    fn policy_daemon_only_never_picks_in_process() {
        let err = PsHostBackend::DaemonOnly
            .resolve(PsHostCapabilities {
                ps_host_enabled: true,
                hostfxr_available: true,
                daemon_available: false,
            })
            .unwrap_err();
        assert!(matches!(err, PsBridgeError::DaemonUnavailable(_)));
        assert_eq!(
            PsHostBackend::DaemonOnly.resolve(PsHostCapabilities {
                ps_host_enabled: true,
                hostfxr_available: true,
                daemon_available: true,
            }),
            Ok(ResolvedBackend::Daemon)
        );
    }

    #[test]
    fn ps_object_and_value_helpers() {
        let mut props = BTreeMap::new();
        props.insert("Name".into(), PsValue::Str("pwsh".into()));
        props.insert("Id".into(), PsValue::Int(42));
        props.insert("Alive".into(), PsValue::Bool(true));
        props.insert("Cpu".into(), PsValue::Float(1.5));
        props.insert("Empty".into(), PsValue::Null);
        props.insert(
            "Tags".into(),
            PsValue::Array(vec![PsValue::Str("a".into())]),
        );

        let obj = PsObject::with_type("System.Diagnostics.Process", PsValue::Object(props));
        assert_eq!(obj.get("Name"), Some(&PsValue::Str("pwsh".into())));
        assert_eq!(obj.get("Missing"), None);
        assert!(obj.estimated_bytes() > "System.Diagnostics.Process".len());
    }

    #[test]
    fn bounded_stream_enforces_item_cap_error() {
        let mut received = Vec::new();
        let mut cb = |obj: PsObject| {
            received.push(obj);
            true
        };
        let limits = StreamLimits {
            max_items: 2,
            max_bytes: 1024,
            overflow: OverflowPolicy::Error,
        };
        let mut sink = BoundedStreamSink::new(limits, &mut cb);
        assert_eq!(sink.push(PsObject::from_value(PsValue::Int(1))), Ok(true));
        assert_eq!(sink.push(PsObject::from_value(PsValue::Int(2))), Ok(true));
        let err = sink
            .push(PsObject::from_value(PsValue::Int(3)))
            .unwrap_err();
        assert_eq!(
            err,
            PsBridgeError::StreamLimitExceeded {
                kind: "items",
                limit: 2,
                observed: 3,
            }
        );
        assert_eq!(received.len(), 2);
    }

    #[test]
    fn bounded_stream_truncates_when_configured() {
        let mut count = 0usize;
        let mut cb = |_obj: PsObject| {
            count += 1;
            true
        };
        let limits = StreamLimits {
            max_items: 1,
            max_bytes: 1024,
            overflow: OverflowPolicy::Truncate,
        };
        let mut sink = BoundedStreamSink::new(limits, &mut cb);
        assert_eq!(sink.push(PsObject::from_value(PsValue::Int(1))), Ok(true));
        assert_eq!(sink.push(PsObject::from_value(PsValue::Int(2))), Ok(false));
        let stats = sink.finish(99);
        assert_eq!(stats.items_received, 2);
        assert_eq!(stats.items_delivered, 1);
        assert!(stats.truncated);
        assert!(!stats.cancelled_by_consumer);
        assert_eq!(stats.elapsed_us, 99);
        assert_eq!(count, 1);
    }

    #[test]
    fn bounded_stream_enforces_byte_cap() {
        let mut cb = |_obj: PsObject| true;
        let limits = StreamLimits {
            max_items: 100,
            max_bytes: 10,
            overflow: OverflowPolicy::Error,
        };
        let mut sink = BoundedStreamSink::new(limits, &mut cb);
        assert_eq!(
            sink.push(PsObject::from_value(PsValue::Str("12345".into()))),
            Ok(true)
        );
        let err = sink
            .push(PsObject::from_value(PsValue::Str("678901".into())))
            .unwrap_err();
        assert_eq!(
            err,
            PsBridgeError::StreamLimitExceeded {
                kind: "bytes",
                limit: 10,
                observed: 11,
            }
        );
    }

    #[test]
    fn bounded_stream_stops_after_byte_truncation_even_for_smaller_items() {
        let mut delivered = Vec::new();
        let mut cb = |obj: PsObject| {
            delivered.push(obj);
            true
        };
        let limits = StreamLimits {
            max_items: 10,
            max_bytes: 10,
            overflow: OverflowPolicy::Truncate,
        };
        let mut sink = BoundedStreamSink::new(limits, &mut cb);
        assert_eq!(
            sink.push(PsObject::from_value(PsValue::Str("12345".into()))),
            Ok(true)
        );
        // Oversized item triggers truncation (5 + 6 > 10).
        assert_eq!(
            sink.push(PsObject::from_value(PsValue::Str("678901".into()))),
            Ok(false)
        );
        // Smaller subsequent item must NOT be delivered after truncation.
        assert_eq!(
            sink.push(PsObject::from_value(PsValue::Str("x".into()))),
            Ok(false)
        );
        let stats = sink.finish(7);
        assert!(stats.truncated);
        assert_eq!(stats.items_delivered, 1);
        assert_eq!(stats.items_received, 2);
        assert_eq!(delivered.len(), 1);
    }

    #[test]
    fn bounded_stream_respects_consumer_cancellation() {
        let mut seen = 0usize;
        let mut cb = |_obj: PsObject| {
            seen += 1;
            false
        };
        let mut sink = BoundedStreamSink::new(StreamLimits::default(), &mut cb);
        assert_eq!(sink.push(PsObject::from_value(PsValue::Int(1))), Ok(false));
        // Subsequent pushes after cancellation must not re-invoke the callback.
        assert_eq!(sink.push(PsObject::from_value(PsValue::Int(2))), Ok(false));
        let stats = sink.finish(10);
        assert_eq!(stats.items_delivered, 1);
        assert_eq!(stats.items_received, 1);
        assert!(stats.cancelled_by_consumer);
        assert!(!stats.truncated);
        assert_eq!(seen, 1);
    }

    #[test]
    fn abi_status_codes_and_utf8_slice_safety() {
        for raw in 0..=9 {
            assert_eq!(WardPsStatus::from_raw(raw).as_raw(), raw);
        }
        assert_eq!(WardPsStatus::from_raw(999), WardPsStatus::ErrInternal);
        assert_eq!(WardPsStatus::from_raw(-1), WardPsStatus::ErrInternal);

        unsafe {
            assert_eq!(Utf8Slice::empty().as_str(), Ok(""));
            let bad = Utf8Slice {
                ptr: std::ptr::null(),
                len: 4,
            };
            assert!(matches!(bad.as_str(), Err(PsBridgeError::AbiError(_))));
            let good = Utf8Slice::from_str("hello-ps");
            assert_eq!(good.as_str(), Ok("hello-ps"));
            let invalid = [0xffu8, 0xfeu8];
            let bad_utf8 = Utf8Slice {
                ptr: invalid.as_ptr(),
                len: invalid.len(),
            };
            assert!(matches!(
                bad_utf8.as_str(),
                Err(PsBridgeError::Utf8Error(_))
            ));
        }
    }

    #[test]
    fn abi_struct_layout_invariants() {
        assert_eq!(WARD_PS_ABI_VERSION, 1);
        assert_eq!(size_of::<WardPsStatus>(), size_of::<i32>());
        assert_eq!(size_of::<Utf8Slice>(), 2 * size_of::<usize>());
        assert_eq!(offset_of!(Utf8Slice, ptr), 0);
        assert_eq!(offset_of!(Utf8Slice, len), size_of::<usize>());

        assert_eq!(offset_of!(PsHostInitDesc, abi_version), 0);
        assert_eq!(offset_of!(PsHostInitDesc, struct_size), 4);
        assert_eq!(offset_of!(PsHostInitDesc, max_stream_items), 8);
        assert_eq!(offset_of!(PsHostInitDesc, max_stream_bytes), 16);
        assert_eq!(offset_of!(PsHostInitDesc, constrained_language), 24);
        assert_eq!(offset_of!(PsHostInitDesc, allowed_cmdlets_json), 32);
        assert_eq!(
            offset_of!(PsHostInitDesc, allowed_modules_json),
            32 + size_of::<Utf8Slice>()
        );
        assert_eq!(size_of::<PsHostInitDesc>(), 32 + 2 * size_of::<Utf8Slice>());
        assert_eq!(align_of::<PsHostInitDesc>(), align_of::<usize>());

        let init = PsHostInitDesc::new(
            StreamLimits::default(),
            true,
            Utf8Slice::from_str("[]"),
            Utf8Slice::from_str("[]"),
        );
        assert_eq!(init.abi_version, WARD_PS_ABI_VERSION);
        assert_eq!(init.struct_size as usize, size_of::<PsHostInitDesc>());

        let req = PsInvokeRequest::new(
            Utf8Slice::from_str("Get-Date"),
            Utf8Slice::from_str("{}"),
            5_000,
            None,
            std::ptr::null_mut(),
        );
        assert_eq!(req.abi_version, WARD_PS_ABI_VERSION);
        assert_eq!(req.struct_size as usize, size_of::<PsInvokeRequest>());
        assert_eq!(offset_of!(PsInvokeRequest, abi_version), 0);
        assert_eq!(offset_of!(PsInvokeRequest, struct_size), 4);
        assert_eq!(offset_of!(PsInvokeRequest, timeout_ms), 8);
        assert_eq!(offset_of!(PsInvokeRequest, cmd), 16);
        assert_eq!(
            offset_of!(PsInvokeRequest, args_json),
            16 + size_of::<Utf8Slice>()
        );
        assert_eq!(
            offset_of!(PsInvokeRequest, on_item),
            16 + 2 * size_of::<Utf8Slice>()
        );
        assert_eq!(
            offset_of!(PsInvokeRequest, callback_ctx),
            16 + 2 * size_of::<Utf8Slice>() + size_of::<usize>()
        );
        assert_eq!(
            size_of::<PsInvokeRequest>(),
            16 + 2 * size_of::<Utf8Slice>() + 2 * size_of::<usize>()
        );

        let resp = PsInvokeResponse::empty();
        assert_eq!(resp.abi_version, WARD_PS_ABI_VERSION);
        assert_eq!(resp.struct_size as usize, size_of::<PsInvokeResponse>());
        assert_eq!(resp.status_enum(), WardPsStatus::Ok);
        assert_eq!(offset_of!(PsInvokeResponse, abi_version), 0);
        assert_eq!(offset_of!(PsInvokeResponse, struct_size), 4);
        assert_eq!(offset_of!(PsInvokeResponse, status), 8);
        assert_eq!(offset_of!(PsInvokeResponse, exit_code), 12);
        assert_eq!(offset_of!(PsInvokeResponse, items_emitted), 16);
        assert_eq!(offset_of!(PsInvokeResponse, elapsed_us), 24);
        assert_eq!(offset_of!(PsInvokeResponse, output_json), 32);
        assert_eq!(
            offset_of!(PsInvokeResponse, error_message),
            32 + size_of::<Utf8Slice>()
        );
        assert_eq!(
            size_of::<PsInvokeResponse>(),
            32 + 2 * size_of::<Utf8Slice>()
        );

        assert_eq!(size_of::<PsHostEntrypoints>(), 4 * size_of::<usize>());
    }

    struct MockBackend {
        items: Vec<PsObject>,
        limits: StreamLimits,
    }

    impl PsBackend for MockBackend {
        fn backend_name(&self) -> &'static str {
            "mock-inproc"
        }

        fn is_in_process(&self) -> bool {
            true
        }

        fn invoke(
            &self,
            cmd: &str,
            _args_json: &str,
            _timeout_ms: u64,
        ) -> Result<PsInvokeResult, PsBridgeError> {
            if cmd.is_empty() {
                return Err(PsBridgeError::InvalidArgument("empty command".into()));
            }
            Ok(PsInvokeResult {
                exit_code: 0,
                items: self.items.clone(),
                stdout: String::new(),
                stderr: String::new(),
                elapsed_us: 12,
                backend: self.backend_name(),
                in_process: self.is_in_process(),
            })
        }

        fn invoke_stream(
            &self,
            _cmd: &str,
            _args_json: &str,
            on_item: &mut dyn FnMut(PsObject) -> bool,
        ) -> Result<PsStreamStats, PsBridgeError> {
            let mut sink = BoundedStreamSink::new(self.limits, on_item);
            for item in &self.items {
                if !sink.push(item.clone())? {
                    break;
                }
            }
            Ok(sink.finish(5))
        }

        fn import_module(&self, name: &str) -> Result<(), PsBridgeError> {
            if name.trim().is_empty() {
                return Err(PsBridgeError::ModuleImportFailed {
                    module: name.into(),
                    message: "empty module name".into(),
                });
            }
            Ok(())
        }
    }

    #[test]
    fn mock_backend_exercises_trait_contract() {
        let backend = MockBackend {
            items: vec![
                PsObject::from_value(PsValue::Int(10)),
                PsObject::from_value(PsValue::Int(20)),
            ],
            limits: StreamLimits::default(),
        };
        assert_eq!(backend.backend_name(), "mock-inproc");
        assert!(backend.is_in_process());
        let res = backend.invoke("Get-Item", "{}", 1000).unwrap();
        assert_eq!(res.items.len(), 2);
        assert!(matches!(
            backend.invoke("", "{}", 1000),
            Err(PsBridgeError::InvalidArgument(_))
        ));
        let mut streamed = Vec::new();
        let stats = backend
            .invoke_stream("Get-Item", "{}", &mut |o| {
                streamed.push(o);
                true
            })
            .unwrap();
        assert_eq!(stats.items_delivered, 2);
        assert_eq!(streamed.len(), 2);
        assert!(backend.import_module("Microsoft.Graph").is_ok());
        assert!(matches!(
            backend.import_module("  "),
            Err(PsBridgeError::ModuleImportFailed { .. })
        ));
    }
}
