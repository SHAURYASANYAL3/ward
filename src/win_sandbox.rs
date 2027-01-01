//! Zero-dependency Windows OS primitives via kernel32.dll FFI.
//!
//! Provides:
//! - Kill-on-close Job Objects for child process-tree containment (Section 4).
//! - Console UTF-8 (CP 65001) and ANSI virtual terminal mode activation (Section 5).
//!
//! Honest scope: Job Objects enforce process-tree lifecycle cleanup (and optional
//! active-process limits), NOT full filesystem/network sandboxing. AppContainer
//! token/ACL isolation is not yet implemented.

#[cfg(windows)]
use std::ffi::c_void;
#[cfg(windows)]
use std::mem::{size_of, zeroed};
#[cfg(windows)]
use std::os::windows::io::AsRawHandle;
#[cfg(windows)]
use std::process::Child;
#[cfg(windows)]
use std::ptr::null_mut;

#[cfg(windows)]
const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: i32 = 9;
#[cfg(windows)]
const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
#[cfg(windows)]
const STD_OUTPUT_HANDLE: u32 = (-11i32) as u32;
#[cfg(windows)]
const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 0x0004;
#[cfg(windows)]
const CP_UTF8: u32 = 65001;

#[cfg(windows)]
#[repr(C)]
struct IoCounters {
    read_operation_count: u64,
    write_operation_count: u64,
    other_operation_count: u64,
    read_transfer_count: u64,
    write_transfer_count: u64,
    other_transfer_count: u64,
}

#[cfg(windows)]
#[repr(C)]
struct JobObjectBasicLimitInformation {
    per_process_user_time_limit: i64,
    per_job_user_time_limit: i64,
    limit_flags: u32,
    minimum_working_set_size: usize,
    maximum_working_set_size: usize,
    active_process_limit: u32,
    affinity: usize,
    priority_class: u32,
    scheduling_class: u32,
}

#[cfg(windows)]
#[repr(C)]
struct JobObjectExtendedLimitInformation {
    basic_limit_information: JobObjectBasicLimitInformation,
    io_info: IoCounters,
    process_memory_limit: usize,
    job_memory_limit: usize,
    peak_process_memory_used: usize,
    peak_job_memory_used: usize,
}

#[cfg(windows)]
unsafe extern "system" {
    fn CreateJobObjectW(job_attributes: *mut c_void, name: *const u16) -> *mut c_void;
    fn SetInformationJobObject(
        job: *mut c_void,
        info_class: i32,
        info: *const c_void,
        info_len: u32,
    ) -> i32;
    fn AssignProcessToJobObject(job: *mut c_void, process: *mut c_void) -> i32;
    fn TerminateJobObject(job: *mut c_void, exit_code: u32) -> i32;
    fn CloseHandle(handle: *mut c_void) -> i32;
    fn SetConsoleOutputCP(code_page_id: u32) -> i32;
    fn SetConsoleCP(code_page_id: u32) -> i32;
    fn GetStdHandle(std_handle: u32) -> *mut c_void;
    fn GetConsoleMode(handle: *mut c_void, mode: *mut u32) -> i32;
    fn SetConsoleMode(handle: *mut c_void, mode: u32) -> i32;
    fn SetConsoleCtrlHandler(
        handler: Option<unsafe extern "system" fn(ctrl_type: u32) -> i32>,
        add: i32,
    ) -> i32;
}

#[cfg(windows)]
const CTRL_C_EVENT: u32 = 0;

#[cfg(windows)]
unsafe extern "system" fn repl_ctrl_c_handler(ctrl_type: u32) -> i32 {
    if ctrl_type == CTRL_C_EVENT {
        // Let foreground console children receive Ctrl+C while keeping the Ward REPL alive.
        1
    } else {
        0
    }
}

/// Installs a console Ctrl+C handler so interactive REPL sessions survive Ctrl+C
/// while foreground child processes receive it normally.
pub fn install_ctrl_c_handler() {
    #[cfg(windows)]
    unsafe {
        let _ = SetConsoleCtrlHandler(Some(repl_ctrl_c_handler), 1);
    }
}

/// RAII handle for a Windows Job Object configured with `KILL_ON_JOB_CLOSE`.
#[cfg(windows)]
pub struct JobObject {
    handle: *mut c_void,
}

#[cfg(windows)]
impl JobObject {
    /// Creates a new Job Object that kills all assigned processes when closed.
    pub fn new_kill_on_close() -> Option<Self> {
        // SAFETY: CreateJobObjectW takes nullable attributes/name; handle is checked for null.
        let handle = unsafe { CreateJobObjectW(null_mut(), null_mut()) };
        if handle.is_null() {
            return None;
        }
        // SAFETY: Zero-initialized POD struct matching Win32 layout.
        let mut info: JobObjectExtendedLimitInformation = unsafe { zeroed() };
        info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: `info` is valid for `size_of::<JobObjectExtendedLimitInformation>()` bytes.
        let ok = unsafe {
            SetInformationJobObject(
                handle,
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                (&info as *const JobObjectExtendedLimitInformation).cast::<c_void>(),
                size_of::<JobObjectExtendedLimitInformation>() as u32,
            )
        };
        if ok == 0 {
            unsafe {
                CloseHandle(handle);
            }
            return None;
        }
        Some(Self { handle })
    }

    /// Assigns a spawned child process to this Job Object.
    pub fn assign(&self, child: &Child) -> bool {
        let proc_handle = child.as_raw_handle();
        // SAFETY: `self.handle` is a valid job object and `proc_handle` is a live process handle.
        unsafe { AssignProcessToJobObject(self.handle, proc_handle.cast::<c_void>()) != 0 }
    }

    /// Terminates every process in the job immediately.
    pub fn terminate(&self, exit_code: u32) -> bool {
        // SAFETY: `self.handle` is a valid job object handle owned by `self`.
        unsafe { TerminateJobObject(self.handle, exit_code) != 0 }
    }
}

#[cfg(windows)]
impl Drop for JobObject {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: Handle is uniquely owned by this JobObject.
            unsafe {
                CloseHandle(self.handle);
            }
        }
    }
}

/// Probes whether Windows Job Objects can be created on the current host.
pub fn job_objects_available() -> bool {
    #[cfg(windows)]
    {
        JobObject::new_kill_on_close().is_some()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Probes whether Windows AppContainer SID derivation works on the current host.
pub fn appcontainer_available() -> bool {
    #[cfg(windows)]
    {
        let name = to_wide("Ward.Sandbox.Probe");
        let mut sid: *mut c_void = null_mut();
        // SAFETY: `name` is null-terminated UTF-16; `sid` receives an allocated SID on success.
        let hr = unsafe { DeriveAppContainerSidFromAppContainerName(name.as_ptr(), &mut sid) };
        if hr >= 0 && !sid.is_null() {
            unsafe {
                FreeSid(sid);
            }
            true
        } else {
            false
        }
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[cfg(windows)]
const ERROR_ALREADY_EXISTS_HR: i32 = 0x8007_00B7u32 as i32;
#[cfg(windows)]
const PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES: usize = 0x0002_0009;
#[cfg(windows)]
const EXTENDED_STARTUPINFO_PRESENT: u32 = 0x0008_0000;
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
#[cfg(windows)]
const CREATE_UNICODE_ENVIRONMENT: u32 = 0x0000_0400;
#[cfg(windows)]
const STARTF_USESTDHANDLES: u32 = 0x0000_0100;
#[cfg(windows)]
const HANDLE_FLAG_INHERIT: u32 = 0x0000_0001;
#[cfg(windows)]
const WAIT_OBJECT_0: u32 = 0;
#[cfg(windows)]
const SE_CAPABILITY_ENABLED: u32 = 0x0000_0004;
#[cfg(windows)]
const SE_FILE_OBJECT: i32 = 1;
#[cfg(windows)]
const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
#[cfg(windows)]
const GRANT_ACCESS: i32 = 1;
#[cfg(windows)]
const REVOKE_ACCESS: i32 = 4;
#[cfg(windows)]
const SUB_CONTAINERS_AND_OBJECTS_INHERIT: u32 = 3;
#[cfg(windows)]
const TRUSTEE_IS_SID: i32 = 0;
#[cfg(windows)]
const TRUSTEE_IS_UNKNOWN: i32 = 0;
#[cfg(windows)]
const FILE_GENERIC_READ: u32 = 0x0012_0089;
#[cfg(windows)]
const FILE_GENERIC_WRITE: u32 = 0x0012_0116;
#[cfg(windows)]
const FILE_GENERIC_EXECUTE: u32 = 0x0012_00A0;
#[cfg(windows)]
const DELETE_ACCESS: u32 = 0x0001_0000;

#[cfg(windows)]
#[repr(C)]
struct SidAndAttributes {
    sid: *mut c_void,
    attributes: u32,
}

#[cfg(windows)]
#[repr(C)]
struct SecurityCapabilities {
    app_container_sid: *mut c_void,
    capabilities: *mut SidAndAttributes,
    capability_count: u32,
    reserved: u32,
}

#[cfg(windows)]
#[repr(C)]
struct SecurityAttributes {
    n_length: u32,
    lp_security_descriptor: *mut c_void,
    b_inherit_handle: i32,
}

#[cfg(windows)]
#[repr(C)]
struct StartupInfoW {
    cb: u32,
    lp_reserved: *mut u16,
    lp_desktop: *mut u16,
    lp_title: *mut u16,
    dw_x: u32,
    dw_y: u32,
    dw_x_size: u32,
    dw_y_size: u32,
    dw_x_count_chars: u32,
    dw_y_count_chars: u32,
    dw_fill_attribute: u32,
    dw_flags: u32,
    w_show_window: u16,
    cb_reserved2: u16,
    lp_reserved2: *mut u8,
    h_std_input: *mut c_void,
    h_std_output: *mut c_void,
    h_std_error: *mut c_void,
}

#[cfg(windows)]
#[repr(C)]
struct StartupInfoExW {
    startup_info: StartupInfoW,
    lp_attribute_list: *mut c_void,
}

#[cfg(windows)]
#[repr(C)]
struct ProcessInformation {
    h_process: *mut c_void,
    h_thread: *mut c_void,
    dw_process_id: u32,
    dw_thread_id: u32,
}

#[cfg(windows)]
#[repr(C)]
struct TrusteeW {
    p_multiple_trustee: *mut c_void,
    multiple_trustee_operation: i32,
    trustee_form: i32,
    trustee_type: i32,
    ptstr_name: *mut u16,
}

#[cfg(windows)]
#[repr(C)]
struct ExplicitAccessW {
    grf_access_permissions: u32,
    grf_access_mode: i32,
    grf_inheritance: u32,
    trustee: TrusteeW,
}

#[cfg(windows)]
#[link(name = "userenv")]
unsafe extern "system" {
    fn CreateAppContainerProfile(
        psz_app_container_name: *const u16,
        psz_display_name: *const u16,
        psz_description: *const u16,
        p_capabilities: *const SidAndAttributes,
        dw_capability_count: u32,
        pp_sid_app_container_sid: *mut *mut c_void,
    ) -> i32;
    fn DeriveAppContainerSidFromAppContainerName(
        psz_app_container_name: *const u16,
        pp_sid_app_container_sid: *mut *mut c_void,
    ) -> i32;
    fn DeleteAppContainerProfile(psz_app_container_name: *const u16) -> i32;
}

#[cfg(windows)]
#[link(name = "advapi32")]
unsafe extern "system" {
    fn ConvertStringSidToSidW(string_sid: *const u16, sid: *mut *mut c_void) -> i32;
    fn FreeSid(p_sid: *mut c_void) -> *mut c_void;
    fn GetNamedSecurityInfoW(
        p_object_name: *const u16,
        object_type: i32,
        security_info: u32,
        ppsid_owner: *mut *mut c_void,
        ppsid_group: *mut *mut c_void,
        pp_dacl: *mut *mut c_void,
        pp_sacl: *mut *mut c_void,
        pp_security_descriptor: *mut *mut c_void,
    ) -> u32;
    fn SetEntriesInAclW(
        c_count_of_explicit_entries: u32,
        p_list_of_explicit_entries: *const ExplicitAccessW,
        old_acl: *mut c_void,
        new_acl: *mut *mut c_void,
    ) -> u32;
    fn SetNamedSecurityInfoW(
        p_object_name: *const u16,
        object_type: i32,
        security_info: u32,
        psid_owner: *mut c_void,
        psid_group: *mut c_void,
        p_dacl: *mut c_void,
        p_sacl: *mut c_void,
    ) -> u32;
}

#[cfg(windows)]
unsafe extern "system" {
    fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    fn CreatePipe(
        h_read_pipe: *mut *mut c_void,
        h_write_pipe: *mut *mut c_void,
        lp_pipe_attributes: *const SecurityAttributes,
        n_size: u32,
    ) -> i32;
    fn SetHandleInformation(h_object: *mut c_void, dw_mask: u32, dw_flags: u32) -> i32;
    fn InitializeProcThreadAttributeList(
        lp_attribute_list: *mut c_void,
        dw_attribute_count: u32,
        dw_flags: u32,
        lp_size: *mut usize,
    ) -> i32;
    fn UpdateProcThreadAttribute(
        lp_attribute_list: *mut c_void,
        dw_flags: u32,
        attribute: usize,
        lp_value: *mut c_void,
        cb_size: usize,
        lp_previous_value: *mut c_void,
        lp_return_size: *mut usize,
    ) -> i32;
    fn DeleteProcThreadAttributeList(lp_attribute_list: *mut c_void);
    fn CreateProcessW(
        lp_application_name: *const u16,
        lp_command_line: *mut u16,
        lp_process_attributes: *const SecurityAttributes,
        lp_thread_attributes: *const SecurityAttributes,
        b_inherit_handles: i32,
        dw_creation_flags: u32,
        lp_environment: *const c_void,
        lp_current_directory: *const u16,
        lp_startup_info: *const StartupInfoExW,
        lp_process_information: *mut ProcessInformation,
    ) -> i32;
    fn WaitForSingleObject(h_handle: *mut c_void, dw_milliseconds: u32) -> u32;
    fn GetExitCodeProcess(h_process: *mut c_void, lp_exit_code: *mut u32) -> i32;
    fn TerminateProcess(h_process: *mut c_void, u_exit_code: u32) -> i32;
    fn CreateMutexW(
        lp_mutex_attributes: *const SecurityAttributes,
        b_initial_owner: i32,
        lp_name: *const u16,
    ) -> *mut c_void;
    fn ReleaseMutex(h_mutex: *mut c_void) -> i32;
    fn OpenProcess(
        dw_desired_access: u32,
        b_inherit_handle: i32,
        dw_process_id: u32,
    ) -> *mut c_void;
    fn ReadConsoleInputW(
        h_console_input: *mut c_void,
        lp_buffer: *mut InputRecord,
        n_length: u32,
        lp_number_of_events_read: *mut u32,
    ) -> i32;
}

#[cfg(windows)]
const STD_INPUT_HANDLE: u32 = (-10i32) as u32;
#[cfg(windows)]
const PROCESS_SYNCHRONIZE: u32 = 0x0010_0000;
#[cfg(windows)]
const WAIT_TIMEOUT: u32 = 258;
#[cfg(windows)]
const KEY_EVENT: u16 = 1;
#[cfg(windows)]
const LEFT_CTRL_PRESSED: u32 = 0x0008;
#[cfg(windows)]
const RIGHT_CTRL_PRESSED: u32 = 0x0004;

#[cfg(windows)]
#[repr(C)]
#[derive(Copy, Clone)]
struct KeyEventRecord {
    b_key_down: i32,
    w_repeat_count: u16,
    w_virtual_key_code: u16,
    w_virtual_scan_code: u16,
    unicode_char: u16,
    dw_control_key_state: u32,
}

#[cfg(windows)]
#[repr(C)]
#[derive(Copy, Clone)]
struct InputRecord {
    event_type: u16,
    _pad: u16,
    key_event: KeyEventRecord,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ConsoleKey {
    Char(char),
    Ctrl(char),
    Enter,
    Backspace,
    Delete,
    Tab,
    Escape,
    Left,
    Right,
    Up,
    Down,
    Home,
    End,
}

/// RAII guard switching Windows stdin into raw input mode (disabling line/echo/processed input),
/// enabling VT processing on stdout when available, and restoring exact original console modes on drop.
pub struct ConsoleRawGuard {
    #[cfg(windows)]
    handle: *mut c_void,
    #[cfg(windows)]
    orig_mode: u32,
    #[cfg(windows)]
    out_handle: *mut c_void,
    #[cfg(windows)]
    orig_out_mode: Option<u32>,
    #[cfg(windows)]
    pending: std::cell::Cell<Option<(ConsoleKey, u16)>>,
    #[cfg(windows)]
    active: bool,
}

impl ConsoleRawGuard {
    pub fn enter() -> Option<Self> {
        #[cfg(windows)]
        {
            let h = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
            if h.is_null() || h == (-1isize as *mut c_void) {
                return None;
            }
            let mut mode: u32 = 0;
            if unsafe { GetConsoleMode(h, &mut mode) } == 0 {
                return None;
            }
            // Clear ENABLE_PROCESSED_INPUT (0x1), ENABLE_LINE_INPUT (0x2), ENABLE_ECHO_INPUT (0x4).
            let raw = mode & !0x0007;
            if unsafe { SetConsoleMode(h, raw) } == 0 {
                return None;
            }
            // Best-effort: enable ANSI VT escape processing on stdout so redraw_line works in legacy conhost.
            let out_h = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
            let mut orig_out_mode = None;
            if !out_h.is_null() && out_h != (-1isize as *mut c_void) {
                let mut om: u32 = 0;
                if unsafe { GetConsoleMode(out_h, &mut om) } != 0
                    && (om & ENABLE_VIRTUAL_TERMINAL_PROCESSING) == 0
                    && unsafe { SetConsoleMode(out_h, om | ENABLE_VIRTUAL_TERMINAL_PROCESSING) }
                        != 0
                {
                    orig_out_mode = Some(om);
                }
            }
            Some(Self {
                handle: h,
                orig_mode: mode,
                out_handle: out_h,
                orig_out_mode,
                pending: std::cell::Cell::new(None),
                active: true,
            })
        }
        #[cfg(not(windows))]
        {
            None
        }
    }

    pub fn read_key(&self) -> Option<ConsoleKey> {
        #[cfg(windows)]
        {
            if !self.active {
                return None;
            }
            if let Some((k, rem)) = self.pending.get() {
                if rem > 1 {
                    self.pending.set(Some((k, rem - 1)));
                } else {
                    self.pending.set(None);
                }
                return Some(k);
            }
            loop {
                let mut rec = InputRecord {
                    event_type: 0,
                    _pad: 0,
                    key_event: KeyEventRecord {
                        b_key_down: 0,
                        w_repeat_count: 0,
                        w_virtual_key_code: 0,
                        w_virtual_scan_code: 0,
                        unicode_char: 0,
                        dw_control_key_state: 0,
                    },
                };
                let mut read: u32 = 0;
                if unsafe { ReadConsoleInputW(self.handle, &mut rec, 1, &mut read) } == 0
                    || read == 0
                {
                    return None;
                }
                if rec.event_type != KEY_EVENT || rec.key_event.b_key_down == 0 {
                    continue;
                }
                let vk = rec.key_event.w_virtual_key_code;
                let ctrl = (rec.key_event.dw_control_key_state
                    & (LEFT_CTRL_PRESSED | RIGHT_CTRL_PRESSED))
                    != 0;
                let key = match vk {
                    0x08 => Some(ConsoleKey::Backspace),
                    0x09 => Some(ConsoleKey::Tab),
                    0x0D => Some(ConsoleKey::Enter),
                    0x1B => Some(ConsoleKey::Escape),
                    0x23 => Some(ConsoleKey::End),
                    0x24 => Some(ConsoleKey::Home),
                    0x25 => Some(ConsoleKey::Left),
                    0x26 => Some(ConsoleKey::Up),
                    0x27 => Some(ConsoleKey::Right),
                    0x28 => Some(ConsoleKey::Down),
                    0x2E => Some(ConsoleKey::Delete),
                    _ => {
                        let ch_u = rec.key_event.unicode_char;
                        if ctrl {
                            if (1..=26).contains(&ch_u) {
                                let c = (b'a' + (ch_u as u8 - 1)) as char;
                                Some(ConsoleKey::Ctrl(c))
                            } else if (b'A' as u16..=b'Z' as u16).contains(&vk) {
                                let c = (vk as u8 as char).to_ascii_lowercase();
                                Some(ConsoleKey::Ctrl(c))
                            } else {
                                None
                            }
                        } else if ch_u >= 0x20 {
                            char::from_u32(ch_u as u32).map(ConsoleKey::Char)
                        } else {
                            None
                        }
                    }
                };
                if let Some(k) = key {
                    let rep = rec.key_event.w_repeat_count;
                    if rep > 1 {
                        self.pending.set(Some((k, rep - 1)));
                    }
                    return Some(k);
                }
            }
        }
        #[cfg(not(windows))]
        {
            None
        }
    }
}

impl Drop for ConsoleRawGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        if self.active {
            unsafe {
                let _ = SetConsoleMode(self.handle, self.orig_mode);
                if let Some(om) = self.orig_out_mode {
                    let _ = SetConsoleMode(self.out_handle, om);
                }
            }
        }
    }
}

#[cfg(windows)]
fn journal_dir() -> std::path::PathBuf {
    std::env::temp_dir().join("ward-appcontainer-journals")
}

#[cfg(windows)]
fn is_pid_alive(pid: u32) -> bool {
    let h = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
    if h.is_null() {
        return false;
    }
    let alive = unsafe { WaitForSingleObject(h, 0) } == WAIT_TIMEOUT;
    unsafe {
        CloseHandle(h);
    }
    alive
}

#[cfg(windows)]
fn write_ac_journal(
    journal_path: &std::path::Path,
    pid: u32,
    profile: &str,
    paths: &[(bool, std::path::PathBuf)],
) {
    if let Some(parent) = journal_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let mut text = format!("{pid}\n{profile}\n");
    for (is_dir, p) in paths {
        let kind = if *is_dir { "D" } else { "F" };
        let raw = p.to_string_lossy();
        let clean = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
        text.push_str(&format!("{kind}\t{clean}\n"));
    }
    let _ = std::fs::write(journal_path, text);
}

#[cfg(windows)]
fn revoke_ace_for_path(path: &std::path::Path, sid: *mut c_void, is_dir: bool) {
    let raw = path.to_string_lossy();
    let path_wide = to_wide(raw.strip_prefix(r"\\?\").unwrap_or(&raw));
    let inheritance = if is_dir {
        SUB_CONTAINERS_AND_OBJECTS_INHERIT
    } else {
        0
    };
    with_acl_lock(|| {
        let mut old_dacl: *mut c_void = null_mut();
        let mut sd: *mut c_void = null_mut();
        let rc = unsafe {
            GetNamedSecurityInfoW(
                path_wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                &mut old_dacl,
                null_mut(),
                &mut sd,
            )
        };
        if rc != 0 {
            return;
        }
        let ea = ExplicitAccessW {
            grf_access_permissions: 0,
            grf_access_mode: REVOKE_ACCESS,
            grf_inheritance: inheritance,
            trustee: TrusteeW {
                p_multiple_trustee: null_mut(),
                multiple_trustee_operation: 0,
                trustee_form: TRUSTEE_IS_SID,
                trustee_type: TRUSTEE_IS_UNKNOWN,
                ptstr_name: sid.cast::<u16>(),
            },
        };
        let mut new_dacl: *mut c_void = null_mut();
        let rc2 = unsafe { SetEntriesInAclW(1, &ea, old_dacl, &mut new_dacl) };
        if rc2 == 0 && !new_dacl.is_null() {
            unsafe {
                SetNamedSecurityInfoW(
                    path_wide.as_ptr(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION,
                    null_mut(),
                    null_mut(),
                    new_dacl,
                    null_mut(),
                );
                LocalFree(new_dacl);
            }
        }
        unsafe {
            LocalFree(sd);
        }
    });
}

/// Cleans up orphaned AppContainer profiles and ACEs left behind by hard-killed Ward processes.
/// Returns the number of stale journals cleaned up.
pub fn cleanup_stale_appcontainer_profiles() -> usize {
    #[cfg(windows)]
    {
        let dir = journal_dir();
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return 0;
        };
        let mut cleaned = 0usize;
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("journal") {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            let mut lines = text.lines();
            let Some(pid_str) = lines.next() else {
                let _ = std::fs::remove_file(&path);
                continue;
            };
            let Ok(pid) = pid_str.parse::<u32>() else {
                let _ = std::fs::remove_file(&path);
                continue;
            };
            if is_pid_alive(pid) {
                continue;
            }
            let Some(profile) = lines.next() else {
                let _ = std::fs::remove_file(&path);
                continue;
            };
            let profile_w = to_wide(profile);
            let mut sid: *mut c_void = null_mut();
            let hr =
                unsafe { DeriveAppContainerSidFromAppContainerName(profile_w.as_ptr(), &mut sid) };
            if hr >= 0 && !sid.is_null() {
                for l in lines {
                    if let Some((kind, p)) = l.split_once('\t') {
                        revoke_ace_for_path(std::path::Path::new(p), sid, kind == "D");
                    }
                }
                unsafe {
                    FreeSid(sid);
                }
            }
            unsafe {
                let _ = DeleteAppContainerProfile(profile_w.as_ptr());
            }
            let _ = std::fs::remove_file(&path);
            cleaned += 1;
        }
        cleaned
    }
    #[cfg(not(windows))]
    {
        0
    }
}

#[cfg(windows)]
fn with_acl_lock<F, R>(f: F) -> R
where
    F: FnOnce() -> R,
{
    let name = to_wide("Local\\Ward.AppContainer.AclLock");
    let mutex = unsafe { CreateMutexW(null_mut(), 0, name.as_ptr()) };
    if !mutex.is_null() {
        unsafe {
            WaitForSingleObject(mutex, u32::MAX);
        }
    }
    let out = f();
    if !mutex.is_null() {
        unsafe {
            ReleaseMutex(mutex);
            CloseHandle(mutex);
        }
    }
    out
}

#[cfg(windows)]
fn to_wide(s: &str) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(windows)]
fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| c.is_whitespace() || c == '"') {
        return arg.to_string();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// RAII handle guarding temporary explicit AppContainer ACEs on a path.
/// Revokes the exact ACE for `sid` on drop so original host DACLs are restored.
#[cfg(windows)]
struct AclGuard {
    path_wide: Vec<u16>,
    sid: *mut c_void,
    inheritance: u32,
}

#[cfg(windows)]
impl AclGuard {
    fn grant(path: &std::path::Path, sid: *mut c_void, write: bool) -> Option<Self> {
        if !path.exists() {
            return None;
        }
        let raw = path.to_string_lossy();
        let path_wide = to_wide(raw.strip_prefix(r"\\?\").unwrap_or(&raw));
        let access = if write {
            FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE_ACCESS
        } else {
            FILE_GENERIC_READ | FILE_GENERIC_EXECUTE
        };
        let inheritance = if path.is_dir() {
            SUB_CONTAINERS_AND_OBJECTS_INHERIT
        } else {
            0
        };
        let ok = with_acl_lock(|| {
            let mut old_dacl: *mut c_void = null_mut();
            let mut sd: *mut c_void = null_mut();
            let rc = unsafe {
                GetNamedSecurityInfoW(
                    path_wide.as_ptr(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION,
                    null_mut(),
                    null_mut(),
                    &mut old_dacl,
                    null_mut(),
                    &mut sd,
                )
            };
            if rc != 0 {
                return false;
            }
            let ea = ExplicitAccessW {
                grf_access_permissions: access,
                grf_access_mode: GRANT_ACCESS,
                grf_inheritance: inheritance,
                trustee: TrusteeW {
                    p_multiple_trustee: null_mut(),
                    multiple_trustee_operation: 0,
                    trustee_form: TRUSTEE_IS_SID,
                    trustee_type: TRUSTEE_IS_UNKNOWN,
                    ptstr_name: sid.cast::<u16>(),
                },
            };
            let mut new_dacl: *mut c_void = null_mut();
            let rc2 = unsafe { SetEntriesInAclW(1, &ea, old_dacl, &mut new_dacl) };
            if rc2 != 0 || new_dacl.is_null() {
                unsafe {
                    LocalFree(sd);
                }
                return false;
            }
            let rc3 = unsafe {
                SetNamedSecurityInfoW(
                    path_wide.as_ptr(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION,
                    null_mut(),
                    null_mut(),
                    new_dacl,
                    null_mut(),
                )
            };
            unsafe {
                LocalFree(new_dacl);
                LocalFree(sd);
            }
            rc3 == 0
        });
        if ok {
            Some(Self {
                path_wide,
                sid,
                inheritance,
            })
        } else {
            None
        }
    }
}

#[cfg(windows)]
impl Drop for AclGuard {
    fn drop(&mut self) {
        with_acl_lock(|| {
            let mut old_dacl: *mut c_void = null_mut();
            let mut sd: *mut c_void = null_mut();
            let rc = unsafe {
                GetNamedSecurityInfoW(
                    self.path_wide.as_ptr(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION,
                    null_mut(),
                    null_mut(),
                    &mut old_dacl,
                    null_mut(),
                    &mut sd,
                )
            };
            if rc != 0 {
                return;
            }
            let ea = ExplicitAccessW {
                grf_access_permissions: 0,
                grf_access_mode: REVOKE_ACCESS,
                grf_inheritance: self.inheritance,
                trustee: TrusteeW {
                    p_multiple_trustee: null_mut(),
                    multiple_trustee_operation: 0,
                    trustee_form: TRUSTEE_IS_SID,
                    trustee_type: TRUSTEE_IS_UNKNOWN,
                    ptstr_name: self.sid.cast::<u16>(),
                },
            };
            let mut new_dacl: *mut c_void = null_mut();
            let rc2 = unsafe { SetEntriesInAclW(1, &ea, old_dacl, &mut new_dacl) };
            if rc2 == 0 && !new_dacl.is_null() {
                unsafe {
                    SetNamedSecurityInfoW(
                        self.path_wide.as_ptr(),
                        SE_FILE_OBJECT,
                        DACL_SECURITY_INFORMATION,
                        null_mut(),
                        null_mut(),
                        new_dacl,
                        null_mut(),
                    );
                    LocalFree(new_dacl);
                }
            }
            unsafe {
                LocalFree(sd);
            }
        });
    }
}

/// Live child process launched inside a Windows AppContainer + kill-on-close Job Object.
#[cfg(windows)]
pub struct AppContainerChild {
    process: *mut c_void,
    pub stdout: Option<std::fs::File>,
    pub stderr: Option<std::fs::File>,
    _job: Option<JobObject>,
    _acl_guards: Vec<AclGuard>,
    journal_path: std::path::PathBuf,
    profile_name: Vec<u16>,
    app_sid: *mut c_void,
    net_sid: *mut c_void,
}

#[cfg(windows)]
impl AppContainerChild {
    pub fn try_wait(&mut self) -> Option<i32> {
        let rc = unsafe { WaitForSingleObject(self.process, 0) };
        if rc == WAIT_OBJECT_0 {
            let mut code: u32 = 1;
            unsafe {
                GetExitCodeProcess(self.process, &mut code);
            }
            Some(code as i32)
        } else {
            None
        }
    }

    pub fn kill(&mut self) {
        if let Some(ref j) = self._job {
            j.terminate(1);
        }
        unsafe {
            TerminateProcess(self.process, 1);
        }
    }

    pub fn wait(&mut self) -> i32 {
        unsafe {
            WaitForSingleObject(self.process, u32::MAX);
            let mut code: u32 = 1;
            GetExitCodeProcess(self.process, &mut code);
            code as i32
        }
    }
}

#[cfg(windows)]
impl Drop for AppContainerChild {
    fn drop(&mut self) {
        // Drop ACL guards before freeing app_sid.
        self._acl_guards.clear();
        if !self.process.is_null() {
            unsafe {
                CloseHandle(self.process);
            }
        }
        if !self.net_sid.is_null() {
            unsafe {
                LocalFree(self.net_sid);
            }
        }
        if !self.app_sid.is_null() {
            unsafe {
                FreeSid(self.app_sid);
            }
        }
        if !self.profile_name.is_empty() {
            unsafe {
                let _ = DeleteAppContainerProfile(self.profile_name.as_ptr());
            }
        }
        let _ = std::fs::remove_file(&self.journal_path);
    }
}

/// Spawns `bin` with `args` inside a Windows AppContainer, granting explicit ACLs
/// strictly for `fs_read` / `fs_write` and adding `internetClient` only if `allow_net`.
#[cfg(windows)]
pub fn spawn_in_appcontainer(
    bin: &str,
    args: &[String],
    env_vars: &[(String, String)],
    fs_read: &[std::path::PathBuf],
    fs_write: &[std::path::PathBuf],
    allow_net: bool,
) -> Result<AppContainerChild, String> {
    use std::os::windows::io::FromRawHandle;

    // Best-effort cleanup of any orphaned AppContainer profiles/ACEs from hard-killed runs.
    let _ = cleanup_stale_appcontainer_profiles();

    static AC_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = AC_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let pid = std::process::id();
    let profile_str = format!("Ward.Sandbox.{pid}.{seq}");
    let journal_path = journal_dir().join(format!("{pid}-{seq}.journal"));
    let profile_name = to_wide(&profile_str);
    let display_name = to_wide("Ward AppContainer Sandbox");
    let desc = to_wide("Capability-scoped child process isolation for Ward");
    let mut app_sid: *mut c_void = null_mut();
    let hr = unsafe {
        CreateAppContainerProfile(
            profile_name.as_ptr(),
            display_name.as_ptr(),
            desc.as_ptr(),
            null_mut(),
            0,
            &mut app_sid,
        )
    };
    if hr == ERROR_ALREADY_EXISTS_HR {
        let hr2 = unsafe {
            DeriveAppContainerSidFromAppContainerName(profile_name.as_ptr(), &mut app_sid)
        };
        if hr2 < 0 || app_sid.is_null() {
            return Err(format!(
                "DeriveAppContainerSid failed: 0x{:08x}",
                hr2 as u32
            ));
        }
    } else if hr < 0 || app_sid.is_null() {
        return Err(format!(
            "CreateAppContainerProfile failed: 0x{:08x}",
            hr as u32
        ));
    }

    // Grant temporary explicit ACLs only for declared paths (revoked on Drop).
    let mut journal_paths: Vec<(bool, std::path::PathBuf)> = Vec::new();
    for p in fs_read.iter().chain(fs_write.iter()) {
        if p.exists() {
            journal_paths.push((p.is_dir(), p.clone()));
        }
    }
    write_ac_journal(&journal_path, pid, &profile_str, &journal_paths);

    let mut acl_guards = Vec::new();
    for p in fs_read {
        if let Some(g) = AclGuard::grant(p, app_sid, false) {
            acl_guards.push(g);
        }
    }
    for p in fs_write {
        if let Some(g) = AclGuard::grant(p, app_sid, true) {
            acl_guards.push(g);
        }
    }

    // Attach internetClient SID (S-1-15-3-1) strictly when allow_net is true.
    let mut net_sid: *mut c_void = null_mut();
    let mut caps: Vec<SidAndAttributes> = Vec::new();
    if allow_net {
        let sid_str = to_wide("S-1-15-3-1");
        if unsafe { ConvertStringSidToSidW(sid_str.as_ptr(), &mut net_sid) } != 0
            && !net_sid.is_null()
        {
            caps.push(SidAndAttributes {
                sid: net_sid,
                attributes: SE_CAPABILITY_ENABLED,
            });
        }
    }

    let mut sec_caps = SecurityCapabilities {
        app_container_sid: app_sid,
        capabilities: if caps.is_empty() {
            null_mut()
        } else {
            caps.as_mut_ptr()
        },
        capability_count: caps.len() as u32,
        reserved: 0,
    };

    // Create stdout & stderr pipes.
    let sa = SecurityAttributes {
        n_length: size_of::<SecurityAttributes>() as u32,
        lp_security_descriptor: null_mut(),
        b_inherit_handle: 1,
    };
    let (mut out_r, mut out_w): (*mut c_void, *mut c_void) = (null_mut(), null_mut());
    let (mut err_r, mut err_w): (*mut c_void, *mut c_void) = (null_mut(), null_mut());
    if unsafe { CreatePipe(&mut out_r, &mut out_w, &sa, 0) } == 0
        || unsafe { CreatePipe(&mut err_r, &mut err_w, &sa, 0) } == 0
    {
        for h in [out_r, out_w, err_r, err_w] {
            if !h.is_null() {
                unsafe { CloseHandle(h) };
            }
        }
        drop(acl_guards);
        if !net_sid.is_null() {
            unsafe { LocalFree(net_sid) };
        }
        unsafe { FreeSid(app_sid) };
        let _ = std::fs::remove_file(&journal_path);
        return Err("CreatePipe failed for AppContainer child".into());
    }
    unsafe {
        SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0);
        SetHandleInformation(err_r, HANDLE_FLAG_INHERIT, 0);
    }

    // Initialize proc thread attribute list with SECURITY_CAPABILITIES.
    let mut attr_size: usize = 0;
    unsafe {
        InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut attr_size);
    }
    let mut attr_buf = vec![0u8; attr_size.max(64)];
    let attr_list = attr_buf.as_mut_ptr().cast::<c_void>();
    let init_ok = unsafe { InitializeProcThreadAttributeList(attr_list, 1, 0, &mut attr_size) };
    let upd_ok = if init_ok != 0 {
        unsafe {
            UpdateProcThreadAttribute(
                attr_list,
                0,
                PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                (&mut sec_caps as *mut SecurityCapabilities).cast::<c_void>(),
                size_of::<SecurityCapabilities>(),
                null_mut(),
                null_mut(),
            )
        }
    } else {
        0
    };
    if init_ok == 0 || upd_ok == 0 {
        if init_ok != 0 {
            unsafe { DeleteProcThreadAttributeList(attr_list) };
        }
        for h in [out_r, out_w, err_r, err_w] {
            unsafe { CloseHandle(h) };
        }
        drop(acl_guards);
        if !net_sid.is_null() {
            unsafe { LocalFree(net_sid) };
        }
        unsafe { FreeSid(app_sid) };
        let _ = std::fs::remove_file(&journal_path);
        return Err("failed to initialize AppContainer SECURITY_CAPABILITIES".into());
    }

    // Resolve unqualified executable names (e.g. "cmd") via PATH so CreateProcessW finds them reliably.
    let resolved_bin = if std::path::Path::new(bin).components().count() == 1 {
        let path_val = env_vars
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("PATH"))
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        let mut found = bin.to_string();
        for dir in std::env::split_paths(path_val) {
            if dir.as_os_str().is_empty() {
                continue;
            }
            for ext in ["", ".exe", ".com"] {
                let cand = dir.join(format!("{bin}{ext}"));
                if cand.is_file() {
                    found = cand.to_string_lossy().into_owned();
                    break;
                }
            }
            if found != bin {
                break;
            }
        }
        found
    } else {
        bin.to_string()
    };

    // Allow self-contained binaries (e.g. PyInstaller EXEs like yt-dlp) to read their own image.
    let bin_path = std::path::Path::new(&resolved_bin);
    if bin_path.is_file() {
        if let Some(g) = AclGuard::grant(bin_path, app_sid, false) {
            acl_guards.push(g);
        }
    }

    // Build command line and minimal UTF-16 environment block (always double-NUL terminated).
    let mut cmdline_parts = vec![quote_windows_arg(&resolved_bin)];
    for a in args {
        cmdline_parts.push(quote_windows_arg(a));
    }
    let mut cmdline_w = to_wide(&cmdline_parts.join(" "));
    let mut env_pairs: Vec<(String, String)> = env_vars.to_vec();
    for k in [
        "SystemDrive",
        "USERPROFILE",
        "LOCALAPPDATA",
        "APPDATA",
        "ProgramData",
    ] {
        if !env_pairs.iter().any(|(ek, _)| ek.eq_ignore_ascii_case(k)) {
            if let Ok(v) = std::env::var(k) {
                env_pairs.push((k.to_string(), v));
            }
        }
    }
    env_pairs.sort_by_key(|a| a.0.to_ascii_uppercase());
    let mut env_w: Vec<u16> = Vec::new();
    for (k, v) in &env_pairs {
        use std::os::windows::ffi::OsStrExt;
        env_w.extend(std::ffi::OsStr::new(&format!("{k}={v}")).encode_wide());
        env_w.push(0);
    }
    if env_w.is_empty() {
        env_w.push(0);
    }
    env_w.push(0);

    let mut si: StartupInfoExW = unsafe { zeroed() };
    si.startup_info.cb = size_of::<StartupInfoExW>() as u32;
    si.startup_info.dw_flags = STARTF_USESTDHANDLES;
    si.startup_info.h_std_output = out_w;
    si.startup_info.h_std_error = err_w;
    si.lp_attribute_list = attr_list;
    let mut pi: ProcessInformation = unsafe { zeroed() };

    let mut app_name_w = to_wide(&resolved_bin);
    let strip_verbatim = |p: &std::path::Path| -> String {
        let s = p.to_string_lossy();
        s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
    };
    let cwd_w = fs_read
        .first()
        .or_else(|| fs_write.first())
        .map(|p| to_wide(&strip_verbatim(p)));
    let created = unsafe {
        CreateProcessW(
            app_name_w.as_mut_ptr(),
            cmdline_w.as_mut_ptr(),
            null_mut(),
            null_mut(),
            1,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
            if env_pairs.is_empty() {
                null_mut()
            } else {
                env_w.as_ptr().cast::<c_void>()
            },
            cwd_w.as_ref().map_or(null_mut(), |v| v.as_ptr()),
            &si,
            &mut pi,
        )
    };
    let last_err = std::io::Error::last_os_error();
    unsafe {
        DeleteProcThreadAttributeList(attr_list);
        CloseHandle(out_w);
        CloseHandle(err_w);
    }
    if created == 0 {
        unsafe {
            CloseHandle(out_r);
            CloseHandle(err_r);
        }
        drop(acl_guards);
        if !net_sid.is_null() {
            unsafe { LocalFree(net_sid) };
        }
        unsafe { FreeSid(app_sid) };
        unsafe {
            let _ = DeleteAppContainerProfile(profile_name.as_ptr());
        }
        let _ = std::fs::remove_file(&journal_path);
        return Err(format!(
            "AppContainer CreateProcessW('{}') failed: {}",
            bin, last_err
        ));
    }
    unsafe {
        CloseHandle(pi.h_thread);
    }

    let job = JobObject::new_kill_on_close();
    if let Some(ref j) = job {
        unsafe {
            AssignProcessToJobObject(j.handle, pi.h_process);
        }
    }

    let stdout_file = unsafe { std::fs::File::from_raw_handle(out_r) };
    let stderr_file = unsafe { std::fs::File::from_raw_handle(err_r) };
    Ok(AppContainerChild {
        process: pi.h_process,
        stdout: Some(stdout_file),
        stderr: Some(stderr_file),
        _job: job,
        _acl_guards: acl_guards,
        journal_path,
        profile_name,
        app_sid,
        net_sid,
    })
}

/// Enables UTF-8 console code pages and ANSI escape processing on Windows.
/// No-op on non-Windows or when stdout is not a console.
pub fn enable_console_utf8_and_ansi() {
    #[cfg(windows)]
    unsafe {
        let _ = SetConsoleOutputCP(CP_UTF8);
        let _ = SetConsoleCP(CP_UTF8);
        let out = GetStdHandle(STD_OUTPUT_HANDLE);
        if !out.is_null() && out != (-1isize as *mut c_void) {
            let mut mode: u32 = 0;
            if GetConsoleMode(out, &mut mode) != 0 {
                let _ = SetConsoleMode(out, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
            }
        }
    }
}
