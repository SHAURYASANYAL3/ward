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
