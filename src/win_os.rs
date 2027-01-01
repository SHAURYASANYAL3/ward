//! Zero-dependency native Win32 Registry and Service Control Manager APIs via `advapi32.dll`.
//!
//! Replaces spawning `reg.exe` / `sc.exe` for common read/write Registry and Service enumeration
//! operations. Non-Windows builds compile with explicit unsupported errors.

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegValue {
    Str(String),
    Dword(u32),
    Qword(u64),
    Binary(Vec<u8>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceInfo {
    pub name: String,
    pub display_name: String,
    pub state: &'static str,
}

#[cfg(windows)]
mod imp {
    use super::{RegValue, ServiceInfo};
    use std::ffi::{c_void, OsStr};
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::ptr::{null, null_mut};

    const HKEY_CURRENT_USER: *mut c_void = 0x8000_0001usize as *mut c_void;
    const HKEY_LOCAL_MACHINE: *mut c_void = 0x8000_0002usize as *mut c_void;
    const HKEY_CLASSES_ROOT: *mut c_void = 0x8000_0000usize as *mut c_void;
    const HKEY_USERS: *mut c_void = 0x8000_0003usize as *mut c_void;

    const KEY_READ: u32 = 0x20019;
    const KEY_WRITE: u32 = 0x20006;
    const REG_OPTION_NON_VOLATILE: u32 = 0;

    const REG_SZ: u32 = 1;
    const REG_EXPAND_SZ: u32 = 2;
    const REG_DWORD: u32 = 4;
    const REG_QWORD: u32 = 11;

    const SC_MANAGER_ENUMERATE_SERVICE: u32 = 0x0004;
    const SC_ENUM_PROCESS_INFO: i32 = 0;
    const SERVICE_WIN32: u32 = 0x0000_0030;
    const SERVICE_STATE_ALL: u32 = 0x0000_0003;
    const ERROR_MORE_DATA: u32 = 234;

    const SERVICE_STOPPED: u32 = 1;
    const SERVICE_START_PENDING: u32 = 2;
    const SERVICE_STOP_PENDING: u32 = 3;
    const SERVICE_RUNNING: u32 = 4;
    const SERVICE_CONTINUE_PENDING: u32 = 5;
    const SERVICE_PAUSE_PENDING: u32 = 6;
    const SERVICE_PAUSED: u32 = 7;

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct ServiceStatusProcess {
        dw_service_type: u32,
        dw_current_state: u32,
        dw_controls_accepted: u32,
        dw_win32_exit_code: u32,
        dw_service_specific_exit_code: u32,
        dw_check_point: u32,
        dw_wait_hint: u32,
        dw_process_id: u32,
        dw_service_flags: u32,
    }

    #[repr(C)]
    struct EnumServiceStatusProcessW {
        lp_service_name: *mut u16,
        lp_display_name: *mut u16,
        service_status_process: ServiceStatusProcess,
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn RegOpenKeyExW(
            h_key: *mut c_void,
            lp_sub_key: *const u16,
            ul_options: u32,
            sam_desired: u32,
            phk_result: *mut *mut c_void,
        ) -> i32;
        fn RegCreateKeyExW(
            h_key: *mut c_void,
            lp_sub_key: *const u16,
            reserved: u32,
            lp_class: *const u16,
            dw_options: u32,
            sam_desired: u32,
            lp_security_attributes: *const c_void,
            phk_result: *mut *mut c_void,
            lpdw_disposition: *mut u32,
        ) -> i32;
        fn RegQueryValueExW(
            h_key: *mut c_void,
            lp_value_name: *const u16,
            lp_reserved: *mut u32,
            lp_type: *mut u32,
            lp_data: *mut u8,
            lpcb_data: *mut u32,
        ) -> i32;
        fn RegSetValueExW(
            h_key: *mut c_void,
            lp_value_name: *const u16,
            reserved: u32,
            dw_type: u32,
            lp_data: *const u8,
            cb_data: u32,
        ) -> i32;
        fn RegDeleteValueW(h_key: *mut c_void, lp_value_name: *const u16) -> i32;
        fn RegDeleteKeyW(h_key: *mut c_void, lp_sub_key: *const u16) -> i32;
        fn RegCloseKey(h_key: *mut c_void) -> i32;
        fn OpenSCManagerW(
            lp_machine_name: *const u16,
            lp_database_name: *const u16,
            dw_desired_access: u32,
        ) -> *mut c_void;
        fn EnumServicesStatusExW(
            h_sc_manager: *mut c_void,
            info_level: i32,
            dw_service_type: u32,
            dw_service_state: u32,
            lp_services: *mut u8,
            cb_buf_size: u32,
            pcb_bytes_needed: *mut u32,
            lp_services_returned: *mut u32,
            lp_resume_handle: *mut u32,
            psz_group_name: *const u16,
        ) -> i32;
        fn CloseServiceHandle(h_sc_object: *mut c_void) -> i32;
    }

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    unsafe fn from_wide_ptr(ptr: *const u16) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let mut len = 0usize;
        while *ptr.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(ptr, len);
        std::ffi::OsString::from_wide(slice)
            .to_string_lossy()
            .into_owned()
    }

    fn split_hive(raw: &str) -> Result<(*mut c_void, String), String> {
        let norm = raw.replace('/', "\\");
        let (prefix, rest) = if let Some(i) = norm.find('\\') {
            (&norm[..i], norm[i + 1..].trim_start_matches('\\'))
        } else {
            (norm.as_str(), "")
        };
        let hive = match prefix.trim_end_matches(':').to_ascii_uppercase().as_str() {
            "HKCU" | "HKEY_CURRENT_USER" => HKEY_CURRENT_USER,
            "HKLM" | "HKEY_LOCAL_MACHINE" => HKEY_LOCAL_MACHINE,
            "HKCR" | "HKEY_CLASSES_ROOT" => HKEY_CLASSES_ROOT,
            "HKU" | "HKEY_USERS" => HKEY_USERS,
            other => return Err(format!("unsupported registry hive '{other}'")),
        };
        Ok((hive, rest.to_string()))
    }

    pub fn reg_get(path: &str, value_name: &str) -> Result<RegValue, String> {
        let (hive, subkey) = split_hive(path)?;
        let sub_w = to_wide(&subkey);
        let val_w = to_wide(value_name);
        let mut hkey: *mut c_void = null_mut();
        let rc = unsafe { RegOpenKeyExW(hive, sub_w.as_ptr(), 0, KEY_READ, &mut hkey) };
        if rc != 0 {
            return Err(format!("RegOpenKeyExW('{path}') failed: error {rc}"));
        }
        let mut val_type: u32 = 0;
        let mut size: u32 = 0;
        let rc2 = unsafe {
            RegQueryValueExW(
                hkey,
                val_w.as_ptr(),
                null_mut(),
                &mut val_type,
                null_mut(),
                &mut size,
            )
        };
        if rc2 != 0 {
            unsafe {
                RegCloseKey(hkey);
            }
            return Err(format!(
                "RegQueryValueExW('{value_name}') failed: error {rc2}"
            ));
        }
        let mut buf = vec![0u8; size as usize];
        let rc3 = unsafe {
            RegQueryValueExW(
                hkey,
                val_w.as_ptr(),
                null_mut(),
                &mut val_type,
                buf.as_mut_ptr(),
                &mut size,
            )
        };
        unsafe {
            RegCloseKey(hkey);
        }
        if rc3 != 0 {
            return Err(format!(
                "RegQueryValueExW('{value_name}') read failed: error {rc3}"
            ));
        }
        buf.truncate(size as usize);
        Ok(match val_type {
            REG_SZ | REG_EXPAND_SZ => {
                let u16s: Vec<u16> = buf
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes(*c))
                    .take_while(|&w| w != 0)
                    .collect();
                RegValue::Str(
                    std::ffi::OsString::from_wide(&u16s)
                        .to_string_lossy()
                        .into_owned(),
                )
            }
            REG_DWORD if buf.len() >= 4 => {
                RegValue::Dword(u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]))
            }
            REG_QWORD if buf.len() >= 8 => RegValue::Qword(u64::from_le_bytes([
                buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
            ])),
            _ => RegValue::Binary(buf),
        })
    }

    pub fn reg_set_string(path: &str, value_name: &str, data: &str) -> Result<(), String> {
        let (hive, subkey) = split_hive(path)?;
        let sub_w = to_wide(&subkey);
        let val_w = to_wide(value_name);
        let data_w = to_wide(data);
        let mut hkey: *mut c_void = null_mut();
        let rc = unsafe {
            RegCreateKeyExW(
                hive,
                sub_w.as_ptr(),
                0,
                null(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                null(),
                &mut hkey,
                null_mut(),
            )
        };
        if rc != 0 {
            return Err(format!("RegCreateKeyExW('{path}') failed: error {rc}"));
        }
        let byte_len = (data_w.len() * 2) as u32;
        let rc2 = unsafe {
            RegSetValueExW(
                hkey,
                val_w.as_ptr(),
                0,
                REG_SZ,
                data_w.as_ptr().cast::<u8>(),
                byte_len,
            )
        };
        unsafe {
            RegCloseKey(hkey);
        }
        if rc2 != 0 {
            return Err(format!(
                "RegSetValueExW('{value_name}') failed: error {rc2}"
            ));
        }
        Ok(())
    }

    pub fn reg_delete_value(path: &str, value_name: &str) -> Result<(), String> {
        let (hive, subkey) = split_hive(path)?;
        let sub_w = to_wide(&subkey);
        let val_w = to_wide(value_name);
        let mut hkey: *mut c_void = null_mut();
        let rc = unsafe { RegOpenKeyExW(hive, sub_w.as_ptr(), 0, KEY_WRITE, &mut hkey) };
        if rc != 0 {
            return Err(format!("RegOpenKeyExW('{path}') failed: error {rc}"));
        }
        let rc2 = unsafe { RegDeleteValueW(hkey, val_w.as_ptr()) };
        unsafe {
            RegCloseKey(hkey);
        }
        if rc2 != 0 {
            return Err(format!(
                "RegDeleteValueW('{value_name}') failed: error {rc2}"
            ));
        }
        Ok(())
    }

    pub fn reg_delete_key(path: &str) -> Result<(), String> {
        let (hive, subkey) = split_hive(path)?;
        let sub_w = to_wide(&subkey);
        let rc = unsafe { RegDeleteKeyW(hive, sub_w.as_ptr()) };
        if rc != 0 {
            return Err(format!("RegDeleteKeyW('{path}') failed: error {rc}"));
        }
        Ok(())
    }

    fn state_name(state: u32) -> &'static str {
        match state {
            SERVICE_STOPPED => "STOPPED",
            SERVICE_START_PENDING => "START_PENDING",
            SERVICE_STOP_PENDING => "STOP_PENDING",
            SERVICE_RUNNING => "RUNNING",
            SERVICE_CONTINUE_PENDING => "CONTINUE_PENDING",
            SERVICE_PAUSE_PENDING => "PAUSE_PENDING",
            SERVICE_PAUSED => "PAUSED",
            _ => "UNKNOWN",
        }
    }

    pub fn list_services() -> Result<Vec<ServiceInfo>, String> {
        let scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_ENUMERATE_SERVICE) };
        if scm.is_null() {
            return Err(format!(
                "OpenSCManagerW failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut needed: u32 = 0;
        let mut count: u32 = 0;
        let mut resume: u32 = 0;
        let _ = unsafe {
            EnumServicesStatusExW(
                scm,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_STATE_ALL,
                null_mut(),
                0,
                &mut needed,
                &mut count,
                &mut resume,
                null(),
            )
        };
        let last = std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32;
        if last != ERROR_MORE_DATA && needed == 0 {
            unsafe {
                CloseServiceHandle(scm);
            }
            return Err(format!("EnumServicesStatusExW sizing failed: error {last}"));
        }
        let mut buf = vec![0u8; needed as usize];
        let ok = unsafe {
            EnumServicesStatusExW(
                scm,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_STATE_ALL,
                buf.as_mut_ptr(),
                needed,
                &mut needed,
                &mut count,
                &mut resume,
                null(),
            )
        };
        let err = std::io::Error::last_os_error();
        unsafe {
            CloseServiceHandle(scm);
        }
        if ok == 0 {
            return Err(format!("EnumServicesStatusExW failed: {err}"));
        }
        let entries = unsafe {
            std::slice::from_raw_parts(
                buf.as_ptr().cast::<EnumServiceStatusProcessW>(),
                count as usize,
            )
        };
        let mut out = Vec::with_capacity(entries.len());
        for e in entries {
            out.push(ServiceInfo {
                name: unsafe { from_wide_ptr(e.lp_service_name) },
                display_name: unsafe { from_wide_ptr(e.lp_display_name) },
                state: state_name(e.service_status_process.dw_current_state),
            });
        }
        Ok(out)
    }
}

#[cfg(windows)]
pub use imp::{list_services, reg_delete_key, reg_delete_value, reg_get, reg_set_string};

#[cfg(not(windows))]
pub fn reg_get(_path: &str, _value_name: &str) -> Result<RegValue, String> {
    Err("Windows Registry API is only available on Windows".into())
}

#[cfg(not(windows))]
pub fn reg_set_string(_path: &str, _value_name: &str, _data: &str) -> Result<(), String> {
    Err("Windows Registry API is only available on Windows".into())
}

#[cfg(not(windows))]
pub fn reg_delete_value(_path: &str, _value_name: &str) -> Result<(), String> {
    Err("Windows Registry API is only available on Windows".into())
}

#[cfg(not(windows))]
pub fn reg_delete_key(_path: &str) -> Result<(), String> {
    Err("Windows Registry API is only available on Windows".into())
}

#[cfg(not(windows))]
pub fn list_services() -> Result<Vec<ServiceInfo>, String> {
    Err("Windows Service Control Manager API is only available on Windows".into())
}
