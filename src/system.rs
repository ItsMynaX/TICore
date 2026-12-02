use anyhow::{anyhow, Result};
use std::ffi::OsStr;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use windows::core::{w, PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, BOOL, HANDLE, LUID};
use windows::Win32::Security::{
    AdjustTokenPrivileges, DuplicateTokenEx, LookupPrivilegeValueW, SecurityImpersonation,
    TokenPrimary, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_PRIVILEGES,
    TOKEN_ADJUST_SESSIONID, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Threading::{
    CreateProcessWithTokenW, GetCurrentProcess, OpenProcess, OpenProcessToken,
    LOGON_WITH_PROFILE, PROCESS_CREATION_FLAGS, PROCESS_INFORMATION,
    PROCESS_QUERY_LIMITED_INFORMATION, STARTUPINFOW,
};

struct H(HANDLE);
impl H {
    fn get(&self) -> HANDLE { self.0 }
}
impl Drop for H {
    fn drop(&mut self) {
        if !self.0.is_invalid() { unsafe { let _ = CloseHandle(self.0); } }
    }
}

pub fn run_as_system(exe: &str) -> Result<()> {
    unsafe {
        let mut t = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut t)?;
        let t = H(t);
        let mut luid = LUID::default();
        LookupPrivilegeValueW(PCWSTR::null(), w!("SeDebugPrivilege"), &mut luid)?;
        let mut tp = TOKEN_PRIVILEGES::default();
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        AdjustTokenPrivileges(t.get(), BOOL::from(false), Some(&tp), 0, None, None)?;

        let pid = {
            let snap = H(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)?);
            let mut e = PROCESSENTRY32W::default();
            e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            let mut found = None;
            if Process32FirstW(snap.get(), &mut e).is_ok() {
                loop {
                    let n = std::ffi::OsString::from_wide(&e.szExeFile)
                        .to_string_lossy().trim_end_matches('\0').to_string();
                    if n.eq_ignore_ascii_case("winlogon.exe") {
                        found = Some(e.th32ProcessID);
                        break;
                    }
                    if Process32NextW(snap.get(), &mut e).is_err() { break; }
                }
            }
            found.ok_or_else(|| anyhow!("winlogon.exe not found"))?
        };

        let proc = H(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid)?);
        let mut tok = HANDLE::default();
        OpenProcessToken(proc.get(), TOKEN_DUPLICATE | TOKEN_QUERY, &mut tok)?;
        let tok = H(tok);
        let mut dup = HANDLE::default();
        DuplicateTokenEx(
            tok.get(),
            TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY
                | TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_SESSIONID,
            None, SecurityImpersonation, TokenPrimary, &mut dup,
        )?;
        let dup = H(dup);

        let mut cl: Vec<u16> = OsStr::new(exe).encode_wide().chain(Some(0)).collect();
        let mut si = STARTUPINFOW::default();
        si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        let mut pi = PROCESS_INFORMATION::default();
        CreateProcessWithTokenW(
            dup.get(), LOGON_WITH_PROFILE, PCWSTR::null(), PWSTR(cl.as_mut_ptr()),
            PROCESS_CREATION_FLAGS(0), None::<*const core::ffi::c_void>,
            PCWSTR::null(), &si, &mut pi,
        )?;
        let _ = CloseHandle(pi.hProcess);
        let _ = CloseHandle(pi.hThread);
    }
    Ok(())
}