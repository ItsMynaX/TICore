use anyhow::{bail, Context, Result};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, SetLastError, ERROR_NOT_ALL_ASSIGNED, ERROR_SUCCESS, HANDLE, LUID,
};
use windows::Win32::Security::{
    AdjustTokenPrivileges, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// Enable each named privilege on the current process token.
/// `AdjustTokenPrivileges` returns `Ok` even on partial failure — we read
/// `GetLastError` to detect `ERROR_NOT_ALL_ASSIGNED`.
pub fn enable(names: &[PCWSTR]) -> Result<()> {
    if names.is_empty() {
        return Ok(());
    }

    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
            .context("OpenProcessToken(self)")?;
        let token = OwnedHandle(token);

        let mut missing = Vec::new();

        for name in names {
            let mut luid = LUID::default();
            if LookupPrivilegeValueW(PCWSTR::null(), *name, &mut luid).is_err() {
                missing.push(format!("{name:?} (lookup failed)"));
                continue;
            }

            let mut tp = TOKEN_PRIVILEGES::default();
            tp.PrivilegeCount = 1;
            tp.Privileges[0].Luid = luid;
            tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

            // AdjustTokenPrivileges may succeed while not assigning every privilege.
            SetLastError(ERROR_SUCCESS);
            if let Err(err) = AdjustTokenPrivileges(token.0, false, Some(&tp), 0, None, None) {
                missing.push(format!("{name:?} ({err})"));
                continue;
            }
            if GetLastError() == ERROR_NOT_ALL_ASSIGNED {
                missing.push(format!("{name:?} (not held)"));
            }
        }

        if !missing.is_empty() {
            bail!("could not enable privileges: {}", missing.join(", "));
        }
        Ok(())
    }
}

pub(crate) struct OwnedHandle(pub(crate) HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}