use anyhow::{bail, Context, Result};
use std::mem::size_of;
use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, SetLastError, ERROR_NOT_ALL_ASSIGNED, ERROR_SUCCESS, HANDLE, LUID,
};
use windows::Win32::Security::{
    AdjustTokenPrivileges, DuplicateTokenEx, ImpersonateLoggedOnUser,
    LookupPrivilegeValueW, RevertToSelf, SecurityImpersonation, SetTokenInformation,
    TokenImpersonation, TokenPrimary, TokenSessionId, SE_PRIVILEGE_ENABLED,
    TOKEN_ACCESS_MASK, TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_PRIVILEGES,
    TOKEN_ADJUST_SESSIONID, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE,
    TOKEN_IMPERSONATE, TOKEN_PRIVILEGES, TOKEN_QUERY, TOKEN_TYPE,
};
use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows::Win32::System::Threading::{
    GetCurrentProcessId, GetCurrentThread, OpenProcess, OpenProcessToken,
    OpenThreadToken, PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::privilege::{self, OwnedHandle};
use crate::process::{pinned_find, PinnedProcess};
use crate::service;

pub struct Token(HANDLE);

impl Token {
    pub fn handle(&self) -> HANDLE {
        self.0
    }
}

impl Drop for Token {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// services.exe is the canonical non-PPL SYSTEM pivot. winlogon.exe and
/// lsass.exe are PPL-protected on modern Windows and cannot be token-duped
/// from a non-PPL caller.
const PIVOT: &str = "services.exe";

/// Full TrustedInstaller chain:
///   SeDebug + SeImpersonate → pin services.exe → impersonate SYSTEM
///   → open TI token → duplicate as primary → (interactive) enable SeTcb
///   on thread, set session → revert → return
pub fn acquire_ti(interactive: bool) -> Result<Token> {
    privilege::enable(&[w!("SeDebugPrivilege"), w!("SeImpersonatePrivilege")])?;

    let pivot = pinned_find(PIVOT)?;

    let system_imp = duplicate(
        pivot.handle(),
        TokenImpersonation,
        TOKEN_IMPERSONATE | TOKEN_QUERY,
    )?;

    unsafe { ImpersonateLoggedOnUser(system_imp.handle())?; }

    let result = (|| -> Result<Token> {
        service::ensure_running()?;
        let ti_pid = service::pid()?;

        let ti_proc = PinnedProcess::from_raw(unsafe {
            OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, ti_pid)
                .context("OpenProcess(TrustedInstaller)")?
        });

        let ti_primary = duplicate(
            ti_proc.handle(),
            TokenPrimary,
            TOKEN_DUPLICATE
                | TOKEN_QUERY
                | TOKEN_ASSIGN_PRIMARY
                | TOKEN_ADJUST_DEFAULT
                | TOKEN_ADJUST_SESSIONID,
        )?;

        if interactive {
            enable_tcb_on_thread()?;
            set_session(ti_primary.handle(), current_session()?)?;
        }

        Ok(ti_primary)
    })();

    // A failed revert leaves this thread impersonating. Do not allow the
    // caller to continue on a thread with an unexpected security context.
    if unsafe { RevertToSelf() }.is_err() {
        std::process::abort();
    }

    result
}

/// SYSTEM token without the TI hop. Same session-reassignment caveat.
pub fn acquire_system(interactive: bool) -> Result<Token> {
    privilege::enable(&[w!("SeDebugPrivilege"), w!("SeImpersonatePrivilege")])?;

    let pivot = pinned_find(PIVOT)?;

    let sys_primary = duplicate(
        pivot.handle(),
        TokenPrimary,
        TOKEN_DUPLICATE
            | TOKEN_QUERY
            | TOKEN_ASSIGN_PRIMARY
            | TOKEN_ADJUST_DEFAULT
            | TOKEN_ADJUST_SESSIONID,
    )?;

    if interactive {
        let system_imp = duplicate(
            pivot.handle(),
            TokenImpersonation,
            TOKEN_IMPERSONATE | TOKEN_QUERY,
        )?;
        unsafe { ImpersonateLoggedOnUser(system_imp.handle())?; }
        let r = (|| -> Result<()> {
            enable_tcb_on_thread()?;
            set_session(sys_primary.handle(), current_session()?)
        })();
        // Continuing after a failed revert would leave the current thread
        // impersonating SYSTEM. Fail closed rather than returning a live thread.
        if unsafe { RevertToSelf() }.is_err() {
            std::process::abort();
        }
        r?;
    }

    Ok(sys_primary)
}

fn duplicate(proc: HANDLE, kind: TOKEN_TYPE, desired: TOKEN_ACCESS_MASK) -> Result<Token> {
    unsafe {
        let mut src = HANDLE::default();
        OpenProcessToken(proc, TOKEN_DUPLICATE | TOKEN_QUERY, &mut src)
            .context("OpenProcessToken(pivot)")?;
        let src = OwnedHandle(src);

        let mut dup = HANDLE::default();
        DuplicateTokenEx(src.0, desired, None, SecurityImpersonation, kind, &mut dup)
            .context("DuplicateTokenEx")?;
        Ok(Token(dup))
    }
}

fn set_session(token: HANDLE, session: u32) -> Result<()> {
    unsafe {
        SetTokenInformation(
            token,
            TokenSessionId,
            &session as *const u32 as *const _,
            size_of::<u32>() as u32,
        )
            .context("SetTokenInformation(TokenSessionId) — needs SeTcbPrivilege")
    }
}

fn current_session() -> Result<u32> {
    let mut sid = 0u32;
    unsafe {
        ProcessIdToSessionId(GetCurrentProcessId(), &mut sid)
            .context("ProcessIdToSessionId")?;
    }
    Ok(sid)
}

/// Enable `SeTcbPrivilege` on the *current thread's impersonation token*.
/// `SetTokenInformation(TokenSessionId)` requires it; SYSTEM impersonation
/// does not always carry it enabled by default.
fn enable_tcb_on_thread() -> Result<()> {
    unsafe {
        let mut tok = HANDLE::default();
        OpenThreadToken(
            GetCurrentThread(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            false,
            &mut tok,
        )
            .context("OpenThreadToken")?;
        let tok = OwnedHandle(tok);

        let mut luid = LUID::default();
        LookupPrivilegeValueW(PCWSTR::null(), w!("SeTcbPrivilege"), &mut luid)
            .context("LookupPrivilegeValueW(SeTcbPrivilege)")?;

        let mut tp = TOKEN_PRIVILEGES::default();
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

        SetLastError(ERROR_SUCCESS);
        AdjustTokenPrivileges(tok.0, false, Some(&tp), 0, None, None)
            .context("AdjustTokenPrivileges(SeTcbPrivilege)")?;
        if GetLastError() == ERROR_NOT_ALL_ASSIGNED {
            bail!("SeTcbPrivilege not held on impersonation token");
        }
        Ok(())
    }
}