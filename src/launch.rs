use anyhow::{Context, Result};
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::System::Threading::{
    CreateProcessWithTokenW, LOGON_WITH_PROFILE, PROCESS_CREATION_FLAGS,
    PROCESS_INFORMATION, STARTUPINFOW,
};

use crate::token::Token;

/// CreateProcessWithTokenW runs the child in the *token's* session, not the
/// caller's. For interactive use the caller must have already applied
/// `SetTokenInformation(TokenSessionId)` to `token`.
pub fn spawn(token: &Token, command: &str) -> Result<()> {
    let mut cmdline: Vec<u16> = OsStr::new(command).encode_wide().chain(Some(0)).collect();

    let mut si = STARTUPINFOW::default();
    si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;

    let mut pi = PROCESS_INFORMATION::default();

    unsafe {
        CreateProcessWithTokenW(
            token.handle(),
            LOGON_WITH_PROFILE,
            PCWSTR::null(),
            PWSTR(cmdline.as_mut_ptr()),
            PROCESS_CREATION_FLAGS(0),
            None,
            PCWSTR::null(),
            &si,
            &mut pi,
        )
            .context("CreateProcessWithTokenW")?;

        let _ = CloseHandle(pi.hProcess);
        let _ = CloseHandle(pi.hThread);
    }
    Ok(())
}