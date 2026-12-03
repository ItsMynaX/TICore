use anyhow::{bail, Context, Result};
use windows::core::{w, PCWSTR};
use windows::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx,
    StartServiceW, SC_HANDLE, SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO,
    SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START,
    SERVICE_STATUS_PROCESS,
};

const TI: &str = "TrustedInstaller";

pub fn ensure_running() -> Result<()> {
    unsafe {
        let scm = ScmHandle(OpenSCManagerW(
            PCWSTR::null(),
            PCWSTR::null(),
            SC_MANAGER_CONNECT,
        )?);
        let svc = SvcHandle(open_service(
            scm.0,
            SERVICE_QUERY_STATUS | SERVICE_START,
        )?);

        if let Ok(s) = query(svc.0) {
            if s.dwCurrentState == SERVICE_RUNNING {
                return Ok(());
            }
        }

        let _ = StartServiceW(svc.0, None);

        for _ in 0..50 {
            if let Ok(s) = query(svc.0) {
                if s.dwCurrentState == SERVICE_RUNNING {
                    return Ok(());
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }

        bail!("{TI} did not reach RUNNING within 5s");
    }
}

pub fn pid() -> Result<u32> {
    unsafe {
        let scm = ScmHandle(OpenSCManagerW(
            PCWSTR::null(),
            PCWSTR::null(),
            SC_MANAGER_CONNECT,
        )?);
        let svc = SvcHandle(open_service(scm.0, SERVICE_QUERY_STATUS)?);
        let s = query(svc.0)?;
        if s.dwCurrentState != SERVICE_RUNNING {
            bail!("{TI} not running");
        }
        Ok(s.dwProcessId)
    }
}

unsafe fn open_service(scm: SC_HANDLE, access: u32) -> Result<SC_HANDLE> {
    unsafe {
        OpenServiceW(scm, w!("TrustedInstaller"), access)
            .context("OpenService(TrustedInstaller)")
    }
}

unsafe fn query(svc: SC_HANDLE) -> Result<SERVICE_STATUS_PROCESS> {
    let mut buf = [0u8; std::mem::size_of::<SERVICE_STATUS_PROCESS>()];
    let mut needed = 0u32;
    unsafe {
        QueryServiceStatusEx(
            svc,
            SC_STATUS_PROCESS_INFO,
            Some(&mut buf),
            &mut needed,
        )?;
    }
    Ok(unsafe {
        std::ptr::read_unaligned(buf.as_ptr() as *const SERVICE_STATUS_PROCESS)
    })
}

struct ScmHandle(SC_HANDLE);
impl Drop for ScmHandle {
    fn drop(&mut self) {
        unsafe { let _ = CloseServiceHandle(self.0); }
    }
}

struct SvcHandle(SC_HANDLE);
impl Drop for SvcHandle {
    fn drop(&mut self) {
        unsafe { let _ = CloseServiceHandle(self.0); }
    }
}