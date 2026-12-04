use anyhow::{bail, Context, Result};
use windows::core::{w, PCWSTR};
use windows::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx,
    StartServiceW, SC_HANDLE, SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO,
    SERVICE_CONTINUE_PENDING, SERVICE_PAUSE_PENDING, SERVICE_PAUSED,
    SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START, SERVICE_START_PENDING,
    SERVICE_STATUS_PROCESS, SERVICE_STOPPED, SERVICE_STOP_PENDING,
};

const TI: &str = "TrustedInstaller";

pub fn ensure_running() -> Result<()> {
    const POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(100);
    const START_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

    unsafe {
        let scm = ScmHandle(
            OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT)
                .context("OpenSCManager")?,
        );
        let svc = SvcHandle(open_service(
            scm.0,
            SERVICE_QUERY_STATUS | SERVICE_START,
        )?);

        let deadline = std::time::Instant::now() + START_TIMEOUT;
        let mut start_attempted = false;
        let mut start_error = None;

        loop {
            let status = query(svc.0).context("QueryServiceStatusEx(TrustedInstaller)")?;
            match status.dwCurrentState {
                SERVICE_RUNNING => return Ok(()),
                SERVICE_STOPPED if !start_attempted => {
                    start_attempted = true;
                    // Another process may start the service concurrently. Keep
                    // polling even if StartServiceW reports an error; RUNNING
                    // remains the authoritative success condition.
                    start_error = StartServiceW(svc.0, None).err();
                }
                SERVICE_STOPPED => {
                    let detail = start_error
                        .map(|e| format!("; StartServiceW failed: {e}"))
                        .unwrap_or_default();
                    bail!(
                        "{TI} stopped before reaching RUNNING (Win32 exit {}, service exit {}){}",
                        status.dwWin32ExitCode,
                        status.dwServiceSpecificExitCode,
                        detail
                    );
                }
                SERVICE_START_PENDING
                | SERVICE_STOP_PENDING
                | SERVICE_CONTINUE_PENDING
                | SERVICE_PAUSE_PENDING => {}
                SERVICE_PAUSED => bail!("{TI} is PAUSED; refusing to treat it as RUNNING"),
                state => bail!("{TI} entered unexpected service state {state:?}"),
            }

            if std::time::Instant::now() >= deadline {
                bail!(
                    "{TI} did not reach RUNNING within {}s (state {:?}, checkpoint {}, wait hint {}ms)",
                    START_TIMEOUT.as_secs(),
                    status.dwCurrentState,
                    status.dwCheckPoint,
                    status.dwWaitHint
                );
            }
            std::thread::sleep(POLL_INTERVAL);
        }
    }
}

pub fn pid() -> Result<u32> {
    unsafe {
        let scm = ScmHandle(
            OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT)
                .context("OpenSCManager")?,
        );
        let svc = SvcHandle(open_service(scm.0, SERVICE_QUERY_STATUS)?);
        let s = query(svc.0).context("QueryServiceStatusEx(TrustedInstaller)")?;
        if s.dwCurrentState != SERVICE_RUNNING {
            bail!("{TI} not running");
        }
        if s.dwProcessId == 0 {
            bail!("{TI} is marked RUNNING but has no process ID");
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
    if needed < std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32 {
        bail!("QueryServiceStatusEx returned an incomplete status structure ({needed} bytes)");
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