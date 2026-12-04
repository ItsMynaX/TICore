use anyhow::{bail, Context, Result};
use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use windows::core::PWSTR;
use windows::Win32::Foundation::{CloseHandle, GetLastError, ERROR_NO_MORE_FILES, HANDLE};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
    TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

/// Owns a Win32 HANDLE and closes it on drop. Used both for pinned process
/// handles and the toolhelp snapshot handle (both close via CloseHandle).
pub struct PinnedProcess(HANDLE);

impl PinnedProcess {
    pub fn handle(&self) -> HANDLE {
        self.0
    }

    /// Take ownership of a raw handle. Caller transfers ownership.
    pub(crate) fn from_raw(handle: HANDLE) -> Self {
        Self(handle)
    }
}

impl Drop for PinnedProcess {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// Find a process by image name and return an owned, TOCTOU-verified handle.
/// PID comes from a snapshot; image path is then verified *through the opened
/// handle*, so a recycled PID cannot fool us into opening the wrong process.
pub fn pinned_find(image_name: &str) -> Result<PinnedProcess> {
    const MAX_ATTEMPTS: usize = 8;

    for _ in 0..MAX_ATTEMPTS {
        let pid = match snapshot_find(image_name)? {
            Some(p) => p,
            None => {
                // Process not visible yet — back off briefly and retry.
                std::thread::sleep(std::time::Duration::from_millis(10));
                continue;
            }
        };

        let handle = match unsafe {
            OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
        } {
            Ok(h) => h,
            Err(_) => {
                // PID recycled between snapshot and open — retry.
                std::thread::sleep(std::time::Duration::from_millis(10));
                continue;
            }
        };

        let path = match image_path(handle) {
            Ok(p) => p,
            Err(_) => {
                unsafe { let _ = CloseHandle(handle); }
                continue;
            }
        };

        let actual_name = std::path::Path::new(&path)
            .file_name()
            .and_then(|name| name.to_str());
        if actual_name.map_or(false, |name| name.eq_ignore_ascii_case(image_name)) {
            return Ok(PinnedProcess(handle));
        }

        unsafe { let _ = CloseHandle(handle); }
    }

    bail!("could not pin {image_name} after {MAX_ATTEMPTS} attempts")
}

fn snapshot_find(image_name: &str) -> Result<Option<u32>> {
    unsafe {
        let snap = PinnedProcess::from_raw(
            CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
                .context("CreateToolhelp32Snapshot")?,
        );

        let mut e = PROCESSENTRY32W::default();
        e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

        Process32FirstW(snap.0, &mut e)
            .map_err(anyhow::Error::from)
            .context("Process32FirstW")?;

        loop {
            let name = OsString::from_wide(&e.szExeFile)
                .to_string_lossy()
                .trim_end_matches('\0')
                .to_string();

            if name.eq_ignore_ascii_case(image_name) {
                return Ok(Some(e.th32ProcessID));
            }

            if let Err(err) = Process32NextW(snap.0, &mut e) {
                // ERROR_NO_MORE_FILES is the normal end-of-enumeration signal.
                // Any other error must be surfaced rather than hiding a partial scan.
                if GetLastError() == ERROR_NO_MORE_FILES {
                    break;
                }
                return Err(err).context("Process32NextW");
            }
        }
        Ok(None)
    }
}

fn image_path(proc: HANDLE) -> Result<String> {
    // Maximum documented Windows path size, including the terminating NUL.
    const MAX_PATH_CHARS: usize = 32_768;
    let mut buf = vec![0u16; MAX_PATH_CHARS];
    let mut size = (buf.len() - 1) as u32;
    unsafe {
        QueryFullProcessImageNameW(
            proc,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut size,
        )?;
    }
    if size as usize >= buf.len() {
        bail!("process image path exceeded the supported buffer");
    }
    Ok(OsString::from_wide(&buf[..size as usize])
        .to_string_lossy()
        .into_owned())
}
