#![allow(non_snake_case)]

use anyhow::{bail, Result};
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const C: &str = "\x1b[1;36m";
const D: &str = "\x1b[2m";
const G: &str = "\x1b[32m";
const Y: &str = "\x1b[33m";
const R: &str = "\x1b[0m";

fn enable_ansi() {
    use windows::Win32::System::Console::{
        GetConsoleMode, GetStdHandle, SetConsoleMode, CONSOLE_MODE,
        ENABLE_VIRTUAL_TERMINAL_PROCESSING, STD_OUTPUT_HANDLE,
    };
    unsafe {
        if let Ok(h) = GetStdHandle(STD_OUTPUT_HANDLE) {
            let mut m = CONSOLE_MODE(0);
            if GetConsoleMode(h, &mut m).is_ok() {
                let _ = SetConsoleMode(h, m | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
            }
        }
    }
}

fn usage() {
    println!("{C}TICore{R} {D}v{VERSION}{R}");
    println!("  -TI <cmd> [--headless]   run as TrustedInstaller");
    println!("  -S  <cmd> [--headless]   run as SYSTEM");
    println!("  -version                 print version");
    println!("  --diagnose               run read-only environment checks");
}

/// True only if the *current process token* is elevated (UAC-approved),
/// not merely a member of the Administrators group.
fn is_elevated() -> bool {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }

        let mut elev = TOKEN_ELEVATION::default();
        let mut size = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elev as *mut TOKEN_ELEVATION as *mut std::ffi::c_void),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut size,
        )
            .is_ok();

        let _ = CloseHandle(token);
        ok && elev.TokenIsElevated != 0
    }
}

/// Quote one argument using the Microsoft C runtime command-line rules.
/// This preserves spaces, embedded quotes, and trailing backslashes.
fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;

    for ch in s.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                out.extend(std::iter::repeat('\\').take(backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat('\\').take(backslashes));
                backslashes = 0;
                out.push(ch);
            }
        }
    }
    out.extend(std::iter::repeat('\\').take(backslashes * 2));
    out.push('"');
    out
}

fn self_elevate() -> Result<()> {
    let exe = std::env::current_exe()?;
    let params: String = std::env::args()
        .skip(1)
        .map(|s| quote(&s))
        .collect::<Vec<_>>()
        .join(" ");

    let verb: Vec<u16> = OsStr::new("runas").encode_wide().chain(Some(0)).collect();
    let file: Vec<u16> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
    let p: Vec<u16> = OsStr::new(&params).encode_wide().chain(Some(0)).collect();

    unsafe {
        let r = ShellExecuteW(
            None,
            PCWSTR(verb.as_ptr()),
            PCWSTR(file.as_ptr()),
            PCWSTR(p.as_ptr()),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        );
        if r.0 as usize <= 32 {
            bail!("elevation cancelled or failed");
        }
    }
    Ok(())
}


/// Read-only checks intended to make support reports actionable. This does
/// not enable privileges, start services, or acquire/duplicate access tokens.
fn diagnose() {
    println!("{C}TICore{R} {D}v{VERSION} diagnostics{R}");
    println!(
        "  elevation: {}",
        if is_elevated() { "yes" } else { "no" }
    );

    match ticore::process::pinned_find("services.exe") {
        Ok(_process) => println!("  services.exe: found; opened process image name verified"),
        Err(err) => println!("  services.exe: unavailable ({err:#})"),
    }

    match ticore::service::pid() {
        Ok(pid) => println!("  TrustedInstaller: RUNNING (PID {pid})"),
        Err(err) => println!("  TrustedInstaller: not ready ({err:#})"),
    }
}

fn main() -> Result<()> {
    enable_ansi();
    let a: Vec<String> = std::env::args().skip(1).collect();

    match a.first().map(String::as_str) {
        None | Some("-h" | "--help") => {
            usage();
            return Ok(());
        }
        Some("-version" | "--version" | "-V") => {
            println!("{C}TICore{R} v{VERSION}");
            return Ok(());
        }
        Some("--diagnose" | "-diagnose") => {
            diagnose();
            return Ok(());
        }
        _ => {}
    }

    if !is_elevated() {
        println!("{Y}!{R} elevation required — UAC prompt incoming");
        self_elevate()?;
        return Ok(());
    }

    // Treat --headless as a mode option only when it is the final CLI token.
    // This preserves an identically named argument intended for the child.
    let headless = a.last().map_or(false, |s| s == "--headless");
    let command_end = if headless { a.len() - 1 } else { a.len() };
    let rest: Vec<&String> = a.iter().take(command_end).skip(1).collect();

    match a.first().map(String::as_str) {
        Some("-S" | "--sys") => {
            if rest.is_empty() {
                bail!("-S requires a command");
            }
            let cmd = rest.iter().map(|s| quote(s)).collect::<Vec<_>>().join(" ");
            println!(
                "  {C}→{R} SYSTEM ({})",
                if headless { "session 0" } else { "interactive" }
            );
            let token = ticore::token::acquire_system(!headless)?;
            ticore::launch::spawn(&token, &cmd)?;
            println!("  {G}✓{R} spawned");
        }
        Some("-TI" | "--TI") => {
            if rest.is_empty() {
                bail!("-TI requires a command");
            }
            let cmd = rest.iter().map(|s| quote(s)).collect::<Vec<_>>().join(" ");
            println!(
                "  {C}→{R} TrustedInstaller ({})",
                if headless { "session 0" } else { "interactive" }
            );
            let token = ticore::token::acquire_ti(!headless)?;
            ticore::launch::spawn(&token, &cmd)?;
            println!("  {G}✓{R} spawned");
        }
        Some(x) => bail!("unknown: {x}\n-TI <cmd> | -S <cmd> | -version"),
        None => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::quote;

    #[test]
    fn quote_preserves_plain_arguments() {
        assert_eq!(quote("hello"), r#""hello""#);
    }

    #[test]
    fn quote_handles_spaces() {
        assert_eq!(quote("hello world"), r#""hello world""#);
    }

    #[test]
    fn quote_escapes_embedded_quotes() {
        assert_eq!(quote(r#"a"b"#), r#""a\"b""#);
    }

    #[test]
    fn quote_doubles_trailing_backslashes() {
        assert_eq!(quote(r#"C:\folder\"#), r#""C:\folder\\""#);
    }

    #[test]
    fn quote_handles_empty_argument() {
        assert_eq!(quote(""), r#""""#);
    }
}
