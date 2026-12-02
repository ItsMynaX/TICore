mod system;

use anyhow::{bail, Result};
use std::ffi::OsStr;
use std::io::Write;
use std::os::windows::ffi::OsStrExt;
use std::process::Command;
use windows::core::PCWSTR;
use windows::Win32::UI::Shell::{IsUserAnAdmin, ShellExecuteW};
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
    println!("  -TI <exe>   run as TrustedInstaller");
    println!("  -S  <exe>   run as SYSTEM");
    println!("  -version    print version");
}

fn is_admin() -> bool {
    unsafe { IsUserAnAdmin().as_bool() }
}

fn quote(s: &str) -> String {
    if s.contains(' ') { format!("\"{}\"", s.replace('"', "\\\"")) } else { s.to_string() }
}

fn self_elevate() -> Result<()> {
    let exe = std::env::current_exe()?;
    let params: String = std::env::args().skip(1).map(|s| quote(&s)).collect::<Vec<_>>().join(" ");

    let verb: Vec<u16> = OsStr::new("runas").encode_wide().chain(Some(0)).collect();
    let file: Vec<u16> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
    let p: Vec<u16> = OsStr::new(&params).encode_wide().chain(Some(0)).collect();

    unsafe {
        let r = ShellExecuteW(
            None, PCWSTR(verb.as_ptr()), PCWSTR(file.as_ptr()),
            PCWSTR(p.as_ptr()), PCWSTR::null(), SW_SHOWNORMAL,
        );
        if r.0 as usize <= 32 { bail!("elevation cancelled or failed"); }
    }
    Ok(())
}

fn svc_running(name: &str) -> bool {
    Command::new("sc").args(["query", name]).output()
        .map(|o| String::from_utf8_lossy(&o.stdout).contains("RUNNING"))
        .unwrap_or(false)
}

fn proc_running(name: &str) -> bool {
    Command::new("tasklist")
        .args(["/fi", &format!("imagename eq {name}"), "/nh"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).contains(name))
        .unwrap_or(false)
}

fn ensure_ti() -> Result<()> {
    if svc_running("TrustedInstaller") {
        println!("  {G}✓{R} TrustedInstaller running");
        return Ok(());
    }
    println!("  {Y}!{R} TrustedInstaller stopped");
    print!("  Start? [y/N]: ");
    std::io::stdout().flush()?;
    let mut s = String::new();
    std::io::stdin().read_line(&mut s)?;
    if !matches!(s.trim().to_lowercase().as_str(), "y" | "yes") { bail!("aborted"); }
    if !Command::new("sc").args(["start", "TrustedInstaller"]).status()?.success() {
        bail!("start TrustedInstaller failed");
    }
    println!("  {G}✓{R} TrustedInstaller started");
    Ok(())
}

fn main() -> Result<()> {
    enable_ansi();
    let a: Vec<String> = std::env::args().skip(1).collect();

    // Info commands — never require elevation
    match a.first().map(String::as_str) {
        None | Some("-h" | "--help") => { usage(); return Ok(()); }
        Some("-version" | "--version" | "-V") => {
            println!("{C}TICore{R} v{VERSION}");
            return Ok(());
        }
        _ => {}
    }

    // Work commands — require admin, re-launch elevated if needed
    if !is_admin() {
        println!("{Y}!{R} elevation required — UAC prompt incoming");
        self_elevate()?;
        return Ok(());
    }

    match a.first().map(String::as_str) {
        Some("-S" | "--sys") => {
            if a.len() < 2 { bail!("-S requires <exe>"); }
            println!("  {C}→{R} SYSTEM");
            if !proc_running("winlogon.exe") { bail!("winlogon.exe not found"); }
            system::run_as_system(&a[1..].join(" "))?;
            println!("  {G}✓{R} spawned");
        }
        Some("-TI" | "--TI") => {
            if a.len() < 2 { bail!("-TI requires <exe>"); }
            println!("  {C}→{R} TrustedInstaller");
            ensure_ti()?;
            elevate_ti::Command::new(&a[1..].join(" "))?.spawn()?;
            println!("  {G}✓{R} spawned");
        }
        Some(x) => bail!("unknown: {x}\n-TI <exe> | -S <exe> | -version"),
        None => {}
    }
    Ok(())
}
