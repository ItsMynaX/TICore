# TICore

A sleek, lightweight Rust-based tool for Windows privilege escalation. TICore allows you to spawn processes with the highest possible privileges: `NT AUTHORITY\SYSTEM` or `NT SERVICE\TrustedInstaller`.

## Features

- **Run as SYSTEM (`-S`)**: Steals the primary access token from `winlogon.exe` and spawns a new process with SYSTEM privileges.
- **Run as TrustedInstaller (`-TI`)**: Leverages the Windows Modules Installer service to spawn a process with TrustedInstaller privileges.
- **Smart Elevation**: Automatically checks for Administrator rights and triggers a UAC prompt only when necessary (via `ShellExecuteW` with `runas`).
- **Service & Process Checks**: Verifies if the `TrustedInstaller` service is running and if `winlogon.exe` exists before attempting execution.
- **Modern Console Output**: ANSI-colored output for clear, readable CLI feedback.

## Prerequisites

- Windows 10 or Windows 11 (x64).
- [Rust](https://www.rust-lang.org/tools/install) toolchain (if building from source).
- Administrator privileges are required to execute the elevation commands.

## Build

Clone the repository and build the release binary:

```bash
git clone https://github.com/ItsMynaX/TICore.git
cd TICore
cargo build --release
