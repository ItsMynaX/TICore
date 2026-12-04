# TICore

TICore is a Windows-only Rust command-line utility that can launch a child process using a duplicated local Windows access token. It supports the local `SYSTEM` account and the `TrustedInstaller` service account.

> **Important:** These modes require an already elevated administrator process and depend on Windows security policy, token privileges, service state, and session configuration. Use only on Windows systems you own or are authorized to administer. This project is not a UAC bypass and does not grant privileges to a non-administrator account.

## Features

- `-S <program> [args...]`: request a child process using a `SYSTEM` token.
- `-TI <program> [args...]`: request a child process using the `TrustedInstaller` service token.
- `--headless`: do not reassign the token to the current interactive session.
- `-version`: print the package version.
- `--diagnose`: run read-only checks for elevation, whether `services.exe` can be opened and its image name verified, and TrustedInstaller service state.
- Automatic UAC elevation through the standard Windows `runas` shell verb when the current process is not elevated.

The implementation currently uses `services.exe` as its SYSTEM token source. The TrustedInstaller mode starts/checks the `TrustedInstaller` service and obtains its process token. Behavior can vary across Windows versions and hardened configurations.

## Requirements

- Windows 10 or Windows 11 (x64 recommended).
- Rust toolchain with the Windows MSVC target.
- An administrator account and an elevated process for the requested operations.

## Build

```powershell
git clone https://github.com/ItsMynaX/TICore.git
cd TICore
cargo build --release
```

The release executable is written to `target\release\TICore.exe`.

## Usage

```powershell
.\TICore.exe -version
.\TICore.exe -S "C:\Windows\System32\cmd.exe"
.\TICore.exe -TI "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile
.\TICore.exe -S "C:\Windows\System32\cmd.exe" --headless
```

Quote paths containing spaces as shown. Arguments are passed using Windows command-line quoting rules.

## Limitations

- A successful launch request does not guarantee that the child application itself will work; application control, session isolation, and Windows security policy still apply.
- Interactive session reassignment requires the relevant token privilege and may fail on systems where it is unavailable.
- `--headless` avoids interactive-session reassignment; it does not make a GUI application usable in Session 0.
- This repository should be tested on each supported Windows build before production use. A successful cross-platform source inspection is not a substitute for a Windows build and runtime test.


## Version 0.1.5

- Fail closed if `RevertToSelf` fails, preventing continued execution on a thread
  whose impersonation state is unknown.
- Treat `--headless` as a TICore option only when it is the final argument, so
  child arguments with the same spelling are preserved.
- Report the initial process-snapshot enumeration failure instead of treating it
  as an empty process list.
- Add unit tests for Windows command-line argument quoting.


## Version 0.1.6

- Poll TrustedInstaller service states explicitly, including start/stop pending states, with a bounded 30-second timeout.
- Surface service query failures and unexpected states instead of silently treating them as transient.
- Distinguish normal process-snapshot exhaustion (`ERROR_NO_MORE_FILES`) from unexpected enumeration errors.
- Add a read-only `--diagnose` command for basic environment troubleshooting.

### Security validation scope in 0.1.6

This release improves service-state handling and process-enumeration error reporting, but it does **not** yet verify the `services.exe` executable against the canonical Windows system directory or independently validate the source token's user SID as LocalSystem. Those checks remain required before describing the token-acquisition path as fully hardened.


## Version 0.1.7

- Add an application icon to TICore.
- Optimize shell performance and behavior.
