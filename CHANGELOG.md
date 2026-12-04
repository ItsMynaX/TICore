# Changelog

## [0.1.7] - 2026-12-04

### Added
- Add an application icon to TICore.

### Improved
- Optimize shell performance and behavior.

## [0.1.6] - 2026-12-04

### Added
- Read-only `--diagnose` command for elevation, `services.exe`, and TrustedInstaller status checks.

### Fixed
- TrustedInstaller startup now handles pending, stopped, paused, and unexpected service states explicitly.
- Service status query failures are reported instead of being silently ignored.
- Process enumeration now treats only `ERROR_NO_MORE_FILES` as normal completion and reports other errors.

## [0.1.5]
- Fail closed if `RevertToSelf` fails.
- Preserve child arguments named `--headless` unless the option is final.
- Report initial process snapshot enumeration failures.
- Add command-line quoting unit tests.

### Security follow-up
- Canonical system-directory validation for `services.exe` and explicit LocalSystem SID verification are not included in this release; they remain follow-up work.
