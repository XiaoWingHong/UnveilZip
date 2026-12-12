# Changelog

All notable changes to **UnveilZip** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.0.0] - 2026-12-12

### Added
- Complete native Rust rewrite (`tao` + `wry` over Edge WebView2) compiled as a standalone static-CRT Windows x64 GUI executable (`UnveilZip.exe`, no Python or VC++ Redistributable required).
- Built-in pure-Rust 7z backend (`sevenz-rust`) supporting single, polyglot, raw byte-split, and AES-256 encrypted 7z archives (including `-mhe` encrypted headers) without requiring external `7z.exe`.
- Optional automatic fallback to external `7z.exe` (with `CREATE_NO_WINDOW`) for RAR4/RAR5 volumes and uncommon 7z codecs.
- Native Windows OLE drag-and-drop hook (`wry::DragDropEvent`) extracting full filesystem paths off-thread and dismissing the drop overlay immediately on `Drop` and `Leave`.
- Embedded Windows `VS_VERSION_INFO` metadata, multi-resolution icon, `PerMonitorV2` DPI awareness, and `longPathAware` application manifest.
- Native Windows 10/11 dark/light title bar synchronization via `DwmSetWindowAttribute`.
- Dedicated WebView2 user-data directory under `%LOCALAPPDATA%\UnveilZip\webview2` and strict navigation handler blocking external URL navigation.
- User-facing Win32 `MessageBoxW` error prompt when Window creation or Edge WebView2 initialization fails.
- Headless CLI flags (`--inspect-only`, `--extract`, `-o`, `-p`, `--save-password`, `--version`).
- Inno Setup 6 installer script (`installer/UnveilZip.iss`) and per-user `HKCU` Explorer context-menu PowerShell scripts.
- Automated GitHub Actions CI (`fmt`, `clippy -D warnings`, unit/integration tests, i18n parity, inline JS syntax) and tagged release pipeline with `SHA256SUMS.txt`.

### Fixed
- **Mini Drop Orb freeze:** Moved all RPC handlers off the Win32 UI thread and posted asynchronous logical-pixel resize/always-on-top events to `tao`'s event loop (`430×96` client height).
- **Stuck drag-and-drop overlay:** Dismissed `#globalDropOverlay` immediately on native `Drop`/`Leave`, queued inspection in a background worker, enforced `pointer-events: none`, and retained capture-phase + `Esc` + 450 ms watchdog safeguards.
- **Passphrase vault downgrade risk during nested extraction:** Background extraction threads now read from a non-persisting vault snapshot (`read_only_snapshot`) and replay matched hits onto the authoritative vault instance under lock, preserving master-passphrase encryption on disk.
- **Long-path normalization on Windows:** Qualified relative paths and normalized forward slashes to backslashes before applying the `\\?\` verbatim prefix.
- **Stale UI copy:** Updated localized `history.sub` and `settings.sevenZipDesc` strings across `en_US`, `zh_CN`, and `zh_TW` to reflect JSON profile persistence and built-in 7z support.
- **IPC hardening:** Replaced string address parsing with `SocketAddr::from` and compared single-instance tokens in constant time; zeroized vault key material on drop.

## [1.0.1] - 2026-12-12 (Legacy Python Edition)

### Fixed
- Resolved WinForms/WebView2 deadlock when clicking Mini Drop Orb by switching to asynchronous `SetWindowPos` (`SWP_ASYNCWINDOWPOS`) on a deferred daemon thread and queuing JS event emission.
- Resolved stuck drop overlay by setting `stop_propagation=False` on the document drop listener, offloading enqueueing to a background thread, and adding capture-phase and watchdog dismissal guards.

## [1.0.0] - 2026-12-12 (Legacy Python Edition)

### Added
- Offline Fluent-style WebView2 UI with Queue, Password Vault, Undo History, and Settings views.
- Unified recursive cross-format nested extraction (including `7z → 3 ZIP splits`) with intermediate cleanup and follow-up queueing for locked layers.
- Automatic Windows UI language detection for `en_US`, `zh_CN`, and `zh_TW` (including `zh-HK` and `zh-MO` → `zh_TW`).
