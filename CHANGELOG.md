# Changelog

All notable changes to **UnveilZip** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.4] - 2026-12-17

### Added
- Pack from the Pack tab, the Explorer menu, or `--pack`. A recipe can write ZIP, 7z, or RAR, split the result, add repair volumes, and rename the output. External `7z.exe` and `Rar.exe` receive the password on stdin.
- The Pack page uses layered recipes: a preset list, packing layers with a password per layer (a layer can inherit the recipe password), a flow or nested packing diagram, and an option to restore the sources after packing.
- Folder tree for archive members, with filtering past 500 entries and unzip of the checked files only. A partial unzip leaves the source archive on disk.
- In-memory preview up to 2 MB for text and for PNG, JPEG, WebP, and GIF. SVG and HTML are refused.
- Add, remove, rename, and note edits for a plain single-file ZIP. The copy keeps WinZip AES fields. Names that would change under path sanitizing, including reserved device names, are rejected.
- Cancellable archive test and a streaming CRC-32 and SHA-256 hash.
- Optional per-user `.zip` and `.7z` registration that opens Windows Default Apps and does not write `UserChoice`.
- Opt-in setting that permanently deletes the source archive only after a top-level extract has fully succeeded. It is off by default and mutually exclusive with Move to Recycle Bin. Headless extract deletes sources only with `--delete-source`. Directories, symlinks, nested archives, and failed or fully blocked extracts are left in place.

### Changed
- 7z extraction is much faster. The built-in 7z engine is `sevenz-turbo`, which uses multithreaded LZMA2 and hardware CRC/AES. External 7z listing uses UTF-8.
- The Explorer pack menu is now two items: Open Pack page and Pack with default.
- Recipe edits and default-recipe changes on the Pack page now run one at a time, so rapid clicks no longer race each other.

### Fixed
- Extracted files stay inside the folder you chose. Names that Windows treats as devices (including odd spaces before the dot and superscript COM/LPT), parent-directory names, and drive prefixes are prefixed or rejected. A blank name writes no file, and a directory shortcut in the destination is not followed.
- Cancelling an extract clears leftovers and no longer leaves the job marked as extracting. External 7z cleanup deletes only the directory it created.
- Setup checks the Explorer submenu option by default, including on a later run.
- The Passwords sidebar icon is a padlock instead of a broken-looking key.

## [0.1.3] - 2026-12-13

### Fixed
- An encrypted zip whose only file is empty now opens with the right password. A wrong password stays locked.
- A solid AES-256 7z archive opens with the right password when the smaller file is not first.

## [0.1.2] - 2026-12-13

### Added
- The Explorer menu has Extract Here, Extract to "*\", and Extract files.... The extract runs in a small progress window and closes when it finishes.
- A password prompt, a safety warning, or a failed extract stays in that window. A clean extract does not open the main app.
- Right-clicking a folder extracts the archives inside it and leaves the other files alone.

### Changed
- The single Unveil with UnveilZip context-menu item is replaced by that submenu.

## [0.1.1] - 2026-12-13

### Changed
- The unzip screen uses the selected language for status, warnings, and errors. A finished item shows the file name, the status, and Open Folder.
- The hex tab, byte offsets, and engine names are no longer on the main screen.

### Fixed
- Ordinary files are no longer labeled as renamed, hidden in media, or garbled.
- Dropping the remaining parts of a split archive completes the set.
- The English path warning says those files were blocked.

## [0.1.0] - 2026-12-13

### Added
- Complete native Rust rewrite (`tao` + `wry` over Edge WebView2) compiled as a standalone static-CRT Windows x64 GUI executable (`UnveilZip.exe`, no Python or VC++ Redistributable required).
- Built-in pure-Rust 7z backend (`sevenz-turbo`) supporting single, polyglot, raw byte-split, and AES-256 encrypted 7z archives (including `-mhe` encrypted headers) without requiring external `7z.exe`.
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
