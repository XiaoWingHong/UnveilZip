<div align="center">

<img src="docs/images/logo.png" alt="UnveilZip logo" width="96" height="96" />

# UnveilZip

**Fast, offline Windows desktop utility that detects, reorders, and recursively unpacks disguised and nested archives.**

<p>
  <a href="https://github.com/XiaoWingHong/unveilzip/actions/workflows/ci.yml"><img src="https://github.com/XiaoWingHong/unveilzip/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/XiaoWingHong/unveilzip/releases"><img src="https://img.shields.io/github/v/release/XiaoWingHong/unveilzip?display_name=tag" alt="Release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0078d4.svg" alt="Platform: Windows 10/11 x64" />
  <img src="https://img.shields.io/badge/built%20with-Rust-orange.svg" alt="Built with Rust" />
</p>

<p>
  <strong>English</strong> · <a href="README.zh-TW.md">繁體中文</a> · <a href="README.zh-CN.md">简体中文</a>
</p>

</div>

---

Shared files on forums and file hosts are often renamed with unrelated filenames and decoy extensions (`.mp4`, `.jpg`, `.png`, `.bin`), appended behind valid media headers (polyglots), stripped of leading `PK` bytes, split into scrambled chunks, wrapped across multiple nested layers, or protected with passwords posted in thread text.

**UnveilZip** ignores fake suffixes entirely. Drop masked files or folders anywhere on the window—or onto its compact **Mini Drop Orb**—to inspect headers via zero-copy virtual streams, reconstruct split order, try saved passwords in priority order, and unpack nested chains cleanly on disk.

## Key Features

- **Format detection by magic bytes, not extension:** Identifies disguised ZIP, 7z, and RAR4/RAR5 containers, scans past decoy trailers (JPEG EOI, PNG IEND, MP4 boxes, PDF EOF) for polyglots, and repairs missing leading `PK` bytes virtually without altering source files.
- **Zero-copy split assembly & ordering:** Joins raw byte-split chunks and native multi-disk `PK\x07\x08` spanned ZIPs (`.z01`/`.z02`/`.zip`) directly in a virtual `Read + Seek` stream. When filenames are scrambled, UnveilZip matches Central Directory header offsets (and verifies CRC-32 when a single file spans slices) and falls back to manual reordering with live offset checks when ambiguous.
- **Recursive cross-format nested extraction:** Rescans each extracted subfolder independently so inner split sets (for example, a disguised `.7z` containing 3 scrambled raw ZIP splits) are reassembled and unpacked automatically up to your configured depth limit, with cycle detection and optional removal of consumed intermediate slices after the next layer succeeds.
- **Encrypted local password vault:** Stores saved extraction passwords locally using Windows **DPAPI** (`CryptProtectData`), with optional **PBKDF2-HMAC-SHA256 (600,000 iterations) + AES-256-GCM** encryption wrapped inside DPAPI. Candidates are tried in priority order: source URL/tag match → pinned → hit count.
- **Forum post password grabber:** Paste raw share text in English, Simplified Chinese, or Traditional Chinese (`pass:`, `pwd=`, `提取码:`, `解压密码：`, `解壓密碼：`, `口令：`, and similar labels) to extract unique candidate tokens locally and test locked items in one click.
- **Selective unzip and ZIP edits:** The inspector is a folder tree with name filtering. Checking a subset unzips only those files and leaves the source archive on disk. Previews are text, or PNG, JPEG, WebP, and GIF, and stop at 2 MB. A plain single-file ZIP can add, remove, rename, or set a note without dropping WinZip AES fields. Disguised, split, nested, 7z, and RAR archives are unzipped and then staged in Pack. Settings can register `.zip` and `.7z` and open Windows Default Apps.
- **Legacy CJK filename recovery:** Automatically scores non-UTF-8 ZIP filenames across Big5, GB18030, Shift_JIS, EUC-KR, and CP437, with per-job manual override in the inspector before extraction.
- **Defense-in-depth extraction guards:** Extracts into an isolated sibling staging folder first, blocks path traversal (Zip Slip) and symlinks, prefixes Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`), flags executables and scripts before extraction, aborts runaway compression ratios (zip bombs), propagates NTFS Mark-of-the-Web (`Zone.Identifier`), and supports optional Move-to-Recycle-Bin or opt-in permanent deletion of the original archive after a successful extraction. Permanent deletion is off by default and mutually exclusive with Move-to-Recycle-Bin.
- **Reversible Undo history:** Records every exact path written during extraction so rolling back removes only files created by UnveilZip without touching pre-existing neighbors.
- **Native, lightweight footprint:** Single ~3.25 MiB static-CRT Windows x64 executable powered by Rust (`tao` + `wry`) rendering an offline Fluent-style UI (Light & Dark themes with synced Windows title bar) inside Edge WebView2. No Python runtime, no VC++ Redistributable, and zero network telemetry.

## Format Support

| Container / Pattern | Engine | Notes |
| --- | --- | --- |
| Disguised ZIP (`.mp4`, `.jpg`, no extension) | Built-in Rust (`zip`) | Stored, DEFLATE, ZipCrypto, and WinZip AES-256 |
| Polyglot media/PDF + ZIP or 7z | Built-in Rust | Configurable forward scan window (1–64 MB, default 8 MB) |
| Missing `PK` prefix ZIP | Built-in Rust | Prepends `PK` in memory without modifying the input file |
| Raw byte-split ZIP (`.001` or scrambled names) | Built-in Rust | Auto-reorders via Central Directory offsets and CRC-32 |
| Native spanned ZIP (`PK\x07\x08` / `.z01`…) | Built-in Rust | Rewrites Central Directory + EOCD in RAM; payload stays zero-copy |
| 7z single, polyglot, and raw byte-split | Built-in Rust (`sevenz-turbo`) | Supports LZMA/LZMA2, Copy, and AES-256 (data and `-mhe` headers) |
| RAR4 / RAR5 (single & multi-volume) | Optional external `7z.exe` | Stages hard-linked canonical names; auto-detects `7-Zip` or set path in Settings |
| Uncommon 7z codecs | Optional external `7z.exe` | Automatic fallback if the built-in 7z backend reports an unsupported method |
| Nested multi-format chains (e.g., `7z → 3 ZIP splits`) | Unified pipeline | Works recursively across built-in ZIP, built-in 7z, and external `7z.exe` |

## Installation (Windows 10 / 11 x64)

### Requirements

- Windows 10 (64-bit) or Windows 11 (64-bit)
- **Microsoft Edge WebView2 Runtime (Evergreen)** — pre-installed on Windows 11 and most updated Windows 10 PCs. If missing, UnveilZip displays a dialog with the Microsoft download page instead of failing silently.
- *(Optional)* [7-Zip](https://www.7-zip.org/) if you need RAR4/RAR5 or uncommon 7z codecs.

### Portable Download (Recommended)

1. Download `UnveilZip-v<version>-windows-x64.zip` (or the standalone `.exe`) from the [Releases](https://github.com/XiaoWingHong/unveilzip/releases) page.
2. Verify the download against `SHA256SUMS.txt` if desired:
   ```powershell
   Get-FileHash .\UnveilZip.exe -Algorithm SHA256
   ```
3. Place `UnveilZip.exe` in any folder (including read-only paths such as `C:\Program Files\UnveilZip\`—all profile and WebView2 data is written under `%LOCALAPPDATA%\UnveilZip\`).
4. Double-click `UnveilZip.exe`.

> **About Windows SmartScreen:** Release binaries built by this repository are currently unsigned. On first launch, Windows SmartScreen may show *"Windows protected your PC."* Click **More info → Run anyway** only if you downloaded the file from an official release or built it from source yourself.

### Optional Windows Explorer Right-Click Menu

Adds an **UnveilZip** submenu for files and folders under the current user (`HKCU`, no administrator rights). Registering deletes the older direct **Unveil with UnveilZip** command so Explorer does not keep that verb. The submenu labels are:

- Extract Here
- Extract to "*\"
- Extract files...

Extract Here and Extract to "*\" open a small progress window and close it when the extract finishes. They do not open the main window. Extract files... asks for one destination folder first; cancelling that picker exits without showing the progress window. A password prompt, a safety warning, or a failure stays in the progress window. Open in UnveilZip, from a warning or a failure, starts the main window.

Explorer starts one process per selected file. Those processes share `%LOCALAPPDATA%\UnveilZip\shell-batch-<action>.json` and show one progress window. That lock is not `instance.json`, so a main window that is already open does not take the extract.

```powershell
powershell -ExecutionPolicy Bypass -File .\installer\register_context_menu.ps1
```

To remove the menu entries:

```powershell
powershell -ExecutionPolicy Bypass -File .\installer\unregister_context_menu.ps1
```

Dropping several files on an already running main window still forwards them over authenticated localhost IPC (`instance.json`) and coalesces that drop into one batch.

### Installer Script (Inno Setup 6)

To build a traditional per-user Windows installer (`UnveilZipSetup-<version>-x64.exe`), copy the release binary to `dist/portable/UnveilZip.exe` and compile `installer/UnveilZip.iss` with Inno Setup 6. Tagged releases in `.github/workflows/release.yml` build this automatically when `ISCC.exe` is present.

## Localization

UnveilZip reads the Windows UI language (`GetUserDefaultUILanguage`) on launch and can be overridden anytime from the top bar or **Settings**. All 273 UI keys are parity-checked in CI.

| Locale | Display Language | Auto-Detected From |
| --- | --- | --- |
| `en_US` | English | Default fallback (`en-*` and other locales) |
| `zh_TW` | 繁體中文 | `zh-TW`, `zh-HK`, `zh-MO`, `zh-Hant` (LCIDs `0x0404`, `0x0C04`, `0x1404`) |
| `zh_CN` | 简体中文 | `zh-CN`, `zh-SG`, `zh-Hans` (LCIDs `0x0804`, `0x1004`) |

## Headless CLI Usage

The same binary supports scripting and inspection (including on Linux/macOS):

```text
UnveilZip.exe [options] [files...]
  --inspect-only       Inspect paths and print JSON queue state
  --extract            Extract ready archives headlessly
  --delete-source      Permanently delete source file(s) after --extract succeeds (off by default; --extract only)
  --action <name>      extract-here, extract-to-folder, or extract-files
  -o, --output <dir>   Override destination root folder
  -p, --password <pw>  Try an extra password (repeatable)
  --save-password      Persist matched -p password(s) to the Vault
  -V, --version        Print version and exit
  -h, --help           Show usage help
```

Example:

```powershell
.\UnveilZip.exe --extract -o D:\Unpacked -p secret123 .\clip_a.mp4 .\photo_b.jpg .\tail_c.bin
```

## Architecture Overview

```mermaid
flowchart LR
    UI["Offline Fluent UI (WebView2)"] -->|"window.ipc JSON-RPC"| Worker["Worker Threads (AppBridge)"]
    OLE["Win32 OLE Drop / IPC / Watcher"] --> Worker
    Worker -->|"EventLoopProxy"| Main["tao UI Thread (Resize / Theme / EvalJS)"]
    Worker --> Pipe["Detector → Split Grouper → VirtualSplitStream"]
    Pipe --> Zip["Native ZIP Backend"]
    Pipe --> Sz["Built-in 7z Backend"]
    Pipe --> Ext["Optional 7z.exe Fallback"]
    Zip --> Stage["Staged Extract + Guards + MOTW"]
    Sz --> Stage
    Ext --> Stage
    Stage -->|"Rescan per dir (depth ≤ limit)"| Pipe
    Stage --> Hist["history.json (Undo Log)"]
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for details on container probing, split-order verification, vault encryption, and threading invariants.

## Security & Local Data

UnveilZip makes **zero outbound network requests**. Custom protocol serving (`unveilzip://` mapped locally inside WebView2) and a strict navigation handler prevent dropped media files or links from navigating the embedded view to external URLs.

Local data stored under `%LOCALAPPDATA%\UnveilZip\` (or `~/.config/unveilzip/` on Linux/macOS):

| File / Folder | Purpose |
| --- | --- |
| `settings.json` | User preferences (written via atomic temp-file rename) |
| `vault.json` | Encrypted password entries (DPAPI, or DPAPI + AES-256-GCM with 600k PBKDF2-SHA256) |
| `history.json` | Extraction ledger storing up to 250 recent jobs for deterministic Undo |
| `instance.json` | Ephemeral localhost port and random 128-bit auth token for single-instance forwarding (removed on exit) |
| `webview2/` | Edge WebView2 user profile cache (Windows only) |

To report a security issue privately, please read [SECURITY.md](SECURITY.md).

## Building from Source

### Windows (MSVC)

Install the Rust toolchain (`x86_64-pc-windows-msvc` target) via [rustup](https://rustup.rs/), then run:

```powershell
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
$env:RUSTFLAGS = "-C target-feature=+crt-static"
cargo build --release --locked --target x86_64-pc-windows-msvc
```

The standalone GUI executable is written to `target\x86_64-pc-windows-msvc\release\unveilzip.exe`.

### Cross-Compiling from Linux

Install `clang`, `lld`, `llvm` (for `llvm-rc`), the `x86_64-pc-windows-msvc` target, and [`cargo-xwin`](https://github.com/rust-cross/cargo-xwin):

```bash
rustup target add x86_64-pc-windows-msvc
cargo install cargo-xwin
cargo test --locked
CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS="-C target-feature=+crt-static" \
  cargo xwin build --release --locked --target x86_64-pc-windows-msvc
```

## Contributing

Contributions are welcome—bug fixes, new disguise/split detectors, localization improvements, and Windows UX polish. Please check [CONTRIBUTING.md](CONTRIBUTING.md) and our [Code of Conduct](CODE_OF_CONDUCT.md) before opening a pull request.

## License

Released under the [MIT License](LICENSE).
