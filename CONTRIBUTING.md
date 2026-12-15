# Contributing to UnveilZip

Thanks for taking the time to contribute. Please keep pull requests focused, tested, and safe for users handling untrusted archives.

## Development Setup

### Windows (Full GUI + Core)
1. Install Rust via [rustup](https://rustup.rs/) with `rustfmt` and `clippy`:
   ```powershell
   rustup component add rustfmt clippy
   ```
2. Build and run:
   ```powershell
   cargo test --locked
   cargo run
   ```

### Linux / macOS (Headless Core + Optional Windows Cross-Compile)
All archive detection, split-grouping, virtual stream, extraction, vault, history, i18n, and single-instance IPC logic builds and tests natively on Unix without WebView2:

```bash
cargo test --locked
```

To also verify the Windows GUI target from Linux:

```bash
rustup target add x86_64-pc-windows-msvc
cargo install cargo-xwin
cargo xwin clippy --target x86_64-pc-windows-msvc -- -D warnings
```

## Pre-PR Checklist

Run the same checks enforced by `.github/workflows/ci.yml`:

```bash
cargo fmt --all
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

If you edit `assets/index.html` or `assets/i18n.json`:
- Keep **exact key parity** across `en_US`, `zh_CN`, and `zh_TW` in `assets/i18n.json`.
- Do not introduce external CDN URLs, fonts, analytics, or remote scripts—the UI must stay 100% offline.
- Verify the inline `<script>` block parses cleanly (`node --check`).

## Repository Layout

| Path | Responsibility |
| --- | --- |
| `src/main.rs` | CLI entrypoint and Windows `tao` + `wry` WebView2 desktop host |
| `src/bridge.rs` | Thread-safe `AppBridge` dispatching all JSON-RPC calls from the UI |
| `src/detector.rs` | Magic-byte checks, polyglot trailer scanning, missing-`PK` probe, 7z/RAR header parsing |
| `src/grouper.rs` | Grouping disguised parts, raw/spanned ZIP order solving, and CRC-32 verification |
| `src/streams.rs` | Zero-copy `VirtualSplitStream` and in-memory spanned ZIP Central Directory rebasing |
| `src/extractor.rs` | CJK legacy filename scoring, ZIP inspect/extract, guards, and recursive nested pass |
| `src/sevenz.rs` | Built-in `sevenz-turbo` backend plus optional external `7z.exe` hard-link staging fallback |
| `src/vault.rs` | Encrypted local password vault, hit ranking, and multilingual forum password parser |
| `src/history.rs` | Atomic extraction ledger and deterministic Undo rollback |
| `src/i18n.rs` | Embedded catalog loader and Windows LCID / BCP-47 locale mapping |
| `src/ipc.rs` | Authenticated localhost single-instance forwarding and drop coalescing |
| `src/watcher.rs` | Debounced watch-folder polling daemon ignoring browser partial downloads |
| `src/win32.rs` | Win32 helpers (DPAPI, MOTW `Zone.Identifier`, Recycle Bin, Explorer reveal, long paths, DWM title bar, dialogs) |
| `assets/` | Offline HTML/CSS UI, `i18n.json`, app icons, manifest, and Windows `VERSIONINFO` resource |
| `installer/` | Per-user Explorer context-menu scripts and Inno Setup 6 installer script |

## Test Fixtures

Generate synthetic archives inside `src/tests.rs` using `ZipWriter` / `SevenZWriter` and deterministic dummy bytes. Never commit copyrighted files, real user data, or real extraction passwords.

## Reporting Security Bugs

Please do **not** open public issues for security vulnerabilities (such as Zip Slip bypasses, symlink traversal, or vault encryption defects). Follow [SECURITY.md](SECURITY.md) instead.
