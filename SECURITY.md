# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

UnveilZip parses untrusted binary archives downloaded from the internet, so parser safety and extraction isolation are treated seriously.

Please report suspected vulnerabilities privately using **GitHub Security Advisories**:
`https://github.com/XiaoWingHong/unveilzip/security/advisories/new`

Include:
- Affected UnveilZip version and Windows build.
- Minimal reproduction steps or a small synthetic proof-of-concept archive (no live malware).
- Observed impact (for example: path write outside destination directory, symlink follow, unbounded memory/disk amplification, vault key exposure, or IPC spoofing).

Please allow reasonable time to validate and release a patch before public disclosure.

## Security Model & Built-in Defenses

UnveilZip is designed around the assumption that input files may be malformed or adversarial:

- **Offline execution:** The desktop app embeds its HTML, CSS, and translations in the binary, serves them through a local `wry` custom protocol, and blocks WebView2 navigation away from that origin.
- **Path-traversal isolation (Zip Slip):** Member paths are normalized before writing. Rooted paths, drive prefixes, and `..` segments are rejected when `block_zip_slip` is enabled (on by default). Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`) are prefixed with `_`.
- **Symlink & hard-link refusal:** Symbolic links in ZIP archives and symlinks discovered in external `7z.exe` output (`-snl -snh`) are skipped rather than promoted.
- **Staged atomic promotion:** Files unpack into a temporary staging folder first and are only moved into the destination directory after extraction passes checks.
- **Resource exhaustion guards:** Extraction aborts and deletes staged files if written output exceeds `max_total_uncompressed_bytes` (default 16 GiB) or if the expansion ratio crosses `max_compression_ratio` (default `100×`) once at least `min_ratio_check_bytes` (default 10 MiB) have been written.
- **External archiver passwords:** Extract calls to `7z.exe` pass a bare `-p` and write the password on the child stdin. When a password is set, pack calls to `7z.exe` do the same. When a password is set, pack calls to `Rar.exe` pass a bare `-p`, or `-hp` when headers are encrypted, and write the password on the child stdin. RAR extract uses that `7z.exe` path. Captured stdout and stderr are scrubbed before they are stored or shown. An integrity test uses the same stdin handoff, with volume staging and a kill-on-cancel job, and does not block on a captured `.output()` run.
- **Partial extract:** When the user unzips a subset of members, the source archive is neither recycled nor permanently deleted, even if the job finishes. Deleting it would drop every member that was not selected.
- **Mark-of-the-Web (MOTW) propagation:** When enabled (default), NTFS `Zone.Identifier` alternate data streams from source parts are copied onto extracted files so Windows Defender and SmartScreen continue evaluating untrusted downloads.
- **Vault storage:** On Windows, `vault.json` is encrypted with current-user DPAPI (`CryptProtectData` with application entropy). When a master passphrase is configured, plaintext is first encrypted with AES-256-GCM using a 256-bit key derived via PBKDF2-HMAC-SHA256 (600,000 iterations, random 128-bit salt, random 96-bit nonce), then DPAPI-wrapped on Windows. Background extraction workers use a read-only vault snapshot so disk encryption cannot be downgraded; key bytes are zeroized on drop.
- **Local IPC authentication:** Single-instance forwarding listens strictly on `127.0.0.1` on an ephemeral port and validates a random 128-bit hex token using constant-time byte comparison, capping reads at 1 MiB.
- **Non-Windows CLI note:** POSIX environments do not provide Windows DPAPI; avoid storing sensitive passwords in the vault on Linux/macOS without setting a master passphrase.
- **Opt-in permanent source deletion:** Off by default and mutually exclusive with Recycle Bin (Recycle wins on conflict). Headless CLI never inherits the GUI setting; permanent deletion requires an explicit `--delete-source`. It runs only after committed promotion of top-level (depth 0) regular files, refuses symlinks, directories, the running executable, app-data paths, newly created output paths, and all-blocked archives, and disables Undo once any source file was permanently deleted.
