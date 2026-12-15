# UnveilZip Architecture

This document summarizes how UnveilZip inspects, reorders, decrypts, and recursively unpacks disguised archives without blocking the Windows UI thread.

## Threading Model

A strict separation keeps window controls (including Mini Drop Orb resizing) and drag-and-drop responsive even when inspecting multi-gigabyte files:

- **Main Win32 / `tao` UI thread (`src/main.rs`):** Owns the native window, Edge WebView2 instance, and Win32 message loop. It never executes disk I/O, decompression, file dialogs, or mutex-heavy orchestration. Instead, it processes three lightweight `UserEvent` messages posted through `EventLoopProxy`:
  - `EvalJs(String)` — delivers JSON-RPC replies and backend push notifications (`show_drop_overlay`, `hide_drop_overlay`, `job_progress`, `state_changed`, `extraction_finished`).
  - `SetMiniOrb(bool)` — restores maximized state, toggles `always_on_top`, saves/restores the window's logical inner size (`430×96` logical pixels in orb mode, default `1220×760` expanded), and hides the drop overlay.
  - `SetDarkTitlebar(bool)` — invokes `DwmSetWindowAttribute` (`DWMWA_USE_IMMERSIVE_DARK_MODE`, attribute `20` with fallback `19`) to match the UI theme.
  - `FocusWindow` — unminimizes and focuses the existing instance when forwarded paths arrive.
- **WebView IPC workers (`src/main.rs` → `src/bridge.rs`):** Every `window.pywebview.api.<method>(...)` call sends JSON via `window.ipc.postMessage`, spawns a short-lived worker thread running `AppBridge::dispatch`, and sends the serialized reply back through `EventLoopProxy`.
- **Native OLE drop handler:** `wry::WebViewBuilder::with_drag_drop_handler` hooks Win32 `IDropTarget` directly on the WebView2 container window. `Enter` and throttled `Over` (160 ms) refresh the overlay's 450 ms inactivity watchdog; `Drop` and `Leave` immediately dispatch `hide_drop_overlay`, and `Drop` hands full `PathBuf`s to a dedicated `UnveilDrop` worker thread.
- **Extraction worker (`UnveilExtract`):** Copies job metadata and takes a `PasswordVault::read_only_snapshot()` so the main `BridgeState` lock is never held during decompression and vault key material never leaves the authoritative `PasswordVault`. Matched password hits are queued on the snapshot and replayed onto the authoritative vault once extraction returns.
- **Background services:** `SingleInstanceIpc` (`unveil-ipc`) listens on `127.0.0.1:0` with a random 128-bit token and coalesces Explorer multi-select launches that open the GUI over a 350 ms window, using `instance.json`. `FolderWatcher` (`unveil-watcher`) polls the user-configured directory, ignores incomplete browser extensions (`.crdownload`, `.part`, `.tmp`, `.download`, `.partial`), waits for size stability across the debounce interval, and skips files locked by another writer.
- **Shell extract (`src/shell_job.rs`, `src/progress_win.rs`):** The Explorer submenu starts one process per file with `--action extract-here`, `extract-to-folder`, or `extract-files`. The leader coalesces those paths through `shell-batch-<action>.json` over the same 350 ms debounce. That file is not `instance.json`, so an open main window cannot take the job. `ShellJobRunner` calls the extract pipeline directly. The happy path does not construct `AppBridge`, a tao/wry window, or `instance.json`. On Windows the Demo 2 progress window is shown before inspection and destroyed as soon as a clean extract finishes (exit 0). Password, safety confirmation, and failure stay in that window. Cancel exits 2 and deletes the `.unveilzip_stage_*` directory. Linux tests drive the same runner through the `ShellProgress` trait.

## Virtual Zero-Copy Stream Layer (`src/streams.rs`)

`VirtualSplitStream` exposes an ordered `Vec<Segment>` (either `Segment::FileSlice { path, start, len }` or `Segment::Memory(Vec<u8>)`) as a standard `std::io::Read + std::io::Seek` stream while opening underlying file handles lazily:

- **Single & polyglot archives:** Starts at `archive_offset` so decoy media headers are skipped without copying gigabytes of video or image data.
- **Missing-`PK` repair:** Prepends `Segment::Memory(b"PK")` before byte `0` of the file.
- **Raw byte-split archives:** Concatenates slice segments end-to-end across arbitrary filenames.
- **Native spanned ZIPs (`PK\x07\x08`):** `open_spanned_zip_stream` computes cumulative disk offsets, leaves all payload bytes on disk as `FileSlice` entries, and rewrites only the Central Directory local-header offsets and End of Central Directory (EOCD) record into an in-memory trailing segment so standard `zip::ZipArchive` reads the spanned set cleanly.

## Detection & Split-Order Solver (`src/detector.rs`, `src/grouper.rs`)

1. **Probing:** Each file is inspected read-only for size, modified timestamp, quick SHA-256 sample hash, NTFS `Zone.Identifier` (`HostUrl` and zone label), leading magic bytes, missing `PK` signature, ZIP EOCD tail record, 7z 32-byte Start Header (validated via Start Header CRC-32 to derive exact expected total length), and RAR4/RAR5 volume flags. If the file begins with a known decoy cover (JPEG, PNG, GIF, WebP, MP4/MOV ISO-BMFF, PDF, etc.), scanning searches past the cover trailer up to `max_polyglot_scan_mb`.
2. **Clustering & raw-split interior guard:** Chunks starting mid-archive that happen to land on an embedded `PK\x03\x04` Local File Header boundary are distinguished from standalone archives before clustering so split sets do not fracture.
3. **Order solving:**
   - **Multi-file raw ZIP splits:** Maps Central Directory entry offsets (`offset / chunk_size`, `offset % chunk_size`) onto candidate middle chunks and checks exact `PK\x03\x04` + filename bytes.
   - **Small ambiguous permutations (`≤ 5` middle slices):** Evaluates Heap's algorithm permutations against Central Directory alignment and falls back to streaming CRC-32 checks when a single file spans multiple chunks.
   - **Manual fallback:** When multiple orders remain plausible or parts are missing, the job transitions to `needs_order` or `incomplete` so the user can inspect offsets and reorder slices manually.

## Extraction & Recursive Nested Pass (`src/extractor.rs`, `src/sevenz.rs`)

1. **Inspection:** Decodes ZIP metadata via `by_index_raw` and reads Local File Header bit 11 directly to distinguish UTF-8 entries from legacy code pages. Non-UTF-8 names are scored across Big5, GB18030, Shift_JIS, and EUC-KR before defaulting to CP437. Encrypted ZIP and built-in 7z containers test ranked candidates against the smallest stream-bearing member.
2. **Hybrid 7z backend:** `.7z` jobs use `sevenz-turbo` over `VirtualSplitStream` first (enabling zero-copy polyglot and raw byte-split 7z plus AES-256 decryption). `ArchiveMember.entry_index` is the index in the archive. Anti-items are skipped in the member list, so that index is not the position in the filtered vector. A partial extract passes those indexes through and does not recycle or delete the source. External `7z.exe` listing uses `-sccUTF-8`. A selected extract writes the validated raw `-slt` paths as UTF-8 to `-i@members.txt` with `-spf2`, after rejecting CR, LF, and any path that escapes or contains `..`. RAR4/RAR5 archives and any `.7z` returning an unsupported codec/method fall back to external `7z.exe` (invoked with `CREATE_NO_WINDOW`) using a temporary staging folder of NTFS hard links renamed to canonical volume sequences (`archive.7z.001`, `archive.part0001.rar`, falling back to offset-adjusted copying only across volumes or non-zero polyglot offsets).
3. **Staging & promotion:** Entries write into a hidden sibling `.unveilzip_stage_*` folder with Zip Slip sanitization, reserved Windows name prefixing, symlink blocking, live byte/ratio bomb enforcement, and optional MOTW stamping before atomic promotion into the resolved destination folder (collision-suffixed as `name (2)`, etc.).
4. **Unified recursive pass:** When `extract_nested` is enabled, newly created files are grouped strictly **per directory** and fed back into `group_paths_into_jobs` + `inspect_job` with a cycle guard (sorted per-part `quick_hash` signature set) and inherited outer passwords. Ready children extract recursively up to `max_nested_depth`; consumed inner parts are deleted only after depth `N+1` completes cleanly (when `cleanup_intermediate_nested` is enabled). Locked, `needs_order`, `incomplete`, `warning`, `error`, or depth-capped inner items are pushed to the top of the Queue with depth/parent badges for user review. `cleanup_intermediate_nested` removes those depth > 0 inner archives only; after `promote_stage` commits, `Keep` leaves sources in place and `Recycle` still sends the job's parts to the recycle bin at any depth, while only `DeletePermanently` is limited to depth-0 user jobs.

## Data Persistence (`src/vault.rs`, `src/history.rs`)

`history.json` and `vault.json` are written to a unique sibling temp name, then renamed. A short cross-process lock around reload-merge-save keeps the GUI and a shell extract from sharing one `.json.tmp` or dropping each other's records. On Unix the vault temp is created with file mode `0o600`. On Windows, `vault.json` uses DPAPI (`CryptProtectData` with application-scoped entropy `UnveilZip.Vault.v2`), optionally layered over PBKDF2-HMAC-SHA256 (600,000 iterations) + AES-256-GCM.
