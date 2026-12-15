use crate::models::{
    is_windows_device_name, member_is_selected, ArchiveJob, ArchiveMember, EngineSettings,
    ExtractError, ExtractProgress, MemberSelector, RISKY_EXTENSIONS,
};
use crate::streams::{open_positional_stream, PositionalSplitStream};
use crate::win32::{long_path, remove_tree, write_zone_identifier};
use sevenz_turbo::encoder_options::{AesEncoderOptions, Lzma2Options};
use sevenz_turbo::{
    Archive, ArchiveEntry, ArchiveLimits, ArchiveReader, ArchiveWriter, EncoderConfiguration,
    EncoderMethod, Error, Password,
};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

mod sevenz_extract;

pub(crate) use sevenz_extract::archive_entry_index;

type SevenReader = ArchiveReader<sevenz_turbo::ReadAtCursor<PositionalSplitStream>>;

const PROBE_FULL: u64 = 16 * 1024 * 1024;
const PROBE_SAMPLE: u64 = 256 * 1024;
const PROGRESS_BYTES: u64 = 512 * 1024;
const PROGRESS_INTERVAL: Duration = Duration::from_millis(50);
const UNIX_FILE_TYPE_MASK: u32 = 0o170000;
const UNIX_SYMLINK: u32 = 0o120000;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

#[derive(Debug)]
pub enum Builtin7zExtractFail {
    Cancelled,
    Unsupported(String),
    Engine(String),
}

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub fn find_seven_zip(configured: &str) -> Option<String> {
    let trimmed = configured.trim();
    if !trimmed.is_empty() && Path::new(trimmed).is_file() {
        return Some(trimmed.to_string());
    }
    let candidates: &[&str] = &[
        r"C:\Program Files\7-Zip\7z.exe",
        r"C:\Program Files (x86)\7-Zip\7z.exe",
        "7z.exe",
        "7z",
        "7zz",
    ];
    for cand in candidates {
        let p = Path::new(cand);
        if p.is_absolute() {
            if p.is_file() {
                return Some(cand.to_string());
            }
        } else if let Some(found) = which_in_path(cand) {
            return Some(found.to_string_lossy().into_owned());
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for rel in ["7z.exe", "bin/7z.exe", "vendor/7z.exe"] {
                let p = dir.join(rel);
                if p.is_file() {
                    return Some(p.to_string_lossy().into_owned());
                }
            }
        }
    }
    None
}

fn which_in_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(name);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

pub fn is_risky_filename(name: &str) -> bool {
    let lower = name.trim_end_matches(&['/', '\\'][..]).to_ascii_lowercase();
    RISKY_EXTENSIONS.iter().any(|ext| lower.ends_with(ext))
}

fn is_drive_prefix(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

/// Drop a trailing space/dot run, and NBSP or ideographic space on either edge,
/// so a later Windows trim cannot turn the stored segment back into `..` or a
/// device stem. Leading ASCII spaces stay; they are not part of that trim.
fn trim_member_segment(seg: &str) -> &str {
    let mut start = 0usize;
    let mut end = seg.len();
    while start < end {
        let Some(ch) = seg[start..end].chars().next() else {
            break;
        };
        if ch == '\u{00A0}' || ch == '\u{3000}' {
            start += ch.len_utf8();
            continue;
        }
        break;
    }
    while start < end {
        let Some(ch) = seg[start..end].chars().next_back() else {
            break;
        };
        if ch == ' ' || ch == '.' || ch == '\u{00A0}' || ch == '\u{3000}' {
            end -= ch.len_utf8();
            continue;
        }
        break;
    }
    &seg[start..end]
}

pub fn sanitize_member_relpath(
    raw_name: &str,
    block_zip_slip: bool,
) -> (Option<PathBuf>, bool, bool) {
    let normalized = raw_name.replace('\\', "/");
    if normalized.is_empty() {
        return (None, false, false);
    }
    let has_drive = normalized.len() >= 2
        && normalized.as_bytes()[0].is_ascii_alphabetic()
        && normalized.as_bytes()[1] == b':';
    let is_rooted = normalized.starts_with('/');
    let mut parts: Vec<String> = Vec::new();
    let mut escaped = has_drive || is_rooted;
    let mut saw_segment = false;

    for seg in normalized.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            escaped = true;
            continue;
        }
        // `./C:/Windows` is a drive path once the dot segment is skipped.
        if !saw_segment && is_drive_prefix(seg) {
            escaped = true;
        }
        saw_segment = true;
        let mut clean = trim_member_segment(&seg.replace(':', "_")).to_string();
        if clean.is_empty() || clean == "." || clean == ".." {
            clean = "_".to_string();
        } else if is_windows_device_name(&clean) {
            clean = format!("_{clean}");
        }
        parts.push(clean);
    }

    if escaped && block_zip_slip {
        return (None, true, is_risky_filename(raw_name));
    }
    if parts.is_empty() {
        return (None, escaped, false);
    }
    let mut rel = PathBuf::new();
    for p in parts {
        rel.push(p);
    }
    (Some(rel), escaped, is_risky_filename(raw_name))
}

#[derive(Debug)]
pub enum Builtin7zInspect {
    Ready {
        members: Vec<ArchiveMember>,
        header_encrypted: bool,
        matched_password: Option<String>,
        matched_label: Option<String>,
    },
    Locked {
        members: Vec<ArchiveMember>,
        header_encrypted: bool,
    },
    Unsupported(String),
    Error(String),
}

fn is_password_error_msg(msg: &str) -> bool {
    let low = msg.to_ascii_lowercase();
    low.contains("password")
        || low.contains("decrypt")
        || low.contains("maybe bad")
        || low.contains("badterminatedstreamsinfo")
        || low.contains("bad terminated")
        || low.contains("checksum")
        || low.contains("crc")
        || low.contains("corrupt")
        || low.contains("aes")
}

fn is_unsupported_codec_msg(msg: &str) -> bool {
    let low = msg.to_ascii_lowercase();
    low.contains("unsupported")
        || low.contains("not supported")
        || low.contains("unknown method")
        || low.contains("unsupportedcompressionmethod")
}

fn half_installed_ram() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/meminfo").ok()?;
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("MemTotal:") else {
            continue;
        };
        let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
        return Some(kb.saturating_mul(1024) / 2);
    }
    None
}

fn reader_limits() -> ArchiveLimits {
    let memory = match half_installed_ram() {
        Some(half) => half.min(2 << 30),
        None => 1 << 30,
    };
    let memory = memory.max(32 << 20);
    ArchiveLimits {
        memory_limit_bytes: memory,
        // The end header is buffered whole before it is unpacked. Cap it at
        // the same 64 MiB as the unpacked header so a declared next-header
        // size cannot allocate the full decoder budget.
        max_end_header_bytes: 64 * 1024 * 1024,
        max_header_unpacked_bytes: 64 * 1024 * 1024,
        max_entries: 1_000_000,
        max_aes_cycles_power: 24,
        ..ArchiveLimits::default()
    }
}

fn open_archive(job: &ArchiveJob, password: Password) -> Result<SevenReader, Error> {
    let source = open_positional_stream(&job.parts, job.archive_offset, false);
    let mut reader = ArchiveReader::from_read_at(source, password, reader_limits())?;
    reader.set_input_complete(true);
    Ok(reader)
}

fn codec_supported(id: &[u8]) -> bool {
    matches!(
        EncoderMethod::by_id(id).as_ref().map(EncoderMethod::name),
        Some(
            "COPY"
                | "LZMA"
                | "LZMA2"
                | "PPMD"
                | "BZIP2"
                | "LZ4"
                | "DEFLATE"
                | "AES256_SHA256"
                | "BCJ_X86"
                | "BCJ_PPC"
                | "BCJ_IA64"
                | "BCJ_ARM"
                | "BCJ_ARM64"
                | "BCJ_ARM_THUMB"
                | "BCJ_SPARC"
                | "BCJ_RISCV"
                | "DELTA"
                | "BCJ2"
        )
    )
}

fn unsupported_method(archive: &Archive) -> Option<String> {
    for block in &archive.blocks {
        for coder in &block.coders {
            let id = coder.encoder_method_id();
            if codec_supported(id) {
                continue;
            }
            let name = EncoderMethod::by_id(id)
                .as_ref()
                .map(EncoderMethod::name)
                .unwrap_or("unknown");
            return Some(format!("unsupported compression method: {name}"));
        }
    }
    None
}

fn classify_error(err: &Error) -> (bool, bool) {
    let text = err.to_string();
    let unsupported = matches!(
        err,
        Error::Unsupported(_) | Error::UnsupportedCompressionMethod(_) | Error::ExternalUnsupported
    ) || is_unsupported_codec_msg(&text);
    let password = err.is_password_required()
        || matches!(err, Error::MaybeBadPassword(_))
        || is_password_error_msg(&text);
    (password, unsupported)
}

fn block_has_aes(block: &sevenz_turbo::Block) -> bool {
    block
        .coders
        .iter()
        .any(|coder| coder.encoder_method_id() == EncoderMethod::ID_AES256_SHA256)
}

fn entry_is_symlink(entry: &ArchiveEntry) -> bool {
    if !entry.has_windows_attributes {
        return false;
    }
    let unix_type = (entry.windows_attributes >> 16) & UNIX_FILE_TYPE_MASK;
    unix_type == UNIX_SYMLINK || (entry.windows_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

fn file_is_encrypted(archive: &Archive, index: usize) -> bool {
    archive
        .stream_map
        .file_block_index
        .get(index)
        .copied()
        .flatten()
        .is_some_and(|block| block_has_aes(&archive.blocks[block]))
}

fn build_members(archive: &Archive, settings: &EngineSettings) -> Vec<ArchiveMember> {
    let mut out = Vec::with_capacity(archive.files.len());
    for (index, entry) in archive.files.iter().enumerate() {
        if entry.is_anti_item {
            continue;
        }
        let name = entry.name().to_string();
        let (_, is_zip_slip, is_risky) = sanitize_member_relpath(&name, settings.block_zip_slip);
        let encrypted =
            file_is_encrypted(archive, index) && !entry.is_directory() && entry.has_stream();
        out.push(ArchiveMember {
            entry_index: index,
            raw_name_bytes: name.as_bytes().to_vec(),
            display_name: name,
            utf8_flag: true,
            compressed_size: entry.compressed_size,
            uncompressed_size: entry.size(),
            is_dir: entry.is_directory(),
            is_encrypted: encrypted,
            is_aes: encrypted,
            is_zip_slip,
            is_risky_ext: is_risky,
            is_symlink: entry_is_symlink(entry),
        });
    }
    out
}

fn probe_target(archive: &Archive) -> Option<(usize, u64)> {
    let aes: Vec<bool> = archive.blocks.iter().map(block_has_aes).collect();
    let restrict_to_aes = aes.iter().any(|flag| *flag);
    let mut best: Option<(usize, u64)> = None;
    for (block_index, is_aes) in aes.into_iter().enumerate() {
        if restrict_to_aes && !is_aes {
            continue;
        }
        let Some(file_index) = archive
            .stream_map
            .file_block_index
            .iter()
            .enumerate()
            .find(|(index, block)| {
                **block == Some(block_index)
                    && archive.files[*index].has_stream()
                    && !archive.files[*index].is_directory()
                    && archive.files[*index].size() > 0
            })
            .map(|(index, _)| index)
        else {
            continue;
        };
        let size = archive.files[file_index].size();
        if best.is_none_or(|(_, best_size)| size < best_size) {
            best = Some((file_index, size));
        }
    }
    best
}

/// One open, then one streamed check. The password's key cache absorbs a second
/// derivation, so a header-encrypted archive does not repeat the 2^19 SHA-256 KDF.
fn verify_open_password(reader: &mut SevenReader) -> Result<(), (bool, bool, String)> {
    let (size, block_index, target_pos) = {
        let archive = reader.archive();
        let Some((target, size)) = probe_target(archive) else {
            return Ok(());
        };
        let Some(block_index) = archive
            .stream_map
            .file_block_index
            .get(target)
            .copied()
            .flatten()
        else {
            return Ok(());
        };
        let block_start = archive
            .stream_map
            .block_first_file_index
            .get(block_index)
            .copied()
            .unwrap_or(0);
        (size, block_index, target.saturating_sub(block_start))
    };
    let cap = if size <= PROBE_FULL {
        size
    } else {
        PROBE_SAMPLE
    };
    let mut pos = 0usize;
    let mut short = false;
    // One block only: earlier blocks stay packed, and later ones never build a
    // decode stack. Files before the target in this solid block still have to
    // be read; the walk stops once the target has been checked.
    let mut visit = |entry: &ArchiveEntry, src: &mut dyn std::io::Read| -> Result<bool, Error> {
        let here = pos;
        pos += 1;
        if here > target_pos {
            return Ok(false);
        }
        if !(entry.has_stream() && entry.size() > 0) {
            return Ok(true);
        }
        let want = if here == target_pos {
            cap
        } else {
            entry.size()
        };
        let mut got = 0u64;
        let mut buf = [0u8; 16384];
        while got < want {
            let n = std::io::Read::read(src, &mut buf)?;
            if n == 0 {
                break;
            }
            got += n as u64;
        }
        if got < want {
            short = true;
            return Ok(false);
        }
        Ok(here != target_pos)
    };
    let decoded = reader
        .block_decoder(block_index)
        .and_then(|decoder| decoder.for_each_entries(&mut visit));
    match decoded {
        Ok(_) if !short => Ok(()),
        Ok(_) => Err((
            true,
            false,
            "password rejected: truncated decode".to_string(),
        )),
        Err(err) => {
            let (password, unsupported) = classify_error(&err);
            Err((
                short || password || err.has_checksum_mismatch(),
                unsupported,
                err.to_string(),
            ))
        }
    }
}

fn try_password(
    job: &ArchiveJob,
    password: &str,
    label: &str,
    settings: &EngineSettings,
    header_encrypted: bool,
) -> Result<Builtin7zInspect, Option<Builtin7zInspect>> {
    let mut reader = match open_archive(job, Password::from(password)) {
        Ok(reader) => reader,
        Err(err) => {
            let (_, unsupported) = classify_error(&err);
            if unsupported {
                return Err(Some(Builtin7zInspect::Unsupported(err.to_string())));
            }
            return Err(None);
        }
    };
    if let Some(msg) = unsupported_method(reader.archive()) {
        return Err(Some(Builtin7zInspect::Unsupported(msg)));
    }
    let members = build_members(reader.archive(), settings);
    match verify_open_password(&mut reader) {
        Ok(()) => Ok(Builtin7zInspect::Ready {
            members,
            header_encrypted,
            matched_password: Some(password.to_string()),
            matched_label: Some(label.to_string()),
        }),
        Err((_, true, msg)) => Err(Some(Builtin7zInspect::Unsupported(msg))),
        Err(_) => Err(None),
    }
}

pub fn inspect_7z_builtin(
    job: &ArchiveJob,
    candidates: &[(String, String)],
    settings: &EngineSettings,
) -> Builtin7zInspect {
    match open_archive(job, Password::empty()) {
        Ok(mut reader) => {
            if let Some(msg) = unsupported_method(reader.archive()) {
                return Builtin7zInspect::Unsupported(msg);
            }
            let has_aes = reader.archive().blocks.iter().any(block_has_aes);
            let members = build_members(reader.archive(), settings);
            if !has_aes {
                return Builtin7zInspect::Ready {
                    members,
                    header_encrypted: false,
                    matched_password: None,
                    matched_label: None,
                };
            }
            if let Some((pw, label)) = candidates.iter().find(|(pw, _)| pw.is_empty()) {
                match verify_open_password(&mut reader) {
                    Ok(()) => {
                        return Builtin7zInspect::Ready {
                            members,
                            header_encrypted: false,
                            matched_password: Some(pw.clone()),
                            matched_label: Some(label.clone()),
                        };
                    }
                    Err((_, true, msg)) => return Builtin7zInspect::Unsupported(msg),
                    Err(_) => {}
                }
            }
            drop(reader);
            for (pw, label) in candidates {
                if pw.is_empty() {
                    continue;
                }
                match try_password(job, pw, label, settings, false) {
                    Ok(ready) => return ready,
                    Err(Some(stop)) => return stop,
                    Err(None) => continue,
                }
            }
            Builtin7zInspect::Locked {
                members,
                header_encrypted: false,
            }
        }
        Err(err) => {
            let err_str = err.to_string();
            let (password_like, unsupported) = classify_error(&err);
            if unsupported {
                return Builtin7zInspect::Unsupported(err_str);
            }
            for (pw, label) in candidates {
                if pw.is_empty() {
                    continue;
                }
                match try_password(job, pw, label, settings, true) {
                    Ok(ready) => return ready,
                    Err(Some(stop)) => return stop,
                    Err(None) => continue,
                }
            }
            if password_like {
                Builtin7zInspect::Locked {
                    members: Vec::new(),
                    header_encrypted: true,
                }
            } else {
                Builtin7zInspect::Error(err_str)
            }
        }
    }
}

fn output_limit_error(
    written_bytes: u64,
    total_compressed: u64,
    settings: &EngineSettings,
) -> Option<String> {
    if written_bytes > settings.max_total_uncompressed_bytes {
        return Some(format!(
            "Extraction aborted: output exceeds {} MB limit.",
            settings.max_total_uncompressed_bytes / (1024 * 1024)
        ));
    }
    if written_bytes >= settings.min_ratio_check_bytes {
        let ratio = written_bytes as f64 / total_compressed as f64;
        if ratio > settings.max_compression_ratio {
            return Some(format!(
                "Zip-bomb guard triggered: expansion ratio {ratio:.1}x exceeds {:.0}x.",
                settings.max_compression_ratio
            ));
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
pub fn extract_7z_builtin(
    job: &ArchiveJob,
    stage_dir: &Path,
    password: Option<&str>,
    settings: &EngineSettings,
    motw_raw: Option<&str>,
    cancel: &AtomicBool,
    selected: Option<&[MemberSelector]>,
    on_progress: &mut dyn FnMut(&ExtractProgress),
) -> Result<(Vec<PathBuf>, usize, HashSet<PathBuf>), Builtin7zExtractFail> {
    sevenz_extract::extract_7z_builtin(
        job,
        stage_dir,
        password,
        settings,
        motw_raw,
        cancel,
        selected,
        on_progress,
    )
}

/// Read one native 7z entry into memory, stopping after `limit + 1` bytes.
/// No temporary file is created. Earlier solid entries are discarded to a sink
/// so the decoder stays aligned.
pub fn read_7z_entry_capped(
    job: &ArchiveJob,
    entry_index: usize,
    limit: u64,
) -> Result<Option<Result<Vec<u8>, ()>>, ExtractError> {
    let password = job
        .matched_password
        .as_deref()
        .map(Password::from)
        .unwrap_or_else(Password::empty);
    let mut reader =
        open_archive(job, password).map_err(|err| ExtractError::engine(err.to_string()))?;
    let files_ptr = reader.archive().files.as_ptr();
    let files_len = reader.archive().files.len();
    let slot = std::cell::RefCell::new(None);
    let walk = reader.for_each_entries(|entry, src| {
        let index = archive_entry_index(files_ptr, files_len, entry);
        if index == Some(entry_index) && !entry.is_anti_item {
            let mut limited = Read::take(src, limit + 1);
            let mut buf = Vec::new();
            limited.read_to_end(&mut buf).map_err(Error::from)?;
            *slot.borrow_mut() = Some(if (buf.len() as u64) > limit {
                Err(())
            } else {
                Ok(buf)
            });
            return Ok(false);
        }
        std::io::copy(src, &mut std::io::sink()).map_err(Error::from)?;
        Ok(true)
    });
    if let Err(err) = walk {
        if slot.borrow().is_some() {
            return Ok(slot.into_inner());
        }
        return Err(ExtractError::engine(err.to_string()));
    }
    Ok(slot.into_inner())
}

pub fn test_7z_builtin_job(job: &ArchiveJob, cancel: &AtomicBool) -> Result<bool, ExtractError> {
    if cancel.load(Ordering::Relaxed) {
        return Err(ExtractError::Cancelled);
    }
    let password = job
        .matched_password
        .as_deref()
        .map(Password::from)
        .unwrap_or_else(Password::empty);
    let mut reader =
        open_archive(job, password).map_err(|err| ExtractError::engine(err.to_string()))?;
    let walk = reader.for_each_entries(|entry, src| {
        if cancel.load(Ordering::Relaxed) {
            return Err(Error::Cancelled);
        }
        if entry.is_anti_item || entry.is_directory() {
            std::io::copy(src, &mut std::io::sink()).map_err(Error::from)?;
            return Ok(true);
        }
        let mut buf = [0u8; 65536];
        let mut sink = std::io::sink();
        loop {
            if cancel.load(Ordering::Relaxed) {
                return Err(Error::Cancelled);
            }
            let n = src.read(&mut buf)?;
            if n == 0 {
                break;
            }
            sink.write_all(&buf[..n])?;
        }
        Ok(true)
    });
    match walk {
        Ok(()) => Ok(true),
        Err(Error::Cancelled) => Err(ExtractError::Cancelled),
        Err(err) => Err(ExtractError::engine(err.to_string())),
    }
}

/// A raw `7z -slt` path that may be written into `-i@members.txt`.
///
/// CR, LF, and NUL would split or extend the list file. A traversal segment,
/// a rooted path, or a drive prefix is refused here so it never reaches 7z.
pub fn external_member_list_line(raw: &str) -> Option<&str> {
    if raw.is_empty() || raw.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
        return None;
    }
    if raw.split(['/', '\\']).any(|seg| seg == "..") {
        return None;
    }
    let (rel, escaped, _) = sanitize_member_relpath(raw, true);
    if escaped || rel.is_none() {
        return None;
    }
    Some(raw)
}

fn new_7z_command(exe: &str) -> Command {
    let mut cmd = Command::new(exe);
    cmd.stdin(Stdio::null());
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

/// The one argv builder for external 7z calls that need a password: a bare
/// `-p` is the only password token, and the secret itself travels on the
/// child's stdin via `feed_stdin_password`. No argv element may contain it.
fn password_7z_command(exe: &str, args: &[&str]) -> Command {
    let mut cmd = new_7z_command(exe);
    let mut full: Vec<String> = args.iter().map(|a| (*a).to_string()).collect();
    full.push("-p".to_string());
    cmd.args(&full).stdin(Stdio::piped());
    cmd
}

fn feed_stdin_password(child: &mut Child, password: &str) {
    if let Some(mut stdin) = child.stdin.take() {
        let _ = writeln!(stdin, "{password}");
    }
}

struct Captured7z {
    success: bool,
    stdout: String,
    stderr: String,
}

fn run_7z_captured(
    exe: &str,
    args: &[&str],
    entry: &Path,
    password: &str,
) -> io::Result<Captured7z> {
    let mut cmd = password_7z_command(exe, args);
    cmd.arg(entry).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn()?;
    feed_stdin_password(&mut child, password);
    let out = child.wait_with_output()?;
    Ok(Captured7z {
        success: out.status.success(),
        stdout: crate::vault::scrub_secret(&String::from_utf8_lossy(&out.stdout), Some(password)),
        stderr: crate::vault::scrub_secret(&String::from_utf8_lossy(&out.stderr), Some(password)),
    })
}

struct CanonicalStaging {
    dir: PathBuf,
    entry_path: PathBuf,
}

impl Drop for CanonicalStaging {
    fn drop(&mut self) {
        let _ = remove_tree(&self.dir);
    }
}

struct RemoveOnDrop(PathBuf);

impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        let _ = remove_tree(&self.0);
    }
}

fn link_or_copy(src: &Path, dst: &Path, skip_offset: u64) -> io::Result<()> {
    if skip_offset == 0 && fs::hard_link(src, dst).is_ok() {
        return Ok(());
    }
    let mut inf = File::open(long_path(src))?;
    if skip_offset > 0 {
        inf.seek(io::SeekFrom::Start(skip_offset))?;
    }
    let mut out = File::create(long_path(dst))?;
    io::copy(&mut inf, &mut out)?;
    Ok(())
}

fn stage_canonical_volumes(job: &ArchiveJob) -> io::Result<CanonicalStaging> {
    let parent = job
        .parts
        .first()
        .and_then(|p| p.path.parent())
        .map(Path::to_path_buf)
        .unwrap_or_else(std::env::temp_dir);
    let mut stage = parent.join(format!(".unveilzip_vol_{}", crate::models::new_id("v")));
    if fs::create_dir_all(&stage).is_err() {
        stage = std::env::temp_dir().join(format!("unveilzip_vol_{}", crate::models::new_id("v")));
        fs::create_dir_all(&stage)?;
    }

    let fmt = job.archive_format.as_deref().unwrap_or("7z");
    let entry_path = stage.join(format!("archive.{fmt}"));

    let copied = (|| -> io::Result<PathBuf> {
        if job.parts.len() == 1 {
            link_or_copy(&job.parts[0].path, &entry_path, job.archive_offset)?;
            return Ok(entry_path);
        }
        if job.kind == "rar_volume" {
            let mut first = entry_path;
            for (i, part) in job.parts.iter().enumerate() {
                let name = format!("archive.part{:04}.rar", i + 1);
                let dst = stage.join(&name);
                link_or_copy(
                    &part.path,
                    &dst,
                    if i == 0 { job.archive_offset } else { 0 },
                )?;
                if i == 0 {
                    first = dst;
                }
            }
            return Ok(first);
        }
        let mut first = entry_path;
        for (i, part) in job.parts.iter().enumerate() {
            let name = format!("archive.{fmt}.{:03}", i + 1);
            let dst = stage.join(&name);
            link_or_copy(
                &part.path,
                &dst,
                if i == 0 { job.archive_offset } else { 0 },
            )?;
            if i == 0 {
                first = dst;
            }
        }
        Ok(first)
    })();

    match copied {
        Ok(entry_path) => Ok(CanonicalStaging {
            dir: stage,
            entry_path,
        }),
        Err(err) => {
            let _ = remove_tree(&stage);
            Err(err)
        }
    }
}

fn parse_7z_slt(stdout: &str, settings: &EngineSettings) -> Vec<ArchiveMember> {
    let mut members = Vec::new();
    let mut in_entries = false;
    let mut cur_path = String::new();
    let mut cur_size = 0u64;
    let mut cur_packed = 0u64;
    let mut cur_is_dir = false;
    let mut cur_encrypted = false;
    let mut cur_is_symlink = false;
    let mut cur_anti = false;
    let mut has_block = false;
    let mut next_index = 0usize;

    let flush = |members: &mut Vec<ArchiveMember>,
                 path: &mut String,
                 size: &mut u64,
                 packed: &mut u64,
                 is_dir: &mut bool,
                 encrypted: &mut bool,
                 is_symlink: &mut bool,
                 anti: &mut bool,
                 has: &mut bool,
                 next_index: &mut usize| {
        if *has && !path.is_empty() {
            let index = *next_index;
            *next_index += 1;
            if !*anti {
                let (_, is_zip_slip, is_risky) =
                    sanitize_member_relpath(path, settings.block_zip_slip);
                members.push(ArchiveMember {
                    entry_index: index,
                    raw_name_bytes: path.as_bytes().to_vec(),
                    display_name: path.clone(),
                    utf8_flag: true,
                    compressed_size: *packed,
                    uncompressed_size: *size,
                    is_dir: *is_dir,
                    is_encrypted: *encrypted,
                    is_aes: *encrypted,
                    is_zip_slip,
                    is_risky_ext: is_risky,
                    is_symlink: *is_symlink,
                });
            }
        }
        path.clear();
        *size = 0;
        *packed = 0;
        *is_dir = false;
        *encrypted = false;
        *is_symlink = false;
        *anti = false;
        *has = false;
    };

    for raw_line in stdout.lines() {
        let line = raw_line.trim_end_matches('\r');
        if !in_entries {
            if line == "----------" {
                in_entries = true;
            }
            continue;
        }
        if line.is_empty() {
            flush(
                &mut members,
                &mut cur_path,
                &mut cur_size,
                &mut cur_packed,
                &mut cur_is_dir,
                &mut cur_encrypted,
                &mut cur_is_symlink,
                &mut cur_anti,
                &mut has_block,
                &mut next_index,
            );
            continue;
        }
        if let Some((k, v)) = line.split_once(" = ") {
            has_block = true;
            match k {
                "Path" => cur_path = v.to_string(),
                "Size" => cur_size = v.trim().parse().unwrap_or(0),
                "Packed Size" => cur_packed = v.trim().parse().unwrap_or(0),
                "Folder" => cur_is_dir = v.trim() == "+",
                "Encrypted" => cur_encrypted = v.trim() == "+",
                "Symbolic Link" | "Hard Link" => {
                    if !v.trim().is_empty() {
                        cur_is_symlink = true;
                    }
                }
                "Anti" => cur_anti = v.trim() == "+",
                "Attributes" if v.starts_with('D') => {
                    cur_is_dir = true;
                }
                _ => {}
            }
        }
    }
    flush(
        &mut members,
        &mut cur_path,
        &mut cur_size,
        &mut cur_packed,
        &mut cur_is_dir,
        &mut cur_encrypted,
        &mut cur_is_symlink,
        &mut cur_anti,
        &mut has_block,
        &mut next_index,
    );
    members
}

pub fn test_7z_external(exe: &str, entry_path: &Path, password: &str) -> bool {
    match run_7z_captured(exe, &["t", "-y", "-bd"], entry_path, password) {
        Ok(out) => out.success,
        Err(_) => false,
    }
}

/// Integrity test for a UI job. Stages volumes, kills the child on cancel,
/// and does not call `test_7z_external` (that helper blocks on `.output()`).
pub fn test_7z_external_job(
    exe: &str,
    job: &ArchiveJob,
    password: &str,
    cancel: &AtomicBool,
) -> Result<bool, ExtractError> {
    if cancel.load(Ordering::Relaxed) {
        return Err(ExtractError::Cancelled);
    }
    let staged = stage_canonical_volumes(job).map_err(|e| ExtractError::engine(e.to_string()))?;
    let mut cmd = password_7z_command(exe, &["t", "-y", "-bd"]);
    let mut child = cmd
        .arg(&staged.entry_path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| ExtractError::engine(e.to_string()))?;
    feed_stdin_password(&mut child, password);
    let _kill = assign_kill_job(&child);
    let mut stderr = child.stderr.take();
    let stderr_buf = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(err) = stderr.as_mut() {
            let _ = std::io::copy(err, &mut buf);
        }
        buf
    });
    let status = loop {
        if cancel.load(Ordering::Relaxed) {
            stop_child(&mut child);
            let _ = child.wait();
            drop(stderr_buf);
            return Err(ExtractError::Cancelled);
        }
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => thread::sleep(Duration::from_millis(30)),
            Err(err) => {
                stop_child(&mut child);
                drop(stderr_buf);
                return Err(ExtractError::engine(err.to_string()));
            }
        }
    };
    let stderr_bytes = stderr_buf.join().unwrap_or_default();
    let _ = crate::vault::scrub_secret(&String::from_utf8_lossy(&stderr_bytes), Some(password));
    Ok(status.success())
}

fn selected_include_lines(job: &ArchiveJob, selected: &[MemberSelector]) -> (Vec<String>, usize) {
    let mut lines = Vec::new();
    let mut rejected = 0usize;
    for member in &job.members {
        if !member_is_selected(Some(selected), member.entry_index) {
            continue;
        }
        match external_member_list_line(&member.display_name) {
            Some(line) => lines.push(line.to_string()),
            None => rejected += 1,
        }
    }
    (lines, rejected)
}

pub type External7zInspect = (
    Vec<ArchiveMember>,
    bool,
    bool,
    Option<String>,
    Option<String>,
);

pub fn inspect_with_external_7z(
    exe: &str,
    job: &ArchiveJob,
    candidates: &[(String, String)],
    settings: &EngineSettings,
) -> Result<External7zInspect, String> {
    let staged = stage_canonical_volumes(job).map_err(|e| e.to_string())?;
    let list_run = |pw: &str| {
        run_7z_captured(
            exe,
            &["l", "-slt", "-y", "-bd", "-sccUTF-8"],
            &staged.entry_path,
            pw,
        )
    };

    let out = list_run("").map_err(|e| e.to_string())?;

    if out.success {
        let members = parse_7z_slt(&out.stdout, settings);
        let any_enc = members.iter().any(|m| m.is_encrypted);
        if !any_enc {
            return Ok((members, false, false, None, None));
        }
        for (pw, label) in candidates {
            if test_7z_external(exe, &staged.entry_path, pw) {
                return Ok((members, false, false, Some(pw.clone()), Some(label.clone())));
            }
        }
        return Ok((members, false, true, None, None));
    }

    let combined = format!("{}\n{}", out.stdout, out.stderr);
    if is_password_error_msg(&combined) || combined.to_ascii_lowercase().contains("wrong password")
    {
        for (pw, label) in candidates {
            if pw.is_empty() {
                continue;
            }
            if let Ok(o2) = list_run(pw) {
                if o2.success && test_7z_external(exe, &staged.entry_path, pw) {
                    let members = parse_7z_slt(&o2.stdout, settings);
                    return Ok((members, true, false, Some(pw.clone()), Some(label.clone())));
                }
            }
        }
        return Ok((Vec::new(), true, true, None, None));
    }

    Err(out
        .stderr
        .lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("7-Zip inspection failed")
        .to_string())
}

#[allow(clippy::too_many_arguments)]
pub fn extract_with_external_7z(
    exe: &str,
    job: &ArchiveJob,
    stage_dir: &Path,
    password: Option<&str>,
    settings: &EngineSettings,
    motw_raw: Option<&str>,
    cancel: &AtomicBool,
    selected: Option<&[MemberSelector]>,
    on_progress: &mut dyn FnMut(&ExtractProgress),
) -> Result<(Vec<PathBuf>, usize), ExtractError> {
    let staged = stage_canonical_volumes(job).map_err(|e| ExtractError::engine(e.to_string()))?;
    let (include_lines, rejected) = match selected {
        Some(list) => {
            let (lines, rejected) = selected_include_lines(job, list);
            if lines.is_empty() {
                return Ok((Vec::new(), rejected.max(list.len())));
            }
            (Some(lines), rejected)
        }
        None => (None, 0),
    };
    // `-o` is nested inside a directory this call creates. A child that ignores
    // `-o` and writes one level up still lands in that directory. The guard
    // deletes only that tree. It does not remove files the user already had,
    // or files that show up in a directory this process does not own.
    let owned_root = stage_dir.join(format!(".unveilzip_7zraw_{}", crate::models::new_id("r")));
    fs::create_dir_all(&owned_root).map_err(|e| ExtractError::engine(e.to_string()))?;
    let _owned_guard = RemoveOnDrop(owned_root.clone());
    let raw_out = owned_root.join("out");
    fs::create_dir_all(&raw_out).map_err(|e| ExtractError::engine(e.to_string()))?;

    let pw = password.unwrap_or("");
    let out_arg = format!("-o{}", raw_out.display());
    let include_arg = if let Some(lines) = &include_lines {
        let list_path = owned_root.join("members.txt");
        let mut body = Vec::new();
        for line in lines {
            body.extend_from_slice(line.as_bytes());
            body.push(b'\n');
        }
        fs::write(&list_path, body).map_err(|e| ExtractError::engine(e.to_string()))?;
        Some(format!("-i@{}", list_path.display()))
    } else {
        None
    };
    let switch_args: Vec<&str> = if let Some(include) = include_arg.as_deref() {
        vec![
            "x",
            "-y",
            "-bd",
            "-snl",
            "-snh",
            "-sccUTF-8",
            "-spf2",
            &out_arg,
            include,
        ]
    } else {
        vec!["x", "-y", "-bd", "-snl", "-snh", &out_arg]
    };
    let mut cmd = password_7z_command(exe, &switch_args);
    let mut child = match cmd
        .arg(&staged.entry_path)
        .stderr(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
    {
        Ok(child) => child,
        Err(e) => return Err(ExtractError::engine(e.to_string())),
    };
    feed_stdin_password(&mut child, pw);
    // A shimmed 7z.exe can survive kill() and keep the stage directory open.
    // The job object kills that tree when this guard drops.
    let _job = assign_kill_job(&child);
    let mut stderr = child.stderr.take();
    let stderr_buf = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(err) = stderr.as_mut() {
            let _ = std::io::copy(err, &mut buf);
        }
        buf
    });

    on_progress(&ExtractProgress {
        percent: 0,
        current_entry: String::new(),
        completed_entries: 0,
        total_entries: 0,
        written_bytes: 0,
        total_bytes: job.total_bytes,
        indeterminate: true,
        stage_label: None,
        stage_index: None,
        stage_total: None,
    });

    let status = loop {
        if cancel.load(Ordering::Relaxed) {
            stop_child(&mut child);
            drop(stderr_buf);
            return Err(ExtractError::Cancelled);
        }
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => thread::sleep(Duration::from_millis(30)),
            Err(e) => {
                stop_child(&mut child);
                drop(stderr_buf);
                return Err(ExtractError::engine(e.to_string()));
            }
        }
    };
    let stderr_bytes = stderr_buf.join().unwrap_or_default();

    if !status.success() {
        let msg = crate::vault::scrub_secret(&String::from_utf8_lossy(&stderr_bytes), password);
        return Err(ExtractError::engine(
            msg.lines()
                .find(|l| !l.trim().is_empty())
                .unwrap_or("7-Zip extraction failed")
                .to_string(),
        ));
    }

    let total_compressed = job.total_bytes.max(1);
    let mut created = Vec::new();
    let mut blocked = 0usize;
    let mut written_bytes = 0u64;
    let mut stack = vec![raw_out.clone()];
    let mut visited = HashSet::new();

    while let Some(dir) = stack.pop() {
        if cancel.load(Ordering::Relaxed) {
            return Err(ExtractError::Cancelled);
        }
        if !visited.insert(dir.clone()) {
            continue;
        }
        let entries = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(_) => continue,
        };
        for item in entries.flatten() {
            let p = item.path();
            let meta = match fs::symlink_metadata(&p) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if meta.file_type().is_symlink() {
                blocked += 1;
                continue;
            }
            let rel_raw = p
                .strip_prefix(&raw_out)
                .unwrap_or(&p)
                .to_string_lossy()
                .into_owned();
            let (rel_opt, escaped, _) = sanitize_member_relpath(&rel_raw, settings.block_zip_slip);
            if escaped && settings.block_zip_slip {
                blocked += 1;
                continue;
            }
            let Some(rel) = rel_opt else {
                continue;
            };
            let dst = stage_dir.join(&rel);
            if meta.is_dir() {
                let _ = fs::create_dir_all(long_path(&dst));
                created.push(dst);
                stack.push(p);
            } else {
                written_bytes += meta.len();
                if written_bytes > settings.max_total_uncompressed_bytes {
                    return Err(ExtractError::engine(
                        "Extraction aborted: output exceeds max byte limit.".to_string(),
                    ));
                }
                if written_bytes >= settings.min_ratio_check_bytes
                    && (written_bytes as f64 / total_compressed as f64)
                        > settings.max_compression_ratio
                {
                    return Err(ExtractError::engine(
                        "Zip-bomb guard triggered during 7-Zip extraction.".to_string(),
                    ));
                }
                if let Some(par) = dst.parent() {
                    let _ = fs::create_dir_all(long_path(par));
                }
                let moved = fs::rename(long_path(&p), long_path(&dst)).or_else(|_| {
                    fs::copy(long_path(&p), long_path(&dst))?;
                    let _ = fs::remove_file(long_path(&p));
                    Ok::<(), io::Error>(())
                });
                if let Err(e) = moved {
                    return Err(ExtractError::engine(e.to_string()));
                }
                if settings.preserve_motw {
                    write_zone_identifier(&dst, motw_raw);
                }
                created.push(dst);
            }
        }
    }

    Ok((created, blocked + rejected))
}

pub(crate) fn stop_child(child: &mut std::process::Child) {
    let _ = child.kill();
    let deadline = Instant::now() + Duration::from_millis(1500);
    loop {
        match child.try_wait() {
            Ok(Some(_)) | Err(_) => return,
            Ok(None) if Instant::now() >= deadline => return,
            Ok(None) => thread::sleep(Duration::from_millis(20)),
        }
    }
}

#[cfg(windows)]
pub(crate) struct KillOnDropJob(*mut core::ffi::c_void);

#[cfg(windows)]
impl KillOnDropJob {
    fn assign(child: &std::process::Child) -> Option<Self> {
        use std::os::windows::io::AsRawHandle;
        #[link(name = "kernel32")]
        extern "system" {
            fn CreateJobObjectW(
                attrs: *const core::ffi::c_void,
                name: *const u16,
            ) -> *mut core::ffi::c_void;
            fn SetInformationJobObject(
                job: *mut core::ffi::c_void,
                class: i32,
                info: *const core::ffi::c_void,
                len: u32,
            ) -> i32;
            fn AssignProcessToJobObject(
                job: *mut core::ffi::c_void,
                process: *mut core::ffi::c_void,
            ) -> i32;
            fn CloseHandle(handle: *mut core::ffi::c_void) -> i32;
        }
        #[repr(C)]
        struct BasicLimit {
            per_process_user_time: i64,
            per_job_user_time: i64,
            limit_flags: u32,
            min_ws: usize,
            max_ws: usize,
            active_process_limit: u32,
            affinity: usize,
            priority_class: u32,
            scheduling_class: u32,
        }
        #[repr(C)]
        struct IoCounters {
            read_operation_count: u64,
            write_operation_count: u64,
            other_operation_count: u64,
            read_transfer_count: u64,
            write_transfer_count: u64,
            other_transfer_count: u64,
        }
        /// `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` is only valid with class 9.
        #[repr(C)]
        struct ExtendedLimit {
            basic: BasicLimit,
            io: IoCounters,
            process_memory_limit: usize,
            job_memory_limit: usize,
            peak_process_memory_used: usize,
            peak_job_memory_used: usize,
        }
        const JOB_OBJECT_EXTENDED_LIMIT: i32 = 9;
        const KILL_ON_JOB_CLOSE: u32 = 0x2000;
        unsafe {
            let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if job.is_null() {
                return None;
            }
            let info = ExtendedLimit {
                basic: BasicLimit {
                    per_process_user_time: 0,
                    per_job_user_time: 0,
                    limit_flags: KILL_ON_JOB_CLOSE,
                    min_ws: 0,
                    max_ws: 0,
                    active_process_limit: 0,
                    affinity: 0,
                    priority_class: 0,
                    scheduling_class: 0,
                },
                io: IoCounters {
                    read_operation_count: 0,
                    write_operation_count: 0,
                    other_operation_count: 0,
                    read_transfer_count: 0,
                    write_transfer_count: 0,
                    other_transfer_count: 0,
                },
                process_memory_limit: 0,
                job_memory_limit: 0,
                peak_process_memory_used: 0,
                peak_job_memory_used: 0,
            };
            if SetInformationJobObject(
                job,
                JOB_OBJECT_EXTENDED_LIMIT,
                &info as *const ExtendedLimit as *const core::ffi::c_void,
                std::mem::size_of::<ExtendedLimit>() as u32,
            ) == 0
            {
                CloseHandle(job);
                return None;
            }
            if AssignProcessToJobObject(job, child.as_raw_handle()) == 0 {
                CloseHandle(job);
                return None;
            }
            Some(Self(job))
        }
    }
}

#[cfg(windows)]
impl Drop for KillOnDropJob {
    fn drop(&mut self) {
        #[link(name = "kernel32")]
        extern "system" {
            fn CloseHandle(handle: *mut core::ffi::c_void) -> i32;
        }
        unsafe {
            CloseHandle(self.0);
        }
    }
}

#[cfg(windows)]
pub(crate) fn assign_kill_job(child: &std::process::Child) -> Option<KillOnDropJob> {
    KillOnDropJob::assign(child)
}

#[cfg(not(windows))]
pub(crate) fn assign_kill_job(_child: &std::process::Child) -> Option<()> {
    None
}

pub const BUILTIN_7Z_SUPPORTS_MHE: bool = true;

#[allow(dead_code)]
pub fn pack_7z_builtin<W: Write + Seek>(
    sink: W,
    files: &[(String, &Path)],
    store: bool,
    password: Option<&str>,
    encrypt_headers: bool,
) -> Result<W, String> {
    if encrypt_headers && password.is_none() {
        return Err("header encryption requires an AES method".into());
    }
    let mut writer = ArchiveWriter::new(sink).map_err(|e| e.to_string())?;
    writer.set_encrypt_header(encrypt_headers);
    let mut methods: Vec<EncoderConfiguration> = Vec::new();
    if let Some(password) = password {
        methods.push(AesEncoderOptions::new(Password::from(password)).into());
    }
    if store {
        methods.push(EncoderConfiguration::new(EncoderMethod::COPY));
    } else {
        methods.push(Lzma2Options::from_level(3).into());
    }
    writer.set_content_methods(methods);
    for (name, path) in files {
        let mut entry = ArchiveEntry::from_path(path, name.clone());
        if let Ok(meta) = std::fs::metadata(path) {
            entry.size = meta.len();
        }
        let file = File::open(path).map_err(|e| e.to_string())?;
        writer
            .push_archive_entry(entry, Some(file))
            .map_err(|e| e.to_string())?;
    }
    writer.finish().map_err(|e| e.to_string())
}

#[allow(dead_code, clippy::too_many_arguments)]
pub fn pack_7z_external(
    exe: &str,
    stage: &Path,
    files: &[(String, &Path)],
    out_path: &Path,
    password: Option<&str>,
    encrypt_headers: bool,
    store: bool,
    cancel: &AtomicBool,
) -> Result<(), String> {
    let list_path = stage.join("7z-list.txt");
    let mut list = String::new();
    for (_name, path) in files {
        list.push_str(&path.to_string_lossy());
        list.push('\n');
    }
    std::fs::write(&list_path, list).map_err(|e| e.to_string())?;
    let mut args = vec![
        "a".to_string(),
        "-bd".to_string(),
        "-y".to_string(),
        "-scsUTF-8".to_string(),
        "-t7z".to_string(),
    ];
    if store {
        args.push("-mx=0".to_string());
    }
    if encrypt_headers {
        args.push("-mhe=on".to_string());
    }
    if password.is_some() {
        args.push("-p".to_string());
    }
    args.push(out_path.to_string_lossy().into_owned());
    args.push(format!("-i@{}", list_path.display()));
    args.push("--".to_string());
    let mut cmd = new_7z_command(exe);
    cmd.args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| e.to_string())?;
    let _job = assign_kill_job(&child);
    if let Some(password) = password {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = writeln!(stdin, "{password}");
        }
    }
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let out_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stdout {
            let _ = io::copy(&mut pipe, &mut buf);
        }
        String::from_utf8_lossy(&buf).into_owned()
    });
    let err_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stderr {
            let _ = io::copy(&mut pipe, &mut buf);
        }
        String::from_utf8_lossy(&buf).into_owned()
    });
    let status = loop {
        if cancel.load(Ordering::Relaxed) {
            stop_child(&mut child);
            let _ = child.wait();
            return Err("cancelled".to_string());
        }
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => thread::sleep(Duration::from_millis(30)),
            Err(err) => return Err(err.to_string()),
        }
    };
    let stdout = out_handle.join().unwrap_or_default();
    let stderr = err_handle.join().unwrap_or_default();
    let stdout = crate::vault::scrub_secret(&stdout, password);
    let stderr = crate::vault::scrub_secret(&stderr, password);
    if status.success() {
        Ok(())
    } else {
        Err(format!("7z failed\n{stdout}\n{stderr}"))
    }
}

#[cfg(all(test, unix))]
mod external_cleanup_tests {
    use super::extract_with_external_7z;
    use crate::models::{ArchiveJob, ExtractError, FileProbe, UiMessage};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Instant;

    fn probe(path: PathBuf) -> FileProbe {
        FileProbe {
            path,
            size: 4,
            claimed_ext: "7z".into(),
            mtime: 0.0,
            quick_hash: "x".into(),
            cover_format: None,
            detected_format: Some("7z".into()),
            archive_offset: 0,
            is_polyglot: false,
            missing_pk_prefix: false,
            has_zip_eocd: false,
            eocd_file_offset: None,
            eocd_cd_size: None,
            eocd_cd_offset: None,
            eocd_zip64_offset: None,
            eocd_disk_number: 0,
            eocd_cd_start_disk: 0,
            seven_zip_expected_total: None,
            rar_is_volume: false,
            rar_volume_number: None,
            host_url: None,
            motw_raw: None,
        }
    }

    fn job(path: PathBuf) -> ArchiveJob {
        ArchiveJob {
            job_id: "j".into(),
            title: "arc.7z".into(),
            parts: vec![probe(path)],
            archive_format: Some("7z".into()),
            archive_offset: 0,
            total_bytes: 4,
            expected_total_bytes: None,
            kind: "single".into(),
            missing_pk_prefix: false,
            status: "ready".into(),
            status_message: UiMessage::default(),
            order_confidence: "high".into(),
            header_encrypted: false,
            matched_password: None,
            matched_password_label: None,
            detected_encoding: "auto".into(),
            selected_encoding: "auto".into(),
            members: Vec::new(),
            warning_messages: Vec::new(),
            output_dir: None,
            created_paths: Vec::new(),
            progress: 0,
            depth: 0,
            parent_title: None,
            backend: "7z".into(),
            nested_reports: Vec::new(),
            followup_jobs: Vec::new(),
        }
    }

    fn leftovers(dir: &Path) -> Vec<String> {
        let mut found = Vec::new();
        fn walk(dir: &Path, found: &mut Vec<String>) {
            let Ok(rd) = fs::read_dir(dir) else {
                return;
            };
            for entry in rd.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                let path = entry.path();
                if name.contains("unveilzip_7zraw") || name.contains("unveilzip_vol") {
                    found.push(path.to_string_lossy().into_owned());
                }
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    continue;
                };
                if meta.is_dir() && !meta.file_type().is_symlink() {
                    walk(&path, found);
                }
            }
        }
        walk(dir, &mut found);
        found
    }

    #[test]
    fn copy_and_spawn_failure_remove_external_staging() {
        let dir =
            std::env::temp_dir().join(format!("unveil_7zclean_{}", crate::models::new_id("z")));
        fs::create_dir_all(&dir).unwrap();
        let src = dir.join("arc.bin");
        fs::write(&src, b"data").unwrap();
        let missing = job(src.clone());
        fs::remove_file(&src).unwrap();
        let stage = dir.join("stage");
        fs::create_dir_all(&stage).unwrap();
        let settings = crate::models::EngineSettings::default();
        let cancel = AtomicBool::new(false);
        let err = extract_with_external_7z(
            "7z",
            &missing,
            &stage,
            None,
            &settings,
            None,
            &cancel,
            None,
            &mut |_| {},
        );
        assert!(err.is_err());
        assert!(leftovers(&dir).is_empty(), "{:?}", leftovers(&dir));

        fs::write(&src, b"data").unwrap();
        let spawned = job(src);
        let err = extract_with_external_7z(
            dir.join("missing-7z").to_str().unwrap(),
            &spawned,
            &stage,
            None,
            &settings,
            None,
            &cancel,
            None,
            &mut |_| {},
        );
        assert!(matches!(err, Err(ExtractError::Engine(_))));
        assert!(leftovers(&dir).is_empty(), "{:?}", leftovers(&dir));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cancel_during_external_7z_does_not_hang_and_stays_indeterminate() {
        let dir =
            std::env::temp_dir().join(format!("unveil_7zcancel_{}", crate::models::new_id("z")));
        fs::create_dir_all(&dir).unwrap();
        let src = dir.join("arc.bin");
        fs::write(&src, b"data").unwrap();
        let script = dir.join("sleep7z.sh");
        fs::write(&script, "#!/bin/sh\nexec sleep 30\n").unwrap();
        let mut perm = fs::metadata(&script).unwrap().permissions();
        perm.set_mode(0o755);
        fs::set_permissions(&script, perm).unwrap();
        let stage = dir.join("stage");
        fs::create_dir_all(&stage).unwrap();
        let settings = crate::models::EngineSettings::default();
        let cancel = AtomicBool::new(false);
        let mut saw_marquee = false;
        let started = Instant::now();
        let err = extract_with_external_7z(
            script.to_str().unwrap(),
            &job(src),
            &stage,
            None,
            &settings,
            None,
            &cancel,
            None,
            &mut |progress| {
                if progress.indeterminate {
                    saw_marquee = true;
                    cancel.store(true, Ordering::Relaxed);
                }
            },
        );
        assert!(started.elapsed().as_secs() < 5, "wait hung");
        assert!(matches!(err, Err(ExtractError::Cancelled)));
        assert!(saw_marquee);
        assert!(leftovers(&dir).is_empty(), "{:?}", leftovers(&dir));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn external_7z_keeps_user_file_outside_owned_dir() {
        let dir =
            std::env::temp_dir().join(format!("unveil_7zuser_{}", crate::models::new_id("z")));
        fs::create_dir_all(&dir).unwrap();
        let already = dir.join("already_there.txt");
        fs::write(&already, b"keep-me").unwrap();
        let landed = dir.join("landed_while_extracting.txt");
        let downloaded = dir.join("browser_download.txt");
        let src = dir.join("arc.bin");
        fs::write(&src, b"data").unwrap();
        let script = dir.join("stand-in.sh");
        let download_path = downloaded.display().to_string();
        fs::write(
            &script,
            format!(
                "#!/bin/sh\n\
out=\n\
for a in \"$@\"; do\n\
  case \"$a\" in\n\
    -o*) out=${{a#-o}} ;;\n\
  esac\n\
done\n\
if [ -z \"$out\" ]; then\n\
  echo missing -o >&2\n\
  exit 1\n\
fi\n\
mkdir -p \"$out\"\n\
printf 'ok' > \"$out/ok.txt\"\n\
printf 'escaped' > \"$out/../pre_sanitize_escape.txt\"\n\
printf 'download' > '{download_path}'\n\
exit 0\n"
            ),
        )
        .unwrap();
        let mut perm = fs::metadata(&script).unwrap().permissions();
        perm.set_mode(0o755);
        fs::set_permissions(&script, perm).unwrap();
        let stage = dir.join("stage");
        fs::create_dir_all(&stage).unwrap();
        let settings = crate::models::EngineSettings::default();
        let cancel = AtomicBool::new(false);
        let walked = extract_with_external_7z(
            script.to_str().unwrap(),
            &job(src),
            &stage,
            None,
            &settings,
            None,
            &cancel,
            None,
            &mut |_| {
                fs::write(&landed, b"keep").unwrap();
            },
        );
        let created = walked.expect("stand-in exited 0").0;
        assert!(
            created.iter().any(|path| path.ends_with("ok.txt")),
            "walk did not keep ok.txt: {created:?}"
        );
        assert_eq!(fs::read(stage.join("ok.txt")).unwrap(), b"ok");
        assert_eq!(fs::read(&already).unwrap(), b"keep-me");
        assert_eq!(
            fs::read(&landed).unwrap(),
            b"keep",
            "user file created during extraction was deleted: {}",
            landed.display()
        );
        assert_eq!(fs::read(&downloaded).unwrap(), b"download");
        assert!(
            !dir.join("pre_sanitize_escape.txt").exists(),
            "escape file was written outside the owned directory"
        );
        assert!(
            leftovers(&dir).is_empty(),
            "owned directory leaked: {:?}",
            leftovers(&dir)
        );
        println!("kept user file {}", landed.display());
        let _ = fs::remove_dir_all(&dir);
    }
}
