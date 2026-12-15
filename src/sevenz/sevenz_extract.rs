use super::{
    classify_error, entry_is_symlink, open_archive, output_limit_error, sanitize_member_relpath,
    unsupported_method, Builtin7zExtractFail, PROGRESS_BYTES, PROGRESS_INTERVAL,
};
use crate::detector::ExtractSniff;
use crate::models::{
    member_is_selected, ArchiveJob, EngineSettings, ExtractProgress, MemberSelector,
};
use crate::win32::{long_path, write_zone_identifier};
use sevenz_turbo::{Archive, ArchiveEntry, Error, Password};
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

struct OutGuard<'a> {
    file: Option<File>,
    cancel: &'a AtomicBool,
    settings: &'a EngineSettings,
    total_compressed: u64,
    written: &'a Cell<u64>,
    sniff: Option<&'a mut ExtractSniff>,
    name: &'a str,
    completed: usize,
    total_entries: usize,
    total_bytes: u64,
    progress_mark: u64,
    progress_at: Instant,
    on_progress: &'a mut dyn FnMut(&ExtractProgress),
    bomb: &'a RefCell<Option<String>>,
    cancelled: &'a Cell<bool>,
}

impl OutGuard<'_> {
    fn emit(&mut self, force: bool) {
        let written = self.written.get();
        let due = force
            || written.saturating_sub(self.progress_mark) >= PROGRESS_BYTES
            || self.progress_at.elapsed() >= PROGRESS_INTERVAL;
        if !due {
            return;
        }
        self.progress_mark = written;
        self.progress_at = Instant::now();
        let percent = written
            .saturating_mul(100)
            .checked_div(self.total_bytes)
            .or_else(|| {
                (self.completed as u64)
                    .saturating_mul(100)
                    .checked_div(self.total_entries as u64)
            })
            .map(|value| value.min(100) as u8)
            .unwrap_or(0);
        (self.on_progress)(&ExtractProgress {
            percent,
            current_entry: self.name.to_string(),
            completed_entries: self.completed,
            total_entries: self.total_entries,
            written_bytes: written,
            total_bytes: self.total_bytes,
            indeterminate: false,
            stage_label: None,
            stage_index: None,
            stage_total: None,
        });
    }
}

impl Write for OutGuard<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.cancel.load(Ordering::Relaxed) {
            self.cancelled.set(true);
            // `Write::write_all` retries `Interrupted` forever. `Other` stops it.
            return Err(io::Error::other("cancelled"));
        }
        let next = self.written.get().saturating_add(buf.len() as u64);
        if let Some(msg) = output_limit_error(next, self.total_compressed, self.settings) {
            *self.bomb.borrow_mut() = Some(msg);
            return Err(io::Error::new(io::ErrorKind::InvalidData, "output limit"));
        }
        if let Some(sniff) = self.sniff.as_mut() {
            sniff.push(buf);
        }
        if let Some(file) = self.file.as_mut() {
            file.write_all(buf)?;
        }
        self.written.set(next);
        self.emit(false);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some(file) = self.file.as_mut() {
            file.flush()?;
        }
        Ok(())
    }
}

fn block_packed(archive: &Archive, index: usize) -> u64 {
    let starts = archive.stream_map.block_first_pack_stream_index();
    let start = starts.get(index).copied().unwrap_or(0);
    let end = starts
        .get(index + 1)
        .copied()
        .unwrap_or(archive.pack_sizes().len());
    archive
        .pack_sizes()
        .get(start..end)
        .map(|sizes| sizes.iter().sum())
        .unwrap_or(0)
}

fn choose_threads(archive: &Archive, sequential: bool) -> u32 {
    if sequential || archive.blocks.is_empty() {
        return 1;
    }
    let cap = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(1)
        .clamp(1, 16);
    if archive.blocks.len() != 1 {
        return cap;
    }
    let unpack = archive.blocks[0].get_unpack_size();
    let pack = block_packed(archive, 0);
    if u128::from(pack) * 100 >= u128::from(unpack) * 95 {
        1
    } else {
        cap
    }
}

fn duplicate_outputs(archive: &Archive, settings: &EngineSettings) -> bool {
    let mut seen = HashSet::new();
    for entry in &archive.files {
        if entry.is_anti_item {
            continue;
        }
        let Some(rel) = sanitize_member_relpath(entry.name(), settings.block_zip_slip).0 else {
            continue;
        };
        if !seen.insert(rel) {
            return true;
        }
    }
    false
}

fn map_open_error(err: Error) -> Builtin7zExtractFail {
    let msg = err.to_string();
    let (_, unsupported) = classify_error(&err);
    if unsupported || is_method_unsupported(&msg) {
        Builtin7zExtractFail::Unsupported(msg)
    } else {
        Builtin7zExtractFail::Engine(msg)
    }
}

fn is_method_unsupported(msg: &str) -> bool {
    let low = msg.to_ascii_lowercase();
    low.contains("unsupported") || low.contains("unknown method")
}

/// `for_each_entries_direct` keeps decoding later blocks after `Ok(false)`.
/// Cancel and the zip-bomb guard have to come back as `Err` so workers stop
/// and the rest of a solid block is not decompressed.
fn abort_extract(
    cancel: &AtomicBool,
    cancelled: &Cell<bool>,
    bomb: &RefCell<Option<String>>,
) -> Result<(), Error> {
    if cancelled.get() || cancel.load(Ordering::Relaxed) {
        cancelled.set(true);
        return Err(Error::Cancelled);
    }
    if bomb.borrow().is_some() {
        return Err(Error::Other(std::borrow::Cow::Borrowed("output limit")));
    }
    Ok(())
}

fn entry_chosen(selected: Option<&[MemberSelector]>, index: Option<usize>) -> bool {
    match (selected, index) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(list), Some(i)) => member_is_selected(Some(list), i),
    }
}

/// Index of `entry` inside the archive file table. The walk passes a reference
/// into that table, so the address is the archive index rather than the order
/// the callback happens to run.
pub(crate) fn archive_entry_index(
    start: *const ArchiveEntry,
    len: usize,
    entry: &ArchiveEntry,
) -> Option<usize> {
    if start.is_null() || len == 0 {
        return None;
    }
    let offset = unsafe { (entry as *const ArchiveEntry).offset_from(start) };
    if offset < 0 {
        return None;
    }
    let index = offset as usize;
    (index < len).then_some(index)
}

fn collision_key(rel: &Path) -> String {
    // NTFS folds Unicode case, not just ASCII. `Über.dat` and `über.dat`
    // overwrite one file; the keys have to match or the first path stays
    // proven-plain and the nested pass skips the directory.
    rel.components()
        .map(|component| component.as_os_str().to_string_lossy().to_uppercase())
        .collect::<Vec<_>>()
        .join("/")
}

/// A later entry that lands on the same sanitized path (including a
/// case-insensitive collision) must not stay in the proven-plain set, or
/// `run_nested_pass` skips the directory that now holds the nested archive.
fn note_extracted_path(
    clean: &mut HashSet<PathBuf>,
    index: &mut HashMap<String, PathBuf>,
    tainted: &mut HashSet<String>,
    rel: PathBuf,
    plain: bool,
) {
    let key = collision_key(&rel);
    if tainted.contains(&key) {
        return;
    }
    if let Some(prev) = index.remove(&key) {
        clean.remove(&prev);
        tainted.insert(key);
        return;
    }
    if plain {
        index.insert(key, rel.clone());
        clean.insert(rel);
    } else {
        tainted.insert(key);
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn extract_7z_builtin(
    job: &ArchiveJob,
    stage_dir: &Path,
    password: Option<&str>,
    settings: &EngineSettings,
    motw_raw: Option<&str>,
    cancel: &AtomicBool,
    selected: Option<&[MemberSelector]>,
    on_progress: &mut dyn FnMut(&ExtractProgress),
) -> Result<(Vec<PathBuf>, usize, HashSet<PathBuf>), Builtin7zExtractFail> {
    let password = password.map(Password::from).unwrap_or_else(Password::empty);
    let mut reader = open_archive(job, password).map_err(map_open_error)?;
    if let Some(msg) = unsupported_method(reader.archive()) {
        return Err(Builtin7zExtractFail::Unsupported(msg));
    }
    let threads = choose_threads(
        reader.archive(),
        duplicate_outputs(reader.archive(), settings),
    );
    reader.set_threads(threads);

    let total_entries = reader
        .archive()
        .files
        .iter()
        .filter(|entry| !entry.is_anti_item && !entry.is_directory())
        .count()
        .max(1);
    let listed: u64 = job
        .members
        .iter()
        .filter(|member| !member.is_dir)
        .map(|member| member.uncompressed_size)
        .sum();
    let total_bytes = if listed > 0 {
        listed
    } else {
        reader
            .archive()
            .files
            .iter()
            .filter(|entry| !entry.is_anti_item && !entry.is_directory())
            .map(|entry| entry.size())
            .sum()
    };
    let total_compressed = job
        .parts
        .iter()
        .map(|part| part.size)
        .sum::<u64>()
        .saturating_sub(job.archive_offset)
        .max(1);

    let written = Cell::new(0u64);
    let bomb = RefCell::new(None);
    let cancelled = Cell::new(false);
    let mut created = Vec::new();
    let mut blocked = 0usize;
    let mut completed = 0usize;
    let mut clean = HashSet::new();
    let mut clean_index: HashMap<String, PathBuf> = HashMap::new();
    let mut tainted: HashSet<String> = HashSet::new();

    // `for_each_entries_direct` hands each entry as a reference into
    // `archive.files`, including when folders are decoded out of order.
    // The pointer is the archive index. A counter would follow visit order
    // and would pick the anti-item's neighbor.
    let files_ptr = reader.archive().files.as_ptr();
    let files_len = reader.archive().files.len();
    let decoded = reader.for_each_entries_direct(|entry, src| {
        abort_extract(cancel, &cancelled, &bomb)?;
        let index = archive_entry_index(files_ptr, files_len, entry);
        if entry.is_anti_item || !entry_chosen(selected, index) {
            if entry.has_stream() && entry.size() > 0 {
                let mut guard = OutGuard {
                    file: None,
                    cancel,
                    settings,
                    total_compressed,
                    written: &written,
                    sniff: None,
                    name: entry.name(),
                    completed,
                    total_entries,
                    total_bytes,
                    progress_mark: written.get(),
                    progress_at: Instant::now(),
                    on_progress,
                    bomb: &bomb,
                    cancelled: &cancelled,
                };
                if let Err(err) = sevenz_turbo::EntryRead::write_rest(src, &mut guard) {
                    abort_extract(cancel, &cancelled, &bomb)?;
                    return Err(Error::from(err));
                }
            }
            abort_extract(cancel, &cancelled, &bomb)?;
            return Ok(true);
        }
        let blocked_entry = entry_is_symlink(entry);
        let (rel_opt, escaped, _) = sanitize_member_relpath(entry.name(), settings.block_zip_slip);
        if blocked_entry || rel_opt.is_none() {
            if blocked_entry || (escaped && settings.block_zip_slip) {
                blocked += 1;
            }
            if entry.has_stream() && entry.size() > 0 {
                let mut guard = OutGuard {
                    file: None,
                    cancel,
                    settings,
                    total_compressed,
                    written: &written,
                    sniff: None,
                    name: entry.name(),
                    completed,
                    total_entries,
                    total_bytes,
                    progress_mark: written.get(),
                    progress_at: Instant::now(),
                    on_progress,
                    bomb: &bomb,
                    cancelled: &cancelled,
                };
                if let Err(err) = sevenz_turbo::EntryRead::write_rest(src, &mut guard) {
                    abort_extract(cancel, &cancelled, &bomb)?;
                    return Err(Error::from(err));
                }
            }
            abort_extract(cancel, &cancelled, &bomb)?;
            return Ok(true);
        }
        let Some(rel) = rel_opt else {
            return Ok(true);
        };
        let target = stage_dir.join(&rel);
        let lp = long_path(&target);
        if entry.is_directory() {
            fs::create_dir_all(&lp)?;
            created.push(target);
            return Ok(true);
        }
        if let Some(parent) = lp.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = File::create(&lp)?;
        let mut sniff = ExtractSniff::new(settings.max_polyglot_scan_bytes(), entry.size());
        let mut guard = OutGuard {
            file: Some(file),
            cancel,
            settings,
            total_compressed,
            written: &written,
            sniff: Some(&mut sniff),
            name: entry.name(),
            completed,
            total_entries,
            total_bytes,
            progress_mark: written.get(),
            progress_at: Instant::now(),
            on_progress,
            bomb: &bomb,
            cancelled: &cancelled,
        };
        let n = match sevenz_turbo::EntryRead::write_rest(src, &mut guard) {
            Ok(n) => n,
            Err(err) => {
                abort_extract(cancel, &cancelled, &bomb)?;
                return Err(Error::from(err));
            }
        };
        abort_extract(cancel, &cancelled, &bomb)?;
        if entry.has_stream() && n != entry.size() {
            return Err(Error::ChecksumVerificationFailed);
        }
        completed += 1;
        guard.completed = completed;
        guard.emit(true);
        drop(guard);
        if settings.preserve_motw {
            write_zone_identifier(&target, motw_raw);
        }
        note_extracted_path(
            &mut clean,
            &mut clean_index,
            &mut tainted,
            rel,
            sniff.proven_plain(),
        );
        created.push(target);
        Ok(true)
    });

    if cancelled.get() || cancel.load(Ordering::Relaxed) {
        return Err(Builtin7zExtractFail::Cancelled);
    }
    if let Some(msg) = bomb.into_inner() {
        return Err(Builtin7zExtractFail::Engine(msg));
    }
    if let Err(err) = decoded {
        return Err(map_open_error(err));
    }
    Ok((created, blocked, clean))
}

#[cfg(test)]
mod tests {
    use super::note_extracted_path;
    use std::collections::{HashMap, HashSet};
    use std::path::PathBuf;

    #[test]
    fn unicode_case_collision_drops_proven_plain() {
        let mut clean = HashSet::new();
        let mut index = HashMap::new();
        let mut tainted = HashSet::new();
        note_extracted_path(
            &mut clean,
            &mut index,
            &mut tainted,
            PathBuf::from("Über.dat"),
            true,
        );
        note_extracted_path(
            &mut clean,
            &mut index,
            &mut tainted,
            PathBuf::from("über.dat"),
            false,
        );
        assert!(clean.is_empty());
        note_extracted_path(
            &mut clean,
            &mut index,
            &mut tainted,
            PathBuf::from("Payload.dat"),
            true,
        );
        note_extracted_path(
            &mut clean,
            &mut index,
            &mut tainted,
            PathBuf::from("payload.dat"),
            false,
        );
        assert!(clean.is_empty());
    }
}
