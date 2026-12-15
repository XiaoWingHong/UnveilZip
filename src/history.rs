use crate::models::{new_id, utc_now_str, FileDigest, HistoryRecord, NestedLayerReport};
use crate::win32::{
    long_path, long_path_no_follow, remove_regular_file_no_follow, replace_file_unique,
    sibling_lock_path, CrossProcessLock,
};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

pub struct HistoryStore {
    path: PathBuf,
    records: Vec<HistoryRecord>,
}

impl HistoryStore {
    pub fn open(path: &Path) -> Self {
        let records = std::fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str::<Vec<HistoryRecord>>(&s).ok())
            .unwrap_or_default();
        Self {
            path: path.to_path_buf(),
            records,
        }
    }

    fn lock_path(&self) -> PathBuf {
        sibling_lock_path(&self.path)
    }

    /// False when the file is present but cannot be read or parsed. A missing
    /// file is an empty history and is safe to create.
    fn reload(&mut self) -> bool {
        match std::fs::read_to_string(&self.path) {
            Ok(raw) => match serde_json::from_str(&raw) {
                Ok(records) => {
                    self.records = records;
                    true
                }
                Err(_) => false,
            },
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                self.records = Vec::new();
                true
            }
            Err(_) => false,
        }
    }

    fn write_records(&self) {
        if let Ok(data) = serde_json::to_vec_pretty(&self.records) {
            let _ = replace_file_unique(&self.path, &data, None);
        }
    }

    fn update<R>(&mut self, mutate: impl FnOnce(&mut Vec<HistoryRecord>) -> R) -> R {
        let Ok(_lock) = CrossProcessLock::acquire(&self.lock_path()) else {
            return mutate(&mut self.records);
        };
        if !self.reload() {
            return mutate(&mut self.records);
        }
        let out = mutate(&mut self.records);
        self.write_records();
        out
    }

    #[allow(clippy::too_many_arguments)]
    pub fn append(
        &mut self,
        job_id: &str,
        title: &str,
        disguise_label: &str,
        archive_format: &str,
        output_dir: &str,
        source_paths: Vec<String>,
        created_paths: Vec<String>,
        password_label: &str,
        nested_layers: Vec<NestedLayerReport>,
        blocked_count: usize,
        motw_preserved: bool,
        sources_recycled: bool,
        sources_deleted: bool,
        status: &str,
    ) -> HistoryRecord {
        let rec = HistoryRecord {
            record_id: new_id("hist"),
            kind: "extract".to_string(),
            recipe_id: None,
            job_id: job_id.to_string(),
            title: title.to_string(),
            disguise_label: disguise_label.to_string(),
            archive_format: archive_format.to_string(),
            output_dir: output_dir.to_string(),
            source_paths,
            created_paths,
            password_label: password_label.to_string(),
            nested_layers,
            blocked_count,
            motw_preserved,
            sources_recycled,
            sources_deleted,
            overwrote_existing: false,
            created_digests: Vec::new(),
            undo_skipped: 0,
            status: status.to_string(),
            created_utc: utc_now_str(),
        };
        self.update(|records| {
            records.insert(0, rec.clone());
            if records.len() > 250 {
                records.truncate(250);
            }
        });
        rec
    }

    #[allow(dead_code, clippy::too_many_arguments)]
    pub fn append_pack(
        &mut self,
        recipe_id: &str,
        title: &str,
        output_dir: &str,
        source_paths: Vec<String>,
        created_paths: Vec<String>,
        created_digests: Vec<FileDigest>,
        overwrote_existing: bool,
    ) -> HistoryRecord {
        let rec = HistoryRecord {
            record_id: new_id("hist"),
            kind: "pack".to_string(),
            recipe_id: Some(recipe_id.to_string()),
            job_id: String::new(),
            title: title.to_string(),
            disguise_label: String::new(),
            archive_format: String::new(),
            output_dir: output_dir.to_string(),
            source_paths,
            created_paths,
            password_label: String::new(),
            nested_layers: Vec::new(),
            blocked_count: 0,
            motw_preserved: false,
            sources_recycled: false,
            sources_deleted: false,
            overwrote_existing,
            created_digests,
            undo_skipped: 0,
            status: "verified".to_string(),
            created_utc: utc_now_str(),
        };
        self.update(|records| {
            records.insert(0, rec.clone());
            if records.len() > 250 {
                records.truncate(250);
            }
        });
        rec
    }

    pub fn list_recent(&self, limit: usize) -> Vec<HistoryRecord> {
        self.records.iter().take(limit).cloned().collect()
    }

    pub fn undo(&mut self, record_id: &str) -> (bool, usize, Option<HistoryRecord>) {
        let id = record_id.to_string();
        self.update(|records| {
            let Some(rec) = records.iter_mut().find(|r| r.record_id == id) else {
                return (false, 0, None);
            };
            if rec.status == "undone" || rec.sources_deleted || rec.overwrote_existing {
                return (false, 0, Some(rec.clone()));
            }
            if rec.kind == "pack" {
                return (false, 0, Some(rec.clone()));
            }
            let mut paths = rec.created_paths.clone();
            paths.sort_by_key(|p| std::cmp::Reverse(p.len()));
            let mut removed = 0usize;
            for raw in paths {
                let p = long_path(Path::new(&raw));
                if p.is_file() || p.is_symlink() {
                    if std::fs::remove_file(&p).is_ok() {
                        removed += 1;
                    }
                } else if p.is_dir() && std::fs::remove_dir(&p).is_ok() {
                    removed += 1;
                }
            }
            rec.status = "undone".to_string();
            (true, removed, Some(rec.clone()))
        })
    }

    pub fn clear(&mut self) {
        self.update(|records| records.clear());
    }

    /// Step 1 of pack undo. Holds the cross-process lock only while reloading
    /// and copying the record. Hashing happens in `perform_undo_io`.
    #[allow(dead_code)]
    pub fn prepare_undo(&mut self, record_id: &str) -> Result<UndoSnapshot, UndoRefuse> {
        let id = record_id.to_string();
        let Ok(_lock) = CrossProcessLock::acquire(&self.lock_path()) else {
            return Err(UndoRefuse::Lock);
        };
        if !self.reload() {
            return Err(UndoRefuse::Unreadable);
        }
        let Some(rec) = self.records.iter().find(|r| r.record_id == id) else {
            return Err(UndoRefuse::Missing);
        };
        if rec.kind != "pack" {
            return Err(UndoRefuse::NotPack);
        }
        if rec.status == "undone" {
            return Err(UndoRefuse::Undone);
        }
        if rec.sources_deleted {
            return Err(UndoRefuse::SourcesDeleted);
        }
        if rec.overwrote_existing {
            return Err(UndoRefuse::OverwroteExisting);
        }
        if rec.created_digests.is_empty() {
            return Err(UndoRefuse::EmptyDigests);
        }
        Ok(UndoSnapshot {
            record_id: rec.record_id.clone(),
            output_dir: rec.output_dir.clone(),
            created_digests: rec.created_digests.clone(),
        })
    }

    /// Step 3. Re-reads history under the lock and records undone or partial_undo.
    #[allow(dead_code)]
    pub fn finish_undo(
        &mut self,
        record_id: &str,
        io: &UndoIo,
    ) -> (bool, usize, usize, Option<HistoryRecord>) {
        if io.refused_symlink {
            return (false, 0, 0, None);
        }
        let id = record_id.to_string();
        self.update(|records| {
            let Some(rec) = records.iter_mut().find(|r| r.record_id == id) else {
                return (false, 0, 0, None);
            };
            if rec.kind != "pack" || rec.created_digests.is_empty() {
                return (false, 0, 0, Some(rec.clone()));
            }
            let skipped = io.skipped_modified.len();
            rec.undo_skipped = skipped;
            rec.status = if skipped == 0 {
                "undone".to_string()
            } else {
                "partial_undo".to_string()
            };
            (true, io.removed.len(), skipped, Some(rec.clone()))
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndoSnapshot {
    pub record_id: String,
    pub output_dir: String,
    pub created_digests: Vec<FileDigest>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UndoRefuse {
    Lock,
    Unreadable,
    Missing,
    NotPack,
    Undone,
    SourcesDeleted,
    OverwroteExisting,
    EmptyDigests,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UndoIo {
    pub removed: Vec<String>,
    pub skipped_modified: Vec<String>,
    pub refused_symlink: bool,
}

/// Step 2. No history lock. A symlink target refuses the whole undo and
/// deletes nothing. Hash mismatches are left in place.
#[allow(dead_code)]
pub fn perform_undo_io(snap: &UndoSnapshot) -> UndoIo {
    let mut plan: Vec<UndoAction> = Vec::new();
    for digest in &snap.created_digests {
        let path = Path::new(&digest.path);
        let probed = long_path_no_follow(path);
        match std::fs::symlink_metadata(&probed) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                plan.push(UndoAction::Absent(digest.path.clone()));
            }
            Err(_) => plan.push(UndoAction::Skip(digest.path.clone())),
            Ok(meta) if meta.file_type().is_symlink() => {
                return UndoIo {
                    refused_symlink: true,
                    ..UndoIo::default()
                };
            }
            Ok(meta) if !meta.is_file() => plan.push(UndoAction::Skip(digest.path.clone())),
            Ok(meta) => {
                let hash = file_sha256(&probed);
                let same =
                    meta.len() == digest.size && hash.as_deref() == Some(digest.sha256.as_str());
                if same {
                    plan.push(UndoAction::Delete(digest.path.clone()));
                } else {
                    plan.push(UndoAction::Skip(digest.path.clone()));
                }
            }
        }
    }
    let mut io = UndoIo::default();
    let mut parents = Vec::new();
    for action in plan {
        match action {
            UndoAction::Delete(path) => {
                if remove_regular_file_no_follow(Path::new(&path)).is_ok() {
                    if let Some(parent) = Path::new(&path).parent() {
                        parents.push(parent.to_path_buf());
                    }
                    io.removed.push(path);
                } else {
                    io.skipped_modified.push(path);
                }
            }
            UndoAction::Absent(path) => io.removed.push(path),
            UndoAction::Skip(path) => io.skipped_modified.push(path),
        }
    }
    let output = Path::new(&snap.output_dir);
    for parent in parents {
        if parent == output {
            continue;
        }
        if parent.starts_with(output) && dir_is_empty(&parent) {
            let _ = std::fs::remove_dir(&parent);
        }
    }
    io
}

enum UndoAction {
    Delete(String),
    Absent(String),
    Skip(String),
}

fn dir_is_empty(path: &Path) -> bool {
    std::fs::read_dir(path)
        .map(|mut rd| rd.next().is_none())
        .unwrap_or(false)
}

fn file_sha256(path: &Path) -> Option<String> {
    let mut file = File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(_) => return None,
        }
    }
    Some(
        hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::HistoryStore;
    use std::sync::{Arc, Barrier};
    use std::thread;

    #[test]
    fn concurrent_history_append_keeps_both_records() {
        let dir = std::env::temp_dir().join(format!("unveil_hist_{}", crate::models::new_id("h")));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("history.json");
        let barrier = Arc::new(Barrier::new(2));
        let mut handles = Vec::new();
        for title in ["alpha", "beta"] {
            let path = path.clone();
            let barrier = Arc::clone(&barrier);
            let title = title.to_string();
            handles.push(thread::spawn(move || {
                let mut store = HistoryStore::open(&path);
                barrier.wait();
                store.append(
                    "job",
                    &title,
                    "",
                    "zip",
                    "/out",
                    Vec::new(),
                    Vec::new(),
                    "",
                    Vec::new(),
                    0,
                    false,
                    false,
                    false,
                    "verified",
                );
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        let store = HistoryStore::open(&path);
        let titles: Vec<_> = store.list_recent(10).into_iter().map(|r| r.title).collect();
        assert!(titles.contains(&"alpha".into()), "{titles:?}");
        assert!(titles.contains(&"beta".into()), "{titles:?}");
        for entry in std::fs::read_dir(&dir).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            assert!(!name.ends_with(".tmp"), "temp file left behind: {name}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_history_read_does_not_write_an_empty_file() {
        let dir =
            std::env::temp_dir().join(format!("unveil_histbad_{}", crate::models::new_id("h")));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("history.json");
        let original = b"{not-json";
        std::fs::write(&path, original).unwrap();
        let mut store = HistoryStore::open(&path);
        store.append(
            "job",
            "should-not-land",
            "",
            "zip",
            "/out",
            Vec::new(),
            Vec::new(),
            "",
            Vec::new(),
            0,
            false,
            false,
            false,
            "verified",
        );
        assert_eq!(std::fs::read(&path).unwrap(), original);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_history_without_sources_deleted_deserializes_as_false() {
        let dir =
            std::env::temp_dir().join(format!("unveil_histleg_{}", crate::models::new_id("h")));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("history.json");
        std::fs::write(
            &path,
            r#"[{
                "record_id":"h1","job_id":"j1","title":"old","disguise_label":"",
                "archive_format":"zip","output_dir":"/tmp/out","source_paths":[],
                "created_paths":[],"password_label":"","nested_layers":[],
                "blocked_count":0,"motw_preserved":false,"sources_recycled":true,
                "status":"verified","created_utc":"2020-01-01T00:00:00Z"
            }]"#,
        )
        .unwrap();
        let store = HistoryStore::open(&path);
        let rows = store.list_recent(10);
        assert_eq!(rows.len(), 1);
        assert!(!rows[0].sources_deleted);
        assert!(rows[0].sources_recycled);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn undo_refuses_when_sources_deleted_is_true() {
        let dir =
            std::env::temp_dir().join(format!("unveil_histundo_{}", crate::models::new_id("h")));
        std::fs::create_dir_all(&dir).unwrap();
        let created = dir.join("created.txt");
        std::fs::write(&created, b"keep").unwrap();
        let path = dir.join("history.json");
        let mut store = HistoryStore::open(&path);
        let rec = store.append(
            "job",
            "gone.zip",
            "",
            "zip",
            &dir.to_string_lossy(),
            vec!["gone.zip".to_string()],
            vec![created.to_string_lossy().into_owned()],
            "",
            Vec::new(),
            0,
            false,
            false,
            true,
            "verified",
        );
        let (ok, removed, got) = store.undo(&rec.record_id);
        assert!(!ok);
        assert_eq!(removed, 0);
        let got = got.expect("record returned");
        assert_eq!(got.status, "verified");
        assert!(got.sources_deleted);
        assert_eq!(std::fs::read(&created).unwrap(), b"keep");
        let reloaded = HistoryStore::open(&path);
        let row = &reloaded.list_recent(1)[0];
        assert_eq!(row.status, "verified");
        assert!(row.sources_deleted);
        assert_eq!(std::fs::read(&created).unwrap(), b"keep");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
