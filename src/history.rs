use crate::models::{new_id, utc_now_str, HistoryRecord, NestedLayerReport};
use crate::win32::{long_path, replace_file_unique, sibling_lock_path, CrossProcessLock};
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

    pub fn list_recent(&self, limit: usize) -> Vec<HistoryRecord> {
        self.records.iter().take(limit).cloned().collect()
    }

    pub fn undo(&mut self, record_id: &str) -> (bool, usize, Option<HistoryRecord>) {
        let id = record_id.to_string();
        self.update(|records| {
            let Some(rec) = records.iter_mut().find(|r| r.record_id == id) else {
                return (false, 0, None);
            };
            if rec.status == "undone" {
                return (false, 0, Some(rec.clone()));
            }
            if rec.sources_deleted {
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
