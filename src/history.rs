use crate::models::{new_id, utc_now_str, HistoryRecord, NestedLayerReport};
use crate::win32::long_path;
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

    fn save(&self) {
        if let Some(parent) = self.path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(data) = serde_json::to_vec_pretty(&self.records) {
            let tmp = self.path.with_extension("json.tmp");
            if std::fs::write(&tmp, data).is_ok() {
                let _ = std::fs::rename(&tmp, &self.path).or_else(|_| {
                    let _ = std::fs::remove_file(&self.path);
                    std::fs::rename(&tmp, &self.path)
                });
            }
        }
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
            status: status.to_string(),
            created_utc: utc_now_str(),
        };
        self.records.insert(0, rec.clone());
        if self.records.len() > 250 {
            self.records.truncate(250);
        }
        self.save();
        rec
    }

    pub fn list_recent(&self, limit: usize) -> Vec<HistoryRecord> {
        self.records.iter().take(limit).cloned().collect()
    }

    pub fn undo(&mut self, record_id: &str) -> (bool, usize, Option<HistoryRecord>) {
        let Some(rec) = self.records.iter_mut().find(|r| r.record_id == record_id) else {
            return (false, 0, None);
        };
        if rec.status == "undone" {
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
        let out_dir = long_path(Path::new(&rec.output_dir));
        if out_dir.is_dir() {
            let _ = std::fs::remove_dir(&out_dir);
        }
        rec.status = "undone".to_string();
        let snapshot = rec.clone();
        self.save();
        (true, removed, Some(snapshot))
    }

    pub fn clear(&mut self) {
        self.records.clear();
        self.save();
    }
}
