use crate::win32::{
    is_file_locked, normalize_watch_key, replace_file_unique, sibling_lock_path, CrossProcessLock,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const TEMP_EXTS: &[&str] = &["crdownload", "part", "tmp", "download", "partial"];
const IGNORE_TTL_MS: u128 = 90_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct IgnoreEntry {
    key: String,
    size: u64,
    expires_unix_ms: u128,
}

#[allow(dead_code)]
pub fn register_watch_ignores(data_dir: &Path, entries: &[(PathBuf, u64)]) {
    let path = data_dir.join("watch-ignore.json");
    let lock_path = sibling_lock_path(&path);
    let Ok(_lock) = CrossProcessLock::acquire(&lock_path) else {
        return;
    };
    let now = unix_ms();
    let mut kept = load_ignores(&path)
        .into_iter()
        .filter(|e| e.expires_unix_ms > now)
        .collect::<Vec<_>>();
    for (p, size) in entries {
        let key = normalize_watch_key(p);
        kept.retain(|e| e.key != key || e.size != *size);
        kept.push(IgnoreEntry {
            key,
            size: *size,
            expires_unix_ms: now.saturating_add(IGNORE_TTL_MS),
        });
    }
    if let Ok(data) = serde_json::to_vec_pretty(&kept) {
        let _ = replace_file_unique(&path, &data, None);
    }
}

fn load_ignores(path: &Path) -> Vec<IgnoreEntry> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

struct IgnoreSnap {
    mtime: SystemTime,
    len: u64,
    entries: Vec<IgnoreEntry>,
}

#[derive(Clone, Default)]
struct WatchConfig {
    enabled: bool,
    dir: PathBuf,
    debounce: Duration,
}

pub struct FolderWatcher {
    cfg: Arc<Mutex<WatchConfig>>,
    stop: Arc<AtomicBool>,
}

impl FolderWatcher {
    pub fn start<F>(data_dir: PathBuf, on_ready: F) -> Self
    where
        F: Fn(Vec<PathBuf>) + Send + Sync + 'static,
    {
        let cfg = Arc::new(Mutex::new(WatchConfig::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let cfg_t = cfg.clone();
        let stop_t = stop.clone();
        let ignore_path = data_dir.join("watch-ignore.json");

        std::thread::Builder::new()
            .name("unveil-watcher".to_string())
            .spawn(move || {
                let mut active_dir = PathBuf::new();
                let mut seen: HashSet<PathBuf> = HashSet::new();
                let mut pending: HashMap<PathBuf, (u64, Instant)> = HashMap::new();
                let mut ignores = IgnoreSnap {
                    mtime: UNIX_EPOCH,
                    len: 0,
                    entries: Vec::new(),
                };
                while !stop_t.load(Ordering::Relaxed) {
                    refresh_ignores(&ignore_path, &mut ignores);
                    let cur = cfg_t.lock().unwrap_or_else(|e| e.into_inner()).clone();
                    if !cur.enabled || !cur.dir.is_dir() {
                        pending.clear();
                        active_dir.clear();
                        seen.clear();
                        std::thread::sleep(Duration::from_millis(800));
                        continue;
                    }
                    if cur.dir != active_dir {
                        active_dir = cur.dir.clone();
                        seen.clear();
                        pending.clear();
                        if let Ok(rd) = std::fs::read_dir(&active_dir) {
                            for ent in rd.flatten() {
                                let p = ent.path();
                                if p.is_file() {
                                    seen.insert(p);
                                }
                            }
                        }
                        std::thread::sleep(Duration::from_millis(800));
                        continue;
                    }
                    let now = Instant::now();
                    if let Ok(rd) = std::fs::read_dir(&active_dir) {
                        for ent in rd.flatten() {
                            let p = ent.path();
                            if !p.is_file() || seen.contains(&p) {
                                continue;
                            }
                            let is_temp = p
                                .extension()
                                .and_then(|e| e.to_str())
                                .map(|e| TEMP_EXTS.contains(&e.to_lowercase().as_str()))
                                .unwrap_or(false);
                            if is_temp {
                                continue;
                            }
                            let sz = ent.metadata().map(|m| m.len()).unwrap_or(0);
                            pending
                                .entry(p)
                                .and_modify(|(prev_sz, ts)| {
                                    if *prev_sz != sz {
                                        *prev_sz = sz;
                                        *ts = now;
                                    }
                                })
                                .or_insert((sz, now));
                        }
                    }
                    let mut ready = Vec::new();
                    let now_ms = unix_ms();
                    pending.retain(|p, (sz, ts)| {
                        if !p.is_file() {
                            return false;
                        }
                        let key = normalize_watch_key(p);
                        if ignores
                            .entries
                            .iter()
                            .any(|e| e.key == key && e.size == *sz && e.expires_unix_ms > now_ms)
                        {
                            seen.insert(p.clone());
                            return false;
                        }
                        if now.duration_since(*ts) >= cur.debounce && !is_file_locked(p) {
                            seen.insert(p.clone());
                            ready.push(p.clone());
                            return false;
                        }
                        true
                    });
                    if !ready.is_empty() {
                        ready.sort();
                        on_ready(ready);
                    }
                    std::thread::sleep(Duration::from_millis(900));
                }
            })
            .ok();

        Self { cfg, stop }
    }

    pub fn configure(&self, enabled: bool, dir: &str, debounce_sec: f64) {
        let mut g = self.cfg.lock().unwrap_or_else(|e| e.into_inner());
        g.enabled = enabled;
        g.dir = PathBuf::from(dir.trim());
        g.debounce = Duration::from_secs_f64(debounce_sec.clamp(0.5, 30.0));
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn refresh_ignores(path: &Path, snap: &mut IgnoreSnap) {
    let meta = match std::fs::metadata(path) {
        Ok(meta) => meta,
        Err(_) => {
            snap.entries.clear();
            snap.len = 0;
            return;
        }
    };
    let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
    let len = meta.len();
    if snap.mtime == mtime && snap.len == len && !snap.entries.is_empty() {
        return;
    }
    snap.mtime = mtime;
    snap.len = len;
    snap.entries = load_ignores(path);
}
