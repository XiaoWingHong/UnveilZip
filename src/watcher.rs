use crate::win32::is_file_locked;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const TEMP_EXTS: &[&str] = &["crdownload", "part", "tmp", "download", "partial"];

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
    pub fn start<F>(on_ready: F) -> Self
    where
        F: Fn(Vec<PathBuf>) + Send + Sync + 'static,
    {
        let cfg = Arc::new(Mutex::new(WatchConfig::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let cfg_t = cfg.clone();
        let stop_t = stop.clone();

        std::thread::Builder::new()
            .name("unveil-watcher".to_string())
            .spawn(move || {
                let mut active_dir = PathBuf::new();
                let mut seen: HashSet<PathBuf> = HashSet::new();
                let mut pending: HashMap<PathBuf, (u64, Instant)> = HashMap::new();
                while !stop_t.load(Ordering::Relaxed) {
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
                    pending.retain(|p, (_sz, ts)| {
                        if !p.is_file() {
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
