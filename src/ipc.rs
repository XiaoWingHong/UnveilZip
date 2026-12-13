use crate::win32::{sibling_lock_path, CrossProcessLock};
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Serialize, Deserialize)]
struct LockInfo {
    port: u16,
    token: String,
}

#[derive(Serialize, Deserialize)]
struct IpcMessage {
    token: String,
    paths: Vec<String>,
}

pub struct SingleInstanceIpc {
    lock_path: PathBuf,
    stop: Arc<AtomicBool>,
}

impl SingleInstanceIpc {
    pub fn try_forward(lock_path: &Path, paths: &[String]) -> bool {
        let Ok(raw) = std::fs::read_to_string(lock_path) else {
            return false;
        };
        let Ok(info) = serde_json::from_str::<LockInfo>(&raw) else {
            return false;
        };
        let addr = SocketAddr::from(([127, 0, 0, 1], info.port));
        let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(250)) else {
            let _ = std::fs::remove_file(lock_path);
            return false;
        };
        let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
        let msg = IpcMessage {
            token: info.token,
            paths: paths.to_vec(),
        };
        if let Ok(payload) = serde_json::to_vec(&msg) {
            if stream.write_all(&payload).is_ok() {
                return true;
            }
        }
        false
    }

    pub fn start<F>(lock_path: PathBuf, on_batch: F) -> Self
    where
        F: Fn(Vec<String>) + Send + Sync + 'static,
    {
        let stop = Arc::new(AtomicBool::new(false));
        if let Some(parent) = lock_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
            return Self { lock_path, stop };
        };
        let _ = listener.set_nonblocking(true);
        let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
        let token: String = (0..16)
            .map(|_| format!("{:02x}", rand::thread_rng().gen::<u8>()))
            .collect();
        let info = LockInfo {
            port,
            token: token.clone(),
        };
        if let Ok(raw) = serde_json::to_string(&info) {
            let _ = std::fs::write(&lock_path, raw);
        }

        let stop_flag = stop.clone();
        let pending: Arc<Mutex<(Vec<String>, Option<Instant>)>> =
            Arc::new(Mutex::new((Vec::new(), None)));
        let cb = Arc::new(on_batch);

        std::thread::Builder::new()
            .name("unveil-ipc".to_string())
            .spawn(move || {
                while !stop_flag.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            // Accept copies the listener's nonblocking mode. On Windows
                            // that makes the following read return WouldBlock.
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_millis(400)));
                            let mut buf = Vec::new();
                            if stream.take(1024 * 1024).read_to_end(&mut buf).is_ok() {
                                if let Ok(msg) = serde_json::from_slice::<IpcMessage>(&buf) {
                                    if constant_time_eq(msg.token.as_bytes(), token.as_bytes()) {
                                        let mut g =
                                            pending.lock().unwrap_or_else(|e| e.into_inner());
                                        g.0.extend(msg.paths);
                                        g.1 = Some(Instant::now());
                                    }
                                }
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            let flush_batch = {
                                let mut g = pending.lock().unwrap_or_else(|e| e.into_inner());
                                if g.1
                                    .is_some_and(|t| t.elapsed() >= Duration::from_millis(350))
                                {
                                    g.1 = None;
                                    Some(std::mem::take(&mut g.0))
                                } else {
                                    None
                                }
                            };
                            if let Some(batch) = flush_batch {
                                cb(batch);
                            }
                            std::thread::sleep(Duration::from_millis(50));
                        }
                        Err(_) => std::thread::sleep(Duration::from_millis(100)),
                    }
                }
            })
            .ok();

        Self { lock_path, stop }
    }

    pub fn shutdown(&self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = std::fs::remove_file(&self.lock_path);
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum BatchRole {
    Leader(Vec<String>),
    Follower,
}

/// How long the leader keeps accepting after the debounce deadline so a
/// follower that connects as the window closes is still stored and ACKed.
const POST_DEBOUNCE_DRAIN: Duration = Duration::from_millis(250);

/// Coalesce Explorer's one-process-per-file launches.
/// The exclusive lock is a sibling of `info_path`. The JSON payload is not
/// locked, so a Windows `LockFileEx` cannot hide it from followers.
/// This is not `instance.json`, so an open GUI cannot take the job.
pub fn coalesce_batch(info_path: &Path, paths: &[String], debounce: Duration) -> BatchRole {
    let guard = sibling_lock_path(info_path);
    match CrossProcessLock::try_acquire(&guard) {
        Ok(Some(lock)) => lead_batch(lock, info_path, paths, debounce),
        Ok(None) => follow_batch(info_path, paths),
        Err(_) => BatchRole::Leader(paths.to_vec()),
    }
}

fn lead_batch(
    _lock: CrossProcessLock,
    info_path: &Path,
    paths: &[String],
    debounce: Duration,
) -> BatchRole {
    let listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(listener) => listener,
        Err(_) => return BatchRole::Leader(paths.to_vec()),
    };
    let _ = listener.set_nonblocking(true);
    let port = listener.local_addr().map(|addr| addr.port()).unwrap_or(0);
    let token: String = (0..16)
        .map(|_| format!("{:02x}", rand::thread_rng().gen::<u8>()))
        .collect();
    let info = LockInfo {
        port,
        token: token.clone(),
    };
    if let Ok(raw) = serde_json::to_vec(&info) {
        if std::fs::write(info_path, raw).is_err() {
            return BatchRole::Leader(paths.to_vec());
        }
    }

    let mut all = paths.to_vec();
    let started = Instant::now();
    let mut deadline = started + debounce;
    let mut draining = false;
    while started.elapsed() < Duration::from_secs(2) {
        let timed_out = Instant::now() >= deadline;
        match listener.accept() {
            Ok((mut stream, _)) => {
                if accept_follower(&mut stream, &token, &mut all) && !timed_out && !draining {
                    deadline = Instant::now() + debounce;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                if timed_out {
                    if !draining {
                        draining = true;
                        deadline = Instant::now() + POST_DEBOUNCE_DRAIN;
                        continue;
                    }
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                if timed_out && draining {
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
        }
    }
    // Connections already sitting in the accept queue.
    while let Ok((mut stream, _)) = listener.accept() {
        let _ = accept_follower(&mut stream, &token, &mut all);
    }
    let _ = std::fs::remove_file(info_path);
    BatchRole::Leader(all)
}

fn accept_follower(stream: &mut TcpStream, token: &str, all: &mut Vec<String>) -> bool {
    // Accept copies the listener's nonblocking mode. On Windows that makes
    // read_to_end return WouldBlock, the leader stores nothing, and the
    // follower times out and becomes its own leader.
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_nodelay(true);
    let Some(msg) = read_ipc(stream) else {
        return false;
    };
    if !constant_time_eq(msg.token.as_bytes(), token.as_bytes()) {
        return false;
    }
    all.extend(msg.paths);
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    let _ = stream.write_all(&[1u8]);
    let _ = stream.flush();
    true
}

fn follow_batch(info_path: &Path, paths: &[String]) -> BatchRole {
    let started = Instant::now();
    while started.elapsed() < Duration::from_millis(1500) {
        if let Ok(raw) = std::fs::read_to_string(info_path) {
            if let Ok(info) = serde_json::from_str::<LockInfo>(&raw) {
                if info.port != 0 && forward_paths(&info, paths) {
                    return BatchRole::Follower;
                }
            }
        }
        thread::sleep(Duration::from_millis(15));
    }
    BatchRole::Leader(paths.to_vec())
}

fn read_ipc(stream: &mut TcpStream) -> Option<IpcMessage> {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(800)));
    let mut buf = Vec::new();
    Read::by_ref(stream)
        .take(1024 * 1024)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.is_empty() {
        return None;
    }
    serde_json::from_slice(&buf).ok()
}

fn forward_paths(info: &LockInfo, paths: &[String]) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], info.port));
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(250)) else {
        return false;
    };
    let _ = stream.set_nodelay(true);
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    let _ = stream.set_read_timeout(Some(Duration::from_millis(800)));
    let msg = IpcMessage {
        token: info.token.clone(),
        paths: paths.to_vec(),
    };
    let Ok(payload) = serde_json::to_vec(&msg) else {
        return false;
    };
    if stream.write_all(&payload).is_err() {
        return false;
    }
    if stream.shutdown(std::net::Shutdown::Write).is_err() {
        return false;
    }
    let mut ack = [0u8; 1];
    match stream.read_exact(&mut ack) {
        Ok(()) => ack[0] == 1,
        Err(_) => false,
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::{coalesce_batch, BatchRole};
    use std::sync::{Arc, Barrier};
    use std::thread;
    use std::time::{Duration, Instant};

    #[test]
    fn batch_coalesce_on_custom_lock_file() {
        let dir = std::env::temp_dir().join(format!("unveil_batch_{}", crate::models::new_id("b")));
        std::fs::create_dir_all(&dir).unwrap();
        let lock = dir.join("shell-batch-extract-here.json");
        let barrier = Arc::new(Barrier::new(2));
        let spawn = |name: &str, barrier: Arc<Barrier>, lock: std::path::PathBuf| {
            let name = name.to_string();
            thread::spawn(move || {
                barrier.wait();
                coalesce_batch(&lock, &[name], Duration::from_millis(150))
            })
        };
        let first = spawn("a.zip", Arc::clone(&barrier), lock.clone());
        let second = spawn("b.zip", barrier, lock);
        let left = first.join().unwrap();
        let right = second.join().unwrap();
        let leader = match (left, right) {
            (BatchRole::Leader(paths), BatchRole::Follower)
            | (BatchRole::Follower, BatchRole::Leader(paths)) => paths,
            other => panic!("expected one leader and one follower, got {other:?}"),
        };
        assert!(leader.iter().any(|p| p == "a.zip"), "{leader:?}");
        assert!(leader.iter().any(|p| p == "b.zip"), "{leader:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn late_joiner_still_reaches_the_leader() {
        let dir = std::env::temp_dir().join(format!("unveil_late_{}", crate::models::new_id("b")));
        std::fs::create_dir_all(&dir).unwrap();
        let lock = dir.join("shell-batch-extract-here.json");
        let debounce = Duration::from_millis(200);
        let leader_lock = lock.clone();
        let leader =
            thread::spawn(move || coalesce_batch(&leader_lock, &["a.zip".to_string()], debounce));
        let waited = Instant::now();
        while waited.elapsed() < Duration::from_secs(2) {
            if std::fs::read_to_string(&lock)
                .ok()
                .is_some_and(|raw| raw.contains("port"))
            {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        assert!(
            std::fs::read_to_string(&lock)
                .ok()
                .is_some_and(|raw| raw.contains("port")),
            "leader never published a port"
        );
        // A naive leader that returns at `debounce` without draining or waiting
        // for an ACK has already dropped the listener by this point.
        thread::sleep(debounce + Duration::from_millis(80));
        let follower_lock = lock.clone();
        let follower =
            thread::spawn(move || coalesce_batch(&follower_lock, &["b.zip".to_string()], debounce));
        let left = leader.join().unwrap();
        let right = follower.join().unwrap();
        let leader_paths = match (left, right) {
            (BatchRole::Leader(paths), BatchRole::Follower)
            | (BatchRole::Follower, BatchRole::Leader(paths)) => paths,
            other => panic!("expected one leader and one follower, got {other:?}"),
        };
        assert!(
            leader_paths.iter().any(|p| p == "a.zip"),
            "{leader_paths:?}"
        );
        assert!(
            leader_paths.iter().any(|p| p == "b.zip"),
            "{leader_paths:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
