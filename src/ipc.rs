use rand::Rng;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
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
