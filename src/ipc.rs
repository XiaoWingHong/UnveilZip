use crate::cli::GuiTab;
use crate::win32::{sibling_lock_path, CrossProcessLock};
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// One framed IPC payload, including the length the reader is allowed to buffer.
pub const MAX_IPC_BYTES: usize = 8 * 1024 * 1024;
const IPC_ACK: &[u8] = b"OK";
const IPC_READ_TIMEOUT: Duration = Duration::from_millis(2_000);

#[derive(Serialize, Deserialize)]
struct LockInfo {
    port: u16,
    token: String,
}

#[derive(Serialize, Deserialize)]
struct IpcMessage {
    token: String,
    paths: Vec<String>,
    #[serde(default)]
    mode: GuiTab,
}

pub struct SingleInstanceIpc {
    lock_path: PathBuf,
    stop: Arc<AtomicBool>,
}

impl SingleInstanceIpc {
    pub fn try_forward(lock_path: &Path, paths: &[String], mode: GuiTab) -> bool {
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
        write_message(&mut stream, &info.token, paths, mode)
    }

    pub fn start<F>(lock_path: PathBuf, on_batch: F) -> Self
    where
        F: Fn(Vec<String>, GuiTab) + Send + Sync + 'static,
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
        let pending: Arc<Mutex<PendingBatch>> = Arc::new(Mutex::new(PendingBatch::default()));
        let cb = Arc::new(on_batch);

        std::thread::Builder::new()
            .name("unveil-ipc".to_string())
            .spawn(move || {
                while !stop_flag.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            // Accept copies the listener's nonblocking mode. On Windows
                            // that makes the following read return WouldBlock.
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_nodelay(true);
                            let _ = stream.set_read_timeout(Some(IPC_READ_TIMEOUT));
                            match read_frame(&mut stream) {
                                Frame::Body(buf) => {
                                    if let Ok(msg) = serde_json::from_slice::<IpcMessage>(&buf) {
                                        if constant_time_eq(msg.token.as_bytes(), token.as_bytes())
                                        {
                                            let flush_now = {
                                                let mut g = pending
                                                    .lock()
                                                    .unwrap_or_else(|e| e.into_inner());
                                                let switched =
                                                    g.mode != msg.mode && !g.paths.is_empty();
                                                let flushed = if switched {
                                                    g.since = None;
                                                    Some((std::mem::take(&mut g.paths), g.mode))
                                                } else {
                                                    None
                                                };
                                                g.mode = msg.mode;
                                                g.paths.extend(msg.paths);
                                                g.since = Some(Instant::now());
                                                flushed
                                            };
                                            if let Some((paths, mode)) = flush_now {
                                                cb(paths, mode);
                                            }
                                            let _ = write_ack(&mut stream);
                                        }
                                    }
                                }
                                Frame::TooLarge | Frame::Empty | Frame::Failed => {
                                    // A payload past the cap is dropped and is not ACKed.
                                }
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            let flush_batch = {
                                let mut g = pending.lock().unwrap_or_else(|e| e.into_inner());
                                if g.since
                                    .is_some_and(|t| t.elapsed() >= Duration::from_millis(350))
                                {
                                    g.since = None;
                                    Some((std::mem::take(&mut g.paths), g.mode))
                                } else {
                                    None
                                }
                            };
                            if let Some((batch, mode)) = flush_batch {
                                // An empty Pack batch still runs: it exists to
                                // focus the window and show the Pack tab.
                                if !batch.is_empty() || mode == GuiTab::Pack {
                                    cb(batch, mode);
                                }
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

#[derive(Debug)]
struct PendingBatch {
    paths: Vec<String>,
    since: Option<Instant>,
    mode: GuiTab,
}

impl Default for PendingBatch {
    fn default() -> Self {
        Self {
            paths: Vec::new(),
            since: None,
            mode: GuiTab::Unveil,
        }
    }
}

enum Frame {
    Body(Vec<u8>),
    TooLarge,
    Empty,
    Failed,
}

/// Read one frame, one byte past the cap, so an oversized payload is visible.
/// A read error is never a body: a sender that stalls mid-frame may have
/// written a complete, valid, token-matching message, and ACKing it before
/// the rest of the frame arrives would let a peer hold the connection open
/// past the timeout and still be served. Only `Ok` with a non-empty buffer
/// at or below the cap is a body.
fn read_frame<R: Read>(stream: &mut R) -> Frame {
    let mut buf = Vec::new();
    let limit = MAX_IPC_BYTES as u64 + 1;
    match Read::by_ref(stream).take(limit).read_to_end(&mut buf) {
        Ok(_) if buf.len() > MAX_IPC_BYTES => Frame::TooLarge,
        Ok(_) if buf.is_empty() => Frame::Empty,
        Ok(_) => Frame::Body(buf),
        Err(_) if buf.len() > MAX_IPC_BYTES => Frame::TooLarge,
        Err(_) => Frame::Failed,
    }
}

fn write_ack(stream: &mut TcpStream) -> bool {
    let _ = stream.set_write_timeout(Some(IPC_READ_TIMEOUT));
    stream.write_all(IPC_ACK).is_ok() && stream.flush().is_ok()
}

fn read_ack(stream: &mut TcpStream) -> bool {
    let _ = stream.set_read_timeout(Some(IPC_READ_TIMEOUT));
    let mut ack = [0u8; 2];
    matches!(stream.read_exact(&mut ack), Ok(()) if ack == *b"OK")
}

fn write_message(stream: &mut TcpStream, token: &str, paths: &[String], mode: GuiTab) -> bool {
    let msg = IpcMessage {
        token: token.to_string(),
        paths: paths.to_vec(),
        mode,
    };
    let Ok(payload) = serde_json::to_vec(&msg) else {
        return false;
    };
    if payload.len() > MAX_IPC_BYTES {
        return false;
    }
    let _ = stream.set_nodelay(true);
    let _ = stream.set_write_timeout(Some(IPC_READ_TIMEOUT));
    let _ = stream.set_read_timeout(Some(IPC_READ_TIMEOUT));
    if stream.write_all(&payload).is_err() {
        return false;
    }
    if stream.flush().is_err() {
        return false;
    }
    if stream.shutdown(Shutdown::Write).is_err() {
        return false;
    }
    read_ack(stream)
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
    let _ = stream.set_read_timeout(Some(IPC_READ_TIMEOUT));
    let Frame::Body(buf) = read_frame(stream) else {
        return false;
    };
    let Ok(msg) = serde_json::from_slice::<IpcMessage>(&buf) else {
        return false;
    };
    if !constant_time_eq(msg.token.as_bytes(), token.as_bytes()) {
        return false;
    }
    all.extend(msg.paths);
    write_ack(stream)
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

fn forward_paths(info: &LockInfo, paths: &[String]) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], info.port));
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(250)) else {
        return false;
    };
    write_message(&mut stream, &info.token, paths, GuiTab::Unveil)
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
    use super::{coalesce_batch, IpcMessage, SingleInstanceIpc, MAX_IPC_BYTES};
    use crate::cli::GuiTab;
    use crate::ipc::BatchRole;
    use std::io::{Read, Write};
    use std::net::{Shutdown, TcpStream};
    use std::path::Path;
    use std::sync::{Arc, Barrier, Mutex};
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

    #[test]
    fn one_byte_over_the_cap_is_not_acknowledged() {
        let dir = std::env::temp_dir().join(format!("unveil_cap_{}", crate::models::new_id("c")));
        std::fs::create_dir_all(&dir).unwrap();
        let lock = dir.join("instance.json");
        let received = Arc::new(Mutex::new(Vec::new()));
        let rx = Arc::clone(&received);
        let server = SingleInstanceIpc::start(lock.clone(), move |paths, _mode| {
            rx.lock().unwrap().extend(paths);
        });
        let raw = std::fs::read_to_string(&lock).unwrap();
        let info: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let port = info["port"].as_u64().unwrap() as u16;
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(1)).unwrap();
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let chunk = vec![b'x'; 64 * 1024];
        let mut left = MAX_IPC_BYTES + 1;
        while left > 0 {
            let n = left.min(chunk.len());
            if stream.write_all(&chunk[..n]).is_err() {
                break;
            }
            left -= n;
        }
        let _ = stream.flush();
        let _ = stream.shutdown(Shutdown::Write);
        let mut ack = [0u8; 2];
        let got = stream.read(&mut ack);
        match got {
            Ok(0) => {}
            Ok(n) => assert_ne!(&ack[..n], b"OK", "oversized frame was acknowledged"),
            Err(_) => {}
        }
        thread::sleep(Duration::from_millis(100));
        assert!(
            received.lock().unwrap().is_empty(),
            "oversized frame reached the callback"
        );
        server.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A valid `IpcMessage` whose serialized JSON is exactly `total` bytes.
    /// The padding lives inside one path string, so the length is exact.
    fn exact_ipc_payload(token: &str, total: usize) -> Vec<u8> {
        let base = serde_json::to_vec(&IpcMessage {
            token: token.to_string(),
            paths: vec![String::new()],
            mode: GuiTab::Unveil,
        })
        .unwrap();
        assert!(total > base.len(), "cap must exceed the base payload");
        let pad = vec![b'p'; total - base.len()];
        let payload = serde_json::to_vec(&IpcMessage {
            token: token.to_string(),
            paths: vec![String::from_utf8(pad).unwrap()],
            mode: GuiTab::Unveil,
        })
        .unwrap();
        assert_eq!(payload.len(), total);
        payload
    }

    fn lock_endpoint(lock: &Path) -> (std::net::SocketAddr, String) {
        let raw = std::fs::read_to_string(lock).unwrap();
        let info: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let port = info["port"].as_u64().unwrap() as u16;
        let token = info["token"].as_str().unwrap().to_string();
        (std::net::SocketAddr::from(([127, 0, 0, 1], port)), token)
    }

    #[test]
    fn valid_frame_at_the_exact_cap_is_acknowledged() {
        let dir = std::env::temp_dir().join(format!("unveil_capok_{}", crate::models::new_id("c")));
        std::fs::create_dir_all(&dir).unwrap();
        let lock = dir.join("instance.json");
        let received = Arc::new(Mutex::new(Vec::new()));
        let rx = Arc::clone(&received);
        let server = SingleInstanceIpc::start(lock.clone(), move |paths, _mode| {
            rx.lock().unwrap().extend(paths);
        });
        let (addr, token) = lock_endpoint(&lock);
        let payload = exact_ipc_payload(&token, MAX_IPC_BYTES);
        let parsed: IpcMessage = serde_json::from_slice(&payload).unwrap();
        assert_eq!(parsed.token, token);
        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(1)).unwrap();
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        stream.write_all(&payload).unwrap();
        stream.flush().unwrap();
        stream.shutdown(Shutdown::Write).unwrap();
        let mut ack = [0u8; 2];
        let n = stream.read(&mut ack).unwrap();
        assert_eq!(
            &ack[..n],
            b"OK",
            "a valid frame at the exact cap was not acknowledged"
        );
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(2) && received.lock().unwrap().is_empty() {
            thread::sleep(Duration::from_millis(20));
        }
        assert!(
            !received.lock().unwrap().is_empty(),
            "the exact-cap frame never reached the callback"
        );
        server.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parseable_byte_over_the_cap_is_not_acknowledged() {
        let dir =
            std::env::temp_dir().join(format!("unveil_capover_{}", crate::models::new_id("c")));
        std::fs::create_dir_all(&dir).unwrap();
        let lock = dir.join("instance.json");
        let received = Arc::new(Mutex::new(Vec::new()));
        let rx = Arc::clone(&received);
        let server = SingleInstanceIpc::start(lock.clone(), move |paths, _mode| {
            rx.lock().unwrap().extend(paths);
        });
        let (addr, token) = lock_endpoint(&lock);
        // One trailing space keeps the payload parseable as the same message,
        // so only the cap can reject it. `b'x'` padding would be rejected by
        // the parser either way and would prove nothing.
        let mut payload = exact_ipc_payload(&token, MAX_IPC_BYTES);
        payload.push(b' ');
        let parsed: IpcMessage = serde_json::from_slice(&payload).unwrap();
        assert_eq!(parsed.token, token);
        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(1)).unwrap();
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        stream.write_all(&payload).unwrap();
        stream.flush().unwrap();
        stream.shutdown(Shutdown::Write).unwrap();
        let mut ack = [0u8; 2];
        match stream.read(&mut ack) {
            Ok(0) => {}
            Ok(n) => assert_ne!(&ack[..n], b"OK", "oversized frame was acknowledged"),
            Err(_) => {}
        }
        thread::sleep(Duration::from_millis(100));
        assert!(
            received.lock().unwrap().is_empty(),
            "oversized frame reached the callback"
        );
        server.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn timeout_after_a_complete_frame_is_failed_not_body() {
        struct ErrAfterRead(std::io::Cursor<Vec<u8>>);
        impl Read for ErrAfterRead {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.0.position() >= self.0.get_ref().len() as u64 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "read timed out",
                    ));
                }
                self.0.read(buf)
            }
        }
        let token = "00112233445566778899aabbccddeeff";
        let payload = exact_ipc_payload(token, MAX_IPC_BYTES);
        let parsed: IpcMessage = serde_json::from_slice(&payload).unwrap();
        assert_eq!(parsed.token, token);
        // The sender wrote a complete valid frame and then stalled past the
        // read timeout. The partial-read error must not be served as a body.
        let mut reader = ErrAfterRead(std::io::Cursor::new(payload));
        let frame = super::read_frame(&mut reader);
        assert!(
            matches!(frame, super::Frame::Failed),
            "a timeout after a complete frame must be Failed, not a body"
        );
    }

    #[test]
    fn empty_pack_batch_still_reaches_the_callback() {
        let dir =
            std::env::temp_dir().join(format!("unveil_emptypack_{}", crate::models::new_id("e")));
        std::fs::create_dir_all(&dir).unwrap();
        let lock = dir.join("instance.json");
        let received = Arc::new(Mutex::new(Vec::new()));
        let rx = Arc::clone(&received);
        let server = SingleInstanceIpc::start(lock.clone(), move |paths, mode| {
            rx.lock().unwrap().push((paths, mode));
        });
        assert!(SingleInstanceIpc::try_forward(&lock, &[], GuiTab::Pack));
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(2) && received.lock().unwrap().is_empty() {
            thread::sleep(Duration::from_millis(20));
        }
        let got = received.lock().unwrap().clone();
        assert_eq!(
            got,
            vec![(Vec::<String>::new(), GuiTab::Pack)],
            "an empty Pack batch was skipped; the window never focuses"
        );
        server.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn forward_fails_when_the_peer_does_not_ack() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let dir = std::env::temp_dir().join(format!("unveil_ack_{}", crate::models::new_id("a")));
        std::fs::create_dir_all(&dir).unwrap();
        let lock = dir.join("instance.json");
        std::fs::write(
            &lock,
            format!(r#"{{"port":{port},"token":"00112233445566778899aabbccddeeff"}}"#),
        )
        .unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = Vec::new();
            let _ = Read::by_ref(&mut stream).take(1024).read_to_end(&mut buf);
            // Close without writing b"OK".
            drop(stream);
        });
        assert!(!SingleInstanceIpc::try_forward(
            &lock,
            &["a.zip".to_string()],
            GuiTab::Unveil
        ));
        server.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mode_switch_flushes_the_pending_batch_immediately() {
        let dir = std::env::temp_dir().join(format!("unveil_mode_{}", crate::models::new_id("m")));
        std::fs::create_dir_all(&dir).unwrap();
        let lock = dir.join("instance.json");
        let received = Arc::new(Mutex::new(Vec::new()));
        let rx = Arc::clone(&received);
        let server = SingleInstanceIpc::start(lock.clone(), move |paths, mode| {
            rx.lock().unwrap().push((paths, mode));
        });
        assert!(SingleInstanceIpc::try_forward(
            &lock,
            &["a.zip".to_string()],
            GuiTab::Unveil
        ));
        assert!(SingleInstanceIpc::try_forward(
            &lock,
            &["b.zip".to_string()],
            GuiTab::Pack
        ));
        let first = received.lock().unwrap().clone();
        assert_eq!(
            first,
            vec![(vec!["a.zip".to_string()], GuiTab::Unveil)],
            "pack arrival should flush the unveil buffer before its own debounce"
        );
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(2) && received.lock().unwrap().len() < 2 {
            thread::sleep(Duration::from_millis(20));
        }
        let got = received.lock().unwrap().clone();
        assert_eq!(
            got,
            vec![
                (vec!["a.zip".to_string()], GuiTab::Unveil),
                (vec!["b.zip".to_string()], GuiTab::Pack),
            ]
        );
        server.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
