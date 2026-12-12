#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
#![cfg_attr(not(windows), allow(dead_code))]

mod bridge;
mod detector;
mod extractor;
mod grouper;
mod history;
mod i18n;
mod ipc;
mod models;
mod sevenz;
mod streams;
mod vault;
mod watcher;
mod win32;

#[cfg(test)]
mod tests;

use crate::bridge::AppBridge;
use crate::models::APP_VERSION;
use crate::win32::get_app_data_dir;
use std::path::PathBuf;

fn run_cli(args: &[String]) -> Option<i32> {
    let mut inspect_only = false;
    let mut extract = false;
    let mut out_dir: Option<PathBuf> = None;
    let mut passwords: Vec<String> = Vec::new();
    let mut save_pw = false;
    let mut paths: Vec<PathBuf> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--version" | "-V" => {
                println!("UnveilZip {APP_VERSION}");
                return Some(0);
            }
            "--help" | "-h" => {
                println!(
                    "UnveilZip {APP_VERSION} — Native disguised archive unpacker\n\
                     Usage: UnveilZip.exe [options] [files...]\n\
                       --inspect-only       Inspect paths and print JSON queue state\n\
                       --extract            Extract ready archives headlessly\n\
                       -o <dir>             Override output root folder\n\
                       -p <password>        Try extra password (repeatable)\n\
                       --save-password      Persist valid -p password(s) to Vault\n\
                       --version            Print version and exit"
                );
                return Some(0);
            }
            "--inspect-only" => inspect_only = true,
            "--extract" => extract = true,
            "--save-password" => save_pw = true,
            "-o" | "--output" => {
                if let Some(v) = args.get(i + 1) {
                    out_dir = Some(PathBuf::from(v));
                    i += 1;
                }
            }
            "-p" | "--password" => {
                if let Some(v) = args.get(i + 1) {
                    passwords.push(v.clone());
                    i += 1;
                }
            }
            raw => paths.push(PathBuf::from(raw)),
        }
        i += 1;
    }

    if !inspect_only && !extract {
        return None;
    }

    let bridge = AppBridge::new(&get_app_data_dir());
    let (added, _dupes) = bridge.enqueue_paths(&paths, false);
    for pw in &passwords {
        for jid in &added {
            let _ = bridge.try_job_password(jid, pw, save_pw);
        }
    }
    if extract {
        let (_ok, _follow, errs) = bridge.extract_jobs_sync(&added, out_dir.as_deref());
        let state = bridge.get_bootstrap_state(false);
        println!(
            "{}",
            serde_json::to_string_pretty(&state).unwrap_or_default()
        );
        return Some(if errs.is_empty() { 0 } else { 1 });
    }
    let state = bridge.get_bootstrap_state(false);
    println!(
        "{}",
        serde_json::to_string_pretty(&state).unwrap_or_default()
    );
    Some(0)
}

#[cfg(windows)]
mod desktop {
    use crate::bridge::{AppBridge, UiHost};
    use crate::ipc::SingleInstanceIpc;
    use crate::models::{APP_NAME, APP_VERSION};
    use crate::watcher::FolderWatcher;
    use crate::win32::{get_app_data_dir, set_window_dark_titlebar, show_error_dialog};
    use serde::Deserialize;
    use serde_json::{json, Value};
    use std::borrow::Cow;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};
    use tao::dpi::LogicalSize;
    use tao::event::{Event, WindowEvent};
    use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy};
    use tao::platform::windows::WindowExtWindows;
    use tao::window::{Icon, WindowBuilder};
    use wry::http::{header::CONTENT_TYPE, Response, StatusCode};
    use wry::{DragDropEvent, WebContext, WebViewBuilder};

    const INDEX_HTML: &[u8] = include_bytes!("../assets/index.html");
    const STYLES_CSS: &[u8] = include_bytes!("../assets/styles.css");
    const ICON_RGBA: &[u8] = include_bytes!("../assets/icon32.rgba");

    const IPC_INIT_SCRIPT: &str = r#"
(() => {
  if (window.pywebview && window.pywebview.api) return;
  let seq = 1;
  const pending = new Map();
  window.__unveilReply = (id, ok, payload) => {
    const entry = pending.get(id);
    if (!entry) return;
    pending.delete(id);
    if (ok) entry.resolve(payload);
    else entry.reject(new Error(String(payload || "IPC error")));
  };
  const api = new Proxy({}, {
    get(_target, prop) {
      if (typeof prop !== "string") return undefined;
      return (...args) => new Promise((resolve, reject) => {
        const id = seq++;
        pending.set(id, { resolve, reject });
        try {
          window.ipc.postMessage(JSON.stringify({ id, method: prop, args }));
        } catch (err) {
          pending.delete(id);
          reject(err);
        }
      });
    }
  });
  window.pywebview = { api };
  const fire = () => window.dispatchEvent(new Event("pywebviewready"));
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", fire, { once: true });
  } else {
    queueMicrotask(fire);
  }
})();
"#;

    #[derive(Debug)]
    enum UserEvent {
        EvalJs(String),
        SetMiniOrb(bool),
        SetDarkTitlebar(bool),
        FocusWindow,
    }

    #[derive(Deserialize)]
    struct RpcRequest {
        id: u64,
        method: String,
        #[serde(default)]
        args: Vec<Value>,
    }

    struct TaoHost {
        proxy: EventLoopProxy<UserEvent>,
    }

    impl TaoHost {
        fn eval(&self, script: String) {
            let _ = self.proxy.send_event(UserEvent::EvalJs(script));
        }
    }

    impl UiHost for TaoHost {
        fn emit(&self, event: &str, payload: Value) {
            let ev_json = serde_json::to_string(event).unwrap_or_else(|_| "\"\"".to_string());
            let pay_json = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string());
            self.eval(format!(
                "if (window.__unveilEvent) window.__unveilEvent({ev_json}, {pay_json});"
            ));
        }

        fn set_mini_orb(&self, enabled: bool) {
            let _ = self.proxy.send_event(UserEvent::SetMiniOrb(enabled));
        }

        fn set_dark_titlebar(&self, dark: bool) {
            let _ = self.proxy.send_event(UserEvent::SetDarkTitlebar(dark));
        }

        fn pick_files(&self) -> Vec<PathBuf> {
            rfd::FileDialog::new()
                .set_title("Select masked archive files")
                .pick_files()
                .unwrap_or_default()
        }

        fn pick_folder(&self, title: &str) -> Option<PathBuf> {
            rfd::FileDialog::new().set_title(title).pick_folder()
        }

        fn pick_seven_zip_file(&self) -> Option<PathBuf> {
            rfd::FileDialog::new()
                .set_title("Locate 7z.exe")
                .add_filter("Executable", &["exe"])
                .pick_file()
        }
    }

    fn build_window_icon() -> Option<Icon> {
        if ICON_RGBA.len() == 32 * 32 * 4 {
            Icon::from_rgba(ICON_RGBA.to_vec(), 32, 32).ok()
        } else {
            None
        }
    }

    pub fn run(initial_paths: Vec<PathBuf>) {
        let data_dir = get_app_data_dir();
        let lock_path = data_dir.join("instance.json");
        let forwarded: Vec<String> = initial_paths
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        if SingleInstanceIpc::try_forward(&lock_path, &forwarded) {
            return;
        }

        let bridge = AppBridge::new(&data_dir);
        let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
        let proxy = event_loop.create_proxy();

        let host = Arc::new(TaoHost {
            proxy: proxy.clone(),
        });
        bridge.set_host(host.clone());

        let mut wb = WindowBuilder::new()
            .with_title(format!("{APP_NAME} v{APP_VERSION}"))
            .with_inner_size(LogicalSize::new(1220.0, 760.0))
            .with_min_inner_size(LogicalSize::new(360.0, 84.0));
        if let Some(icon) = build_window_icon() {
            wb = wb.with_window_icon(Some(icon));
        }
        let window = match wb.build(&event_loop) {
            Ok(w) => w,
            Err(err) => {
                show_error_dialog(
                    "UnveilZip — Window Error",
                    &format!("Unable to create the application window.\n\nDetails: {err}"),
                );
                std::process::exit(1);
            }
        };
        set_window_dark_titlebar(window.hwnd(), bridge.is_dark_theme());

        let ipc_bridge = Arc::clone(&bridge);
        let ipc_proxy = proxy.clone();

        let drop_bridge = Arc::clone(&bridge);
        let drop_host = Arc::clone(&host);
        let last_over = Arc::new(Mutex::new(
            Instant::now()
                .checked_sub(Duration::from_secs(10))
                .unwrap_or_else(Instant::now),
        ));

        let mut web_context = WebContext::new(Some(data_dir.join("webview2")));
        let webview = WebViewBuilder::with_web_context(&mut web_context)
            .with_navigation_handler(|uri| {
                uri.starts_with("http://unveilzip.")
                    || uri.starts_with("https://unveilzip.")
                    || uri.starts_with("unveilzip://")
            })
            .with_custom_protocol("unveilzip".into(), |_webview_id, request| {
                let path = request.uri().path();
                let (body, mime, status): (Cow<'static, [u8]>, &str, StatusCode) = match path {
                    "/" | "/index.html" | "" => (
                        Cow::Borrowed(INDEX_HTML),
                        "text/html; charset=utf-8",
                        StatusCode::OK,
                    ),
                    "/styles.css" => (
                        Cow::Borrowed(STYLES_CSS),
                        "text/css; charset=utf-8",
                        StatusCode::OK,
                    ),
                    "/favicon.ico" => (Cow::Borrowed(&[]), "image/x-icon", StatusCode::NO_CONTENT),
                    _ => (
                        Cow::Borrowed(b"Not found"),
                        "text/plain; charset=utf-8",
                        StatusCode::NOT_FOUND,
                    ),
                };
                Response::builder()
                    .status(status)
                    .header(CONTENT_TYPE, mime)
                    .body(body)
                    .unwrap()
            })
            .with_initialization_script(IPC_INIT_SCRIPT)
            .with_ipc_handler(move |req| {
                let raw = req.into_body();
                let parsed: RpcRequest = match serde_json::from_str(&raw) {
                    Ok(r) => r,
                    Err(_) => return,
                };
                let b = Arc::clone(&ipc_bridge);
                let p = ipc_proxy.clone();
                // Run every RPC call off the Win32 UI thread so dialogs, scanning, and orb toggles never freeze the window.
                std::thread::spawn(move || {
                    let script = match b.dispatch(&parsed.method, parsed.args) {
                        Ok(val) => {
                            let s = serde_json::to_string(&val).unwrap_or_else(|_| "null".into());
                            format!(
                                "if (window.__unveilReply) window.__unveilReply({}, true, {s});",
                                parsed.id
                            )
                        }
                        Err(err) => {
                            let s = serde_json::to_string(&err).unwrap_or_else(|_| "\"error\"".into());
                            format!(
                                "if (window.__unveilReply) window.__unveilReply({}, false, {s});",
                                parsed.id
                            )
                        }
                    };
                    let _ = p.send_event(UserEvent::EvalJs(script));
                });
            })
            .with_drag_drop_handler(move |ev| {
                match ev {
                    DragDropEvent::Enter { .. } => {
                        if let Ok(mut t) = last_over.lock() {
                            *t = Instant::now();
                        }
                        drop_host.emit("show_drop_overlay", json!({}));
                    }
                    DragDropEvent::Over { .. } => {
                        let should_ping = last_over
                            .lock()
                            .map(|mut t| {
                                if t.elapsed() >= Duration::from_millis(160) {
                                    *t = Instant::now();
                                    true
                                } else {
                                    false
                                }
                            })
                            .unwrap_or(false);
                        if should_ping {
                            drop_host.emit("show_drop_overlay", json!({}));
                        }
                    }
                    DragDropEvent::Leave => {
                        drop_host.emit("hide_drop_overlay", json!({}));
                    }
                    DragDropEvent::Drop { paths, .. } => {
                        // Dismiss immediately on the UI drop event before inspecting files off-thread.
                        drop_host.emit("hide_drop_overlay", json!({}));
                        if !paths.is_empty() {
                            let b = Arc::clone(&drop_bridge);
                            let h = Arc::clone(&drop_host);
                            std::thread::Builder::new()
                                .name("UnveilDrop".into())
                                .spawn(move || {
                                    b.enqueue_paths(&paths, true);
                                    h.emit("hide_drop_overlay", json!({}));
                                })
                                .ok();
                        }
                    }
                    _ => {
                        drop_host.emit("hide_drop_overlay", json!({}));
                    }
                }
                true
            })
            .with_url("unveilzip://localhost/index.html")
            .build(&window)
            .unwrap_or_else(|err| {
                show_error_dialog(
                    "UnveilZip — Edge WebView2 Required",
                    &format!(
                        "UnveilZip requires the Microsoft Edge WebView2 Runtime (Evergreen) to render its interface.\n\n                         Install it from https://developer.microsoft.com/microsoft-edge/webview2/ and relaunch UnveilZip.\n\n                         Details: {err}"
                    ),
                );
                std::process::exit(1);
            });

        // Single-instance receiver
        let si_bridge = Arc::clone(&bridge);
        let si_proxy = proxy.clone();
        let single_ipc = SingleInstanceIpc::start(lock_path, move |incoming| {
            let paths: Vec<PathBuf> = incoming.into_iter().map(PathBuf::from).collect();
            if !paths.is_empty() {
                si_bridge.enqueue_paths(&paths, true);
            }
            let _ = si_proxy.send_event(UserEvent::FocusWindow);
        });

        // Auto-watch folder daemon
        let w_bridge = Arc::clone(&bridge);
        let watcher = Arc::new(FolderWatcher::start(move |ready_paths| {
            w_bridge.enqueue_paths(&ready_paths, true);
        }));
        let (w_en, w_dir, w_deb) = bridge.current_watch_config();
        watcher.configure(w_en, &w_dir, w_deb);
        let watcher_for_hook = Arc::clone(&watcher);
        bridge.set_watcher_hook(move |en, dir, deb| {
            watcher_for_hook.configure(en, &dir, deb);
        });

        if !initial_paths.is_empty() {
            let b = Arc::clone(&bridge);
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(250));
                b.enqueue_paths(&initial_paths, true);
            });
        }

        let mut saved_logical_size = LogicalSize::new(1220.0_f64, 760.0_f64);
        let mut is_orb = false;
        let _keep_ipc = single_ipc;
        let _keep_watcher = watcher;

        event_loop.run(move |event, _, control_flow| {
            *control_flow = ControlFlow::Wait;
            match event {
                Event::UserEvent(UserEvent::EvalJs(js)) => {
                    let _ = webview.evaluate_script(&js);
                }
                Event::UserEvent(UserEvent::SetMiniOrb(enable)) => {
                    if enable && !is_orb {
                        if !window.is_maximized() {
                            let sf = window.scale_factor();
                            let sz = window.inner_size().to_logical::<f64>(sf);
                            if sz.width >= 520.0 && sz.height >= 260.0 {
                                saved_logical_size = sz;
                            }
                        } else {
                            window.set_maximized(false);
                        }
                        is_orb = true;
                        window.set_always_on_top(true);
                        window.set_inner_size(LogicalSize::new(430.0, 96.0));
                    } else if !enable && is_orb {
                        is_orb = false;
                        window.set_always_on_top(false);
                        window.set_inner_size(saved_logical_size);
                    }
                    let _ = webview.evaluate_script(
                        "if (window.__unveilEvent) window.__unveilEvent('hide_drop_overlay', {});",
                    );
                }
                Event::UserEvent(UserEvent::SetDarkTitlebar(dark)) => {
                    set_window_dark_titlebar(window.hwnd(), dark);
                }
                Event::UserEvent(UserEvent::FocusWindow) => {
                    window.set_minimized(false);
                    window.set_focus();
                }
                Event::WindowEvent {
                    event: WindowEvent::CloseRequested,
                    ..
                } => {
                    _keep_watcher.stop();
                    _keep_ipc.shutdown();
                    *control_flow = ControlFlow::Exit;
                }
                _ => {}
            }
        });
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(code) = run_cli(&args) {
        std::process::exit(code);
    }
    #[cfg(windows)]
    {
        let initial_paths = args.into_iter().map(PathBuf::from).collect();
        desktop::run(initial_paths);
    }
    #[cfg(not(windows))]
    {
        eprintln!(
            "UnveilZip {APP_VERSION} GUI runs natively on Windows (Edge WebView2). \
             Use --inspect-only or --extract on Linux/macOS."
        );
    }
}
