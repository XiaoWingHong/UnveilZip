#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
#![cfg_attr(not(windows), allow(dead_code))]

mod bridge;
mod cli;
mod context_menu;
mod detector;
#[allow(dead_code)]
mod ext_archivers;
mod extractor;
mod grouper;
mod history;
mod i18n;
mod ipc;
mod models;
#[allow(dead_code)]
mod pack_streams;
#[allow(dead_code)]
mod pack_verify;
#[allow(dead_code)]
mod packer;
#[cfg(windows)]
mod progress_win;
#[allow(dead_code)]
mod recipes;
mod sevenz;
mod shell_job;
mod streams;
mod vault;
mod watcher;
mod win32;

#[cfg(test)]
mod tests;

use crate::bridge::AppBridge;
use crate::cli::{help_text, parse_launch, GuiTab, LaunchCommand, ShellIntegration};
use crate::models::APP_VERSION;
use crate::win32::get_app_data_dir;
use std::path::PathBuf;

pub(crate) const UNVEIL_CSP: &str = "default-src 'self' unveilzip:; connect-src 'none'; img-src 'self' unveilzip: data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'";

/// Exact UnveilZip localhost origins. A prefix such as `http://unveilzip.` is not enough.
pub(crate) fn navigation_allowed(uri: &str) -> bool {
    const ORIGINS: [&str; 3] = [
        "unveilzip://localhost",
        "http://unveilzip.localhost",
        "https://unveilzip.localhost",
    ];
    ORIGINS.iter().any(|origin| {
        let Some(rest) = uri.strip_prefix(origin) else {
            return false;
        };
        rest.is_empty() || rest.starts_with('/') || rest.starts_with('?') || rest.starts_with('#')
    })
}

fn run_headless(
    extract: bool,
    paths: &[PathBuf],
    passwords: &[String],
    save_password: bool,
    output: Option<&std::path::Path>,
    delete_source: bool,
) -> i32 {
    let bridge = AppBridge::new_headless(&get_app_data_dir(), delete_source);
    let (added, _dupes) = bridge.enqueue_paths(paths, false);
    for pw in passwords {
        for jid in &added {
            let _ = bridge.try_job_password(jid, pw, save_password);
        }
    }
    let errs = if extract {
        let (_ok, _follow, errs) = bridge.extract_jobs_sync(&added, output, None);
        errs
    } else {
        Vec::new()
    };
    let state = bridge.get_bootstrap_state(false);
    println!(
        "{}",
        serde_json::to_string_pretty(&state).unwrap_or_default()
    );
    if errs.is_empty() {
        0
    } else {
        1
    }
}

fn dispatch(cmd: LaunchCommand) -> i32 {
    match cmd {
        LaunchCommand::Version => {
            println!("UnveilZip {APP_VERSION}");
            0
        }
        LaunchCommand::Help => {
            println!("{}", help_text(APP_VERSION));
            0
        }
        LaunchCommand::HeadlessInspect {
            paths,
            passwords,
            save_password,
        } => run_headless(false, &paths, &passwords, save_password, None, false),
        LaunchCommand::HeadlessExtract {
            paths,
            passwords,
            save_password,
            output,
            delete_source,
        } => run_headless(
            true,
            &paths,
            &passwords,
            save_password,
            output.as_deref(),
            delete_source,
        ),
        LaunchCommand::HeadlessPack {
            paths,
            recipe_id,
            output,
            password,
            save_password,
            re_mask,
            verify,
            emit_share_card,
        } => shell_job::run_cli_pack(shell_job::CliPack {
            paths,
            recipe_id,
            output,
            password,
            save_password,
            re_mask,
            verify,
            emit_share_card,
        }),
        LaunchCommand::OpenGui { paths, initial_tab } => open_gui(paths, initial_tab),
        LaunchCommand::ShellAction { action, paths } => shell_job::launch(action, paths),
        LaunchCommand::ShellIntegration(kind) => shell_integration(kind),
    }
}

fn shell_integration(kind: ShellIntegration) -> i32 {
    let exe = std::env::current_exe().unwrap_or_default();
    let result = match kind {
        ShellIntegration::Register => context_menu::register(&exe),
        ShellIntegration::Unregister => context_menu::unregister(),
        ShellIntegration::Sync => {
            let data_dir = get_app_data_dir();
            let settings = std::fs::read_to_string(data_dir.join("settings.json"))
                .ok()
                .and_then(|raw| serde_json::from_str::<crate::models::EngineSettings>(&raw).ok())
                .unwrap_or_default();
            let store = crate::recipes::RecipeStore::open(&data_dir.join("recipes.json"));
            let locale = crate::i18n::resolve_locale(&settings.language);
            context_menu::sync_if_registered(&exe, &locale, store.list())
        }
    };
    match result {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("UnveilZip: {err}");
            1
        }
    }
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

        fn pick_files(&self, title: &str) -> Vec<PathBuf> {
            rfd::FileDialog::new()
                .set_title(title)
                .pick_files()
                .unwrap_or_default()
        }

        fn pick_folder(&self, title: &str) -> Option<PathBuf> {
            rfd::FileDialog::new().set_title(title).pick_folder()
        }

        fn pick_seven_zip_file(&self, title: &str) -> Option<PathBuf> {
            rfd::FileDialog::new()
                .set_title(title)
                .add_filter("7z", &["exe"])
                .pick_file()
        }

        fn pick_file_filtered(&self, title: &str, filter: &str) -> Option<PathBuf> {
            let mut dialog = rfd::FileDialog::new().set_title(title);
            if !filter.is_empty() {
                dialog = dialog.add_filter(filter, &[filter]);
            }
            dialog.pick_file()
        }

        fn save_file_filtered(
            &self,
            title: &str,
            suggested: &str,
            filter: &str,
        ) -> Option<PathBuf> {
            let mut dialog = rfd::FileDialog::new()
                .set_title(title)
                .set_file_name(suggested);
            if !filter.is_empty() {
                dialog = dialog.add_filter(filter, &[filter]);
            }
            dialog.save_file()
        }

        fn copy_clipboard(&self, text: &str) -> bool {
            crate::win32::copy_text_to_clipboard(0, text)
        }

        fn focus_tab(&self, tab: &str) {
            self.emit("focus_tab", json!({ "tab": tab }));
        }
    }

    fn build_window_icon() -> Option<Icon> {
        if ICON_RGBA.len() == 32 * 32 * 4 {
            Icon::from_rgba(ICON_RGBA.to_vec(), 32, 32).ok()
        } else {
            None
        }
    }

    pub fn run(initial_paths: Vec<PathBuf>, initial_tab: crate::cli::GuiTab) {
        let data_dir = get_app_data_dir();
        let lock_path = data_dir.join("instance.json");
        let forwarded: Vec<String> = initial_paths
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        if SingleInstanceIpc::try_forward(&lock_path, &forwarded, initial_tab) {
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
            .with_navigation_handler(|uri| crate::navigation_allowed(&uri))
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
                    .header("Content-Security-Policy", crate::UNVEIL_CSP)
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
                        let hint =
                            drop_bridge.drop_overlay_hint(crate::win32::is_shift_pressed());
                        drop_host.emit("show_drop_overlay", hint);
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
                            let hint =
                                drop_bridge.drop_overlay_hint(crate::win32::is_shift_pressed());
                            drop_host.emit("show_drop_overlay", hint);
                        }
                    }
                    DragDropEvent::Leave => {
                        drop_host.emit("hide_drop_overlay", json!({}));
                    }
                    DragDropEvent::Drop { paths, .. } => {
                        let shift = crate::win32::is_shift_pressed();
                        drop_host.emit("hide_drop_overlay", json!({}));
                        if !paths.is_empty() {
                            let b = Arc::clone(&drop_bridge);
                            let h = Arc::clone(&drop_host);
                            std::thread::Builder::new()
                                .name("UnveilDrop".into())
                                .spawn(move || {
                                    b.route_drop(&paths, shift);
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
                        "UnveilZip requires the Microsoft Edge WebView2 Runtime (Evergreen) to render its interface.\n\n\
                         Install it from https://developer.microsoft.com/microsoft-edge/webview2/ and relaunch UnveilZip.\n\n\
                         Details: {err}"
                    ),
                );
                std::process::exit(1);
            });

        // Single-instance receiver
        let si_bridge = Arc::clone(&bridge);
        let si_proxy = proxy.clone();
        let single_ipc = SingleInstanceIpc::start(lock_path, move |incoming, mode| {
            let paths: Vec<PathBuf> = incoming.into_iter().map(PathBuf::from).collect();
            if mode == crate::cli::GuiTab::Pack {
                let _ = si_proxy.send_event(UserEvent::SetMiniOrb(false));
                si_bridge.accept_shell_batch(&paths, mode);
                let _ = si_proxy.send_event(UserEvent::FocusWindow);
            } else {
                if !paths.is_empty() {
                    si_bridge.enqueue_paths(&paths, true);
                }
                let _ = si_proxy.send_event(UserEvent::FocusWindow);
            }
        });

        // Auto-watch folder daemon
        let w_bridge = Arc::clone(&bridge);
        let watcher = Arc::new(FolderWatcher::start(data_dir.clone(), move |ready_paths| {
            w_bridge.enqueue_paths(&ready_paths, true);
        }));
        let (w_en, w_dir, w_deb) = bridge.current_watch_config();
        watcher.configure(w_en, &w_dir, w_deb);
        let watcher_for_hook = Arc::clone(&watcher);
        bridge.set_watcher_hook(move |en, dir, deb| {
            watcher_for_hook.configure(en, &dir, deb);
        });

        if !initial_paths.is_empty() || initial_tab == crate::cli::GuiTab::Pack {
            bridge.note_initial_launch(initial_paths, initial_tab);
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
                        window.set_inner_size(LogicalSize::new(470.0, 96.0));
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

fn open_gui(paths: Vec<PathBuf>, tab: GuiTab) -> i32 {
    #[cfg(windows)]
    {
        desktop::run(paths, tab);
        0
    }
    #[cfg(not(windows))]
    {
        let _ = (paths, tab);
        eprintln!(
            "UnveilZip {APP_VERSION} GUI runs natively on Windows (Edge WebView2). \
             Use --inspect-only, --extract, or --pack on Linux/macOS."
        );
        0
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match parse_launch(&args) {
        Ok(cmd) => {
            let code = dispatch(cmd);
            if code != 0 {
                std::process::exit(code);
            }
        }
        Err(err) => {
            eprintln!("UnveilZip: {err}");
            eprintln!("Run with --help for usage.");
            std::process::exit(2);
        }
    }
}
