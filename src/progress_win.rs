//! Demo 2 progress window. Windows only. The Linux tests drive `ShellJobRunner`
//! through a scripted `ShellProgress`, not this HWND.

use crate::cli::ShellAction;
use crate::extractor::clean_output_stem;
use crate::i18n::{render_msg, resolve_locale, t};
use crate::models::{ui_msg, ExtractProgress, ProgressGate};
use crate::shell_job::{
    accept_new_password, completion_hold, progress_hold_step, PackOptions, PasswordPrompt,
    ProgressHoldEvent, ProgressPhase, ShellJobRunner, ShellProgress, UserDecision,
};
use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AdjustWindowRectEx, CallWindowProcW, CreateWindowExW, DefWindowProcW, DestroyWindow,
    DispatchMessageW, GetMessageW, GetParent, GetSystemMetrics, GetWindowLongPtrW, GetWindowTextW,
    IsDialogMessageW, KillTimer, LoadCursorW, MoveWindow, PostMessageW, PostQuitMessage,
    SendMessageW, SetTimer, SetWindowLongPtrW, SetWindowPos, SetWindowTextW, ShowWindow,
    TranslateMessage, BS_AUTOCHECKBOX, BS_DEFPUSHBUTTON, BS_PUSHBUTTON, ES_AUTOHSCROLL,
    ES_PASSWORD, GWLP_WNDPROC, HWND_TOP, IDC_ARROW, MSG, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE,
    SWP_NOZORDER, SW_HIDE, SW_SHOW, WINDOW_EX_STYLE, WINDOW_STYLE, WM_CLOSE, WM_COMMAND,
    WM_CTLCOLORSTATIC, WM_DESTROY, WM_KEYDOWN, WM_SETFONT, WM_TIMER, WNDPROC, WS_BORDER,
    WS_CAPTION, WS_CHILD, WS_CLIPCHILDREN, WS_CLIPSIBLINGS, WS_EX_APPWINDOW, WS_EX_DLGMODALFRAME,
    WS_MINIMIZEBOX, WS_SYSMENU, WS_TABSTOP,
};

const WM_APP_PHASE: u32 = 0x8000;
const WM_APP_DONE: u32 = 0x8001;
const ID_UNLOCK: usize = 1;
const ID_CANCEL: usize = 2;
const ID_EXTRACT: usize = 3;
const ID_OPEN: usize = 4;
const ID_CLOSE: usize = 5;
const ID_REMEMBER: usize = 6;
const TIMER_MARQUEE: usize = 1;
const TIMER_TOAST_CLOSE: usize = 2;
const BM_SETCHECK: u32 = 0x00F1;
const BST_UNCHECKED: usize = 0;

const COL_BG: u32 = 0x00fcf9f7;
const COL_TEXT: u32 = 0x002a170f;
const COL_MUTED: u32 = 0x008b7464;
const COL_SEC: u32 = 0x00695547;
const COL_TRACK: u32 = 0x00f6efe9;
const COL_ACCENT: u32 = 0x00c06700;
const COL_WARN: u32 = 0x000677d9;
const COL_ERR: u32 = 0x00481de1;
const COL_ICON: u32 = 0x00f4e5d4;
const COL_ICON_WARN: u32 = 0x00daecf6;
const COL_ICON_ERR: u32 = 0x00e9e3f7;
const COL_PANEL: u32 = 0x00ffffff;
const COL_PANEL_WARN: u32 = 0x00daecf6;
const COL_PANEL_ERR: u32 = 0x00e9e3f7;
const COL_WARN_TEXT: u32 = 0x000e4092;
const COL_ERR_TEXT: u32 = 0x003c12be;

static CANCEL: Mutex<Option<Arc<AtomicBool>>> = Mutex::new(None);
static EXIT_CODE: AtomicI32 = AtomicI32::new(0);

thread_local! {
    static STATE: RefCell<Option<WindowState>> = const { RefCell::new(None) };
}

#[derive(Clone, Copy)]
struct Controls {
    icon: HWND,
    hero: HWND,
    sub: HWND,
    file: HWND,
    pct: HWND,
    track: HWND,
    fill: HWND,
    meta_left: HWND,
    meta_right: HWND,
    panel: HWND,
    panel_title: HWND,
    panel_body: HWND,
    password: HWND,
    confirm: HWND,
    remember: HWND,
    unlock: HWND,
    cancel: HWND,
    extract: HWND,
    open_gui: HWND,
    close: HWND,
}

struct Brushes {
    bg: *mut core::ffi::c_void,
    text_targets: Vec<(HWND, u32, *mut core::ffi::c_void)>,
    icon: *mut core::ffi::c_void,
    icon_warn: *mut core::ffi::c_void,
    icon_err: *mut core::ffi::c_void,
    track: *mut core::ffi::c_void,
    accent: *mut core::ffi::c_void,
    warn: *mut core::ffi::c_void,
    err: *mut core::ffi::c_void,
    panel: *mut core::ffi::c_void,
    panel_warn: *mut core::ffi::c_void,
    panel_err: *mut core::ffi::c_void,
}

struct WindowState {
    hwnd: HWND,
    phase_rx: Receiver<ProgressPhase>,
    decision_tx: Sender<UserDecision>,
    phase: ProgressPhase,
    locale: String,
    controls: Controls,
    brushes: Brushes,
    font: *mut core::ffi::c_void,
    font_bold: *mut core::ffi::c_void,
    edit_proc: isize,
    dpi: i32,
    track: (i32, i32, i32, i32),
    marquee: i32,
    rate_from: Option<(Instant, u64)>,
    client_w: i32,
    awaiting_decision: bool,
    hold_window_open: bool,
    closed: bool,
    pack_ui: bool,
}

struct WinUi {
    hwnd: usize,
    tx: Sender<ProgressPhase>,
    rx: Receiver<UserDecision>,
    gate: ProgressGate,
}

impl ShellProgress for WinUi {
    fn bind_cancel(&mut self, flag: &Arc<AtomicBool>) {
        if let Ok(mut slot) = CANCEL.lock() {
            *slot = Some(Arc::clone(flag));
        }
    }

    fn present(&mut self, phase: &ProgressPhase) {
        if let ProgressPhase::Running { progress, .. } = phase {
            if !self.gate.allow(progress) {
                return;
            }
        } else {
            self.gate = ProgressGate::new();
        }
        let _ = self.tx.send(phase.clone());
        unsafe {
            PostMessageW(self.hwnd as HWND, WM_APP_PHASE, 0, 0);
        }
    }

    fn decide(&mut self) -> UserDecision {
        self.rx.recv().unwrap_or(UserDecision::Cancel)
    }
}

pub fn run_shell_window(
    action: ShellAction,
    paths: Vec<PathBuf>,
    data_dir: PathBuf,
    picked_directory: Option<PathBuf>,
) -> i32 {
    EXIT_CODE.store(0, Ordering::Relaxed);
    if let Ok(mut slot) = CANCEL.lock() {
        *slot = None;
    }
    let locale = locale_of(&data_dir);
    init_controls();
    let class = wide("UnveilZipShellProgress");
    let bg = create_brush(COL_BG);
    if !register_class(&class, bg) {
        return 1;
    }
    let (phase_tx, phase_rx) = mpsc::channel();
    let (decision_tx, decision_rx) = mpsc::channel();
    let dpi = system_dpi();
    let client_w = scale(432, dpi);
    let hwnd = create_frame(&class, client_w, scale(220, dpi), dpi);
    if hwnd.is_null() {
        return 1;
    }
    let controls = create_controls(hwnd, dpi);
    order_controls(&controls);
    let brushes = make_brushes(bg, &controls);
    let font = create_ui_font(scale(12, dpi), 400);
    let font_bold = create_ui_font(scale(13, dpi), 600);
    apply_font(&controls, font, font_bold);
    let edit_proc = subclass_password(controls.password);
    let _ = subclass_password(controls.confirm);
    let pack_ui = action.is_pack();
    let preparing = ProgressPhase::Preparing {
        archive: archive_label(&paths),
        destination: preview_destination(&action, &paths, picked_directory.as_deref()),
    };
    STATE.with(|slot| {
        *slot.borrow_mut() = Some(WindowState {
            hwnd,
            phase_rx,
            decision_tx,
            phase: preparing.clone(),
            locale,
            controls,
            brushes,
            font,
            font_bold,
            edit_proc,
            dpi,
            track: (0, 0, 0, 0),
            marquee: 0,
            rate_from: None,
            client_w,
            awaiting_decision: false,
            hold_window_open: false,
            closed: false,
            pack_ui,
        });
    });
    paint(&preparing);
    let cancel = Arc::new(AtomicBool::new(false));
    if let Ok(mut slot) = CANCEL.lock() {
        *slot = Some(Arc::clone(&cancel));
    }
    unsafe { ShowWindow(hwnd, SW_SHOW) };
    let worker_hwnd = hwnd as usize;
    std::thread::spawn(move || {
        let mut ui = WinUi {
            hwnd: worker_hwnd,
            tx: phase_tx,
            rx: decision_rx,
            gate: ProgressGate::new(),
        };
        let code = ShellJobRunner {
            action,
            paths,
            data_dir,
            picked_directory,
            spawn_gui: Box::new(spawn_gui),
            pack: PackOptions::default(),
            cancel: Some(cancel),
        }
        .run(&mut ui);
        EXIT_CODE.store(code, Ordering::Relaxed);
        unsafe { PostMessageW(worker_hwnd as HWND, WM_APP_DONE, 0, 0) };
    });
    unsafe {
        let mut msg = MSG::default();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            if IsDialogMessageW(hwnd, &msg) == 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }
    STATE.with(|slot| {
        if let Some(state) = slot.borrow_mut().take() {
            release_gdi(&state);
        }
    });
    EXIT_CODE.load(Ordering::Relaxed)
}

fn clear_password_controls(controls: &Controls) {
    set_text(controls.password, "");
    set_text(controls.confirm, "");
    unsafe {
        SendMessageW(controls.remember, BM_SETCHECK, BST_UNCHECKED, 0);
    }
}

fn paint(phase: &ProgressPhase) {
    if matches!(phase, ProgressPhase::NeedsPassword { .. }) {
        let controls = STATE.with(|slot| slot.borrow().as_ref().map(|state| state.controls));
        if let Some(controls) = controls {
            clear_password_controls(&controls);
        }
    }
    let layout = STATE.with(|slot| {
        let mut guard = slot.borrow_mut();
        let state = guard.as_mut()?;
        if let ProgressPhase::Running { progress, .. } = phase {
            if state.rate_from.is_none() && progress.written_bytes > 0 {
                state.rate_from = Some((Instant::now(), progress.written_bytes));
            }
        }
        state.awaiting_decision = matches!(
            phase,
            ProgressPhase::NeedsPassword { .. }
                | ProgressPhase::NeedsSafetyConfirm { .. }
                | ProgressPhase::Failed { .. }
        );
        state.phase = phase.clone();
        Some(layout_of(state))
    });
    let Some(layout) = layout else {
        return;
    };
    apply_layout(&layout);
}

fn layout_of(state: &WindowState) -> Layout {
    let locale = state.locale.as_str();
    let s = |px: i32| scale(px, state.dpi);
    let mut layout = Layout {
        hwnd: state.hwnd,
        controls: state.controls,
        title: String::new(),
        hero: String::new(),
        sub: String::new(),
        file: String::new(),
        pct: String::new(),
        meta_left: String::new(),
        meta_right: String::new(),
        show_meta: false,
        show_panel: false,
        show_password: false,
        show_confirm: false,
        show_remember: false,
        panel_title: String::new(),
        panel_body: String::new(),
        buttons: ButtonRow::Cancel,
        bar: Bar::Marquee,
        icon: state.brushes.icon,
        fill_brush: state.brushes.accent,
        panel_brush: state.brushes.panel,
        client_w: state.client_w,
        client_h: s(168),
        dpi: state.dpi,
        marquee: state.marquee,
    };
    match &state.phase {
        ProgressPhase::Preparing {
            archive,
            destination,
        } => {
            layout.title = render_msg(
                locale,
                &ui_msg("dialog.shellTitleExtracting").var("archive", archive),
            );
            layout.hero = render_msg(locale, &ui_msg("dialog.shellFrom").var("archive", archive));
            layout.sub = render_msg(
                locale,
                &ui_msg("dialog.shellTo").var("destination", destination),
            );
            layout.file = t(locale, "dialog.shellPreparing");
            layout.bar = Bar::Marquee;
            layout.buttons = ButtonRow::Cancel;
            layout.client_h = s(168);
        }
        ProgressPhase::Running {
            archive,
            destination,
            progress,
        } => {
            fill_running(&mut layout, locale, archive, destination, progress, state);
        }
        ProgressPhase::Cancelling => {
            layout.title = t(locale, "dialog.shellCancelling");
            layout.hero = t(locale, "dialog.shellCancelling");
            layout.file = t(locale, "dialog.shellCancelling");
            layout.bar = Bar::Marquee;
            layout.buttons = ButtonRow::None;
            layout.client_h = s(168);
        }
        ProgressPhase::NeedsPassword {
            archive,
            destination,
            prompt,
            show_remember,
        } => {
            layout.title = t(locale, "dialog.shellTitlePassword");
            layout.hero = render_msg(
                locale,
                &ui_msg("dialog.shellLocked").var("archive", archive),
            );
            layout.sub = render_msg(
                locale,
                &ui_msg("dialog.shellTo").var("destination", destination),
            );
            layout.file = t(locale, "dialog.shellWaitingPw");
            layout.pct = "0%".to_string();
            layout.bar = Bar::Percent(0);
            layout.show_panel = true;
            layout.show_password = true;
            layout.show_confirm = *prompt == PasswordPrompt::CreateNew;
            layout.show_remember = *show_remember;
            layout.panel_title = match prompt {
                PasswordPrompt::CreateNew => t(locale, "dialog.shellCreatePw"),
                PasswordPrompt::UnlockVault => t(locale, "dialog.shellUnlockVault"),
                PasswordPrompt::Needed | PasswordPrompt::Rejected => {
                    t(locale, "dialog.shellEnterPw")
                }
            };
            layout.panel_body = match prompt {
                PasswordPrompt::Rejected => t(locale, "msg.wrongPassword"),
                PasswordPrompt::CreateNew => t(locale, "dialog.shellConfirmPw"),
                PasswordPrompt::UnlockVault => t(locale, "dialog.shellUnlockVault"),
                PasswordPrompt::Needed => t(locale, "dialog.shellPwHint"),
            };
            layout.buttons = ButtonRow::Unlock;
            layout.client_h = if layout.show_confirm && layout.show_remember {
                s(352)
            } else if layout.show_confirm {
                s(340)
            } else {
                s(300)
            };
        }
        ProgressPhase::NeedsSafetyConfirm {
            archive,
            destination,
            summary,
        } => {
            layout.title = t(locale, "dialog.shellTitleReview");
            layout.hero = render_msg(
                locale,
                &ui_msg("dialog.shellReview").var("archive", archive),
            );
            layout.sub = render_msg(
                locale,
                &ui_msg("dialog.shellTo").var("destination", destination),
            );
            layout.file = t(locale, "dialog.shellPaused");
            layout.pct = "0%".to_string();
            layout.bar = Bar::Percent(100);
            layout.fill_brush = state.brushes.warn;
            layout.icon = state.brushes.icon_warn;
            layout.show_panel = true;
            layout.panel_brush = state.brushes.panel_warn;
            layout.panel_title = if matches!(
                summary.key.as_str(),
                "warn.shellExecutables" | "warn.executables"
            ) {
                t(locale, "dialog.shellExecTitle")
            } else {
                render_msg(locale, summary)
            };
            layout.panel_body = render_msg(locale, summary);
            layout.buttons = ButtonRow::Safety;
            layout.client_h = s(268);
        }
        ProgressPhase::Failed {
            archive,
            destination,
            message,
            can_open_in_gui,
            progress,
        } => {
            layout.title = t(locale, "dialog.shellTitleFailed");
            layout.hero = render_msg(
                locale,
                &ui_msg("dialog.shellFailedHero").var("archive", archive),
            );
            layout.sub = render_msg(
                locale,
                &ui_msg("dialog.shellFailedStop").var("destination", destination),
            );
            layout.file = if progress.current_entry.is_empty() {
                t(locale, "dialog.shellFailTitle")
            } else {
                progress.current_entry.clone()
            };
            layout.pct = format!("{}%", progress.percent);
            layout.bar = Bar::Percent(progress.percent);
            layout.fill_brush = state.brushes.err;
            layout.icon = state.brushes.icon_err;
            layout.show_panel = true;
            layout.panel_brush = state.brushes.panel_err;
            layout.panel_title = t(locale, "dialog.shellFailTitle");
            layout.panel_body = render_msg(locale, message);
            layout.buttons = if *can_open_in_gui {
                ButtonRow::FailOpen
            } else {
                ButtonRow::Fail
            };
            layout.client_h = s(268);
        }
        ProgressPhase::Completed {
            toast_message,
            unsaved_secret,
            ..
        } => {
            layout.bar = Bar::Percent(100);
            layout.pct = "100%".to_string();
            if let Some((message, secret)) = unsaved_secret {
                layout.title = t(locale, "dialog.shellUnsaved");
                layout.hero = render_msg(locale, message);
                layout.file = secret.clone();
                layout.show_panel = true;
                layout.panel_title = t(locale, "dialog.shellUnsaved");
                layout.panel_body = secret.clone();
                layout.buttons = ButtonRow::Secret;
                layout.client_h = s(240);
            } else if let Some(message) = toast_message {
                layout.title = t(locale, "dialog.shellPackDone");
                layout.hero = render_msg(locale, message);
                layout.buttons = ButtonRow::None;
                layout.client_h = s(168);
            } else {
                layout.buttons = ButtonRow::None;
            }
        }
    }
    layout
}

fn fill_running(
    layout: &mut Layout,
    locale: &str,
    archive: &str,
    destination: &str,
    progress: &ExtractProgress,
    state: &WindowState,
) {
    layout.title = render_msg(
        locale,
        &ui_msg("dialog.shellTitleExtracting").var("archive", archive),
    );
    layout.hero = render_msg(locale, &ui_msg("dialog.shellFrom").var("archive", archive));
    layout.sub = render_msg(
        locale,
        &ui_msg("dialog.shellTo").var("destination", destination),
    );
    layout.file = if progress.current_entry.is_empty() {
        t(locale, "dialog.shellPreparing")
    } else {
        progress.current_entry.clone()
    };
    if progress.indeterminate {
        layout.pct.clear();
        layout.bar = Bar::Marquee;
    } else {
        layout.pct = format!("{}%", progress.percent);
        layout.bar = Bar::Percent(progress.percent);
    }
    layout.show_meta = true;
    layout.meta_left = render_msg(
        locale,
        &ui_msg("dialog.shellFiles")
            .var("done", progress.completed_entries)
            .var("total", progress.total_entries),
    );
    layout.meta_right = bytes_line(locale, progress, state);
    layout.buttons = ButtonRow::Cancel;
    layout.client_h = scale(188, state.dpi);
}

fn bytes_line(locale: &str, progress: &ExtractProgress, state: &WindowState) -> String {
    let written = format_bytes(progress.written_bytes);
    let total = format_bytes(progress.total_bytes);
    let eta = state.rate_from.and_then(|(started, origin)| {
        let elapsed = started.elapsed().as_secs_f64();
        let gained = progress.written_bytes.saturating_sub(origin);
        if elapsed < 0.4 || gained == 0 || progress.total_bytes <= progress.written_bytes {
            return None;
        }
        let rate = gained as f64 / elapsed;
        let left = (progress.total_bytes - progress.written_bytes) as f64 / rate;
        Some(format_eta(left.ceil() as u64))
    });
    match eta {
        Some(time) => render_msg(
            locale,
            &ui_msg("dialog.shellBytesEta")
                .var("written", written)
                .var("total", total)
                .var("time", time),
        ),
        None => render_msg(
            locale,
            &ui_msg("dialog.shellBytes")
                .var("written", written)
                .var("total", total),
        ),
    }
}

struct Layout {
    hwnd: HWND,
    controls: Controls,
    title: String,
    hero: String,
    sub: String,
    file: String,
    pct: String,
    meta_left: String,
    meta_right: String,
    show_meta: bool,
    show_panel: bool,
    show_password: bool,
    show_confirm: bool,
    show_remember: bool,
    panel_title: String,
    panel_body: String,
    buttons: ButtonRow,
    bar: Bar,
    icon: *mut core::ffi::c_void,
    fill_brush: *mut core::ffi::c_void,
    panel_brush: *mut core::ffi::c_void,
    client_w: i32,
    client_h: i32,
    dpi: i32,
    marquee: i32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ButtonRow {
    None,
    Cancel,
    Unlock,
    Safety,
    Fail,
    FailOpen,
    Secret,
}

enum Bar {
    Marquee,
    Percent(u8),
}

fn apply_layout(layout: &Layout) {
    let s = |px: i32| scale(px, layout.dpi);
    let pad = s(18);
    let width = layout.client_w - pad * 2;
    let c = &layout.controls;
    set_text(layout.hwnd, &layout.title);
    set_text(c.hero, &layout.hero);
    set_text(c.sub, &layout.sub);
    set_text(c.file, &layout.file);
    set_text(c.pct, &layout.pct);
    set_text(c.meta_left, &layout.meta_left);
    set_text(c.meta_right, &layout.meta_right);
    set_text(c.panel_title, &layout.panel_title);
    set_text(c.panel_body, &layout.panel_body);
    let mut y = s(16);
    place(c.icon, pad, y, s(36), s(36), true);
    place(c.hero, pad + s(48), y, width - s(48), s(18), true);
    place(c.sub, pad + s(48), y + s(18), width - s(48), s(16), true);
    y += s(36 + 13);
    place(c.file, pad, y, width - s(52), s(18), true);
    place(c.pct, layout.client_w - pad - s(48), y, s(48), s(18), true);
    y += s(18 + 6);
    let bar_h = s(10);
    place(c.track, pad, y, width, bar_h, true);
    let full_w = match layout.bar {
        Bar::Percent(pct) => (width as i64 * i64::from(pct) / 100) as i32,
        Bar::Marquee => (width / 3).max(s(24)),
    };
    let (fill_x, _, fill_w, _) = clipped_bar(
        pad,
        y,
        width,
        bar_h,
        full_w,
        matches!(layout.bar, Bar::Marquee),
        layout.marquee,
    );
    let marquee = matches!(layout.bar, Bar::Marquee);
    // The first marquee frame is clipped to width 0. Keep the fill shown so
    // the timer can slide it into the track; a hidden window stays hidden.
    place(c.fill, fill_x, y, fill_w, bar_h, marquee || fill_w > 0);
    STATE.with(|slot| {
        if let Some(state) = slot.borrow_mut().as_mut() {
            state.track = (pad, y, width, bar_h);
            state.brushes.text_targets.retain(|(hwnd, _, _)| {
                *hwnd != c.icon
                    && *hwnd != c.fill
                    && *hwnd != c.panel
                    && *hwnd != c.panel_title
                    && *hwnd != c.panel_body
            });
            state.brushes.text_targets.push((c.icon, 0, layout.icon));
            state
                .brushes
                .text_targets
                .push((c.fill, 0, layout.fill_brush));
            state
                .brushes
                .text_targets
                .push((c.panel, 0, layout.panel_brush));
            let panel_text = if layout.panel_brush == state.brushes.panel_warn {
                COL_WARN_TEXT
            } else if layout.panel_brush == state.brushes.panel_err {
                COL_ERR_TEXT
            } else {
                COL_TEXT
            };
            state
                .brushes
                .text_targets
                .push((c.panel_title, panel_text, layout.panel_brush));
            state
                .brushes
                .text_targets
                .push((c.panel_body, panel_text, layout.panel_brush));
        }
    });
    y += bar_h + s(6);
    place(c.meta_left, pad, y, width / 2, s(16), layout.show_meta);
    place(
        c.meta_right,
        pad + width / 2,
        y,
        width / 2,
        s(16),
        layout.show_meta,
    );
    if layout.show_meta {
        y += s(16);
    }
    y += s(10);
    let panel_h = if layout.show_confirm && layout.show_remember {
        s(160)
    } else if layout.show_confirm {
        s(150)
    } else if layout.show_password {
        s(118)
    } else {
        s(72)
    };
    place(c.panel, pad, y, width, panel_h, layout.show_panel);
    place(
        c.panel_title,
        pad + s(12),
        y + s(10),
        width - s(24),
        s(18),
        layout.show_panel,
    );
    place(
        c.panel_body,
        pad + s(12),
        y + s(30),
        width - s(24),
        s(32),
        layout.show_panel,
    );
    place(
        c.password,
        pad + s(12),
        y + s(66),
        width - s(24),
        s(24),
        layout.show_password,
    );
    place(
        c.confirm,
        pad + s(12),
        y + s(94),
        width - s(24),
        s(24),
        layout.show_confirm,
    );
    let remember_y = if layout.show_confirm {
        y + s(124)
    } else {
        y + s(94)
    };
    place(
        c.remember,
        pad + s(12),
        remember_y,
        width - s(24),
        s(18),
        layout.show_password && layout.show_remember,
    );
    let remember = STATE.with(|slot| {
        slot.borrow()
            .as_ref()
            .map(|state| t(&state.locale, "dialog.shellRemember"))
            .unwrap_or_default()
    });
    set_text(c.remember, &remember);
    place_buttons(layout, layout.client_h - s(42));
    resize_frame(layout.hwnd, layout.client_w, layout.client_h);
    unsafe {
        if marquee {
            SetTimer(layout.hwnd, TIMER_MARQUEE, 30, None);
        } else {
            KillTimer(layout.hwnd, TIMER_MARQUEE);
        }
    }
}

fn place_buttons(layout: &Layout, y: i32) {
    let s = |px: i32| scale(px, layout.dpi);
    let c = &layout.controls;
    let pad = s(18);
    let gap = s(8);
    let h = s(28);
    let locale_buttons = STATE.with(|slot| {
        slot.borrow()
            .as_ref()
            .map(|state| state.locale.clone())
            .unwrap_or_else(|| "en_US".to_string())
    });
    let loc = locale_buttons.as_str();
    let pack_ui = STATE.with(|slot| slot.borrow().as_ref().is_some_and(|state| state.pack_ui));
    let primary = if pack_ui {
        t(loc, "btn.pack")
    } else {
        t(loc, "btn.unlock")
    };
    let safety = if pack_ui {
        t(loc, "btn.pack")
    } else {
        t(loc, "btn.extractAnyway")
    };
    // Rightmost button is first. Widths are the natural size before fitting.
    let row: Vec<(HWND, String, i32, bool)> = match layout.buttons {
        ButtonRow::None => Vec::new(),
        ButtonRow::Cancel => vec![(c.cancel, t(loc, "btn.cancel"), s(96), false)],
        ButtonRow::Unlock => vec![
            (c.cancel, t(loc, "btn.cancel"), s(96), false),
            (c.unlock, primary, s(96), true),
        ],
        ButtonRow::Safety => vec![
            (c.cancel, t(loc, "btn.cancel"), s(96), false),
            (c.extract, safety, s(148), true),
            (c.open_gui, t(loc, "btn.openInUnveilZip"), s(148), false),
        ],
        ButtonRow::Secret => vec![
            (c.close, t(loc, "btn.close"), s(96), false),
            (c.unlock, t(loc, "btn.copy"), s(96), true),
        ],
        ButtonRow::Fail => vec![(c.close, t(loc, "btn.close"), s(96), true)],
        ButtonRow::FailOpen => vec![
            (c.close, t(loc, "btn.close"), s(96), true),
            (c.open_gui, t(loc, "btn.openInUnveilZip"), s(148), false),
        ],
    };
    for hwnd in [c.unlock, c.cancel, c.extract, c.open_gui, c.close] {
        if !row.iter().any(|(shown, _, _, _)| *shown == hwnd) {
            hide(hwnd);
        }
    }
    if row.is_empty() {
        return;
    }
    let mut widths: Vec<i32> = row.iter().map(|(_, _, w, _)| *w).collect();
    let gaps = gap * (row.len() as i32 - 1);
    let available = (layout.client_w - pad * 2).max(0);
    let floor = s(64);
    while widths.iter().sum::<i32>() + gaps > available {
        let Some(idx) = widths
            .iter()
            .enumerate()
            .max_by_key(|(_, w)| *w)
            .map(|(idx, _)| idx)
        else {
            break;
        };
        if widths[idx] <= floor {
            break;
        }
        widths[idx] -= 1;
    }
    let mut right = layout.client_w - pad;
    for (i, (hwnd, label, _, default)) in row.iter().enumerate() {
        let w = widths[i];
        right -= w;
        if right < pad {
            right = pad;
        }
        place(*hwnd, right, y, w, h, true);
        set_text(*hwnd, label);
        set_default_button(*hwnd, *default);
        right -= gap;
    }
}

fn set_default_button(hwnd: HWND, default: bool) {
    let style = if default {
        BS_DEFPUSHBUTTON
    } else {
        BS_PUSHBUTTON
    };
    unsafe {
        SendMessageW(hwnd, 0x00F4, style as usize, 1);
    }
}

fn clipped_bar(
    pad: i32,
    y: i32,
    track_w: i32,
    bar_h: i32,
    fill_w: i32,
    slide: bool,
    marquee: i32,
) -> (i32, i32, i32, i32) {
    if !slide {
        return (pad, y, fill_w.max(0), bar_h);
    }
    let span = track_w + fill_w;
    let pos = marquee.rem_euclid(span.max(1));
    let mut x = pad + pos - fill_w;
    let mut w = fill_w;
    let right = pad + track_w;
    if x < pad {
        w -= pad - x;
        x = pad;
    }
    if x + w > right {
        w = right - x;
    }
    (x, y, w.max(0), bar_h)
}

fn on_command(id: usize) {
    if id == ID_REMEMBER {
        return;
    }
    if id == ID_UNLOCK && secret_showing() {
        let secret = STATE.with(|slot| {
            slot.borrow().as_ref().and_then(|state| match &state.phase {
                ProgressPhase::Completed {
                    unsaved_secret: Some((_, secret)),
                    ..
                } => Some(secret.clone()),
                _ => None,
            })
        });
        if let Some(secret) = secret {
            let hwnd = STATE.with(|slot| slot.borrow().as_ref().map(|state| state.hwnd));
            if let Some(hwnd) = hwnd {
                let _ = crate::win32::copy_text_to_clipboard(hwnd as isize, &secret);
            }
        }
        return;
    }
    if id == ID_CLOSE && secret_showing() {
        let hwnd = STATE.with(|slot| slot.borrow().as_ref().map(|state| state.hwnd));
        if let Some(hwnd) = hwnd {
            STATE.with(|slot| {
                if let Some(state) = slot.borrow_mut().as_mut() {
                    state.hold_window_open = false;
                }
            });
            destroy_window(hwnd);
        }
        return;
    }
    if id == ID_UNLOCK && !password_phase() {
        return;
    }
    if id == ID_CANCEL && cancel_is_running() {
        request_cancel();
        return;
    }
    let decision = match id {
        ID_UNLOCK => {
            let (password, confirm, save, prompt) = read_password();
            if prompt == Some(PasswordPrompt::CreateNew)
                && !accept_new_password(&password, &confirm)
            {
                let hwnd = STATE.with(|slot| {
                    slot.borrow()
                        .as_ref()
                        .map(|state| (state.controls.panel_body, state.locale.clone()))
                });
                if let Some((body, locale)) = hwnd {
                    set_text(body, &t(&locale, "dialog.shellPwRule"));
                }
                return;
            }
            UserDecision::SubmitPassword {
                password,
                save_to_vault: save,
            }
        }
        ID_EXTRACT => UserDecision::ApproveSafetyWarnings,
        ID_OPEN => UserDecision::OpenInGui,
        ID_CLOSE | ID_CANCEL => UserDecision::Cancel,
        _ => return,
    };
    if !send_decision(decision) {
        EXIT_CODE.store(1, Ordering::Relaxed);
        close_window();
    }
}

fn password_phase() -> bool {
    STATE.with(|slot| {
        let guard = slot.borrow();
        let Some(state) = guard.as_ref() else {
            return false;
        };
        matches!(&state.phase, ProgressPhase::NeedsPassword { .. })
    })
}

fn cancel_is_running() -> bool {
    STATE.with(|slot| {
        let guard = slot.borrow();
        let Some(state) = guard.as_ref() else {
            return false;
        };
        matches!(
            &state.phase,
            ProgressPhase::Preparing { .. }
                | ProgressPhase::Running { .. }
                | ProgressPhase::Cancelling
        )
    })
}

fn request_cancel() {
    if let Ok(slot) = CANCEL.lock() {
        if let Some(flag) = slot.as_ref() {
            flag.store(true, Ordering::Relaxed);
        }
    }
}

fn read_password() -> (String, String, bool, Option<PasswordPrompt>) {
    STATE.with(|slot| {
        let guard = slot.borrow();
        let Some(state) = guard.as_ref() else {
            return (String::new(), String::new(), false, None);
        };
        let password = window_text(state.controls.password);
        let confirm = window_text(state.controls.confirm);
        let save = is_checked(state.hwnd, ID_REMEMBER as i32);
        let prompt = match &state.phase {
            ProgressPhase::NeedsPassword { prompt, .. } => Some(*prompt),
            _ => None,
        };
        (password, confirm, save, prompt)
    })
}

fn secret_showing() -> bool {
    STATE.with(|slot| {
        slot.borrow().as_ref().is_some_and(|state| {
            state.hold_window_open
                && matches!(
                    &state.phase,
                    ProgressPhase::Completed {
                        unsaved_secret: Some(_),
                        ..
                    }
                )
        })
    })
}

fn send_decision(decision: UserDecision) -> bool {
    let tx = STATE.with(|slot| {
        let mut guard = slot.borrow_mut();
        let state = guard.as_mut()?;
        if !state.awaiting_decision {
            return None;
        }
        state.awaiting_decision = false;
        Some(state.decision_tx.clone())
    });
    match tx {
        Some(tx) => tx.send(decision).is_ok(),
        // A second click while a decision is already queued is ignored.
        // Only a missing window is a hard failure.
        None => STATE.with(|slot| slot.borrow().is_some()),
    }
}

fn close_window() {
    let hwnd = STATE.with(|slot| slot.borrow().as_ref().map(|state| state.hwnd));
    if let Some(hwnd) = hwnd {
        destroy_window(hwnd);
    }
}

fn destroy_window(hwnd: HWND) {
    let already = STATE.with(|slot| {
        let mut guard = slot.borrow_mut();
        let Some(state) = guard.as_mut() else {
            return true;
        };
        if state.closed {
            return true;
        }
        state.closed = true;
        state.hold_window_open = false;
        false
    });
    if !already {
        unsafe { DestroyWindow(hwnd) };
    }
}

fn drain_phases(hwnd: HWND) {
    let phases = STATE.with(|slot| {
        let mut guard = slot.borrow_mut();
        let Some(state) = guard.as_mut() else {
            return Vec::new();
        };
        let mut phases = Vec::new();
        while let Ok(phase) = state.phase_rx.try_recv() {
            phases.push(phase);
        }
        phases
    });
    for phase in phases {
        let Some(action) = completion_hold(&phase) else {
            paint(&phase);
            continue;
        };
        if let Some(text) = &action.clipboard_text {
            let _ = crate::win32::copy_text_to_clipboard(hwnd as isize, text);
        }
        paint(&phase);
        if action.hold {
            unsafe { KillTimer(hwnd, TIMER_MARQUEE) };
        }
        if let Some(ms) = action.toast_ms {
            unsafe { SetTimer(hwnd, TIMER_TOAST_CLOSE, ms, None) };
        }
        let destroy = STATE.with(|slot| {
            slot.borrow_mut().as_mut().map(|state| {
                progress_hold_step(
                    &mut state.hold_window_open,
                    ProgressHoldEvent::Phase { hold: action.hold },
                )
            })
        });
        if destroy.unwrap_or(false) {
            EXIT_CODE.store(0, Ordering::Relaxed);
            destroy_window(hwnd);
        }
    }
}

unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_APP_PHASE => {
            drain_phases(hwnd);
            0
        }
        WM_APP_DONE => {
            drain_phases(hwnd);
            let destroy = STATE.with(|slot| {
                slot.borrow_mut().as_mut().map(|state| {
                    progress_hold_step(&mut state.hold_window_open, ProgressHoldEvent::AppDone)
                })
            });
            if destroy.unwrap_or(false) {
                destroy_window(hwnd);
            }
            0
        }
        WM_TIMER => {
            match wparam {
                TIMER_MARQUEE => tick_marquee(hwnd),
                TIMER_TOAST_CLOSE => {
                    unsafe { KillTimer(hwnd, TIMER_TOAST_CLOSE) };
                    let destroy = STATE.with(|slot| {
                        slot.borrow_mut().as_mut().map(|state| {
                            progress_hold_step(
                                &mut state.hold_window_open,
                                ProgressHoldEvent::ToastTimer,
                            )
                        })
                    });
                    if destroy.unwrap_or(false) {
                        destroy_window(hwnd);
                    }
                }
                _ => {}
            }
            0
        }
        WM_COMMAND => {
            let id = wparam & 0xffff;
            let note = (wparam >> 16) & 0xffff;
            if note == 0 {
                on_command(id);
            }
            0
        }
        WM_CLOSE => {
            on_close();
            0
        }
        WM_CTLCOLORSTATIC => brush_for(wparam, lparam),
        WM_DESTROY => {
            PostQuitMessage(EXIT_CODE.load(Ordering::Relaxed));
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

fn on_close() {
    let kind = STATE.with(|slot| {
        slot.borrow().as_ref().map(|state| match &state.phase {
            ProgressPhase::Failed { .. } => CloseKind::Fail,
            ProgressPhase::NeedsPassword { .. } | ProgressPhase::NeedsSafetyConfirm { .. } => {
                CloseKind::Prompt
            }
            ProgressPhase::Completed { .. } => CloseKind::Done,
            _ => CloseKind::Run,
        })
    });
    match kind {
        Some(CloseKind::Done) => close_window(),
        Some(CloseKind::Fail) | Some(CloseKind::Prompt) => {
            if !send_decision(UserDecision::Cancel) {
                close_window();
            }
        }
        _ => request_cancel(),
    }
}

enum CloseKind {
    Run,
    Prompt,
    Fail,
    Done,
}

fn tick_marquee(_hwnd: HWND) {
    let step = STATE.with(|slot| {
        let mut guard = slot.borrow_mut();
        let state = guard.as_mut()?;
        state.marquee = state.marquee.wrapping_add(scale(8, state.dpi));
        let (x, y, w, h) = state.track;
        let full_w = (w / 3).max(scale(24, state.dpi));
        let (fx, fy, fw, fh) = clipped_bar(x, y, w, h, full_w, true, state.marquee);
        Some((state.controls.fill, fx, fy, fw, fh))
    });
    if let Some((fill, x, y, w, h)) = step {
        place(fill, x, y, w, h, w > 0);
    }
}

fn brush_for(wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    let hwnd = lparam as HWND;
    let hdc = wparam as *mut core::ffi::c_void;
    STATE.with(|slot| {
        let guard = slot.borrow();
        let Some(state) = guard.as_ref() else {
            return 0;
        };
        if hwnd == state.controls.track {
            return state.brushes.track as LRESULT;
        }
        if let Some((_, color, brush)) = state
            .brushes
            .text_targets
            .iter()
            .find(|(h, _, _)| *h == hwnd)
        {
            if *color != 0 {
                set_text_color(hdc, *color);
            }
            return *brush as LRESULT;
        }
        let color = if hwnd == state.controls.hero || hwnd == state.controls.pct {
            COL_TEXT
        } else if hwnd == state.controls.sub
            || hwnd == state.controls.meta_left
            || hwnd == state.controls.meta_right
        {
            COL_MUTED
        } else {
            COL_SEC
        };
        set_text_color(hdc, color);
        state.brushes.bg as LRESULT
    })
}

unsafe extern "system" fn edit_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_KEYDOWN && wparam == 13 {
        let parent = GetParent(hwnd);
        PostMessageW(parent, WM_COMMAND, ID_UNLOCK, 0);
        return 0;
    }
    let prev = STATE.with(|slot| {
        slot.borrow()
            .as_ref()
            .map(|state| state.edit_proc)
            .unwrap_or(0)
    });
    if prev == 0 {
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }
    let prev: WNDPROC = Some(std::mem::transmute::<
        isize,
        unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT,
    >(prev));
    CallWindowProcW(prev, hwnd, msg, wparam, lparam)
}

fn spawn_gui(paths: &[PathBuf], tab: crate::cli::GuiTab) {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let _ = std::process::Command::new(exe)
        .args(crate::cli::gui_launch_args_for(paths, tab))
        .spawn();
}

fn locale_of(data_dir: &Path) -> String {
    let language = std::fs::read_to_string(data_dir.join("settings.json"))
        .ok()
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
        .and_then(|v| {
            v.get("language")
                .and_then(|s| s.as_str())
                .map(str::to_string)
        })
        .unwrap_or_else(|| "auto".to_string());
    resolve_locale(&language)
}

fn archive_label(paths: &[PathBuf]) -> String {
    paths
        .first()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "archive".to_string())
}

fn preview_destination(action: &ShellAction, paths: &[PathBuf], picked: Option<&Path>) -> String {
    let parent = paths
        .first()
        .and_then(|p| p.parent())
        .unwrap_or_else(|| Path::new("."));
    let folder = match action {
        ShellAction::ExtractHere | ShellAction::PackDialog => parent.to_path_buf(),
        ShellAction::ExtractToFolder => parent.join(clean_output_stem(&archive_label(paths))),
        ShellAction::ExtractFiles => picked
            .map(Path::to_path_buf)
            .unwrap_or_else(|| parent.to_path_buf()),
        ShellAction::PackDefault | ShellAction::PackRecipe(_) => {
            crate::shell_job::shell_pack_target(paths).0
        }
    };
    let mut text = folder.display().to_string();
    if !text.ends_with(['/', '\\']) {
        text.push('\\');
    }
    text
}

fn format_bytes(n: u64) -> String {
    const K: f64 = 1024.0;
    let n = n as f64;
    if n < K {
        return format!("{n:.0} B");
    }
    if n < K * K {
        return format!("{:.1} KB", n / K);
    }
    if n < K * K * K {
        return format!("{:.1} MB", n / K / K);
    }
    format!("{:.1} GB", n / K / K / K)
}

fn format_eta(seconds: u64) -> String {
    let h = seconds / 3600;
    let m = (seconds % 3600) / 60;
    let s = seconds % 60;
    if h > 0 {
        format!("{h:02}:{m:02}:{s:02}")
    } else {
        format!("{m:02}:{s:02}")
    }
}

fn scale(px: i32, dpi: i32) -> i32 {
    px * dpi.max(96) / 96
}

fn system_dpi() -> i32 {
    let hdc = get_dc(std::ptr::null_mut());
    let dpi = get_device_caps(hdc, 88);
    release_dc(std::ptr::null_mut(), hdc);
    if dpi > 0 {
        dpi
    } else {
        96
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn set_text(hwnd: HWND, text: &str) {
    let data = wide(text);
    unsafe { SetWindowTextW(hwnd, data.as_ptr()) };
}

fn window_text(hwnd: HWND) -> String {
    let mut buf = [0u16; 1024];
    let n = unsafe { GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
    if n <= 0 {
        return String::new();
    }
    String::from_utf16_lossy(&buf[..n as usize])
}

fn place(hwnd: HWND, x: i32, y: i32, w: i32, h: i32, show: bool) {
    unsafe {
        if show {
            MoveWindow(hwnd, x, y, w.max(0), h.max(0), 1);
            ShowWindow(hwnd, SW_SHOW);
        } else {
            ShowWindow(hwnd, SW_HIDE);
        }
    }
}

fn hide(hwnd: HWND) {
    unsafe { ShowWindow(hwnd, SW_HIDE) };
}

fn resize_frame(hwnd: HWND, client_w: i32, client_h: i32) {
    let style = frame_style();
    let mut rect = RECT {
        left: 0,
        top: 0,
        right: client_w,
        bottom: client_h,
    };
    unsafe {
        AdjustWindowRectEx(&mut rect, style, 0, frame_ex_style());
        SetWindowPos(
            hwnd,
            std::ptr::null_mut(),
            0,
            0,
            rect.right - rect.left,
            rect.bottom - rect.top,
            SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE,
        );
    }
}

fn frame_style() -> WINDOW_STYLE {
    WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN | WS_BORDER
}

fn frame_ex_style() -> WINDOW_EX_STYLE {
    WS_EX_APPWINDOW | WS_EX_DLGMODALFRAME
}

fn create_frame(class: &[u16], width: i32, height: i32, _dpi: i32) -> HWND {
    let style = frame_style();
    let mut rect = RECT {
        left: 0,
        top: 0,
        right: width,
        bottom: height,
    };
    unsafe {
        AdjustWindowRectEx(&mut rect, style, 0, frame_ex_style());
        let outer_w = rect.right - rect.left;
        let outer_h = rect.bottom - rect.top;
        let x = (GetSystemMetrics(0) - outer_w) / 2;
        let y = (GetSystemMetrics(1) - outer_h) / 2;
        let title = wide("UnveilZip");
        CreateWindowExW(
            frame_ex_style(),
            class.as_ptr(),
            title.as_ptr(),
            style,
            x,
            y,
            outer_w,
            outer_h,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            module_handle(),
            std::ptr::null(),
        )
    }
}

fn create_controls(parent: HWND, _dpi: i32) -> Controls {
    let text = child_style(0x80);
    let button = WS_CHILD | WS_CLIPSIBLINGS | WS_TABSTOP | (BS_PUSHBUTTON as WINDOW_STYLE);
    let primary = WS_CHILD | WS_CLIPSIBLINGS | WS_TABSTOP | (BS_DEFPUSHBUTTON as WINDOW_STYLE);
    Controls {
        icon: child(parent, "STATIC", text, 0),
        hero: child(parent, "STATIC", text, 0),
        sub: child(parent, "STATIC", text, 0),
        file: child(parent, "STATIC", text, 0),
        pct: child(parent, "STATIC", text | 0x2, 0),
        track: child(parent, "STATIC", text, 0),
        fill: child(parent, "STATIC", text, 0),
        meta_left: child(parent, "STATIC", text, 0),
        meta_right: child(parent, "STATIC", text | 0x2, 0),
        panel: child(parent, "STATIC", text, 0),
        panel_title: child(parent, "STATIC", text, 0),
        panel_body: child(parent, "STATIC", text, 0),
        password: child(
            parent,
            "EDIT",
            WS_CHILD
                | WS_CLIPSIBLINGS
                | WS_TABSTOP
                | WS_BORDER
                | (ES_PASSWORD | ES_AUTOHSCROLL) as WINDOW_STYLE,
            0,
        ),
        confirm: child(
            parent,
            "EDIT",
            WS_CHILD
                | WS_CLIPSIBLINGS
                | WS_TABSTOP
                | WS_BORDER
                | (ES_PASSWORD | ES_AUTOHSCROLL) as WINDOW_STYLE,
            0,
        ),
        remember: child(
            parent,
            "BUTTON",
            WS_CHILD | WS_CLIPSIBLINGS | WS_TABSTOP | (BS_AUTOCHECKBOX as WINDOW_STYLE),
            ID_REMEMBER,
        ),
        unlock: child(parent, "BUTTON", primary, ID_UNLOCK),
        cancel: child(parent, "BUTTON", button, ID_CANCEL),
        extract: child(parent, "BUTTON", primary, ID_EXTRACT),
        open_gui: child(parent, "BUTTON", button, ID_OPEN),
        close: child(parent, "BUTTON", primary, ID_CLOSE),
    }
}

fn child(parent: HWND, class_name: &str, style: WINDOW_STYLE, id: usize) -> HWND {
    let class = wide(class_name);
    unsafe {
        CreateWindowExW(
            0 as WINDOW_EX_STYLE,
            class.as_ptr(),
            std::ptr::null::<u16>(),
            style,
            0,
            0,
            0,
            0,
            parent,
            id as HWND,
            module_handle(),
            std::ptr::null(),
        )
    }
}

fn child_style(extra: u32) -> WINDOW_STYLE {
    WS_CHILD | WS_CLIPSIBLINGS | extra
}

fn order_controls(controls: &Controls) {
    raise(controls.fill);
    raise(controls.panel_title);
    raise(controls.panel_body);
    raise(controls.password);
    raise(controls.confirm);
    raise(controls.remember);
    raise(controls.unlock);
    raise(controls.cancel);
    raise(controls.extract);
    raise(controls.open_gui);
    raise(controls.close);
}

fn raise(hwnd: HWND) {
    unsafe {
        SetWindowPos(
            hwnd,
            HWND_TOP,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
        );
    }
}

fn apply_font(controls: &Controls, font: *mut core::ffi::c_void, bold: *mut core::ffi::c_void) {
    let all = [
        controls.hero,
        controls.sub,
        controls.file,
        controls.pct,
        controls.meta_left,
        controls.meta_right,
        controls.panel_title,
        controls.panel_body,
        controls.password,
        controls.confirm,
        controls.remember,
        controls.unlock,
        controls.cancel,
        controls.extract,
        controls.open_gui,
        controls.close,
    ];
    for hwnd in all {
        unsafe { SendMessageW(hwnd, WM_SETFONT, font as usize, 1) };
    }
    unsafe { SendMessageW(controls.hero, WM_SETFONT, bold as usize, 1) };
    unsafe { SendMessageW(controls.panel_title, WM_SETFONT, bold as usize, 1) };
    unsafe { SendMessageW(controls.pct, WM_SETFONT, bold as usize, 1) };
}

fn subclass_password(edit: HWND) -> isize {
    unsafe {
        let prev = GetWindowLongPtrW(edit, GWLP_WNDPROC);
        let proc_ptr = edit_proc as *const () as isize;
        SetWindowLongPtrW(edit, GWLP_WNDPROC, proc_ptr);
        prev
    }
}

fn make_brushes(bg: *mut core::ffi::c_void, controls: &Controls) -> Brushes {
    let mut brushes = Brushes {
        bg,
        text_targets: Vec::new(),
        icon: create_brush(COL_ICON),
        icon_warn: create_brush(COL_ICON_WARN),
        icon_err: create_brush(COL_ICON_ERR),
        track: create_brush(COL_TRACK),
        accent: create_brush(COL_ACCENT),
        warn: create_brush(COL_WARN),
        err: create_brush(COL_ERR),
        panel: create_brush(COL_PANEL),
        panel_warn: create_brush(COL_PANEL_WARN),
        panel_err: create_brush(COL_PANEL_ERR),
    };
    brushes.text_targets.push((controls.icon, 0, brushes.icon));
    brushes
        .text_targets
        .push((controls.track, 0, brushes.track));
    brushes
        .text_targets
        .push((controls.fill, 0, brushes.accent));
    brushes
}

fn register_class(class: &[u16], bg: *mut core::ffi::c_void) -> bool {
    #[repr(C)]
    struct RawClass {
        style: u32,
        proc: WNDPROC,
        cls_extra: i32,
        wnd_extra: i32,
        instance: *mut core::ffi::c_void,
        icon: *mut core::ffi::c_void,
        cursor: *mut core::ffi::c_void,
        background: *mut core::ffi::c_void,
        menu: *const u16,
        class_name: *const u16,
    }
    unsafe {
        let cursor = LoadCursorW(std::ptr::null_mut(), IDC_ARROW);
        let raw = RawClass {
            style: 3,
            proc: Some(wnd_proc),
            cls_extra: 0,
            wnd_extra: 0,
            instance: module_handle(),
            icon: std::ptr::null_mut(),
            cursor,
            background: bg,
            menu: std::ptr::null::<u16>(),
            class_name: class.as_ptr(),
        };
        register_class_w(&raw) != 0
    }
}

fn release_gdi(state: &WindowState) {
    delete_object(state.font);
    delete_object(state.font_bold);
    delete_object(state.brushes.icon);
    delete_object(state.brushes.icon_warn);
    delete_object(state.brushes.icon_err);
    delete_object(state.brushes.track);
    delete_object(state.brushes.accent);
    delete_object(state.brushes.warn);
    delete_object(state.brushes.err);
    delete_object(state.brushes.panel);
    delete_object(state.brushes.panel_warn);
    delete_object(state.brushes.panel_err);
}

fn init_controls() {
    #[repr(C)]
    struct Icc {
        size: u32,
        flags: u32,
    }
    let icc = Icc {
        size: 8,
        flags: 0x40ff,
    };
    init_common_controls_ex(&icc);
}

#[link(name = "comctl32")]
extern "system" {
    fn InitCommonControlsEx(icc: *const core::ffi::c_void) -> i32;
}

fn init_common_controls_ex(icc: &impl Sized) {
    unsafe { InitCommonControlsEx(icc as *const _ as *const core::ffi::c_void) };
}

#[link(name = "user32")]
extern "system" {
    fn RegisterClassW(class: *const core::ffi::c_void) -> u16;
    fn IsDlgButtonChecked(dialog: HWND, id: i32) -> u32;
    fn GetDC(hwnd: HWND) -> *mut core::ffi::c_void;
    fn ReleaseDC(hwnd: HWND, hdc: *mut core::ffi::c_void) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetModuleHandleW(name: *const u16) -> *mut core::ffi::c_void;
}

fn register_class_w(class: &impl Sized) -> u16 {
    unsafe { RegisterClassW(class as *const _ as *const core::ffi::c_void) }
}

fn module_handle() -> *mut core::ffi::c_void {
    unsafe { GetModuleHandleW(std::ptr::null::<u16>()) }
}

fn is_checked(dialog: HWND, id: i32) -> bool {
    unsafe { IsDlgButtonChecked(dialog, id) == 1 }
}

#[link(name = "gdi32")]
extern "system" {
    fn CreateFontW(
        height: i32,
        width: i32,
        escapement: i32,
        orientation: i32,
        weight: i32,
        italic: u32,
        underline: u32,
        strike: u32,
        charset: u32,
        out_precision: u32,
        clip_precision: u32,
        quality: u32,
        pitch: u32,
        face: *const u16,
    ) -> *mut core::ffi::c_void;
    fn CreateSolidBrush(color: u32) -> *mut core::ffi::c_void;
    fn DeleteObject(obj: *mut core::ffi::c_void) -> i32;
    fn SetTextColor(hdc: *mut core::ffi::c_void, color: u32) -> u32;
    fn SetBkMode(hdc: *mut core::ffi::c_void, mode: i32) -> i32;
    fn GetDeviceCaps(hdc: *mut core::ffi::c_void, index: i32) -> i32;
}

fn create_brush(color: u32) -> *mut core::ffi::c_void {
    unsafe { CreateSolidBrush(color) }
}

fn delete_object(obj: *mut core::ffi::c_void) {
    if !obj.is_null() {
        unsafe { DeleteObject(obj) };
    }
}

fn create_ui_font(height: i32, weight: i32) -> *mut core::ffi::c_void {
    let face = wide("Segoe UI");
    unsafe {
        CreateFontW(
            -height,
            0,
            0,
            0,
            weight,
            0,
            0,
            0,
            1,
            0,
            0,
            5,
            0,
            face.as_ptr(),
        )
    }
}

fn set_text_color(hdc: *mut core::ffi::c_void, color: u32) {
    unsafe {
        SetBkMode(hdc, 1);
        SetTextColor(hdc, color);
    }
}

fn get_dc(hwnd: HWND) -> *mut core::ffi::c_void {
    unsafe { GetDC(hwnd) }
}

fn release_dc(hwnd: HWND, hdc: *mut core::ffi::c_void) {
    unsafe { ReleaseDC(hwnd, hdc) };
}

fn get_device_caps(hdc: *mut core::ffi::c_void, index: i32) -> i32 {
    unsafe { GetDeviceCaps(hdc, index) }
}
