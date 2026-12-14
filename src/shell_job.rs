use crate::cli::ShellExtractAction;
use crate::extractor::{
    clean_output_stem, dispose_job_sources, extract_job_single, inspect_job, job_parent_dir,
    resolve_destination, DestinationPolicy,
};
use crate::grouper::group_paths_into_jobs;
use crate::history::HistoryStore;
use crate::ipc::{coalesce_batch, BatchRole};
use crate::models::{
    history_disguise_key, ui_error_from_engine, ui_msg, ArchiveJob, EngineSettings, ExtractError,
    ExtractProgress, ProgressGate, UiMessage, PW_ENTERED,
};
use crate::vault::PasswordVault;
use crate::win32::get_app_data_dir;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

const EXIT_OK: i32 = 0;
const EXIT_FAIL: i32 = 1;
const EXIT_CANCEL: i32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordPrompt {
    Needed,
    Rejected,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProgressPhase {
    Preparing {
        archive: String,
        destination: String,
    },
    Running {
        archive: String,
        destination: String,
        progress: ExtractProgress,
    },
    NeedsPassword {
        archive: String,
        destination: String,
        prompt: PasswordPrompt,
        show_remember: bool,
    },
    NeedsSafetyConfirm {
        archive: String,
        destination: String,
        summary: UiMessage,
    },
    Cancelling,
    Failed {
        archive: String,
        destination: String,
        message: UiMessage,
        can_open_in_gui: bool,
        progress: ExtractProgress,
    },
    Completed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserDecision {
    SubmitPassword {
        password: String,
        save_to_vault: bool,
    },
    ApproveSafetyWarnings,
    OpenInGui,
    Cancel,
}

pub trait ShellProgress {
    fn bind_cancel(&mut self, flag: &Arc<AtomicBool>);
    fn present(&mut self, phase: &ProgressPhase);
    fn decide(&mut self) -> UserDecision;
}

struct WorkItem {
    job: ArchiveJob,
    nested: bool,
}

pub type SpawnGui = Box<dyn FnMut(&[PathBuf])>;

pub struct ShellJobRunner {
    pub action: ShellExtractAction,
    pub paths: Vec<PathBuf>,
    pub data_dir: PathBuf,
    pub picked_directory: Option<PathBuf>,
    pub spawn_gui: SpawnGui,
    /// Set before the progress window can take a click, so Cancel and the
    /// worker share one flag.
    pub cancel: Option<Arc<AtomicBool>>,
}

impl ShellJobRunner {
    pub fn run(mut self, ui: &mut dyn ShellProgress) -> i32 {
        let cancel = self
            .cancel
            .take()
            .unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
        ui.bind_cancel(&cancel);
        if self.action == ShellExtractAction::ExtractFiles && self.picked_directory.is_none() {
            ui.present(&ProgressPhase::Cancelling);
            return EXIT_CANCEL;
        }

        let settings = load_settings(&self.data_dir);
        let mut vault = PasswordVault::open(&self.data_dir.join("vault.json"));
        let mut history = HistoryStore::open(&self.data_dir.join("history.json"));
        let destination =
            preview_destination(self.action, &self.paths, self.picked_directory.as_deref());
        ui.present(&ProgressPhase::Preparing {
            archive: archive_label(&self.paths),
            destination: destination.clone(),
        });

        let expanded = expand_one_level(&self.paths, &cancel);
        if cancel.load(Ordering::Relaxed) {
            ui.present(&ProgressPhase::Cancelling);
            return EXIT_CANCEL;
        }
        let (jobs, _) = group_paths_into_jobs(&expanded, &settings, 0, None);
        if cancel.load(Ordering::Relaxed) {
            ui.present(&ProgressPhase::Cancelling);
            return EXIT_CANCEL;
        }
        if jobs.is_empty() || jobs.iter().all(|job| job.status == "skipped") {
            return self.fail(
                ui,
                &archive_label(&self.paths),
                &destination,
                ui_msg("msg.notArchive"),
                &ExtractProgress::idle(),
                &self.paths.clone(),
            );
        }

        let mut queue: std::collections::VecDeque<WorkItem> = jobs
            .into_iter()
            .map(|job| WorkItem { job, nested: false })
            .collect();

        while let Some(item) = queue.pop_front() {
            if cancel.load(Ordering::Relaxed) {
                ui.present(&ProgressPhase::Cancelling);
                return EXIT_CANCEL;
            }
            // desktop.ini, notes, and other non-archives are skipped jobs.
            // They must not fail a batch that also contains an archive.
            if item.job.status == "skipped" {
                continue;
            }
            match self.drive_item(
                item,
                &settings,
                &mut vault,
                &mut history,
                &cancel,
                ui,
                &mut queue,
            ) {
                Step::Continue => {}
                Step::Stop(code) => return code,
            }
        }

        ui.present(&ProgressPhase::Completed);
        EXIT_OK
    }

    #[allow(clippy::too_many_arguments)]
    fn drive_item(
        &mut self,
        mut item: WorkItem,
        settings: &EngineSettings,
        vault: &mut PasswordVault,
        history: &mut HistoryStore,
        cancel: &Arc<AtomicBool>,
        ui: &mut dyn ShellProgress,
        queue: &mut std::collections::VecDeque<WorkItem>,
    ) -> Step {
        if !item.nested {
            inspect_job(&mut item.job, vault, settings, &[]);
        }
        let archive = item.job.title.clone();
        let destination = display_dir(&self.destination_for(&item, settings));

        if cancel.load(Ordering::Relaxed) {
            ui.present(&ProgressPhase::Cancelling);
            return Step::Stop(EXIT_CANCEL);
        }

        if matches!(item.job.status.as_str(), "locked") {
            match self.password_loop(&mut item.job, vault, settings, ui, &archive, &destination) {
                Step::Continue => {}
                other => return other,
            }
        }

        if item.job.status == "warning" {
            ui.present(&ProgressPhase::NeedsSafetyConfirm {
                archive: archive.clone(),
                destination: destination.clone(),
                summary: safety_summary(&item.job, settings),
            });
            match ui.decide() {
                UserDecision::ApproveSafetyWarnings => {}
                UserDecision::OpenInGui => {
                    (self.spawn_gui)(&part_paths(&item.job));
                    return Step::Stop(EXIT_OK);
                }
                UserDecision::Cancel | UserDecision::SubmitPassword { .. } => {
                    return Step::Stop(EXIT_CANCEL);
                }
            }
        }

        if !matches!(item.job.status.as_str(), "ready" | "warning" | "extracting") {
            let message = if item.job.status_message.key.is_empty() {
                ui_msg("msg.notArchive")
            } else {
                item.job.status_message.clone()
            };
            return Step::Stop(self.fail(
                ui,
                &archive,
                &destination,
                message,
                &ExtractProgress::idle(),
                &part_paths(&item.job),
            ));
        }

        let policy = self.policy_for(&item);
        let archive_for_cb = archive.clone();
        let destination_for_cb = destination.clone();
        let mut last_progress = ExtractProgress::idle();
        let mut gate = ProgressGate::new();
        let result = extract_job_single(
            &mut item.job,
            vault,
            settings,
            &policy,
            cancel,
            |progress| {
                last_progress = progress.clone();
                if !gate.allow(progress) {
                    return;
                }
                ui.present(&ProgressPhase::Running {
                    archive: archive_for_cb.clone(),
                    destination: destination_for_cb.clone(),
                    progress: progress.clone(),
                });
            },
        );

        match result {
            Ok((final_dir, created_paths, blocked)) => {
                record_history(
                    history,
                    &item.job,
                    settings,
                    &final_dir,
                    created_paths,
                    blocked,
                    &self.data_dir,
                );
                let followups = std::mem::take(&mut item.job.followup_jobs);
                for job in followups.into_iter().rev() {
                    queue.push_front(WorkItem { job, nested: true });
                }
                Step::Continue
            }
            Err(ExtractError::Cancelled) => {
                ui.present(&ProgressPhase::Cancelling);
                Step::Stop(EXIT_CANCEL)
            }
            Err(ExtractError::Engine(msg)) => Step::Stop(self.fail(
                ui,
                &archive,
                &destination,
                ui_error_from_engine(&msg),
                &last_progress,
                &part_paths(&item.job),
            )),
        }
    }

    fn password_loop(
        &mut self,
        job: &mut ArchiveJob,
        vault: &mut PasswordVault,
        settings: &EngineSettings,
        ui: &mut dyn ShellProgress,
        archive: &str,
        destination: &str,
    ) -> Step {
        let mut prompt = PasswordPrompt::Needed;
        loop {
            ui.present(&ProgressPhase::NeedsPassword {
                archive: archive.to_string(),
                destination: destination.to_string(),
                prompt,
                show_remember: !vault.is_locked,
            });
            match ui.decide() {
                UserDecision::Cancel | UserDecision::ApproveSafetyWarnings => {
                    return Step::Stop(EXIT_CANCEL);
                }
                UserDecision::OpenInGui => {
                    (self.spawn_gui)(&part_paths(job));
                    return Step::Stop(EXIT_OK);
                }
                UserDecision::SubmitPassword {
                    password,
                    save_to_vault,
                } => {
                    inspect_job(
                        job,
                        vault,
                        settings,
                        &[(password.clone(), PW_ENTERED.to_string())],
                    );
                    if job.status == "locked" {
                        prompt = PasswordPrompt::Rejected;
                        continue;
                    }
                    if save_to_vault {
                        vault.add(&password, &job.title, Vec::new(), false);
                    }
                    return Step::Continue;
                }
            }
        }
    }

    fn fail(
        &mut self,
        ui: &mut dyn ShellProgress,
        archive: &str,
        destination: &str,
        message: UiMessage,
        progress: &ExtractProgress,
        open_paths: &[PathBuf],
    ) -> i32 {
        let can_open_in_gui = open_paths.iter().any(|p| p.exists());
        ui.present(&ProgressPhase::Failed {
            archive: archive.to_string(),
            destination: destination.to_string(),
            message,
            can_open_in_gui,
            progress: progress.clone(),
        });
        if matches!(ui.decide(), UserDecision::OpenInGui) && can_open_in_gui {
            (self.spawn_gui)(open_paths);
            EXIT_OK
        } else {
            EXIT_FAIL
        }
    }

    fn policy_for(&self, item: &WorkItem) -> DestinationPolicy {
        if item.nested {
            return DestinationPolicy::OverrideRoot(job_parent_dir(&item.job));
        }
        match self.action {
            ShellExtractAction::ExtractHere => DestinationPolicy::FlatInParent,
            ShellExtractAction::ExtractToFolder => DestinationPolicy::SubfolderInParent,
            ShellExtractAction::ExtractFiles => DestinationPolicy::FlatInDirectory(
                self.picked_directory
                    .clone()
                    .unwrap_or_else(|| job_parent_dir(&item.job)),
            ),
        }
    }

    fn destination_for(&self, item: &WorkItem, settings: &EngineSettings) -> PathBuf {
        resolve_destination(&item.job, settings, &self.policy_for(item)).0
    }
}

fn part_paths(job: &ArchiveJob) -> Vec<PathBuf> {
    job.parts.iter().map(|part| part.path.clone()).collect()
}

/// One directory level, the same way the GUI enqueue expands a dropped folder.
fn expand_one_level(paths: &[PathBuf], cancel: &AtomicBool) -> Vec<PathBuf> {
    let mut expanded = Vec::new();
    for path in paths {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        if path.is_dir() {
            if let Ok(rd) = fs::read_dir(path) {
                for entry in rd.flatten() {
                    if entry.path().is_file() {
                        expanded.push(entry.path());
                    }
                }
            }
        } else if path.is_file() {
            expanded.push(path.clone());
        }
    }
    expanded
}

enum Step {
    Continue,
    Stop(i32),
}

#[allow(clippy::too_many_arguments)]
fn record_history(
    history: &mut HistoryStore,
    job: &ArchiveJob,
    settings: &EngineSettings,
    final_dir: &Path,
    created_paths: Vec<String>,
    blocked: usize,
    data_dir: &Path,
) {
    let outcome = dispose_job_sources(
        job,
        settings.source_disposal(),
        final_dir,
        &created_paths,
        blocked,
        Some(data_dir),
    );
    let src_paths: Vec<PathBuf> = job.parts.iter().map(|p| p.path.clone()).collect();
    let motw_kept = settings.preserve_motw && job.parts.iter().any(|p| p.motw_raw.is_some());
    history.append(
        &job.job_id,
        &job.title,
        &history_disguise_key(job),
        job.archive_format.as_deref().unwrap_or(""),
        &final_dir.to_string_lossy(),
        src_paths
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect(),
        created_paths,
        &job.matched_password_label.clone().unwrap_or_default(),
        job.nested_reports.clone(),
        blocked,
        motw_kept,
        outcome.recycled,
        outcome.any_deleted,
        "verified",
    );
}

fn safety_summary(job: &ArchiveJob, settings: &EngineSettings) -> UiMessage {
    let exec_warned = settings.warn_executables
        && job
            .warning_messages
            .iter()
            .any(|msg| msg.key == "warn.executables");
    if exec_warned {
        let execs: Vec<_> = job.members.iter().filter(|m| m.is_risky_ext).collect();
        if !execs.is_empty() {
            let names = execs
                .iter()
                .take(3)
                .map(|m| m.display_name.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            return ui_msg("warn.shellExecutables")
                .var("count", execs.len())
                .var("names", names);
        }
    }
    job.warning_messages
        .first()
        .cloned()
        .unwrap_or_else(|| ui_msg("dialog.shellTitleReview"))
}

fn load_settings(data_dir: &Path) -> EngineSettings {
    let mut settings: EngineSettings = fs::read_to_string(data_dir.join("settings.json"))
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default();
    settings.normalize();
    settings
}

fn archive_label(paths: &[PathBuf]) -> String {
    paths
        .first()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "archive".to_string())
}

fn preview_destination(
    action: ShellExtractAction,
    paths: &[PathBuf],
    picked: Option<&Path>,
) -> String {
    let parent = paths
        .first()
        .and_then(|p| p.parent())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let folder = match action {
        ShellExtractAction::ExtractHere => parent,
        ShellExtractAction::ExtractToFolder => {
            parent.join(clean_output_stem(&archive_label(paths)))
        }
        ShellExtractAction::ExtractFiles => picked.map(Path::to_path_buf).unwrap_or(parent),
    };
    display_dir(&folder)
}

fn display_dir(path: &Path) -> String {
    let mut text = path.display().to_string();
    if !text.ends_with(['/', '\\']) {
        text.push(std::path::MAIN_SEPARATOR);
    }
    text
}

pub fn launch(action: ShellExtractAction, paths: Vec<PathBuf>) -> i32 {
    let data_dir = get_app_data_dir();
    let _ = fs::create_dir_all(&data_dir);
    let lock = data_dir.join(format!("shell-batch-{}.json", action.as_str()));
    let names: Vec<String> = paths
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    let paths = match coalesce_batch(&lock, &names, Duration::from_millis(350)) {
        BatchRole::Follower => return EXIT_OK,
        BatchRole::Leader(all) => all.into_iter().map(PathBuf::from).collect::<Vec<_>>(),
    };
    let picked_directory = if action == ShellExtractAction::ExtractFiles {
        match pick_shell_folder(&data_dir) {
            Some(dir) => Some(dir),
            None => return EXIT_CANCEL,
        }
    } else {
        None
    };

    #[cfg(windows)]
    {
        crate::progress_win::run_shell_window(action, paths, data_dir, picked_directory)
    }
    #[cfg(not(windows))]
    {
        let mut ui = HeadlessProgress::default();
        ShellJobRunner {
            action,
            paths,
            data_dir,
            picked_directory,
            spawn_gui: Box::new(|gui_paths| {
                let _ = gui_paths;
            }),
            cancel: None,
        }
        .run(&mut ui)
    }
}

fn pick_shell_folder(data_dir: &Path) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let settings = load_settings(data_dir);
        let title = crate::i18n::t(
            &crate::i18n::resolve_locale(&settings.language),
            "dialog.pickDest",
        );
        rfd::FileDialog::new().set_title(&title).pick_folder()
    }
    #[cfg(not(windows))]
    {
        let _ = data_dir;
        None
    }
}

#[cfg(not(windows))]
#[derive(Default)]
struct HeadlessProgress {
    flag: Option<Arc<AtomicBool>>,
}

#[cfg(not(windows))]
impl ShellProgress for HeadlessProgress {
    fn bind_cancel(&mut self, flag: &Arc<AtomicBool>) {
        self.flag = Some(Arc::clone(flag));
    }

    fn present(&mut self, phase: &ProgressPhase) {
        eprintln!("unveilzip: {phase:?}");
    }

    fn decide(&mut self) -> UserDecision {
        if let Some(flag) = &self.flag {
            flag.store(true, Ordering::Relaxed);
        }
        UserDecision::Cancel
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::io::{Cursor, Write};
    use zip::write::SimpleFileOptions;
    use zip::{AesMode, CompressionMethod, ZipWriter};

    struct Script {
        phases: Vec<ProgressPhase>,
        decisions: VecDeque<UserDecision>,
        flag: Arc<AtomicBool>,
        cancel_when_running: bool,
        cancel_on_prepare: bool,
    }

    impl Script {
        fn new(decisions: Vec<UserDecision>) -> Self {
            Self {
                phases: Vec::new(),
                decisions: decisions.into(),
                flag: Arc::new(AtomicBool::new(false)),
                cancel_when_running: false,
                cancel_on_prepare: false,
            }
        }
    }

    impl ShellProgress for Script {
        fn bind_cancel(&mut self, flag: &Arc<AtomicBool>) {
            self.flag = Arc::clone(flag);
        }

        fn present(&mut self, phase: &ProgressPhase) {
            if self.cancel_when_running {
                if let ProgressPhase::Running { .. } = phase {
                    self.flag.store(true, Ordering::Relaxed);
                }
            }
            if self.cancel_on_prepare {
                if let ProgressPhase::Preparing { .. } = phase {
                    self.flag.store(true, Ordering::Relaxed);
                }
            }
            self.phases.push(phase.clone());
        }

        fn decide(&mut self) -> UserDecision {
            self.decisions.pop_front().unwrap_or(UserDecision::Cancel)
        }
    }

    struct Temp {
        path: PathBuf,
    }

    impl Temp {
        fn new(tag: &str) -> Self {
            let path = std::env::temp_dir()
                .join(format!("unveil_shell_{tag}_{}", crate::models::new_id("s")));
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }
        fn join(&self, name: &str) -> PathBuf {
            self.path.join(name)
        }
    }

    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn zip_bytes(entries: &[(&str, &[u8])], password: Option<&str>) -> Vec<u8> {
        let mut cur = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut cur);
            for (name, data) in entries {
                let mut opts =
                    SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
                if let Some(pw) = password {
                    opts = opts.with_aes_encryption(AesMode::Aes256, pw);
                }
                zw.start_file(*name, opts).unwrap();
                zw.write_all(data).unwrap();
            }
            zw.finish().unwrap();
        }
        cur.into_inner()
    }

    fn runner(tmp: &Temp, action: ShellExtractAction, paths: Vec<PathBuf>) -> ShellJobRunner {
        let data = tmp.join("data");
        fs::create_dir_all(&data).unwrap();
        ShellJobRunner {
            action,
            paths,
            data_dir: data,
            picked_directory: None,
            spawn_gui: Box::new(|_| {}),
            cancel: None,
        }
    }

    fn with_spawn(
        mut job: ShellJobRunner,
        spawned: Arc<std::sync::Mutex<Vec<Vec<PathBuf>>>>,
    ) -> ShellJobRunner {
        job.spawn_gui = Box::new(move |paths| {
            spawned.lock().unwrap().push(paths.to_vec());
        });
        job
    }

    #[test]
    fn shell_happy_path_extracts_and_does_not_open_gui() {
        let tmp = Temp::new("happy");
        let path = tmp.join("notes.zip");
        fs::write(&path, zip_bytes(&[("hello.txt", b"hi")], None)).unwrap();
        let spawned = Arc::new(std::sync::Mutex::new(Vec::new()));
        let job = with_spawn(
            runner(&tmp, ShellExtractAction::ExtractHere, vec![path]),
            Arc::clone(&spawned),
        );
        let mut ui = Script::new(vec![]);
        let code = job.run(&mut ui);
        assert_eq!(code, 0);
        assert_eq!(fs::read_to_string(tmp.join("hello.txt")).unwrap(), "hi");
        assert!(ui
            .phases
            .iter()
            .any(|p| matches!(p, ProgressPhase::Preparing { .. })));
        assert!(ui
            .phases
            .iter()
            .any(|p| matches!(p, ProgressPhase::Running { .. })));
        assert!(matches!(ui.phases.last(), Some(ProgressPhase::Completed)));
        assert!(spawned.lock().unwrap().is_empty());
        assert!(tmp.join("data").join("history.json").is_file());
    }

    #[test]
    fn shell_wrong_then_right_password() {
        let tmp = Temp::new("pw");
        let path = tmp.join("locked.zip");
        fs::write(&path, zip_bytes(&[("secret.txt", b"open")], Some("right"))).unwrap();
        let job = runner(&tmp, ShellExtractAction::ExtractHere, vec![path]);
        let mut ui = Script::new(vec![
            UserDecision::SubmitPassword {
                password: "nope".into(),
                save_to_vault: false,
            },
            UserDecision::SubmitPassword {
                password: "right".into(),
                save_to_vault: true,
            },
        ]);
        assert_eq!(job.run(&mut ui), 0);
        assert_eq!(fs::read_to_string(tmp.join("secret.txt")).unwrap(), "open");
        let prompts: Vec<_> = ui
            .phases
            .iter()
            .filter_map(|p| match p {
                ProgressPhase::NeedsPassword {
                    prompt,
                    show_remember,
                    ..
                } => Some((*prompt, *show_remember)),
                _ => None,
            })
            .collect();
        assert_eq!(
            prompts,
            vec![
                (PasswordPrompt::Needed, true),
                (PasswordPrompt::Rejected, true)
            ]
        );
    }

    #[test]
    fn shell_locked_vault_hides_remember_and_does_not_save() {
        let tmp = Temp::new("vault");
        let data = tmp.join("data");
        fs::create_dir_all(&data).unwrap();
        {
            let mut vault = PasswordVault::open(&data.join("vault.json"));
            vault.set_passphrase("master").unwrap();
            assert!(vault.add("decoy", "decoy", Vec::new(), false));
        }
        let path = tmp.join("locked.zip");
        fs::write(&path, zip_bytes(&[("secret.txt", b"open")], Some("right"))).unwrap();
        let job = ShellJobRunner {
            action: ShellExtractAction::ExtractHere,
            paths: vec![path],
            data_dir: data.clone(),
            picked_directory: None,
            spawn_gui: Box::new(|_| {}),
            cancel: None,
        };
        let mut ui = Script::new(vec![UserDecision::SubmitPassword {
            password: "right".into(),
            save_to_vault: true,
        }]);
        assert_eq!(job.run(&mut ui), 0);
        assert!(ui.phases.iter().any(|p| matches!(
            p,
            ProgressPhase::NeedsPassword {
                show_remember: false,
                ..
            }
        )));
        let mut vault = PasswordVault::open(&data.join("vault.json"));
        assert!(vault.is_locked);
        assert!(vault.unlock("master"));
        assert!(vault.entries.iter().all(|e| e.secret != "right"));
    }

    #[test]
    fn shell_safety_approve_extracts_and_cancel_writes_nothing() {
        let tmp = Temp::new("safe");
        let path = tmp.join("tools.zip");
        fs::write(&path, zip_bytes(&[("tool.exe", b"bin")], None)).unwrap();
        let spawned = Arc::new(std::sync::Mutex::new(Vec::new()));
        let job = with_spawn(
            runner(&tmp, ShellExtractAction::ExtractHere, vec![path.clone()]),
            Arc::clone(&spawned),
        );
        let mut ui = Script::new(vec![UserDecision::ApproveSafetyWarnings]);
        assert_eq!(job.run(&mut ui), 0);
        assert_eq!(fs::read(tmp.join("tool.exe")).unwrap(), b"bin");
        assert!(ui
            .phases
            .iter()
            .any(|p| matches!(p, ProgressPhase::NeedsSafetyConfirm { .. })));

        let blocked = tmp.join("blocked.zip");
        fs::write(&blocked, zip_bytes(&[("setup.exe", b"nope")], None)).unwrap();
        let job = with_spawn(
            runner(&tmp, ShellExtractAction::ExtractHere, vec![blocked]),
            Arc::clone(&spawned),
        );
        let mut ui = Script::new(vec![UserDecision::Cancel]);
        assert_eq!(job.run(&mut ui), 2);
        assert!(!tmp.join("setup.exe").exists());

        let opened = tmp.join("review.zip");
        fs::write(&opened, zip_bytes(&[("run.exe", b"gui")], None)).unwrap();
        let job = with_spawn(
            runner(&tmp, ShellExtractAction::ExtractHere, vec![opened.clone()]),
            Arc::clone(&spawned),
        );
        let mut ui = Script::new(vec![UserDecision::OpenInGui]);
        assert_eq!(job.run(&mut ui), 0);
        assert!(!tmp.join("run.exe").exists());
        assert_eq!(spawned.lock().unwrap().len(), 1);
    }

    #[test]
    fn shell_mid_run_cancel_leaves_no_files_or_stage_dirs() {
        let tmp = Temp::new("mid");
        let work = tmp.join("work");
        fs::create_dir_all(&work).unwrap();
        let payload = vec![9u8; 1024 * 1024];
        let path = work.join("big.zip");
        fs::write(&path, zip_bytes(&[("blob.bin", &payload)], None)).unwrap();
        let job = runner(&tmp, ShellExtractAction::ExtractHere, vec![path]);
        let mut ui = Script::new(vec![]);
        ui.cancel_when_running = true;
        assert_eq!(job.run(&mut ui), 2);
        assert!(!work.join("blob.bin").exists());
        for dir in [tmp.path.as_path(), work.as_path()] {
            for entry in fs::read_dir(dir).unwrap() {
                let name = entry.unwrap().file_name().to_string_lossy().into_owned();
                assert!(
                    !name.contains("unveilzip_stage") && !name.contains("unveilzip_7zraw"),
                    "{name}"
                );
            }
        }
    }

    #[test]
    fn shell_non_archive_and_corrupt_stay_open_until_close() {
        let tmp = Temp::new("bad");
        let text = tmp.join("notes.txt");
        fs::write(&text, b"hello").unwrap();
        let job = runner(&tmp, ShellExtractAction::ExtractHere, vec![text]);
        let mut ui = Script::new(vec![UserDecision::Cancel]);
        assert_eq!(job.run(&mut ui), 1);
        assert!(ui.phases.iter().any(|p| matches!(
            p,
            ProgressPhase::Failed {
                can_open_in_gui: true,
                message,
                ..
            } if message.key == "msg.notArchive"
        )));

        let mut bytes = zip_bytes(&[("ok.txt", b"hello world intact")], None);
        if let Some(i) = bytes.windows(5).position(|w| w == b"hello") {
            bytes[i] = b'X';
        }
        let broken = tmp.join("broken.zip");
        fs::write(&broken, bytes).unwrap();
        let job = runner(&tmp, ShellExtractAction::ExtractHere, vec![broken]);
        let mut ui = Script::new(vec![UserDecision::Cancel]);
        assert_eq!(job.run(&mut ui), 1);
        assert!(ui
            .phases
            .iter()
            .any(|p| matches!(p, ProgressPhase::Failed { .. })));
        assert!(!tmp.join("ok.txt").exists());
        assert!(!matches!(ui.phases.last(), Some(ProgressPhase::Completed)));
    }

    #[test]
    fn shell_nested_locked_archive_prompts_then_extracts() {
        let tmp = Temp::new("nest");
        let inner = zip_bytes(&[("secret.txt", b"opened")], Some("inner-pw"));
        let path = tmp.join("outer.zip");
        fs::write(&path, zip_bytes(&[("inner.zip", &inner)], None)).unwrap();
        let job = runner(&tmp, ShellExtractAction::ExtractHere, vec![path]);
        let mut ui = Script::new(vec![UserDecision::SubmitPassword {
            password: "inner-pw".into(),
            save_to_vault: false,
        }]);
        assert_eq!(job.run(&mut ui), 0);
        assert!(ui.phases.iter().any(|p| matches!(
            p,
            ProgressPhase::NeedsPassword { archive, .. } if archive.contains("inner")
        )));
        let found = walk_files(&tmp.path).into_iter().any(|p| {
            p.file_name().and_then(|n| n.to_str()) == Some("secret.txt")
                && fs::read(&p).ok().as_deref() == Some(b"opened".as_slice())
        });
        assert!(found, "inner payload missing");
    }

    fn walk_files(dir: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let Ok(rd) = fs::read_dir(dir) else {
            return out;
        };
        for entry in rd.flatten() {
            let path = entry.path();
            if path.is_dir() {
                out.extend(walk_files(&path));
            } else {
                out.push(path);
            }
        }
        out
    }

    #[test]
    fn shell_folder_expands_one_level_and_extracts() {
        let tmp = Temp::new("dir");
        let folder = tmp.join("inbox");
        fs::create_dir_all(&folder).unwrap();
        let zip = folder.join("notes.zip");
        fs::write(&zip, zip_bytes(&[("hello.txt", b"hi")], None)).unwrap();
        let spawned = Arc::new(std::sync::Mutex::new(Vec::new()));
        let job = with_spawn(
            runner(&tmp, ShellExtractAction::ExtractHere, vec![folder.clone()]),
            Arc::clone(&spawned),
        );
        let mut ui = Script::new(vec![]);
        assert_eq!(job.run(&mut ui), 0);
        assert_eq!(fs::read_to_string(folder.join("hello.txt")).unwrap(), "hi");
        assert!(spawned.lock().unwrap().is_empty());
    }

    #[test]
    fn shell_folder_with_zip_and_text_extracts_only_the_zip() {
        let tmp = Temp::new("mixed");
        let folder = tmp.join("inbox");
        fs::create_dir_all(&folder).unwrap();
        fs::write(
            folder.join("notes.zip"),
            zip_bytes(&[("hello.txt", b"hi")], None),
        )
        .unwrap();
        for index in 0..20 {
            fs::write(folder.join(format!("note{index}.txt")), b"plain").unwrap();
        }
        let job = runner(&tmp, ShellExtractAction::ExtractHere, vec![folder.clone()]);
        let mut ui = Script::new(vec![]);
        assert_eq!(job.run(&mut ui), 0);
        assert_eq!(fs::read_to_string(folder.join("hello.txt")).unwrap(), "hi");
        for index in 0..20 {
            assert_eq!(
                fs::read(folder.join(format!("note{index}.txt"))).unwrap(),
                b"plain"
            );
        }
        assert!(ui
            .phases
            .iter()
            .all(|phase| !matches!(phase, ProgressPhase::Failed { .. })));
        assert!(matches!(ui.phases.last(), Some(ProgressPhase::Completed)));
    }

    #[test]
    fn shell_extract_to_folder_and_extract_files() {
        let tmp = Temp::new("verbs");
        let path = tmp.join("notes.zip");
        fs::write(&path, zip_bytes(&[("hello.txt", b"hi")], None)).unwrap();
        let job = runner(
            &tmp,
            ShellExtractAction::ExtractToFolder,
            vec![path.clone()],
        );
        let mut ui = Script::new(vec![]);
        assert_eq!(job.run(&mut ui), 0);
        assert_eq!(
            fs::read_to_string(tmp.join("notes").join("hello.txt")).unwrap(),
            "hi"
        );
        assert!(!tmp.join("hello.txt").exists());

        let picked = tmp.join("picked");
        fs::create_dir_all(&picked).unwrap();
        let files = tmp.join("files.zip");
        fs::write(&files, zip_bytes(&[("hello.txt", b"there")], None)).unwrap();
        let mut job = runner(&tmp, ShellExtractAction::ExtractFiles, vec![files]);
        job.picked_directory = Some(picked.clone());
        let mut ui = Script::new(vec![]);
        assert_eq!(job.run(&mut ui), 0);
        assert_eq!(
            fs::read_to_string(picked.join("hello.txt")).unwrap(),
            "there"
        );

        let bare = tmp.join("bare.zip");
        fs::write(&bare, zip_bytes(&[("hello.txt", b"nope")], None)).unwrap();
        let job = runner(&tmp, ShellExtractAction::ExtractFiles, vec![bare]);
        let mut ui = Script::new(vec![]);
        assert_eq!(job.run(&mut ui), 2);
        assert!(ui
            .phases
            .iter()
            .all(|p| matches!(p, ProgressPhase::Cancelling)));
        assert!(!tmp.join("hello.txt").exists());
    }

    #[test]
    fn shell_cancel_during_prepare_does_not_open_a_failure() {
        let tmp = Temp::new("prepcancel");
        let text = tmp.join("notes.txt");
        fs::write(&text, b"hello").unwrap();
        let job = runner(&tmp, ShellExtractAction::ExtractHere, vec![text]);
        let mut ui = Script::new(vec![]);
        ui.cancel_on_prepare = true;
        assert_eq!(job.run(&mut ui), 2);
        assert!(ui.phases.iter().all(|p| matches!(
            p,
            ProgressPhase::Preparing { .. } | ProgressPhase::Cancelling
        )));
        assert!(!ui
            .phases
            .iter()
            .any(|p| matches!(p, ProgressPhase::Failed { .. })));
    }

    #[test]
    fn shell_non_exec_warning_is_not_titled_as_executables() {
        let tmp = Temp::new("slip");
        let data = tmp.join("data");
        fs::create_dir_all(&data).unwrap();
        fs::write(data.join("settings.json"), r#"{"warn_executables":false}"#).unwrap();
        let path = tmp.join("mixed.zip");
        fs::write(
            &path,
            zip_bytes(&[("../slip.txt", b"out"), ("tool.exe", b"bin")], None),
        )
        .unwrap();
        let job = ShellJobRunner {
            action: ShellExtractAction::ExtractHere,
            paths: vec![path],
            data_dir: data,
            picked_directory: None,
            spawn_gui: Box::new(|_| {}),
            cancel: None,
        };
        let mut ui = Script::new(vec![UserDecision::Cancel]);
        assert_eq!(job.run(&mut ui), 2);
        let summary = ui.phases.iter().find_map(|p| match p {
            ProgressPhase::NeedsSafetyConfirm { summary, .. } => Some(summary),
            _ => None,
        });
        let summary = summary.expect("safety prompt");
        assert_eq!(summary.key, "warn.zipSlipBlocked");
        assert_ne!(summary.key, "warn.shellExecutables");
    }

    #[test]
    fn shell_engine_error_keeps_the_last_progress() {
        let tmp = Temp::new("keepprog");
        let data = tmp.join("data");
        fs::create_dir_all(&data).unwrap();
        fs::write(
            data.join("settings.json"),
            r#"{"max_total_uncompressed_bytes":1024}"#,
        )
        .unwrap();
        let payload = vec![7u8; 64 * 1024];
        let path = tmp.join("big.zip");
        fs::write(&path, zip_bytes(&[("blob.bin", &payload)], None)).unwrap();
        let job = ShellJobRunner {
            action: ShellExtractAction::ExtractHere,
            paths: vec![path],
            data_dir: data,
            picked_directory: None,
            spawn_gui: Box::new(|_| {}),
            cancel: None,
        };
        let mut ui = Script::new(vec![
            UserDecision::ApproveSafetyWarnings,
            UserDecision::Cancel,
        ]);
        assert_eq!(job.run(&mut ui), 1);
        let failed = ui.phases.iter().find_map(|p| match p {
            ProgressPhase::Failed { progress, .. } => Some(progress),
            _ => None,
        });
        let progress = failed.expect("failed phase");
        assert!(progress.written_bytes > 0, "{progress:?}");
    }

    #[test]
    fn shell_open_in_gui_passes_the_job_path_behind_separator() {
        let tmp = Temp::new("dash");
        let path = tmp.join("-notes.txt");
        fs::write(&path, b"hello").unwrap();
        let spawned = Arc::new(std::sync::Mutex::new(Vec::new()));
        let job = with_spawn(
            runner(&tmp, ShellExtractAction::ExtractHere, vec![path.clone()]),
            Arc::clone(&spawned),
        );
        let mut ui = Script::new(vec![UserDecision::OpenInGui]);
        assert_eq!(job.run(&mut ui), 0);
        let got = spawned.lock().unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0], vec![path.clone()]);
        match crate::cli::parse_launch(&crate::cli::gui_launch_args(&got[0])).unwrap() {
            crate::cli::LaunchCommand::OpenGui { paths } => assert_eq!(paths, vec![path]),
            other => panic!("parsed as {other:?}"),
        }
    }

    #[test]
    fn shell_progress_stays_under_ten_updates_a_second() {
        let tmp = Temp::new("flood");
        let payload = vec![3u8; 2 * 1024 * 1024];
        let path = tmp.join("big.zip");
        fs::write(&path, zip_bytes(&[("blob.bin", &payload)], None)).unwrap();
        let job = runner(&tmp, ShellExtractAction::ExtractHere, vec![path]);
        let mut ui = Script::new(vec![]);
        let started = std::time::Instant::now();
        assert_eq!(job.run(&mut ui), 0);
        let elapsed = started.elapsed();
        let running = ui
            .phases
            .iter()
            .filter(|p| matches!(p, ProgressPhase::Running { .. }))
            .count();
        let budget = (elapsed.as_millis() as usize) / 100 + 4;
        assert!(
            running <= budget,
            "running updates {running} in {elapsed:?}, budget {budget}"
        );
        assert!(ui
            .phases
            .iter()
            .any(|p| matches!(p, ProgressPhase::Preparing { .. })));
        assert!(running >= 1);
        assert!(matches!(ui.phases.last(), Some(ProgressPhase::Completed)));
    }

    #[test]
    fn shell_nested_destination_uses_loaded_output_mode() {
        let tmp = Temp::new("nestmode");
        let data = tmp.join("data");
        fs::create_dir_all(&data).unwrap();
        fs::write(
            data.join("settings.json"),
            r#"{"output_mode":"always_folder","extract_nested":true}"#,
        )
        .unwrap();
        let inner = zip_bytes(
            &[("payload/file.txt", b"nested"), ("../slip.txt", b"x")],
            None,
        );
        let path = tmp.join("outer.zip");
        fs::write(&path, zip_bytes(&[("inner.zip", &inner)], None)).unwrap();
        let job = ShellJobRunner {
            action: ShellExtractAction::ExtractHere,
            paths: vec![path],
            data_dir: data,
            picked_directory: None,
            spawn_gui: Box::new(|_| {}),
            cancel: None,
        };
        let mut ui = Script::new(vec![UserDecision::Cancel]);
        assert_eq!(job.run(&mut ui), 2);
        assert!(ui.phases.iter().any(|p| match p {
            ProgressPhase::NeedsSafetyConfirm {
                archive,
                destination,
                summary,
            } => {
                archive.contains("inner")
                    && summary.key != "warn.shellExecutables"
                    && destination.contains(&format!("inner{}", std::path::MAIN_SEPARATOR))
            }
            _ => false,
        }));
    }

    fn enable_permanent_delete(job: &ShellJobRunner) {
        fs::write(
            job.data_dir.join("settings.json"),
            r#"{"delete_sources_permanently":true,"recycle_sources":false}"#,
        )
        .unwrap();
    }

    #[test]
    fn shell_delete_sources_permanently_deletes_on_success_only() {
        let tmp = Temp::new("delok");
        let path = tmp.join("notes.zip");
        fs::write(&path, zip_bytes(&[("hello.txt", b"hi")], None)).unwrap();
        let bystander = tmp.join("keep.txt");
        fs::write(&bystander, b"stay").unwrap();
        let job = runner(&tmp, ShellExtractAction::ExtractHere, vec![path.clone()]);
        enable_permanent_delete(&job);
        let mut ui = Script::new(vec![]);
        assert_eq!(job.run(&mut ui), 0);
        assert_eq!(fs::read_to_string(tmp.join("hello.txt")).unwrap(), "hi");
        assert!(!path.exists(), "committed extract here deletes the source");
        assert_eq!(fs::read(&bystander).unwrap(), b"stay");
        assert!(tmp.path.is_dir());
        let hist = crate::history::HistoryStore::open(&tmp.join("data").join("history.json"));
        let row = hist.list_recent(1).into_iter().next().unwrap();
        assert!(row.sources_deleted);
        assert!(!row.sources_recycled);
    }

    #[test]
    fn shell_delete_sources_permanently_preserves_source_on_failure_and_cancel() {
        let tmp = Temp::new("delfail");
        let mut bytes = zip_bytes(&[("ok.txt", b"hello world intact")], None);
        if let Some(i) = bytes.windows(5).position(|w| w == b"hello") {
            bytes[i] = b'X';
        }
        let broken = tmp.join("broken.zip");
        fs::write(&broken, bytes).unwrap();
        let job = runner(&tmp, ShellExtractAction::ExtractHere, vec![broken.clone()]);
        enable_permanent_delete(&job);
        let mut ui = Script::new(vec![UserDecision::Cancel]);
        assert_eq!(job.run(&mut ui), 1);
        assert!(broken.exists());
        assert!(!tmp.join("ok.txt").exists());

        let work = tmp.join("work");
        fs::create_dir_all(&work).unwrap();
        let payload = vec![9u8; 1024 * 1024];
        let big = work.join("big.zip");
        fs::write(&big, zip_bytes(&[("blob.bin", &payload)], None)).unwrap();
        let job = runner(&tmp, ShellExtractAction::ExtractHere, vec![big.clone()]);
        enable_permanent_delete(&job);
        let mut ui = Script::new(vec![]);
        ui.cancel_when_running = true;
        assert_eq!(job.run(&mut ui), 2);
        assert!(big.exists());
        assert!(!work.join("blob.bin").exists());

        let warned = tmp.join("review.zip");
        fs::write(&warned, zip_bytes(&[("run.exe", b"gui")], None)).unwrap();
        let job = runner(&tmp, ShellExtractAction::ExtractHere, vec![warned.clone()]);
        enable_permanent_delete(&job);
        let mut ui = Script::new(vec![UserDecision::OpenInGui]);
        assert_eq!(job.run(&mut ui), 0);
        assert!(warned.exists());
        assert!(!tmp.join("run.exe").exists());
    }

    #[test]
    fn shell_delete_sources_permanently_conflicting_settings_prefers_recycle() {
        let tmp = Temp::new("delconflict");
        let path = tmp.join("notes.zip");
        fs::write(&path, zip_bytes(&[("hello.txt", b"hi")], None)).unwrap();
        let job = runner(&tmp, ShellExtractAction::ExtractHere, vec![path.clone()]);
        fs::write(
            job.data_dir.join("settings.json"),
            r#"{"recycle_sources":true,"delete_sources_permanently":true}"#,
        )
        .unwrap();
        let loaded = load_settings(&job.data_dir);
        assert!(loaded.recycle_sources);
        assert!(!loaded.delete_sources_permanently);
        assert_eq!(
            loaded.source_disposal(),
            crate::models::SourceDisposal::Recycle
        );
        let mut ui = Script::new(vec![]);
        assert_eq!(job.run(&mut ui), 0);
        assert_eq!(fs::read_to_string(tmp.join("hello.txt")).unwrap(), "hi");
        let hist = crate::history::HistoryStore::open(&tmp.join("data").join("history.json"));
        let row = hist.list_recent(1).into_iter().next().unwrap();
        assert!(
            !row.sources_deleted,
            "conflicting settings recycle instead of permanently deleting"
        );
        #[cfg(not(windows))]
        assert!(
            path.exists(),
            "non-windows recycle leaves the source in place"
        );
    }

    #[test]
    fn shell_delete_sources_permanently_does_not_delete_nested_followup_or_dropped_folder() {
        let tmp = Temp::new("delnest");
        let folder = tmp.join("drop");
        fs::create_dir_all(&folder).unwrap();
        let inner = zip_bytes(&[("tool.exe", b"bin")], None);
        let archive = folder.join("bundle.zip");
        fs::write(&archive, zip_bytes(&[("inner.zip", &inner)], None)).unwrap();
        let job = runner(&tmp, ShellExtractAction::ExtractHere, vec![folder.clone()]);
        fs::write(
            job.data_dir.join("settings.json"),
            r#"{"delete_sources_permanently":true,"extract_nested":true,"cleanup_intermediate_nested":false,"warn_executables":true}"#,
        )
        .unwrap();
        let mut ui = Script::new(vec![UserDecision::ApproveSafetyWarnings]);
        assert_eq!(job.run(&mut ui), 0, "phases={:?}", ui.phases);
        assert!(
            ui.phases
                .iter()
                .any(|p| matches!(p, ProgressPhase::NeedsSafetyConfirm { .. })),
            "inner executable should stay a depth>0 followup: {:?}",
            ui.phases
        );
        assert!(folder.is_dir(), "dropped folders are never removed");
        assert!(!archive.exists(), "depth-0 source is removed after commit");
        assert!(
            folder.join("inner.zip").is_file(),
            "depth>0 followup must not delete the inner archive"
        );
        assert_eq!(
            fs::read(folder.join("inner").join("tool.exe")).unwrap(),
            b"bin"
        );
        let hist = crate::history::HistoryStore::open(&tmp.join("data").join("history.json"));
        let rows = hist.list_recent(10);
        assert!(
            rows.iter()
                .any(|row| row.title.contains("bundle") && row.sources_deleted),
            "depth-0 disposal should record deletion: {rows:?}"
        );
        assert!(
            rows.iter()
                .any(|row| row.title.contains("inner") && !row.sources_deleted),
            "depth>0 disposal must not record a deletion: {rows:?}"
        );
    }
}
