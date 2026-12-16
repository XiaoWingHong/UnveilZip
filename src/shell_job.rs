use crate::cli::{GuiTab, ShellAction};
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
use crate::pack_verify::{format_share_card, DiagSeverity, StartMode};
use crate::packer::{execute_pack, PackError, PackRequest};
use crate::recipes::{
    compress_inherits_recipe_password, generated_layer_secrets, pack_needs_unlocked_vault,
    PasswordPolicy, Recipe, RecipeStage, RecipeStore,
};
use crate::vault::{PasswordVault, VaultResolveError};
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
    CreateNew,
    UnlockVault,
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
    Completed {
        clipboard_text: Option<String>,
        toast_message: Option<UiMessage>,
        toast_ms: Option<u32>,
        unsaved_secret: Option<(UiMessage, String)>,
    },
}

impl ProgressPhase {
    pub fn finished() -> Self {
        Self::Completed {
            clipboard_text: None,
            toast_message: None,
            toast_ms: None,
            unsaved_secret: None,
        }
    }
}

/// What the progress window should do with a completed phase. Pure so Linux
/// can prove the hold without opening an HWND.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletionHold {
    pub hold: bool,
    pub toast_ms: Option<u32>,
    pub show_secret: bool,
    pub clipboard_text: Option<String>,
}

pub fn completion_hold(phase: &ProgressPhase) -> Option<CompletionHold> {
    let ProgressPhase::Completed {
        clipboard_text,
        toast_message,
        toast_ms,
        unsaved_secret,
    } = phase
    else {
        return None;
    };
    let show_secret = unsaved_secret.is_some();
    let toast = !show_secret && (toast_message.is_some() || toast_ms.is_some());
    Some(CompletionHold {
        hold: show_secret || toast,
        toast_ms: if toast {
            Some(toast_ms.unwrap_or(2_000))
        } else {
            None
        },
        show_secret,
        clipboard_text: clipboard_text.clone(),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgressHoldEvent {
    /// A completed phase was applied. `hold` is `CompletionHold::hold`.
    Phase {
        hold: bool,
    },
    AppDone,
    ToastTimer,
}

/// Returns whether the window should be destroyed after this event.
pub fn progress_hold_step(hold_window_open: &mut bool, event: ProgressHoldEvent) -> bool {
    match event {
        ProgressHoldEvent::Phase { hold } => {
            *hold_window_open = hold;
            !hold
        }
        ProgressHoldEvent::AppDone => !*hold_window_open,
        ProgressHoldEvent::ToastTimer => {
            *hold_window_open = false;
            true
        }
    }
}

/// CreateNew rejects an empty password and any leading or trailing whitespace.
/// The confirmation must match.
pub fn accept_new_password(password: &str, confirm: &str) -> bool {
    !password.is_empty() && password == password.trim() && password == confirm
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
    /// GUI presenters hold open to show an unsaved secret; headless presenters cannot.
    fn interactive_unsaved_secret(&self) -> bool {
        true
    }
}

struct WorkItem {
    job: ArchiveJob,
    nested: bool,
}

pub type SpawnGui = Box<dyn FnMut(&[PathBuf], GuiTab)>;

#[derive(Debug, Clone, Default)]
pub struct PackOptions {
    pub output: Option<PathBuf>,
    pub password: Option<String>,
    pub save_password: bool,
    pub re_mask: bool,
    pub verify: bool,
    pub share_card: bool,
}

pub struct ShellJobRunner {
    pub action: ShellAction,
    pub paths: Vec<PathBuf>,
    pub data_dir: PathBuf,
    pub picked_directory: Option<PathBuf>,
    pub spawn_gui: SpawnGui,
    pub pack: PackOptions,
    /// Set before the progress window can take a click, so Cancel and the
    /// worker share one flag.
    pub cancel: Option<Arc<AtomicBool>>,
}

impl ShellJobRunner {
    pub fn run(mut self, ui: &mut dyn ShellProgress) -> i32 {
        if matches!(
            self.action,
            ShellAction::PackDefault | ShellAction::PackRecipe(_)
        ) {
            return self.run_pack(ui);
        }
        let cancel = self
            .cancel
            .take()
            .unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
        ui.bind_cancel(&cancel);
        if self.action == ShellAction::ExtractFiles && self.picked_directory.is_none() {
            ui.present(&ProgressPhase::Cancelling);
            return EXIT_CANCEL;
        }

        let settings = load_settings(&self.data_dir);
        let mut vault = PasswordVault::open(&self.data_dir.join("vault.json"));
        let mut history = HistoryStore::open(&self.data_dir.join("history.json"));
        let destination =
            preview_destination(&self.action, &self.paths, self.picked_directory.as_deref());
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

        ui.present(&ProgressPhase::finished());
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
                    (self.spawn_gui)(&part_paths(&item.job), self.action.gui_tab());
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
            None,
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
                    (self.spawn_gui)(&part_paths(job), self.action.gui_tab());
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
            (self.spawn_gui)(open_paths, self.action.gui_tab());
            EXIT_OK
        } else {
            EXIT_FAIL
        }
    }

    fn run_pack(mut self, ui: &mut dyn ShellProgress) -> i32 {
        let cancel = self
            .cancel
            .take()
            .unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
        ui.bind_cancel(&cancel);
        let settings = load_settings(&self.data_dir);
        let store = RecipeStore::open(&self.data_dir.join("recipes.json"));
        let recipe_id = match &self.action {
            ShellAction::PackRecipe(id) => id.clone(),
            _ => settings.default_recipe_id.clone(),
        };
        let (default_dir, stem) = shell_pack_target(&self.paths);
        let dest_dir = self.pack.output.clone().unwrap_or(default_dir);
        let archive = archive_label(&self.paths);
        let destination = display_dir(&dest_dir);
        ui.present(&ProgressPhase::Preparing {
            archive: archive.clone(),
            destination: destination.clone(),
        });
        let Some(mut recipe) = store.get(&recipe_id).cloned() else {
            return self.fail_pack(ui, &archive, &destination, ui_msg("msg.missingRecipe"));
        };
        if self.pack.verify {
            recipe.verify_before_promote = true;
        }
        let mut vault = PasswordVault::open(&self.data_dir.join("vault.json"));
        if compress_inherits_recipe_password(&recipe, self.pack.re_mask) {
            if let PasswordPolicy::VaultEntry { id } = recipe.password_policy.clone() {
                match vault.resolve_entry(&id) {
                    Ok(_) => {}
                    Err(VaultResolveError::Locked) => {
                        if let Err(code) = self.unlock_vault(ui, &archive, &destination, &mut vault)
                        {
                            return code;
                        }
                        match vault.resolve_entry(&id) {
                            Ok(_) => {}
                            Err(VaultResolveError::Locked) => {
                                return self.fail_pack(
                                    ui,
                                    &archive,
                                    &destination,
                                    ui_msg("dialog.shellUnlockVault"),
                                );
                            }
                            Err(_) => {
                                return self.fail_pack(
                                    ui,
                                    &archive,
                                    &destination,
                                    ui_msg("msg.missingVault"),
                                );
                            }
                        }
                    }
                    Err(_) => {
                        return self.fail_pack(
                            ui,
                            &archive,
                            &destination,
                            ui_msg("msg.missingVault"),
                        );
                    }
                }
            }
        }
        if pack_needs_unlocked_vault(&recipe, self.pack.re_mask) && vault.is_locked {
            if let Err(code) = self.unlock_vault(ui, &archive, &destination, &mut vault) {
                return code;
            }
        }
        let mut unused_cli_pw = self.pack.password.clone();
        let mut inherited_pw: Option<String> = None;
        let mut save_inherited = false;
        let mut inherited_resolved = false;
        let mut layer_passwords = Vec::new();
        let mut explicit_saves = Vec::new();
        let mut skip_compress = self.pack.re_mask;
        for stage in recipe.stages.iter().filter(|stage| stage.enabled()) {
            let RecipeStage::Compress {
                password_policy, ..
            } = stage
            else {
                continue;
            };
            if skip_compress {
                skip_compress = false;
                layer_passwords.push(None);
                continue;
            }
            match password_policy {
                None => {
                    layer_passwords.push(None);
                    if !inherited_resolved
                        && matches!(recipe.password_policy, PasswordPolicy::PromptEachTime)
                    {
                        inherited_resolved = true;
                        let usable = unused_cli_pw
                            .as_deref()
                            .is_some_and(|secret| !secret.is_empty() && secret == secret.trim());
                        if usable {
                            inherited_pw = unused_cli_pw.take();
                            save_inherited = self.pack.save_password;
                        } else {
                            match self.ask_new_password(ui, &archive, &destination) {
                                Ask::Secret { password, save } => {
                                    inherited_pw = Some(password);
                                    save_inherited = save || self.pack.save_password;
                                }
                                Ask::OpenGui => {
                                    (self.spawn_gui)(&self.paths, GuiTab::Pack);
                                    return EXIT_OK;
                                }
                                Ask::Cancel => return EXIT_CANCEL,
                            }
                        }
                    }
                }
                Some(PasswordPolicy::PromptEachTime) => {
                    let usable = unused_cli_pw
                        .as_deref()
                        .is_some_and(|secret| !secret.is_empty() && secret == secret.trim());
                    if usable {
                        let secret = unused_cli_pw.take().unwrap_or_default();
                        if self.pack.save_password {
                            explicit_saves.push(secret.clone());
                        }
                        layer_passwords.push(Some(secret));
                    } else {
                        match self.ask_new_password(ui, &archive, &destination) {
                            Ask::Secret { password, save } => {
                                if save {
                                    explicit_saves.push(password.clone());
                                }
                                layer_passwords.push(Some(password));
                            }
                            Ask::OpenGui => {
                                (self.spawn_gui)(&self.paths, GuiTab::Pack);
                                return EXIT_OK;
                            }
                            Ask::Cancel => return EXIT_CANCEL,
                        }
                    }
                }
                Some(_) => {
                    layer_passwords.push(None);
                }
            }
        }
        let prompted = inherited_pw.or(unused_cli_pw);
        let save_prompted = save_inherited || (prompted.is_some() && self.pack.save_password);
        if cancel.load(Ordering::Relaxed) {
            ui.present(&ProgressPhase::Cancelling);
            return EXIT_CANCEL;
        }
        let payload = if self.pack.re_mask {
            self.paths
                .first()
                .and_then(|path| payload_format(path, &settings))
        } else {
            None
        };
        let result = execute_pack(PackRequest {
            recipe_id: Some(recipe.id.as_str()),
            recipe: &recipe,
            sources: &self.paths,
            dest_dir: &dest_dir,
            base_stem: &stem,
            password: prompted.clone(),
            layer_passwords,
            settings: &settings,
            data_dir: &self.data_dir,
            vault: Some(&vault),
            start_mode: if self.pack.re_mask {
                StartMode::ReMaskOnly
            } else {
                StartMode::FullPipeline
            },
            payload_format: payload,
            cancel: Arc::clone(&cancel),
        });
        match result {
            Ok(outcome) => {
                let generated = generated_layer_secrets(&recipe, &outcome.layer_passwords);
                let mut unsaved_parts = Vec::new();
                let mut handled_secrets = std::collections::HashSet::new();
                for (layer_idx, secret) in &generated {
                    handled_secrets.insert(secret.clone());
                    let label = if generated.len() > 1 {
                        format!("{} (L{})", recipe.name, layer_idx + 1)
                    } else {
                        recipe.name.clone()
                    };
                    if vault
                        .add_checked(secret, &label, vec!["pack".into()], false)
                        .is_err()
                    {
                        unsaved_parts.push(format!("L{}: {secret}", layer_idx + 1));
                    }
                }
                if save_prompted {
                    if let Some(secret) = prompted {
                        if inheriting_compress_used_password(
                            &recipe,
                            &outcome.layer_passwords,
                            &secret,
                        ) && handled_secrets.insert(secret.clone())
                            && !secret.is_empty()
                            && secret == secret.trim()
                            && vault
                                .add_checked(&secret, &recipe.name, vec!["pack".into()], false)
                                .is_err()
                        {
                            unsaved_parts.push(secret);
                        }
                    }
                }
                for secret in explicit_saves {
                    if handled_secrets.insert(secret.clone())
                        && !secret.is_empty()
                        && secret == secret.trim()
                        && vault
                            .add_checked(&secret, &recipe.name, vec!["pack".into()], false)
                            .is_err()
                    {
                        unsaved_parts.push(secret);
                    }
                }
                let unsaved = if unsaved_parts.is_empty() {
                    None
                } else {
                    Some(unsaved_parts.join("\n"))
                };
                let names: Vec<String> = outcome
                    .created
                    .iter()
                    .map(|path| {
                        path.file_name()
                            .map(|name| name.to_string_lossy().into_owned())
                            .unwrap_or_default()
                    })
                    .collect();
                let locale = crate::i18n::resolve_locale(&settings.language);
                let passwords = if generated.is_empty() {
                    outcome.password.clone().into_iter().collect::<Vec<_>>()
                } else {
                    generated
                        .iter()
                        .map(|(_, secret)| secret.clone())
                        .collect::<Vec<_>>()
                };
                let card = format_share_card(&locale, &names, &outcome.digests, &passwords);
                let created: Vec<String> = outcome
                    .created
                    .iter()
                    .map(|path| path.to_string_lossy().into_owned())
                    .collect();
                let sources: Vec<String> = self
                    .paths
                    .iter()
                    .map(|path| path.to_string_lossy().into_owned())
                    .collect();
                let mut history = HistoryStore::open(&self.data_dir.join("history.json"));
                history.append_pack(
                    &recipe.id,
                    &recipe.name,
                    &dest_dir.to_string_lossy(),
                    sources,
                    created,
                    outcome.digests,
                    outcome.overwrote,
                );
                let want_card = self.pack.share_card
                    || settings.copy_share_card_on_shell_pack
                    || recipe.auto_copy_share_card;
                let has_unsaved = unsaved.is_some();
                ui.present(&ProgressPhase::Completed {
                    clipboard_text: if want_card { Some(card) } else { None },
                    toast_message: if settings.show_shell_pack_done_toast {
                        Some(ui_msg("dialog.shellPackDone"))
                    } else {
                        None
                    },
                    toast_ms: if settings.show_shell_pack_done_toast {
                        Some(2_000)
                    } else {
                        None
                    },
                    unsaved_secret: unsaved.map(|secret| (ui_msg("dialog.shellUnsaved"), secret)),
                });
                if has_unsaved && !ui.interactive_unsaved_secret() {
                    EXIT_FAIL
                } else {
                    EXIT_OK
                }
            }
            Err(PackError::Cancelled) => {
                ui.present(&ProgressPhase::Cancelling);
                EXIT_CANCEL
            }
            Err(err) => self.fail_pack(ui, &archive, &destination, pack_fail_message(&err)),
        }
    }

    fn fail_pack(
        &mut self,
        ui: &mut dyn ShellProgress,
        archive: &str,
        destination: &str,
        message: UiMessage,
    ) -> i32 {
        ui.present(&ProgressPhase::Failed {
            archive: archive.to_string(),
            destination: destination.to_string(),
            message,
            can_open_in_gui: true,
            progress: ExtractProgress::idle(),
        });
        if matches!(ui.decide(), UserDecision::OpenInGui) {
            (self.spawn_gui)(&self.paths, GuiTab::Pack);
            EXIT_OK
        } else {
            EXIT_FAIL
        }
    }

    fn unlock_vault(
        &mut self,
        ui: &mut dyn ShellProgress,
        archive: &str,
        destination: &str,
        vault: &mut PasswordVault,
    ) -> Result<(), i32> {
        loop {
            ui.present(&ProgressPhase::NeedsPassword {
                archive: archive.to_string(),
                destination: destination.to_string(),
                prompt: PasswordPrompt::UnlockVault,
                show_remember: false,
            });
            match ui.decide() {
                UserDecision::SubmitPassword { password, .. } => {
                    if vault.unlock(&password) {
                        return Ok(());
                    }
                }
                UserDecision::OpenInGui => {
                    (self.spawn_gui)(&self.paths, GuiTab::Pack);
                    return Err(EXIT_OK);
                }
                UserDecision::Cancel | UserDecision::ApproveSafetyWarnings => {
                    return Err(EXIT_CANCEL);
                }
            }
        }
    }

    fn ask_new_password(
        &mut self,
        ui: &mut dyn ShellProgress,
        archive: &str,
        destination: &str,
    ) -> Ask {
        loop {
            ui.present(&ProgressPhase::NeedsPassword {
                archive: archive.to_string(),
                destination: destination.to_string(),
                prompt: PasswordPrompt::CreateNew,
                show_remember: true,
            });
            match ui.decide() {
                UserDecision::SubmitPassword {
                    password,
                    save_to_vault,
                } => {
                    if password.is_empty() || password != password.trim() {
                        continue;
                    }
                    return Ask::Secret {
                        password,
                        save: save_to_vault,
                    };
                }
                UserDecision::OpenInGui => return Ask::OpenGui,
                UserDecision::Cancel | UserDecision::ApproveSafetyWarnings => return Ask::Cancel,
            }
        }
    }

    fn policy_for(&self, item: &WorkItem) -> DestinationPolicy {
        if item.nested {
            return DestinationPolicy::OverrideRoot(job_parent_dir(&item.job));
        }
        match &self.action {
            ShellAction::ExtractHere => DestinationPolicy::FlatInParent,
            ShellAction::ExtractToFolder => DestinationPolicy::SubfolderInParent,
            ShellAction::ExtractFiles => DestinationPolicy::FlatInDirectory(
                self.picked_directory
                    .clone()
                    .unwrap_or_else(|| job_parent_dir(&item.job)),
            ),
            ShellAction::PackDialog | ShellAction::PackDefault | ShellAction::PackRecipe(_) => {
                DestinationPolicy::FlatInParent
            }
        }
    }

    fn destination_for(&self, item: &WorkItem, settings: &EngineSettings) -> PathBuf {
        resolve_destination(&item.job, settings, &self.policy_for(item)).0
    }
}

fn part_paths(job: &ArchiveJob) -> Vec<PathBuf> {
    job.parts.iter().map(|part| part.path.clone()).collect()
}

fn inheriting_compress_used_password(
    recipe: &Recipe,
    layer_passwords: &[Option<String>],
    secret: &str,
) -> bool {
    if !matches!(
        recipe.password_policy,
        PasswordPolicy::None | PasswordPolicy::PromptEachTime
    ) {
        return false;
    }
    recipe
        .stages
        .iter()
        .filter(|stage| stage.enabled())
        .filter_map(|stage| match stage {
            RecipeStage::Compress {
                password_policy, ..
            } => Some(password_policy),
            _ => None,
        })
        .enumerate()
        .any(|(idx, policy)| {
            policy.is_none()
                && layer_passwords.get(idx).and_then(|value| value.as_deref()) == Some(secret)
        })
}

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

enum Ask {
    Secret { password: String, save: bool },
    OpenGui,
    Cancel,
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
        None,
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

fn preview_destination(action: &ShellAction, paths: &[PathBuf], picked: Option<&Path>) -> String {
    let parent = paths
        .first()
        .and_then(|p| p.parent())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let folder = match action {
        ShellAction::ExtractHere | ShellAction::PackDialog => parent,
        ShellAction::ExtractToFolder => parent.join(clean_output_stem(&archive_label(paths))),
        ShellAction::ExtractFiles => picked.map(Path::to_path_buf).unwrap_or(parent),
        ShellAction::PackDefault | ShellAction::PackRecipe(_) => shell_pack_target(paths).0,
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

#[derive(Debug, PartialEq, Eq)]
pub enum PackDialogResult {
    Joined,
    Delivered,
    NeedsGui(Vec<String>),
}

/// Coalesce `pack-dialog` launches and forward one Pack-tab batch.
/// Does not create `instance.json`.
pub fn forward_pack_dialog(data_dir: &Path, paths: &[String]) -> PackDialogResult {
    let lock = data_dir.join(ShellAction::PackDialog.batch_lock_name());
    match coalesce_batch(&lock, paths, Duration::from_millis(350)) {
        BatchRole::Follower => PackDialogResult::Joined,
        BatchRole::Leader(all) => {
            let instance = data_dir.join("instance.json");
            if crate::ipc::SingleInstanceIpc::try_forward(&instance, &all, GuiTab::Pack) {
                PackDialogResult::Delivered
            } else {
                PackDialogResult::NeedsGui(all)
            }
        }
    }
}

pub struct CliPack {
    pub paths: Vec<PathBuf>,
    pub recipe_id: Option<String>,
    pub output: Option<PathBuf>,
    pub password: Option<String>,
    pub save_password: bool,
    pub re_mask: bool,
    pub verify: bool,
    pub emit_share_card: bool,
}

pub fn run_cli_pack(job: CliPack) -> i32 {
    let data_dir = get_app_data_dir();
    let _ = fs::create_dir_all(&data_dir);
    let action = match job.recipe_id {
        Some(id) => ShellAction::PackRecipe(id),
        None => ShellAction::PackDefault,
    };
    let mut ui = HeadlessProgress::default();
    ShellJobRunner {
        action,
        paths: job.paths,
        data_dir,
        picked_directory: None,
        spawn_gui: Box::new(spawn_gui_process),
        pack: PackOptions {
            output: job.output,
            password: job.password,
            save_password: job.save_password,
            re_mask: job.re_mask,
            verify: job.verify,
            share_card: job.emit_share_card,
        },
        cancel: None,
    }
    .run(&mut ui)
}

pub fn launch(action: ShellAction, paths: Vec<PathBuf>) -> i32 {
    let data_dir = get_app_data_dir();
    let _ = fs::create_dir_all(&data_dir);
    if matches!(action, ShellAction::PackDialog) {
        let names: Vec<String> = paths
            .iter()
            .map(|path| path.to_string_lossy().into_owned())
            .collect();
        return match forward_pack_dialog(&data_dir, &names) {
            PackDialogResult::Joined | PackDialogResult::Delivered => EXIT_OK,
            PackDialogResult::NeedsGui(all) => {
                let gui_paths = all.into_iter().map(PathBuf::from).collect::<Vec<_>>();
                spawn_gui_process(&gui_paths, GuiTab::Pack);
                EXIT_OK
            }
        };
    }
    let lock = data_dir.join(action.batch_lock_name());
    let names: Vec<String> = paths
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    let paths = match coalesce_batch(&lock, &names, Duration::from_millis(350)) {
        BatchRole::Follower => return EXIT_OK,
        BatchRole::Leader(all) => all.into_iter().map(PathBuf::from).collect::<Vec<_>>(),
    };
    let picked_directory = if action == ShellAction::ExtractFiles {
        match pick_shell_folder(&data_dir) {
            Some(dir) => Some(dir),
            None => return EXIT_CANCEL,
        }
    } else {
        None
    };
    run_shell_ui(action, paths, data_dir, picked_directory)
}

fn run_shell_ui(
    action: ShellAction,
    paths: Vec<PathBuf>,
    data_dir: PathBuf,
    picked_directory: Option<PathBuf>,
) -> i32 {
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
            spawn_gui: Box::new(spawn_gui_process),
            pack: PackOptions::default(),
            cancel: None,
        }
        .run(&mut ui)
    }
}

fn spawn_gui_process(paths: &[PathBuf], tab: GuiTab) {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let args = if tab == GuiTab::Unveil {
        crate::cli::gui_launch_args(paths)
    } else {
        crate::cli::gui_launch_args_for(paths, tab)
    };
    let _ = std::process::Command::new(exe).args(args).spawn();
}

fn pack_fail_message(err: &PackError) -> UiMessage {
    match err {
        PackError::MissingRecipe | PackError::InvalidRecipe => ui_msg("msg.missingRecipe"),
        PackError::VaultLocked => ui_msg("dialog.shellUnlockVault"),
        PackError::Message(text) if text == "vault missing" || text == "vault empty" => {
            ui_msg("msg.missingVault")
        }
        PackError::Message(text) => ui_msg(text),
        PackError::Diagnostics(diags) => {
            if diags
                .iter()
                .any(|d| d.severity == DiagSeverity::Error && d.code == "pack.vaultLocked")
            {
                ui_msg("dialog.shellUnlockVault")
            } else if diags.iter().any(|d| {
                d.severity == DiagSeverity::Error
                    && matches!(d.code, "pack.vaultMissing" | "pack.vaultEmpty")
            }) {
                ui_msg("msg.missingVault")
            } else {
                ui_msg("msg.missingRecipe")
            }
        }
        PackError::Cancelled => ui_msg("dialog.shellCancelling"),
    }
}

fn payload_format(path: &Path, settings: &EngineSettings) -> Option<crate::recipes::PackFormat> {
    let probed = crate::detector::probe_file(path, settings).ok()?;
    match probed.detected_format.as_deref() {
        Some("zip") => Some(crate::recipes::PackFormat::Zip),
        Some("7z") => Some(crate::recipes::PackFormat::SevenZ),
        Some("rar" | "rar4" | "rar5") => Some(crate::recipes::PackFormat::Rar),
        _ => None,
    }
}

/// One file or folder uses its sanitized stem in the parent directory.
/// A multi-selection uses the shared parent folder name, or `Archive` at a drive root.
pub fn shell_pack_target(paths: &[PathBuf]) -> (PathBuf, String) {
    if paths.len() == 1 {
        let path = &paths[0];
        let parent = nonempty_parent(path);
        let raw = path
            .file_stem()
            .or_else(|| path.file_name())
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "Archive".to_string());
        return (parent, sanitize_stem(&raw));
    }
    let parent = shared_parent(paths);
    let stem = parent
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .filter(|name| !name.is_empty());
    let stem = match stem {
        Some(name) => sanitize_stem(&name),
        None => "Archive".to_string(),
    };
    (parent, stem)
}

fn sanitize_stem(raw: &str) -> String {
    let cleaned = clean_output_stem(raw);
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "Archive".to_string()
    } else {
        cleaned
    }
}

fn nonempty_parent(path: &Path) -> PathBuf {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn shared_parent(paths: &[PathBuf]) -> PathBuf {
    let mut parents = paths.iter().map(|path| nonempty_parent(path));
    let Some(mut common) = parents.next() else {
        return PathBuf::from(".");
    };
    for other in parents {
        common = common_prefix(&common, &other);
    }
    if common.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        common
    }
}

fn common_prefix(left: &Path, right: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for (a, b) in left.components().zip(right.components()) {
        if a == b {
            out.push(a);
        } else {
            break;
        }
    }
    out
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

#[derive(Default)]
struct HeadlessProgress {
    flag: Option<Arc<AtomicBool>>,
    recovery_written: bool,
    #[cfg(test)]
    lines: Vec<String>,
    #[cfg(test)]
    stdout_lines: Vec<String>,
}

impl HeadlessProgress {
    fn format_phase(phase: &ProgressPhase) -> String {
        match phase {
            ProgressPhase::Completed {
                clipboard_text,
                toast_message,
                toast_ms,
                unsaved_secret,
            } => {
                let clipboard = clipboard_text.as_ref().map(|_| "[redacted]");
                let unsaved = unsaved_secret.as_ref().map(|(msg, _)| (msg, "[redacted]"));
                format!(
                    "unveilzip: Completed {{ clipboard_text: {clipboard:?}, toast_message: {toast_message:?}, toast_ms: {toast_ms:?}, unsaved_secret: {unsaved:?} }}"
                )
            }
            other => format!("unveilzip: {other:?}"),
        }
    }

    fn write_phase(
        &mut self,
        phase: &ProgressPhase,
        stdout: &mut dyn std::io::Write,
        stderr: &mut dyn std::io::Write,
    ) {
        let line = Self::format_phase(phase);
        #[cfg(test)]
        self.lines.push(line.clone());
        let _ = writeln!(stderr, "{line}");
        if !self.recovery_written {
            if let ProgressPhase::Completed {
                unsaved_secret: Some((_, secret)),
                ..
            } = phase
            {
                if writeln!(stdout, "{secret}").is_ok() {
                    self.recovery_written = true;
                    #[cfg(test)]
                    self.stdout_lines.push(secret.clone());
                } else if writeln!(stderr, "{secret}").is_ok() {
                    self.recovery_written = true;
                }
            }
        }
    }
}

impl ShellProgress for HeadlessProgress {
    fn bind_cancel(&mut self, flag: &Arc<AtomicBool>) {
        self.flag = Some(Arc::clone(flag));
    }

    fn interactive_unsaved_secret(&self) -> bool {
        false
    }

    fn present(&mut self, phase: &ProgressPhase) {
        let mut stdout = std::io::stdout();
        let mut stderr = std::io::stderr();
        self.write_phase(phase, &mut stdout, &mut stderr);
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

    fn runner(tmp: &Temp, action: ShellAction, paths: Vec<PathBuf>) -> ShellJobRunner {
        let data = tmp.join("data");
        fs::create_dir_all(&data).unwrap();
        ShellJobRunner {
            action,
            paths,
            data_dir: data,
            picked_directory: None,
            spawn_gui: Box::new(|_, _| {}),
            pack: PackOptions::default(),
            cancel: None,
        }
    }

    fn with_spawn(
        mut job: ShellJobRunner,
        spawned: Arc<std::sync::Mutex<Vec<Vec<PathBuf>>>>,
    ) -> ShellJobRunner {
        job.spawn_gui = Box::new(move |paths, _tab| {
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
            runner(&tmp, ShellAction::ExtractHere, vec![path]),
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
        assert!(matches!(
            ui.phases.last(),
            Some(ProgressPhase::Completed { .. })
        ));
        assert!(spawned.lock().unwrap().is_empty());
        assert!(tmp.join("data").join("history.json").is_file());
    }

    #[test]
    fn shell_wrong_then_right_password() {
        let tmp = Temp::new("pw");
        let path = tmp.join("locked.zip");
        fs::write(&path, zip_bytes(&[("secret.txt", b"open")], Some("right"))).unwrap();
        let job = runner(&tmp, ShellAction::ExtractHere, vec![path]);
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
            action: ShellAction::ExtractHere,
            paths: vec![path],
            data_dir: data.clone(),
            picked_directory: None,
            spawn_gui: Box::new(|_, _| {}),
            pack: PackOptions::default(),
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
            runner(&tmp, ShellAction::ExtractHere, vec![path.clone()]),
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
            runner(&tmp, ShellAction::ExtractHere, vec![blocked]),
            Arc::clone(&spawned),
        );
        let mut ui = Script::new(vec![UserDecision::Cancel]);
        assert_eq!(job.run(&mut ui), 2);
        assert!(!tmp.join("setup.exe").exists());

        let opened = tmp.join("review.zip");
        fs::write(&opened, zip_bytes(&[("run.exe", b"gui")], None)).unwrap();
        let job = with_spawn(
            runner(&tmp, ShellAction::ExtractHere, vec![opened.clone()]),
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
        let job = runner(&tmp, ShellAction::ExtractHere, vec![path]);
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
        let job = runner(&tmp, ShellAction::ExtractHere, vec![text]);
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
        let job = runner(&tmp, ShellAction::ExtractHere, vec![broken]);
        let mut ui = Script::new(vec![UserDecision::Cancel]);
        assert_eq!(job.run(&mut ui), 1);
        assert!(ui
            .phases
            .iter()
            .any(|p| matches!(p, ProgressPhase::Failed { .. })));
        assert!(!tmp.join("ok.txt").exists());
        assert!(!matches!(
            ui.phases.last(),
            Some(ProgressPhase::Completed { .. })
        ));
    }

    #[test]
    fn shell_nested_locked_archive_prompts_then_extracts() {
        let tmp = Temp::new("nest");
        let inner = zip_bytes(&[("secret.txt", b"opened")], Some("inner-pw"));
        let path = tmp.join("outer.zip");
        fs::write(&path, zip_bytes(&[("inner.zip", &inner)], None)).unwrap();
        let job = runner(&tmp, ShellAction::ExtractHere, vec![path]);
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
            runner(&tmp, ShellAction::ExtractHere, vec![folder.clone()]),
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
        let job = runner(&tmp, ShellAction::ExtractHere, vec![folder.clone()]);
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
        assert!(matches!(
            ui.phases.last(),
            Some(ProgressPhase::Completed { .. })
        ));
    }

    #[test]
    fn shell_extract_to_folder_and_extract_files() {
        let tmp = Temp::new("verbs");
        let path = tmp.join("notes.zip");
        fs::write(&path, zip_bytes(&[("hello.txt", b"hi")], None)).unwrap();
        let job = runner(&tmp, ShellAction::ExtractToFolder, vec![path.clone()]);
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
        let mut job = runner(&tmp, ShellAction::ExtractFiles, vec![files]);
        job.picked_directory = Some(picked.clone());
        let mut ui = Script::new(vec![]);
        assert_eq!(job.run(&mut ui), 0);
        assert_eq!(
            fs::read_to_string(picked.join("hello.txt")).unwrap(),
            "there"
        );

        let bare = tmp.join("bare.zip");
        fs::write(&bare, zip_bytes(&[("hello.txt", b"nope")], None)).unwrap();
        let job = runner(&tmp, ShellAction::ExtractFiles, vec![bare]);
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
        let job = runner(&tmp, ShellAction::ExtractHere, vec![text]);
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
            action: ShellAction::ExtractHere,
            paths: vec![path],
            data_dir: data,
            picked_directory: None,
            spawn_gui: Box::new(|_, _| {}),
            pack: PackOptions::default(),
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
            action: ShellAction::ExtractHere,
            paths: vec![path],
            data_dir: data,
            picked_directory: None,
            spawn_gui: Box::new(|_, _| {}),
            pack: PackOptions::default(),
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
            runner(&tmp, ShellAction::ExtractHere, vec![path.clone()]),
            Arc::clone(&spawned),
        );
        let mut ui = Script::new(vec![UserDecision::OpenInGui]);
        assert_eq!(job.run(&mut ui), 0);
        let got = spawned.lock().unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0], vec![path.clone()]);
        match crate::cli::parse_launch(&crate::cli::gui_launch_args(&got[0])).unwrap() {
            crate::cli::LaunchCommand::OpenGui { paths, initial_tab } => {
                assert_eq!(paths, vec![path]);
                assert_eq!(initial_tab, GuiTab::Unveil);
            }
            other => panic!("parsed as {other:?}"),
        }
    }

    #[test]
    fn shell_progress_stays_under_ten_updates_a_second() {
        let tmp = Temp::new("flood");
        let payload = vec![3u8; 2 * 1024 * 1024];
        let path = tmp.join("big.zip");
        fs::write(&path, zip_bytes(&[("blob.bin", &payload)], None)).unwrap();
        let job = runner(&tmp, ShellAction::ExtractHere, vec![path]);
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
        assert!(matches!(
            ui.phases.last(),
            Some(ProgressPhase::Completed { .. })
        ));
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
            action: ShellAction::ExtractHere,
            paths: vec![path],
            data_dir: data,
            picked_directory: None,
            spawn_gui: Box::new(|_, _| {}),
            pack: PackOptions::default(),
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
        let job = runner(&tmp, ShellAction::ExtractHere, vec![path.clone()]);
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
        let job = runner(&tmp, ShellAction::ExtractHere, vec![broken.clone()]);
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
        let job = runner(&tmp, ShellAction::ExtractHere, vec![big.clone()]);
        enable_permanent_delete(&job);
        let mut ui = Script::new(vec![]);
        ui.cancel_when_running = true;
        assert_eq!(job.run(&mut ui), 2);
        assert!(big.exists());
        assert!(!work.join("blob.bin").exists());

        let warned = tmp.join("review.zip");
        fs::write(&warned, zip_bytes(&[("run.exe", b"gui")], None)).unwrap();
        let job = runner(&tmp, ShellAction::ExtractHere, vec![warned.clone()]);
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
        let job = runner(&tmp, ShellAction::ExtractHere, vec![path.clone()]);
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
        let job = runner(&tmp, ShellAction::ExtractHere, vec![folder.clone()]);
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

    #[test]
    fn missing_recipe_fails_closed_and_can_open_the_pack_tab() {
        let tmp = Temp::new("norecipe");
        let path = tmp.join("notes.txt");
        fs::write(&path, b"hello").unwrap();
        let spawned = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut job = runner(
            &tmp,
            ShellAction::PackRecipe("missing-recipe".into()),
            vec![path.clone()],
        );
        job.spawn_gui = Box::new({
            let spawned = Arc::clone(&spawned);
            move |paths, tab| {
                spawned.lock().unwrap().push((paths.to_vec(), tab));
            }
        });
        let mut ui = Script::new(vec![UserDecision::OpenInGui]);
        assert_eq!(job.run(&mut ui), 0);
        assert!(ui.phases.iter().any(|phase| matches!(
            phase,
            ProgressPhase::Failed {
                can_open_in_gui: true,
                ..
            }
        )));
        assert!(!tmp.join("notes.zip").exists());
        assert_eq!(fs::read(&path).unwrap(), b"hello");
        let opened = spawned.lock().unwrap().clone();
        assert_eq!(opened.len(), 1);
        assert_eq!(opened[0].1, GuiTab::Pack);
        assert!(!tmp.join("data").join("instance.json").is_file());
    }

    #[test]
    fn headless_pack_of_a_folder_keeps_the_source_and_skips_the_gui() {
        let tmp = Temp::new("packdir");
        let folder = tmp.join("photos");
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join("a.txt"), b"hello").unwrap();
        let spawned = Arc::new(std::sync::Mutex::new(Vec::new()));
        let job = with_spawn(
            runner(&tmp, ShellAction::PackDefault, vec![folder.clone()]),
            Arc::clone(&spawned),
        );
        let mut ui = Script::new(vec![]);
        let code = job.run(&mut ui);
        assert_eq!(code, 0, "{:?}", ui.phases);
        assert_eq!(fs::read(folder.join("a.txt")).unwrap(), b"hello");
        assert!(folder.is_dir());
        assert!(tmp.join("photos.zip").is_file(), "expected photos.zip");
        assert!(spawned.lock().unwrap().is_empty());
        assert!(!tmp.join("data").join("instance.json").exists());
        assert!(!tmp.join("data").join("webview2").exists());
        assert!(matches!(
            ui.phases.last(),
            Some(ProgressPhase::Completed { .. })
        ));
    }

    #[test]
    fn pack_dialog_launches_become_one_pack_tab_forward() {
        let dir =
            std::env::temp_dir().join(format!("unveil_packdlg_{}", crate::models::new_id("p")));
        fs::create_dir_all(&dir).unwrap();
        let lock = dir.join("instance.json");
        let received = Arc::new(std::sync::Mutex::new(Vec::new()));
        let rx = Arc::clone(&received);
        let server = crate::ipc::SingleInstanceIpc::start(lock, move |paths, mode| {
            rx.lock().unwrap().push((paths, mode));
        });
        let names = ["a.txt", "b.txt", "c.txt", "d.txt"];
        let barrier = Arc::new(std::sync::Barrier::new(names.len()));
        let mut threads = Vec::new();
        for name in names {
            let dir = dir.clone();
            let barrier = Arc::clone(&barrier);
            let name = name.to_string();
            threads.push(std::thread::spawn(move || {
                barrier.wait();
                forward_pack_dialog(&dir, &[name])
            }));
        }
        let mut roles = Vec::new();
        for thread in threads {
            roles.push(thread.join().unwrap());
        }
        let delivered = roles
            .iter()
            .filter(|role| matches!(role, PackDialogResult::Delivered))
            .count();
        let joined = roles
            .iter()
            .filter(|role| matches!(role, PackDialogResult::Joined))
            .count();
        assert_eq!(delivered, 1, "{roles:?}");
        assert_eq!(joined, names.len() - 1, "{roles:?}");
        let started = std::time::Instant::now();
        while started.elapsed() < std::time::Duration::from_secs(2)
            && received.lock().unwrap().is_empty()
        {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let got = received.lock().unwrap().clone();
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0].1, GuiTab::Pack);
        for name in names {
            assert!(got[0].0.iter().any(|path| path == name), "{got:?}");
        }
        server.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn progress_window_hold_keeps_toast_and_secret_until_dismissed() {
        let plain = ProgressPhase::finished();
        let hold = completion_hold(&plain).unwrap();
        assert!(!hold.hold);
        assert!(hold.toast_ms.is_none());
        assert!(!hold.show_secret);

        let toast = ProgressPhase::Completed {
            clipboard_text: Some("card".into()),
            toast_message: Some(ui_msg("dialog.shellPackDone")),
            toast_ms: None,
            unsaved_secret: None,
        };
        let hold = completion_hold(&toast).unwrap();
        assert!(hold.hold);
        assert_eq!(hold.toast_ms, Some(2_000));
        assert_eq!(hold.clipboard_text.as_deref(), Some("card"));
        let mut open = false;
        assert!(!progress_hold_step(
            &mut open,
            ProgressHoldEvent::Phase { hold: true }
        ));
        assert!(open);
        assert!(!progress_hold_step(&mut open, ProgressHoldEvent::AppDone));
        assert!(progress_hold_step(&mut open, ProgressHoldEvent::ToastTimer));
        assert!(!open);

        let secret = ProgressPhase::Completed {
            clipboard_text: None,
            toast_message: Some(ui_msg("dialog.shellPackDone")),
            toast_ms: Some(2_000),
            unsaved_secret: Some((ui_msg("dialog.shellUnsaved"), "pw".into())),
        };
        let hold = completion_hold(&secret).unwrap();
        assert!(hold.hold && hold.show_secret && hold.toast_ms.is_none());
        let mut open = false;
        assert!(progress_hold_step(
            &mut open,
            ProgressHoldEvent::Phase { hold: false }
        ));
        assert!(!open);
        assert!(!accept_new_password(" secret", " secret"));
        assert!(!accept_new_password("", ""));
        assert!(!accept_new_password("secret", "other"));
        assert!(accept_new_password("secret", "secret"));
    }

    #[test]
    fn phase6_shell_pack_password_prompts_and_share_card() {
        use crate::recipes::{builtin_presets, PasswordPolicy, RecipeStore};
        for prompt in [PasswordPrompt::CreateNew, PasswordPrompt::UnlockVault] {
            let tmp = Temp::new("pack-prompt");
            let path = tmp.join("notes.txt");
            fs::write(&path, b"hello").unwrap();
            let mut job = runner(&tmp, ShellAction::PackRecipe("prompt".into()), vec![path]);
            let share_card = prompt == PasswordPrompt::CreateNew;
            job.pack.share_card = share_card;
            let mut recipe = builtin_presets()
                .into_iter()
                .find(|recipe| recipe.id == "standard-zip")
                .unwrap();
            recipe.id = "prompt".into();
            recipe.builtin = false;
            let secret = "card-password";
            let answer = if prompt == PasswordPrompt::UnlockVault {
                let mut vault = PasswordVault::open(&job.data_dir.join("vault.json"));
                vault.set_passphrase("master").unwrap();
                let id = vault.add_checked(secret, "pack", vec![], false).unwrap();
                recipe.password_policy = PasswordPolicy::VaultEntry { id };
                "master"
            } else {
                recipe.password_policy = PasswordPolicy::PromptEachTime;
                secret
            };
            RecipeStore::open(&job.data_dir.join("recipes.json"))
                .upsert(recipe)
                .unwrap();
            let mut ui = Script::new(vec![UserDecision::SubmitPassword {
                password: answer.into(),
                save_to_vault: false,
            }]);
            assert_eq!(job.run(&mut ui), EXIT_OK, "{:?}", ui.phases);
            let expected_remember = prompt == PasswordPrompt::CreateNew;
            assert!(
                ui.phases.iter().any(|phase| matches!(
                    phase,
                    ProgressPhase::NeedsPassword {
                        prompt: actual, show_remember, ..
                    } if *actual == prompt && *show_remember == expected_remember
                )),
                "{:?}",
                ui.phases
            );
            let hold = completion_hold(ui.phases.last().unwrap()).unwrap();
            assert_eq!(
                hold.clipboard_text
                    .as_deref()
                    .and_then(|card| card.lines().next()),
                share_card.then_some("notes.zip")
            );
        }
    }

    #[test]
    fn phase6_unsaved_secret_when_add_checked_fails() {
        use crate::recipes::{builtin_presets, PasswordPolicy, RecipeStore};
        let tmp = Temp::new("unsaved");
        let path = tmp.join("notes.txt");
        fs::write(&path, b"hello").unwrap();
        let data = tmp.join("data");
        fs::create_dir_all(&data).unwrap();
        let mut recipe = builtin_presets()
            .into_iter()
            .find(|recipe| recipe.id == "standard-zip")
            .unwrap();
        recipe.id = "gen-save".into();
        recipe.name = "Generate".into();
        recipe.builtin = false;
        recipe.password_policy = PasswordPolicy::GenerateAndSave { length: 12 };
        RecipeStore::open(&data.join("recipes.json"))
            .upsert(recipe)
            .unwrap();
        // A directory where the vault file should be makes save() fail.
        fs::create_dir(data.join("vault.json")).unwrap();
        let job = runner(&tmp, ShellAction::PackRecipe("gen-save".into()), vec![path]);
        let mut ui = Script::new(vec![]);
        assert_eq!(job.run(&mut ui), 0, "{:?}", ui.phases);
        assert!(tmp.join("notes.zip").is_file(), "pack did not promote");
        let secret = ui.phases.iter().rev().find_map(|phase| match phase {
            ProgressPhase::Completed {
                unsaved_secret: Some((_, secret)),
                ..
            } => Some(secret.clone()),
            _ => None,
        });
        let secret = secret.expect("add_checked failure did not surface the secret");
        assert!(!secret.is_empty());
        assert!(data.join("vault.json").is_dir());
        let hold = completion_hold(ui.phases.last().unwrap()).unwrap();
        assert!(hold.show_secret);
    }

    fn zip_generate(length: u8) -> crate::recipes::RecipeStage {
        use crate::recipes::*;
        RecipeStage::Compress {
            enabled: true,
            format: PackFormat::Zip,
            level: CompressionLevel::Store,
            encrypt_headers: false,
            exclude_globs: vec![],
            strip_metadata: false,
            rar_recovery_pct: None,
            password_policy: Some(PasswordPolicy::GenerateAndSave { length }),
        }
    }

    fn unsaved_secret_for(id: &str, stages: Vec<crate::recipes::RecipeStage>) -> String {
        use crate::recipes::{builtin_presets, PasswordPolicy, RecipeStore};
        let tmp = Temp::new(id);
        let path = tmp.join("notes.txt");
        fs::write(&path, b"hello").unwrap();
        let data = tmp.join("data");
        fs::create_dir_all(&data).unwrap();
        let mut recipe = builtin_presets()
            .into_iter()
            .find(|recipe| recipe.id == "standard-zip")
            .unwrap();
        recipe.id = id.into();
        recipe.name = "Generate".into();
        recipe.builtin = false;
        recipe.password_policy = PasswordPolicy::None;
        recipe.stages = stages;
        RecipeStore::open(&data.join("recipes.json"))
            .upsert(recipe)
            .unwrap();
        fs::create_dir(data.join("vault.json")).unwrap();
        let job = runner(&tmp, ShellAction::PackRecipe(id.into()), vec![path]);
        let mut ui = Script::new(vec![]);
        assert_eq!(job.run(&mut ui), 0, "{:?}", ui.phases);
        assert!(tmp.join("notes.zip").is_file(), "pack did not promote");
        assert!(data.join("vault.json").is_dir());
        let secret = ui.phases.iter().rev().find_map(|phase| match phase {
            ProgressPhase::Completed {
                unsaved_secret: Some((_, secret)),
                ..
            } => Some(secret.clone()),
            _ => None,
        });
        let secret = secret.expect("add_checked failure did not surface the secret");
        let hold = completion_hold(ui.phases.last().unwrap()).unwrap();
        assert!(hold.show_secret);
        secret
    }

    #[test]
    fn phase6_layer_generate_surfaces_secret_when_vault_save_fails() {
        let secret = unsaved_secret_for("layer-gen", vec![zip_generate(12)]);
        let rest = secret.strip_prefix("L1: ").expect(&secret);
        assert_eq!(rest.len(), 12, "{secret}");
        assert!(!secret.contains('\n'), "{secret}");
    }

    #[test]
    fn phase6_two_layer_generate_surfaces_both_secrets() {
        let secret = unsaved_secret_for("two-gen", vec![zip_generate(12), zip_generate(16)]);
        let mut lines = secret.lines();
        let first = lines.next().expect(&secret);
        let second = lines.next().expect(&secret);
        assert!(lines.next().is_none(), "{secret}");
        let inner = first.strip_prefix("L1: ").expect(first);
        let outer = second.strip_prefix("L2: ").expect(second);
        assert_eq!(inner.len(), 12, "{secret}");
        assert_eq!(outer.len(), 16, "{secret}");
        assert_ne!(inner, outer);
    }

    #[test]
    fn explicit_prompt_layer_packs_with_cli_password_and_skips_gui() {
        use crate::recipes::{builtin_presets, PasswordPolicy, RecipeStage, RecipeStore};
        use std::io::Read;
        let tmp = Temp::new("cli-layer");
        let path = tmp.join("notes.txt");
        fs::write(&path, b"hello").unwrap();
        let data = tmp.join("data");
        fs::create_dir_all(&data).unwrap();
        let mut recipe = builtin_presets()
            .into_iter()
            .find(|recipe| recipe.id == "standard-zip")
            .unwrap();
        recipe.id = "cli-layer".into();
        recipe.builtin = false;
        recipe.password_policy = PasswordPolicy::None;
        recipe.stages = vec![RecipeStage::Compress {
            enabled: true,
            format: crate::recipes::PackFormat::Zip,
            level: crate::recipes::CompressionLevel::Store,
            encrypt_headers: false,
            exclude_globs: vec![],
            strip_metadata: false,
            rar_recovery_pct: None,
            password_policy: Some(PasswordPolicy::PromptEachTime),
        }];
        RecipeStore::open(&data.join("recipes.json"))
            .upsert(recipe)
            .unwrap();
        let spawned = Arc::new(std::sync::Mutex::new(0u32));
        let mut job = runner(
            &tmp,
            ShellAction::PackRecipe("cli-layer".into()),
            vec![path],
        );
        job.pack.password = Some("cli-secret".into());
        let hits = Arc::clone(&spawned);
        job.spawn_gui = Box::new(move |_, _| {
            *hits.lock().unwrap() += 1;
        });
        let mut ui = Script::new(vec![]);
        assert_eq!(job.run(&mut ui), EXIT_OK, "{:?}", ui.phases);
        assert_eq!(*spawned.lock().unwrap(), 0);
        assert!(
            ui.phases
                .iter()
                .all(|phase| !matches!(phase, ProgressPhase::NeedsPassword { .. })),
            "{:?}",
            ui.phases
        );
        let archive = tmp.join("notes.zip");
        assert!(archive.is_file(), "cli password did not create the archive");
        let mut zip = zip::ZipArchive::new(fs::File::open(&archive).unwrap()).unwrap();
        let mut member = zip
            .by_index_decrypt(0, b"cli-secret")
            .expect("archive must open with the cli password");
        let mut buf = Vec::new();
        member.read_to_end(&mut buf).unwrap();
        assert_eq!(buf, b"hello");
    }

    #[test]
    fn explicit_prompt_layer_saves_submitted_password() {
        use crate::recipes::{builtin_presets, PasswordPolicy, RecipeStage, RecipeStore};
        let tmp = Temp::new("explicit-save");
        let path = tmp.join("notes.txt");
        fs::write(&path, b"hello").unwrap();
        let data = tmp.join("data");
        fs::create_dir_all(&data).unwrap();
        let mut recipe = builtin_presets()
            .into_iter()
            .find(|recipe| recipe.id == "standard-zip")
            .unwrap();
        recipe.id = "explicit-save".into();
        recipe.name = "Explicit".into();
        recipe.builtin = false;
        recipe.password_policy = PasswordPolicy::None;
        recipe.stages = vec![RecipeStage::Compress {
            enabled: true,
            format: crate::recipes::PackFormat::Zip,
            level: crate::recipes::CompressionLevel::Store,
            encrypt_headers: false,
            exclude_globs: vec![],
            strip_metadata: false,
            rar_recovery_pct: None,
            password_policy: Some(PasswordPolicy::PromptEachTime),
        }];
        RecipeStore::open(&data.join("recipes.json"))
            .upsert(recipe)
            .unwrap();
        let spawned = Arc::new(std::sync::Mutex::new(0u32));
        let mut job = runner(
            &tmp,
            ShellAction::PackRecipe("explicit-save".into()),
            vec![path],
        );
        let hits = Arc::clone(&spawned);
        job.spawn_gui = Box::new(move |_, _| {
            *hits.lock().unwrap() += 1;
        });
        let mut ui = Script::new(vec![UserDecision::SubmitPassword {
            password: "dialog-secret".into(),
            save_to_vault: true,
        }]);
        assert_eq!(job.run(&mut ui), EXIT_OK, "{:?}", ui.phases);
        assert_eq!(*spawned.lock().unwrap(), 0);
        assert!(tmp.join("notes.zip").is_file());
        assert!(data.join("vault.json").is_file());
        let vault = PasswordVault::open(&data.join("vault.json"));
        assert!(
            vault
                .entries
                .iter()
                .any(|entry| entry.secret == "dialog-secret"),
            "{:?}",
            vault
                .entries
                .iter()
                .map(|entry| entry.secret.clone())
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn prompted_password_is_saved_when_generated_layer_exists() {
        use crate::recipes::{builtin_presets, PasswordPolicy, RecipeStage, RecipeStore};
        let tmp = Temp::new("save-prompt");
        let path = tmp.join("notes.txt");
        fs::write(&path, b"hello").unwrap();
        let data = tmp.join("data");
        fs::create_dir_all(&data).unwrap();
        let mut recipe = builtin_presets()
            .into_iter()
            .find(|recipe| recipe.id == "standard-zip")
            .unwrap();
        recipe.id = "save-prompt".into();
        recipe.name = "Prompted".into();
        recipe.builtin = false;
        recipe.password_policy = PasswordPolicy::PromptEachTime;
        recipe.stages = vec![
            RecipeStage::Compress {
                enabled: true,
                format: crate::recipes::PackFormat::Zip,
                level: crate::recipes::CompressionLevel::Store,
                encrypt_headers: false,
                exclude_globs: vec![],
                strip_metadata: false,
                rar_recovery_pct: None,
                password_policy: None,
            },
            zip_generate(12),
        ];
        RecipeStore::open(&data.join("recipes.json"))
            .upsert(recipe)
            .unwrap();
        let mut job = runner(
            &tmp,
            ShellAction::PackRecipe("save-prompt".into()),
            vec![path],
        );
        job.pack.password = Some("prompted-secret".into());
        job.pack.save_password = true;
        let mut ui = Script::new(vec![]);
        assert_eq!(job.run(&mut ui), EXIT_OK, "{:?}", ui.phases);
        assert!(tmp.join("notes.zip").is_file());
        assert!(
            data.join("vault.json").is_file(),
            "expected a real vault file"
        );
        let vault = PasswordVault::open(&data.join("vault.json"));
        assert!(
            vault
                .entries
                .iter()
                .any(|entry| entry.secret == "prompted-secret"),
            "{:?}",
            vault
                .entries
                .iter()
                .map(|entry| entry.secret.clone())
                .collect::<Vec<_>>()
        );
        assert!(vault
            .entries
            .iter()
            .any(|entry| entry.secret != "prompted-secret" && entry.secret.len() == 12));
    }

    #[test]
    fn remask_skips_first_explicit_prompt_and_uses_cli_password_for_second() {
        use crate::recipes::{
            builtin_presets, CompressionLevel, PackFormat, PasswordPolicy, RecipeStage,
            RecipeStore, RenamePattern,
        };
        use std::io::{Read, Write};
        let tmp = Temp::new("remask-cli-layer");
        let src_zip = tmp.join("source.zip");
        {
            let file = fs::File::create(&src_zip).unwrap();
            let mut zip = zip::ZipWriter::new(file);
            zip.start_file(
                "inside.txt",
                zip::write::SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::Stored),
            )
            .unwrap();
            zip.write_all(b"inner-payload").unwrap();
            zip.finish().unwrap();
        }
        let source_bytes = fs::read(&src_zip).unwrap();
        let data = tmp.join("data");
        fs::create_dir_all(&data).unwrap();
        let dest = tmp.join("out");
        fs::create_dir_all(&dest).unwrap();
        let mut recipe = builtin_presets()
            .into_iter()
            .find(|recipe| recipe.id == "standard-zip")
            .unwrap();
        recipe.id = "remask-two-prompt".into();
        recipe.builtin = false;
        recipe.password_policy = PasswordPolicy::None;
        recipe.stages = vec![
            RecipeStage::Compress {
                enabled: true,
                format: PackFormat::Zip,
                level: CompressionLevel::Store,
                encrypt_headers: false,
                exclude_globs: vec![],
                strip_metadata: false,
                rar_recovery_pct: None,
                password_policy: Some(PasswordPolicy::PromptEachTime),
            },
            RecipeStage::Compress {
                enabled: true,
                format: PackFormat::Zip,
                level: CompressionLevel::Store,
                encrypt_headers: false,
                exclude_globs: vec![],
                strip_metadata: false,
                rar_recovery_pct: None,
                password_policy: Some(PasswordPolicy::PromptEachTime),
            },
            RecipeStage::Rename {
                enabled: true,
                pattern: RenamePattern::KeepStem,
                suffix: None,
            },
        ];
        RecipeStore::open(&data.join("recipes.json"))
            .upsert(recipe)
            .unwrap();
        let spawned = Arc::new(std::sync::Mutex::new(0u32));
        let mut job = runner(
            &tmp,
            ShellAction::PackRecipe("remask-two-prompt".into()),
            vec![src_zip],
        );
        job.pack.output = Some(dest.clone());
        job.pack.re_mask = true;
        job.pack.password = Some("cli-remask-secret".into());
        let hits = Arc::clone(&spawned);
        job.spawn_gui = Box::new(move |_, _| {
            *hits.lock().unwrap() += 1;
        });
        let mut ui = Script::new(vec![]);
        assert_eq!(job.run(&mut ui), EXIT_OK, "{:?}", ui.phases);
        assert_eq!(*spawned.lock().unwrap(), 0);
        assert!(
            ui.phases
                .iter()
                .all(|phase| !matches!(phase, ProgressPhase::NeedsPassword { .. })),
            "{:?}",
            ui.phases
        );
        let archive = dest.join("source.zip");
        assert!(archive.is_file(), "remask did not create the archive");
        let mut zip = zip::ZipArchive::new(fs::File::open(&archive).unwrap()).unwrap();
        let mut member = zip
            .by_index_decrypt(0, b"cli-remask-secret")
            .expect("archive must open with the CLI password");
        let mut buf = Vec::new();
        member.read_to_end(&mut buf).unwrap();
        assert_eq!(buf, source_bytes);
    }

    #[test]
    fn shared_inherited_generated_secret_stored_and_extracted_once_in_shell() {
        use crate::recipes::{
            builtin_presets, CompressionLevel, PackFormat, PasswordPolicy, RecipeStage, RecipeStore,
        };
        use crate::vault::extract_passwords_from_text;
        let tmp = Temp::new("shared-gen-shell");
        let path = tmp.join("notes.txt");
        fs::write(&path, b"hello").unwrap();
        let data = tmp.join("data");
        fs::create_dir_all(&data).unwrap();
        let mut recipe = builtin_presets()
            .into_iter()
            .find(|recipe| recipe.id == "standard-zip")
            .unwrap();
        recipe.id = "shared-gen".into();
        recipe.name = "Shared Gen".into();
        recipe.builtin = false;
        recipe.password_policy = PasswordPolicy::GenerateAndSave { length: 12 };
        let inherit = || RecipeStage::Compress {
            enabled: true,
            format: PackFormat::Zip,
            level: CompressionLevel::Store,
            encrypt_headers: false,
            exclude_globs: vec![],
            strip_metadata: false,
            rar_recovery_pct: None,
            password_policy: None,
        };
        recipe.stages = vec![inherit(), inherit()];
        RecipeStore::open(&data.join("recipes.json"))
            .upsert(recipe)
            .unwrap();
        let mut job = runner(
            &tmp,
            ShellAction::PackRecipe("shared-gen".into()),
            vec![path],
        );
        job.pack.share_card = true;
        let mut ui = Script::new(vec![]);
        assert_eq!(job.run(&mut ui), EXIT_OK, "{:?}", ui.phases);
        let vault = PasswordVault::open(&data.join("vault.json"));
        assert_eq!(vault.entries.len(), 1, "{:?}", vault.entries);
        assert_eq!(vault.entries[0].label, "Shared Gen");
        let hold = completion_hold(ui.phases.last().unwrap()).unwrap();
        let card = hold.clipboard_text.expect("expected share card");
        let extracted = extract_passwords_from_text(&card);
        assert_eq!(extracted, vec![vault.entries[0].secret.clone()], "{card}");
        assert_eq!(
            card.lines()
                .filter(|line| line.contains(&vault.entries[0].secret))
                .count(),
            1,
            "{card}"
        );
    }

    #[test]
    fn cli_password_not_saved_when_every_compress_is_explicit_none() {
        use crate::recipes::{
            builtin_presets, CompressionLevel, PackFormat, PasswordPolicy, RecipeStage, RecipeStore,
        };
        use std::io::Read;
        let tmp = Temp::new("unused-cli-save");
        let path = tmp.join("notes.txt");
        fs::write(&path, b"hello").unwrap();
        let data = tmp.join("data");
        fs::create_dir_all(&data).unwrap();
        let mut recipe = builtin_presets()
            .into_iter()
            .find(|recipe| recipe.id == "standard-zip")
            .unwrap();
        recipe.id = "explicit-none".into();
        recipe.name = "Plain".into();
        recipe.builtin = false;
        recipe.password_policy = PasswordPolicy::PromptEachTime;
        recipe.stages = vec![RecipeStage::Compress {
            enabled: true,
            format: PackFormat::Zip,
            level: CompressionLevel::Store,
            encrypt_headers: false,
            exclude_globs: vec![],
            strip_metadata: false,
            rar_recovery_pct: None,
            password_policy: Some(PasswordPolicy::None),
        }];
        RecipeStore::open(&data.join("recipes.json"))
            .upsert(recipe)
            .unwrap();
        let mut job = runner(
            &tmp,
            ShellAction::PackRecipe("explicit-none".into()),
            vec![path],
        );
        job.pack.password = Some("unused".into());
        job.pack.save_password = true;
        let mut ui = Script::new(vec![]);
        assert_eq!(job.run(&mut ui), EXIT_OK, "{:?}", ui.phases);
        let archive = tmp.join("notes.zip");
        assert!(archive.is_file());
        let mut zip = zip::ZipArchive::new(fs::File::open(&archive).unwrap()).unwrap();
        let mut member = zip.by_index(0).expect("archive must be unencrypted");
        let mut buf = Vec::new();
        member.read_to_end(&mut buf).unwrap();
        assert_eq!(buf, b"hello");
        let vault = PasswordVault::open(&data.join("vault.json"));
        assert!(
            vault.entries.iter().all(|entry| entry.secret != "unused"),
            "unused CLI password must not be stored: {:?}",
            vault.entries
        );
    }

    #[test]
    fn prompted_password_surfaces_when_vault_is_unwritable() {
        use crate::recipes::{
            builtin_presets, CompressionLevel, PackFormat, PasswordPolicy, RecipeStage, RecipeStore,
        };
        for explicit in [false, true] {
            let tmp = Temp::new(if explicit {
                "unwritable-explicit"
            } else {
                "unwritable-recipe"
            });
            let path = tmp.join("notes.txt");
            fs::write(&path, b"hello").unwrap();
            let data = tmp.join("data");
            fs::create_dir_all(&data).unwrap();
            let mut recipe = builtin_presets()
                .into_iter()
                .find(|recipe| recipe.id == "standard-zip")
                .unwrap();
            recipe.id = "prompt-unwritable".into();
            recipe.name = "Prompt Unwritable".into();
            recipe.builtin = false;
            recipe.password_policy = if explicit {
                PasswordPolicy::None
            } else {
                PasswordPolicy::PromptEachTime
            };
            recipe.stages = vec![RecipeStage::Compress {
                enabled: true,
                format: PackFormat::Zip,
                level: CompressionLevel::Store,
                encrypt_headers: false,
                exclude_globs: vec![],
                strip_metadata: false,
                rar_recovery_pct: None,
                password_policy: if explicit {
                    Some(PasswordPolicy::PromptEachTime)
                } else {
                    None
                },
            }];
            RecipeStore::open(&data.join("recipes.json"))
                .upsert(recipe)
                .unwrap();
            fs::create_dir(data.join("vault.json")).unwrap();
            let job = runner(
                &tmp,
                ShellAction::PackRecipe("prompt-unwritable".into()),
                vec![path],
            );
            let submitted = if explicit {
                "explicit-unsaved-secret"
            } else {
                "recipe-unsaved-secret"
            };
            let mut ui = Script::new(vec![UserDecision::SubmitPassword {
                password: submitted.into(),
                save_to_vault: true,
            }]);
            assert_eq!(job.run(&mut ui), EXIT_OK, "{:?}", ui.phases);
            assert!(tmp.join("notes.zip").is_file(), "pack did not promote");
            assert!(data.join("vault.json").is_dir());
            let unsaved = ui.phases.iter().rev().find_map(|phase| match phase {
                ProgressPhase::Completed {
                    unsaved_secret: Some((_, secret)),
                    ..
                } => Some(secret.clone()),
                _ => None,
            });
            assert_eq!(
                unsaved.as_deref(),
                Some(submitted),
                "unwritable vault must surface prompted secret: {:?}",
                ui.phases
            );
            let hold = completion_hold(ui.phases.last().unwrap()).unwrap();
            assert!(hold.show_secret);
        }
    }

    #[test]
    fn shell_remask_skips_inherited_prompt_on_first_compress() {
        use crate::recipes::{
            builtin_presets, CompressionLevel, PackFormat, PasswordPolicy, RecipeStage,
            RecipeStore, RenamePattern,
        };
        use std::io::Read;
        for cli_pw in [Some("cli-unused-secret"), None] {
            let tmp = Temp::new(if cli_pw.is_some() {
                "remask-skip-inherit-cli"
            } else {
                "remask-skip-inherit-none"
            });
            let src_zip = tmp.join("source.zip");
            {
                let file = fs::File::create(&src_zip).unwrap();
                let mut zip = zip::ZipWriter::new(file);
                zip.start_file(
                    "inside.txt",
                    zip::write::SimpleFileOptions::default()
                        .compression_method(zip::CompressionMethod::Stored),
                )
                .unwrap();
                zip.write_all(b"plain-remask-payload").unwrap();
                zip.finish().unwrap();
            }
            let source_bytes = fs::read(&src_zip).unwrap();
            let data = tmp.join("data");
            fs::create_dir_all(&data).unwrap();
            let dest = tmp.join("out");
            fs::create_dir_all(&dest).unwrap();
            let mut recipe = builtin_presets()
                .into_iter()
                .find(|recipe| recipe.id == "standard-zip")
                .unwrap();
            recipe.id = "remask-skip-inherit".into();
            recipe.builtin = false;
            recipe.password_policy = PasswordPolicy::PromptEachTime;
            recipe.stages = vec![
                RecipeStage::Compress {
                    enabled: true,
                    format: PackFormat::Zip,
                    level: CompressionLevel::Store,
                    encrypt_headers: false,
                    exclude_globs: vec![],
                    strip_metadata: false,
                    rar_recovery_pct: None,
                    password_policy: None,
                },
                RecipeStage::Compress {
                    enabled: true,
                    format: PackFormat::Zip,
                    level: CompressionLevel::Store,
                    encrypt_headers: false,
                    exclude_globs: vec![],
                    strip_metadata: false,
                    rar_recovery_pct: None,
                    password_policy: Some(PasswordPolicy::None),
                },
                RecipeStage::Rename {
                    enabled: true,
                    pattern: RenamePattern::KeepStem,
                    suffix: None,
                },
            ];
            RecipeStore::open(&data.join("recipes.json"))
                .upsert(recipe)
                .unwrap();
            let spawned = Arc::new(std::sync::Mutex::new(0u32));
            let mut job = runner(
                &tmp,
                ShellAction::PackRecipe("remask-skip-inherit".into()),
                vec![src_zip],
            );
            job.pack.output = Some(dest.clone());
            job.pack.re_mask = true;
            job.pack.password = cli_pw.map(str::to_string);
            let hits = Arc::clone(&spawned);
            job.spawn_gui = Box::new(move |_, _| {
                *hits.lock().unwrap() += 1;
            });
            let mut ui = Script::new(vec![]);
            assert_eq!(job.run(&mut ui), EXIT_OK, "{:?}", ui.phases);
            assert_eq!(*spawned.lock().unwrap(), 0);
            assert!(
                ui.phases
                    .iter()
                    .all(|phase| !matches!(phase, ProgressPhase::NeedsPassword { .. })),
                "shell must not ask for a password: {:?}",
                ui.phases
            );
            let archive = dest.join("source.zip");
            assert!(archive.is_file(), "remask did not create the archive");
            let mut zip = zip::ZipArchive::new(fs::File::open(&archive).unwrap()).unwrap();
            let mut member = zip.by_index(0).expect("archive must be unencrypted");
            let mut buf = Vec::new();
            member.read_to_end(&mut buf).unwrap();
            assert_eq!(buf, source_bytes);
        }
    }

    #[test]
    fn headless_progress_redacts_unsaved_secret_while_phase_surfaces_it() {
        use crate::recipes::{
            builtin_presets, CompressionLevel, PackFormat, PasswordPolicy, RecipeStage, RecipeStore,
        };
        let secret = "cli-unwritable-vault-secret";
        let make_env = |tag: &str| {
            let tmp = Temp::new(tag);
            let path = tmp.join("notes.txt");
            fs::write(&path, b"hello").unwrap();
            let data = tmp.join("data");
            fs::create_dir_all(&data).unwrap();
            let mut recipe = builtin_presets()
                .into_iter()
                .find(|recipe| recipe.id == "standard-zip")
                .unwrap();
            recipe.id = "cli-unwritable".into();
            recipe.name = "CLI Unwritable".into();
            recipe.builtin = false;
            recipe.password_policy = PasswordPolicy::PromptEachTime;
            recipe.stages = vec![RecipeStage::Compress {
                enabled: true,
                format: PackFormat::Zip,
                level: CompressionLevel::Store,
                encrypt_headers: false,
                exclude_globs: vec![],
                strip_metadata: false,
                rar_recovery_pct: None,
                password_policy: None,
            }];
            RecipeStore::open(&data.join("recipes.json"))
                .upsert(recipe)
                .unwrap();
            fs::create_dir(data.join("vault.json")).unwrap();
            let mut job = runner(
                &tmp,
                ShellAction::PackRecipe("cli-unwritable".into()),
                vec![path],
            );
            job.pack.password = Some(secret.into());
            job.pack.save_password = true;
            job.pack.share_card = true;
            (tmp, job)
        };

        let (_tmp_script, job_script) = make_env("headless-redact-script");
        let mut script_ui = Script::new(vec![]);
        assert_eq!(
            job_script.run(&mut script_ui),
            EXIT_OK,
            "{:?}",
            script_ui.phases
        );
        let unsaved = script_ui.phases.iter().rev().find_map(|phase| match phase {
            ProgressPhase::Completed {
                unsaved_secret: Some((_, value)),
                ..
            } => Some(value.clone()),
            _ => None,
        });
        assert_eq!(
            unsaved.as_deref(),
            Some(secret),
            "in-process progress phase must still surface the unsaved secret"
        );

        let (_tmp_headless, job_headless) = make_env("headless-redact-log");
        let mut headless = HeadlessProgress::default();
        assert_eq!(job_headless.run(&mut headless), EXIT_FAIL);
        assert!(
            headless.lines.iter().any(|line| line.contains("Completed")),
            "expected a Completed progress line: {:?}",
            headless.lines
        );
        assert!(
            headless.lines.iter().all(|line| !line.contains(secret)),
            "headless presenter leaked secret material: {:?}",
            headless.lines
        );
        assert!(
            headless
                .lines
                .iter()
                .any(|line| line.contains("[redacted]")),
            "expected redacted marker in headless log: {:?}",
            headless.lines
        );
        assert_eq!(
            headless.stdout_lines,
            vec![secret.to_string()],
            "headless presenter must write unsaved secret once to stdout"
        );
    }

    #[test]
    fn shell_pack_explicit_missing_vault_entry_reports_missing_vault() {
        use crate::pack_verify::StageDiagnostic;
        use crate::recipes::{
            builtin_presets, CompressionLevel, PackFormat, PasswordPolicy, RecipeStage, RecipeStore,
        };
        let tmp = Temp::new("explicit-missing-vault");
        let path = tmp.join("notes.txt");
        fs::write(&path, b"hello").unwrap();
        let data = tmp.join("data");
        fs::create_dir_all(&data).unwrap();
        let mut recipe = builtin_presets()
            .into_iter()
            .find(|recipe| recipe.id == "standard-zip")
            .unwrap();
        recipe.id = "explicit-deleted-vault".into();
        recipe.name = "Explicit Deleted Vault".into();
        recipe.builtin = false;
        recipe.password_policy = PasswordPolicy::None;
        recipe.stages = vec![RecipeStage::Compress {
            enabled: true,
            format: PackFormat::Zip,
            level: CompressionLevel::Store,
            encrypt_headers: false,
            exclude_globs: vec![],
            strip_metadata: false,
            rar_recovery_pct: None,
            password_policy: Some(PasswordPolicy::VaultEntry {
                id: "deleted-entry".into(),
            }),
        }];
        RecipeStore::open(&data.join("recipes.json"))
            .upsert(recipe)
            .unwrap();
        let job = runner(
            &tmp,
            ShellAction::PackRecipe("explicit-deleted-vault".into()),
            vec![path],
        );
        let mut ui = Script::new(vec![UserDecision::Cancel]);
        assert_eq!(job.run(&mut ui), EXIT_FAIL, "{:?}", ui.phases);
        let failed = ui.phases.iter().rev().find_map(|phase| match phase {
            ProgressPhase::Failed { message, .. } => Some(message.key.clone()),
            _ => None,
        });
        assert_eq!(failed.as_deref(), Some("msg.missingVault"));

        let diag = |code: &'static str| StageDiagnostic {
            stage_index: None,
            severity: DiagSeverity::Error,
            code,
            message: ui_msg(code),
            quick_fix: None,
        };
        assert_eq!(
            pack_fail_message(&PackError::Diagnostics(vec![diag("pack.vaultMissing")])).key,
            "msg.missingVault"
        );
        assert_eq!(
            pack_fail_message(&PackError::Diagnostics(vec![diag("pack.vaultEmpty")])).key,
            "msg.missingVault"
        );
        assert_eq!(
            pack_fail_message(&PackError::Diagnostics(vec![diag("pack.vaultLocked")])).key,
            "dialog.shellUnlockVault"
        );
        assert_eq!(
            pack_fail_message(&PackError::Diagnostics(vec![diag("pack.missingRar")])).key,
            "msg.missingRecipe"
        );
    }

    #[test]
    fn headless_generate_and_save_vault_failure_recovers_secret_on_stdout_and_exits_nonzero() {
        use crate::recipes::{
            builtin_presets, CompressionLevel, PackFormat, PasswordPolicy, RecipeStage, RecipeStore,
        };
        use std::io::Read;
        let tmp = Temp::new("headless-gen-unsaved");
        let payload = b"secret-payload-for-recovery";
        let path = tmp.join("notes.txt");
        fs::write(&path, payload).unwrap();
        let dest = tmp.join("out");
        fs::create_dir_all(&dest).unwrap();
        let data = tmp.join("data");
        fs::create_dir_all(&data).unwrap();
        let mut recipe = builtin_presets()
            .into_iter()
            .find(|recipe| recipe.id == "standard-zip")
            .unwrap();
        recipe.id = "gen-unwritable".into();
        recipe.name = "Gen Unwritable".into();
        recipe.builtin = false;
        recipe.password_policy = PasswordPolicy::GenerateAndSave { length: 16 };
        recipe.stages = vec![RecipeStage::Compress {
            enabled: true,
            format: PackFormat::Zip,
            level: CompressionLevel::Store,
            encrypt_headers: false,
            exclude_globs: vec![],
            strip_metadata: false,
            rar_recovery_pct: None,
            password_policy: None,
        }];
        RecipeStore::open(&data.join("recipes.json"))
            .upsert(recipe)
            .unwrap();
        fs::create_dir(data.join("vault.json")).unwrap();

        let mut job = runner(
            &tmp,
            ShellAction::PackRecipe("gen-unwritable".into()),
            vec![path],
        );
        job.pack.output = Some(dest.clone());
        let mut headless = HeadlessProgress::default();
        let code = job.run(&mut headless);
        assert_ne!(
            code, EXIT_OK,
            "headless pack must exit non-zero when vault save fails"
        );
        assert_eq!(code, EXIT_FAIL);
        assert_eq!(
            headless.stdout_lines.len(),
            1,
            "expected one stdout recovery line: {:?}",
            headless.stdout_lines
        );
        let recovery = &headless.stdout_lines[0];
        let secret = recovery.strip_prefix("L1: ").unwrap_or(recovery).trim();
        assert!(!secret.is_empty(), "empty recovery secret: {recovery:?}");
        assert!(
            headless.lines.iter().all(|line| !line.contains(secret)),
            "stderr log leaked generated secret: {:?}",
            headless.lines
        );
        assert!(
            headless
                .lines
                .iter()
                .any(|line| line.contains("[redacted]")),
            "expected redacted marker on stderr: {:?}",
            headless.lines
        );

        let mut probe = HeadlessProgress::default();
        let mut out_buf = Vec::new();
        let mut err_buf = Vec::new();
        let phase = ProgressPhase::Completed {
            clipboard_text: Some(format!("pw: {secret}")),
            toast_message: None,
            toast_ms: None,
            unsaved_secret: Some((ui_msg("dialog.shellUnsaved"), recovery.clone())),
        };
        probe.write_phase(&phase, &mut out_buf, &mut err_buf);
        probe.write_phase(&phase, &mut out_buf, &mut err_buf);
        let out_str = String::from_utf8(out_buf).unwrap();
        let err_str = String::from_utf8(err_buf).unwrap();
        assert_eq!(out_str, format!("{recovery}\n"));
        assert!(!err_str.contains(secret), "stderr leaked secret: {err_str}");
        assert!(err_str.contains("[redacted]"));

        let archive = dest.join("notes.zip");
        assert!(archive.is_file(), "expected created archive at {archive:?}");
        let mut zip = zip::ZipArchive::new(fs::File::open(&archive).unwrap()).unwrap();
        let mut member = zip
            .by_index_decrypt(0, secret.as_bytes())
            .expect("recovered secret must decrypt the created archive");
        let mut got = Vec::new();
        member.read_to_end(&mut got).unwrap();
        assert_eq!(got, payload);
    }

    #[test]
    fn shell_pack_inner_inherit_prompt_before_outer_explicit_prompt() {
        use crate::recipes::{
            builtin_presets, CompressionLevel, PackFormat, PasswordPolicy, RecipeStage, RecipeStore,
        };
        use std::io::Read;
        let tmp = Temp::new("inner-inherit-outer-explicit");
        let payload = b"nested-prompt-order-check";
        let path = tmp.join("doc.txt");
        fs::write(&path, payload).unwrap();
        let dest = tmp.join("out");
        fs::create_dir_all(&dest).unwrap();
        let data = tmp.join("data");
        fs::create_dir_all(&data).unwrap();

        let mut recipe = builtin_presets()
            .into_iter()
            .find(|recipe| recipe.id == "standard-zip")
            .unwrap();
        recipe.id = "inner-inherit-outer-explicit".into();
        recipe.name = "Inner Inherit Outer Explicit".into();
        recipe.builtin = false;
        recipe.password_policy = PasswordPolicy::PromptEachTime;
        recipe.stages = vec![
            RecipeStage::Compress {
                enabled: true,
                format: PackFormat::Zip,
                level: CompressionLevel::Store,
                encrypt_headers: false,
                exclude_globs: vec![],
                strip_metadata: false,
                rar_recovery_pct: None,
                password_policy: None,
            },
            RecipeStage::Compress {
                enabled: true,
                format: PackFormat::Zip,
                level: CompressionLevel::Store,
                encrypt_headers: false,
                exclude_globs: vec![],
                strip_metadata: false,
                rar_recovery_pct: None,
                password_policy: Some(PasswordPolicy::PromptEachTime),
            },
        ];
        RecipeStore::open(&data.join("recipes.json"))
            .upsert(recipe)
            .unwrap();

        let mut job = runner(
            &tmp,
            ShellAction::PackRecipe("inner-inherit-outer-explicit".into()),
            vec![path],
        );
        job.pack.output = Some(dest.clone());
        let mut ui = Script::new(vec![
            UserDecision::SubmitPassword {
                password: "first-inner-pw".into(),
                save_to_vault: false,
            },
            UserDecision::SubmitPassword {
                password: "second-outer-pw".into(),
                save_to_vault: false,
            },
        ]);
        assert_eq!(job.run(&mut ui), EXIT_OK, "{:?}", ui.phases);

        let outer_path = dest.join("doc.zip");
        assert!(outer_path.is_file(), "expected outer zip at {outer_path:?}");
        let mut outer = zip::ZipArchive::new(fs::File::open(&outer_path).unwrap()).unwrap();
        assert!(
            outer.by_index_decrypt(0, b"first-inner-pw").is_err(),
            "outer archive must not open with the first (inner) password"
        );
        let mut inner_bytes = Vec::new();
        outer
            .by_index_decrypt(0, b"second-outer-pw")
            .expect("outer archive must open with the second password")
            .read_to_end(&mut inner_bytes)
            .unwrap();

        let mut inner = zip::ZipArchive::new(Cursor::new(inner_bytes)).unwrap();
        assert!(
            inner.by_index_decrypt(0, b"second-outer-pw").is_err(),
            "inner archive must not open with the second (outer) password"
        );
        let mut got = Vec::new();
        inner
            .by_index_decrypt(0, b"first-inner-pw")
            .expect("inner archive must open with the first password")
            .read_to_end(&mut got)
            .unwrap();
        assert_eq!(got, payload);
    }

    #[test]
    fn headless_write_phase_falls_back_to_stderr_and_retries_after_double_failure() {
        struct FailWriter;
        impl std::io::Write for FailWriter {
            fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "closed",
                ))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "closed",
                ))
            }
        }

        let secret = "recov-secret-9482";
        let recovery = format!("L1: {secret}");
        let phase = ProgressPhase::Completed {
            clipboard_text: Some(format!("pw: {secret}")),
            toast_message: None,
            toast_ms: None,
            unsaved_secret: Some((ui_msg("dialog.shellUnsaved"), recovery.clone())),
        };

        let mut fallback = HeadlessProgress::default();
        let mut err_buf = Vec::new();
        fallback.write_phase(&phase, &mut FailWriter, &mut err_buf);
        fallback.write_phase(&phase, &mut FailWriter, &mut err_buf);
        let mut late_out = Vec::new();
        fallback.write_phase(&phase, &mut late_out, &mut err_buf);
        let err_str = String::from_utf8(err_buf).unwrap();
        assert_eq!(
            err_str.matches(&recovery).count(),
            1,
            "stderr must receive recovery secret exactly once: {err_str}"
        );
        assert!(
            late_out.is_empty(),
            "subsequent phase must not rewrite secret after stderr fallback"
        );

        let mut retry = HeadlessProgress::default();
        retry.write_phase(&phase, &mut FailWriter, &mut FailWriter);
        let mut retry_out = Vec::new();
        let mut retry_err = Vec::new();
        retry.write_phase(&phase, &mut retry_out, &mut retry_err);
        retry.write_phase(&phase, &mut retry_out, &mut retry_err);
        let retry_out_str = String::from_utf8(retry_out).unwrap();
        let retry_err_str = String::from_utf8(retry_err).unwrap();
        assert_eq!(retry_out_str, format!("{recovery}\n"));
        assert!(
            !retry_err_str.contains(secret),
            "stderr must remain redacted when stdout succeeds: {retry_err_str}"
        );
        assert!(retry_err_str.contains("[redacted]"));
    }
}
