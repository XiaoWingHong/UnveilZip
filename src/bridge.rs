use crate::cli::GuiTab;
use crate::ext_archivers::{find_par2, find_rar};
use crate::extractor::{
    apply_encoding_to_job, compute_destination_dir, dispose_job_sources, extract_job_single,
    hash_file, inspect_job, list_job_members, preview_archive_member, test_archive_job,
    DestinationPolicy, MemberPreview,
};
use crate::grouper::{auto_solve_job_order, group_paths_into_jobs, verify_job_part_order};
use crate::history::{perform_undo_io, HistoryStore, UndoRefuse};
use crate::i18n::{detect_system_locale, resolve_locale, t, translations};
use crate::models::{
    cover_format_of, has_legacy_encoding, history_disguise_key, is_disguised, ui_error_from_engine,
    ui_msg, ArchiveJob, ArchiveMember, EngineSettings, MemberSelector, APP_VERSION, PW_ENTERED,
    PW_FORUM,
};
use crate::pack_verify::{
    format_share_card, preview_plan, DiagSeverity, PackPreview, QuickFix, StageDiagnostic,
    StartMode, ValidateCtx,
};
use crate::packer::{
    edit_zip_file, execute_pack, path_is_stage_artifact, zip_inplace_editable, PackError,
    PackRequest, ZipEdit,
};
use crate::recipes::{
    compress_inherits_recipe_password, export_portable, generated_layer_secrets, import_portable,
    pack_needs_unlocked_vault, valid_slug, PackFormat, PasswordPolicy, Recipe, RecipeStage,
    RecipeStore,
};
use crate::sevenz::find_seven_zip;
use crate::vault::{extract_passwords_from_text, generate_safe_password, PasswordVault};
use crate::win32::{replace_file_unique, reveal_in_explorer, sibling_lock_path, CrossProcessLock};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

pub trait UiHost: Send + Sync {
    fn emit(&self, event: &str, payload: Value);
    fn set_mini_orb(&self, enabled: bool);
    fn set_dark_titlebar(&self, _dark: bool) {}
    fn pick_files(&self, title: &str) -> Vec<PathBuf>;
    fn pick_folder(&self, title: &str) -> Option<PathBuf>;
    fn pick_seven_zip_file(&self, title: &str) -> Option<PathBuf>;
    fn pick_file_filtered(&self, _title: &str, _filter: &str) -> Option<PathBuf> {
        None
    }
    fn save_file_filtered(&self, _title: &str, _suggested: &str, _filter: &str) -> Option<PathBuf> {
        None
    }
    fn copy_clipboard(&self, _text: &str) -> bool {
        false
    }
    fn focus_tab(&self, _tab: &str) {}
}

pub struct HeadlessHost;
impl UiHost for HeadlessHost {
    fn emit(&self, _event: &str, _payload: Value) {}
    fn set_mini_orb(&self, _enabled: bool) {}
    fn pick_files(&self, _title: &str) -> Vec<PathBuf> {
        Vec::new()
    }
    fn pick_folder(&self, _title: &str) -> Option<PathBuf> {
        None
    }
    fn pick_seven_zip_file(&self, _title: &str) -> Option<PathBuf> {
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DropMode {
    Auto,
    Unveil,
    Pack,
}

impl DropMode {
    fn parse(raw: &str) -> Self {
        match raw {
            "unveil" => Self::Unveil,
            "pack" => Self::Pack,
            _ => Self::Auto,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Unveil => "unveil",
            Self::Pack => "pack",
        }
    }

    /// Shift forces pack out of Auto, and swaps a pinned unveil/pack target.
    fn with_shift(self, shift: bool) -> Self {
        if !shift {
            return self;
        }
        match self {
            Self::Auto | Self::Unveil => Self::Pack,
            Self::Pack => Self::Unveil,
        }
    }
}

struct MixedDropBatch {
    paths: Vec<PathBuf>,
}

struct PackShare {
    text: String,
    output_dir: String,
    record_id: String,
    vault_save_error: Option<String>,
    secret: Option<String>,
}

struct BridgeState {
    settings: EngineSettings,
    settings_path: PathBuf,
    vault: PasswordVault,
    history: HistoryStore,
    recipes: RecipeStore,
    jobs: Vec<ArchiveJob>,
    extracting: bool,
    mini_orb: bool,
    pack_sources: Vec<PathBuf>,
    cleared_pack_sources: Vec<PathBuf>,
    pack_re_mask: bool,
    pack_busy: bool,
    next_pack_id: u64,
    pack_cancel: Arc<AtomicBool>,
    active_drop_mode: DropMode,
    /// Recipe the page is packing right now. Not written into settings.
    pack_recipe_id: Option<String>,
    pending_mixed_drop: Option<MixedDropBatch>,
    pending_initial_launch: Option<(Vec<PathBuf>, GuiTab)>,
    pack_share: Option<PackShare>,
    state_rev: u64,
}

type WatcherHook = Box<dyn Fn(bool, String, f64) + Send + Sync>;

pub struct AppBridge {
    state: Mutex<BridgeState>,
    host: Mutex<Arc<dyn UiHost>>,
    watcher_hook: Mutex<Option<WatcherHook>>,
}

impl AppBridge {
    pub fn new(data_dir: &Path) -> Arc<Self> {
        let _ = fs::create_dir_all(data_dir);
        let settings_path = data_dir.join("settings.json");
        let mut settings = fs::read_to_string(&settings_path)
            .ok()
            .and_then(|s| serde_json::from_str::<EngineSettings>(&s).ok())
            .unwrap_or_default();
        settings.normalize();
        let vault = PasswordVault::open(&data_dir.join("vault.json"));
        let history = HistoryStore::open(&data_dir.join("history.json"));
        let recipes = RecipeStore::open(&data_dir.join("recipes.json"));

        Arc::new(Self {
            state: Mutex::new(BridgeState {
                settings,
                settings_path,
                vault,
                history,
                recipes,
                jobs: Vec::new(),
                extracting: false,
                mini_orb: false,
                pack_sources: Vec::new(),
                cleared_pack_sources: Vec::new(),
                pack_re_mask: false,
                pack_busy: false,
                next_pack_id: 0,
                pack_cancel: Arc::new(AtomicBool::new(false)),
                active_drop_mode: DropMode::Auto,
                pack_recipe_id: None,
                pending_mixed_drop: None,
                pending_initial_launch: None,
                pack_share: None,
                state_rev: 0,
            }),
            host: Mutex::new(Arc::new(HeadlessHost)),
            watcher_hook: Mutex::new(None),
        })
    }

    /// Headless entry. Forces auto-extract off and never writes `settings.json`.
    /// Permanent deletion is on only when `delete_source` is passed explicitly.
    pub fn new_headless(data_dir: &Path, delete_source: bool) -> Arc<Self> {
        let bridge = Self::new(data_dir);
        {
            let mut st = bridge.state.lock().unwrap_or_else(|e| e.into_inner());
            st.settings.auto_extract_safe = false;
            if delete_source {
                st.settings.delete_sources_permanently = true;
                st.settings.recycle_sources = false;
            } else {
                st.settings.delete_sources_permanently = false;
            }
        }
        bridge
    }

    pub fn set_host(&self, host: Arc<dyn UiHost>) {
        if let Ok(mut guard) = self.host.lock() {
            *guard = host;
        }
    }

    #[allow(dead_code)]
    pub fn set_watcher_hook(&self, hook: impl Fn(bool, String, f64) + Send + Sync + 'static) {
        if let Ok(mut guard) = self.watcher_hook.lock() {
            *guard = Some(Box::new(hook));
        }
    }

    #[allow(dead_code)]
    pub fn is_dark_theme(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .settings
            .theme
            == "dark"
    }

    #[allow(dead_code)]
    pub fn current_watch_config(&self) -> (bool, String, f64) {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        (
            st.settings.watch_enabled,
            st.settings.watch_dir.clone(),
            st.settings.watch_debounce_sec,
        )
    }

    fn host(&self) -> Arc<dyn UiHost> {
        self.host.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn emit(&self, event: &str, payload: Value) {
        self.host().emit(event, payload);
    }

    fn sync_registered_menu(st: &BridgeState) {
        let Ok(exe) = std::env::current_exe() else {
            return;
        };
        let locale = resolve_locale(&st.settings.language);
        let _ = crate::context_menu::sync_if_registered(&exe, &locale, st.recipes.list());
    }

    fn sync_context_menu(&self, action: &str) -> Value {
        let exe = std::env::current_exe().unwrap_or_default();
        let outcome = match action {
            "register" => crate::context_menu::register(&exe),
            "unregister" => crate::context_menu::unregister(),
            "sync" => {
                let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                crate::context_menu::sync_if_registered(
                    &exe,
                    &resolve_locale(&st.settings.language),
                    st.recipes.list(),
                )
            }
            _ => Err("unknown context menu action".to_string()),
        };
        let registered = crate::context_menu::is_registered();
        let state = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if outcome.is_ok() {
                Self::build_next_bootstrap_state(&mut st, false)
            } else {
                Self::build_bootstrap_state(&st, false)
            }
        };
        match outcome {
            Ok(()) => json!({"ok": true, "registered": registered, "state": state}),
            Err(err) => {
                json!({"ok": false, "error": err, "registered": registered, "state": state})
            }
        }
    }

    fn sync_file_associations(&self, action: &str) -> Value {
        let exe = std::env::current_exe().unwrap_or_default();
        let outcome = match action {
            "register" => crate::context_menu::register_file_associations(&exe),
            "unregister" => crate::context_menu::unregister_file_associations(),
            _ => Err("unknown file association action".to_string()),
        };
        let registered = crate::context_menu::associations_registered();
        let state = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if outcome.is_ok() {
                Self::build_next_bootstrap_state(&mut st, false)
            } else {
                Self::build_bootstrap_state(&st, false)
            }
        };
        match outcome {
            Ok(()) => json!({"ok": true, "registered": registered, "state": state}),
            Err(err) => {
                json!({"ok": false, "error": err, "registered": registered, "state": state})
            }
        }
    }

    fn list_members_cmd(&self, job_id: &str, offset: i64, limit: i64, query: &str) -> Value {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(job) = st.jobs.iter().find(|job| job.job_id == job_id) else {
            return json!({"ok": false, "error": "missing job"});
        };
        let page = list_job_members(
            &job.members,
            offset.max(0) as usize,
            limit.max(0) as usize,
            query,
        );
        let members: Vec<Value> = page.members.iter().map(member_json).collect();
        json!({
            "ok": true,
            "total": page.total,
            "offset": offset.max(0),
            "limit": limit.clamp(1, 500),
            "truncated": page.total > members.len() + offset.max(0) as usize,
            "members": members,
        })
    }

    fn preview_member_cmd(&self, job_id: &str, entry_index: i64) -> Value {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(job) = st.jobs.iter().find(|job| job.job_id == job_id) else {
            return json!({"ok": false, "reason": "missing"});
        };
        match preview_archive_member(job, entry_index.max(0) as usize) {
            Ok(MemberPreview::Text(text)) => json!({"ok": true, "kind": "text", "text": text}),
            Ok(MemberPreview::Image { mime, bytes }) => json!({
                "ok": true,
                "kind": "image",
                "mime": mime,
                "data": base64_encode(&bytes),
            }),
            Ok(MemberPreview::TooLarge) => json!({"ok": false, "reason": "tooLarge"}),
            Ok(MemberPreview::Rejected) | Ok(MemberPreview::Missing) => {
                json!({"ok": false, "reason": "rejected"})
            }
            Err(err) => json!({"ok": false, "reason": "rejected", "error": err.message()}),
        }
    }

    fn test_archive_cmd(&self, job_id: &str) -> Value {
        let (job, settings) = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let Some(job) = st.jobs.iter().find(|job| job.job_id == job_id) else {
                return json!({"ok": false, "error": "missing job"});
            };
            (job.clone(), st.settings.clone())
        };
        let cancel = AtomicBool::new(false);
        match test_archive_job(&job, &settings, &cancel) {
            Ok(true) => json!({"ok": true}),
            Ok(false) => json!({"ok": false, "error": "test failed"}),
            Err(err) => json!({"ok": false, "error": err.message()}),
        }
    }

    fn hash_file_cmd(&self, path: &str) -> Value {
        if path.is_empty() {
            return json!({"ok": false, "error": "missing path"});
        }
        match hash_file(Path::new(path)) {
            Ok(digest) => json!({
                "ok": true,
                "size": digest.size,
                "crc32": format!("{:08x}", digest.crc32),
                "sha256": digest.sha256,
            }),
            Err(err) => json!({"ok": false, "error": err.to_string()}),
        }
    }

    fn zip_edit_cmd(&self, job_id: &str, op: &str, args: &[Value]) -> Value {
        let (path, password) = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let Some(job) = st.jobs.iter().find(|job| job.job_id == job_id) else {
                return json!({"ok": false, "error": "missing job"});
            };
            if !zip_inplace_editable(job) {
                return json!({"ok": false, "error": "edit unavailable", "editBlocked": true});
            }
            let Some(path) = job.parts.first().map(|part| part.path.clone()) else {
                return json!({"ok": false, "error": "missing archive"});
            };
            (path, job.matched_password.clone())
        };
        let edit = match op {
            "add" => ZipEdit::Add {
                archive_name: args
                    .get(2)
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                source: PathBuf::from(args.get(3).and_then(Value::as_str).unwrap_or("")),
            },
            "remove" => ZipEdit::Remove {
                entry_index: args.get(2).and_then(Value::as_u64).unwrap_or(0) as usize,
            },
            "rename" => ZipEdit::Rename {
                entry_index: args.get(2).and_then(Value::as_u64).unwrap_or(0) as usize,
                new_name: args
                    .get(3)
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            },
            "comment" => ZipEdit::SetComment {
                comment: args
                    .get(2)
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            },
            _ => return json!({"ok": false, "error": "unknown edit"}),
        };
        if let Err(err) = edit_zip_file(&path, &edit, password.as_deref()) {
            return json!({"ok": false, "error": err});
        }
        let state = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let settings = st.settings.clone();
            if let Some(pos) = st.jobs.iter().position(|job| job.job_id == job_id) {
                // The virtual ZIP stream is bounded by the probed part size.
                let part = match crate::detector::probe_file(&path, &settings) {
                    Ok(part) => part,
                    Err(err) => return json!({"ok": false, "error": err.to_string()}),
                };
                let mut job = st.jobs[pos].clone();
                job.total_bytes = part.size;
                job.expected_total_bytes = Some(part.size);
                job.parts[0] = part;
                inspect_job(&mut job, &mut st.vault, &settings, &[]);
                st.jobs[pos] = job;
            }
            Self::build_next_bootstrap_state(&mut st, false)
        };
        json!({"ok": true, "state": state})
    }

    fn save_settings(st: &BridgeState) -> bool {
        let Ok(data) = serde_json::to_vec_pretty(&st.settings) else {
            return false;
        };
        let lock_path = sibling_lock_path(&st.settings_path);
        let Ok(_lock) = CrossProcessLock::acquire(&lock_path) else {
            return false;
        };
        replace_file_unique(&st.settings_path, &data, None).is_ok()
    }

    fn dialog_title(&self, key: &str) -> String {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        t(&resolve_locale(&st.settings.language), key)
    }

    fn serialize_job(job: &ArchiveJob, settings: &EngineSettings) -> Value {
        let (dest, _) = compute_destination_dir(job, settings, None);
        let parts: Vec<Value> = job
            .parts
            .iter()
            .enumerate()
            .map(|(idx, p)| {
                json!({
                    "path": p.path.to_string_lossy(),
                    "name": p.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
                    "size": p.size,
                    "offset": if idx == 0 { job.archive_offset } else { p.archive_offset },
                    "hostUrl": p.host_url,
                    "detectedFormat": p.detected_format,
                    "hasEocd": p.has_zip_eocd,
                    "diskNumber": if p.has_zip_eocd { Some(p.eocd_disk_number) } else { None },
                    "rarVol": p.rar_volume_number,
                })
            })
            .collect();
        let member_total = job.members.len();
        let members: Vec<Value> = job
            .members
            .iter()
            .take(500)
            .map(|m| {
                json!({
                    "entryIndex": m.entry_index,
                    "name": m.display_name,
                    "size": m.uncompressed_size,
                    "compressedSize": m.compressed_size,
                    "isDir": m.is_dir,
                    "encrypted": m.is_encrypted,
                    "isAes": m.is_aes,
                    "zipSlip": m.is_zip_slip,
                    "risky": m.is_risky_ext,
                    "symlink": m.is_symlink,
                })
            })
            .collect();

        json!({
            "id": job.job_id,
            "title": job.title,
            "kind": job.kind,
            "isDisguised": is_disguised(job),
            "coverFormat": cover_format_of(job),
            "archiveFormat": job.archive_format,
            "archiveOffset": job.archive_offset,
            "totalBytes": job.total_bytes,
            "expectedTotalBytes": job.expected_total_bytes,
            "status": job.status,
            "statusMessage": job.status_message,
            "orderConfidence": job.order_confidence,
            "headerEncrypted": job.header_encrypted,
            "matchedLabel": job.matched_password_label,
            "detectedEncoding": job.detected_encoding,
            "selectedEncoding": job.selected_encoding,
            "hasLegacyEncoding": has_legacy_encoding(job),
            "warningMessages": job.warning_messages,
            "destPreview": dest.to_string_lossy(),
            "outputDir": job.output_dir,
            "progress": job.progress,
            "depth": job.depth,
            "parentTitle": job.parent_title,
            "backend": job.backend,
            "nestedReports": job.nested_reports,
            "parts": parts,
            "members": members,
            "memberTotalCount": member_total,
            "membersTruncated": member_total > members.len(),
            "zipEditable": zip_inplace_editable(job),
            "editBlocked": Self::edit_blocked(job),
        })
    }

    fn bump_state_rev(st: &mut BridgeState) {
        st.state_rev = st.state_rev.saturating_add(1);
    }

    fn build_next_bootstrap_state(st: &mut BridgeState, reveal_vault: bool) -> Value {
        Self::bump_state_rev(st);
        Self::build_bootstrap_state(st, reveal_vault)
    }

    fn build_bootstrap_state(st: &BridgeState, reveal_vault: bool) -> Value {
        let sys_loc = detect_system_locale();
        let active_loc = resolve_locale(&st.settings.language);
        let sz_path = find_seven_zip(&st.settings.seven_zip_path).unwrap_or_default();
        let jobs: Vec<Value> = st
            .jobs
            .iter()
            .map(|j| Self::serialize_job(j, &st.settings))
            .collect();
        let vault: Vec<Value> = st
            .vault
            .entries
            .iter()
            .map(|e| {
                json!({
                    "id": e.entry_id,
                    "label": e.label,
                    "secret": if reveal_vault { e.secret.as_str() } else { "" },
                    "masked": "••••••••",
                    "tags": e.tags,
                    "pinned": e.pinned,
                    "hitCount": e.hit_count,
                    "lastUsed": e.last_used_utc,
                })
            })
            .collect();
        let history = st.history.list_recent(100);
        let recipes: Vec<&Recipe> = st.recipes.list().iter().collect();
        let pack_sources: Vec<Value> = st
            .pack_sources
            .iter()
            .map(|path| {
                let meta = std::fs::symlink_metadata(path).ok();
                let is_dir = meta.as_ref().is_some_and(|m| m.is_dir());
                let bytes = if is_dir {
                    crate::pack_verify::tree_bytes(path, 0)
                } else {
                    meta.as_ref().map(|m| m.len()).unwrap_or(0)
                };
                json!({
                    "path": path.to_string_lossy(),
                    "name": path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
                    "bytes": bytes,
                    "isDir": is_dir,
                })
            })
            .collect();
        let pending = st.pending_mixed_drop.as_ref().map(|batch| {
            json!({
                "count": batch.paths.len(),
                "paths": batch.paths.iter().map(|p| p.to_string_lossy().into_owned()).collect::<Vec<_>>(),
            })
        });
        let share = st.pack_share.as_ref().map(|share| {
            json!({
                "text": share.text,
                "outputDir": share.output_dir,
                "recordId": share.record_id,
                "vaultSaveError": share.vault_save_error,
                "secret": share.secret,
            })
        });

        json!({
            "stateRev": st.state_rev,
            "version": APP_VERSION,
            "systemLocale": sys_loc,
            "activeLocale": active_loc,
            "translations": translations(),
            "settings": st.settings,
            "sevenZipPath": sz_path,
            "builtinSevenZip": true,
            "vaultScheme": st.vault.scheme_label(),
            "vaultLocked": st.vault.is_locked,
            "extracting": st.extracting,
            "miniOrb": st.mini_orb,
            "jobs": jobs,
            "vault": vault,
            "history": history,
            "recipes": recipes,
            "packSources": pack_sources,
            "canRestorePackSources": !st.cleared_pack_sources.is_empty(),
            "packReMask": st.pack_re_mask,
            "packBusy": st.pack_busy,
            "dropMode": st.active_drop_mode.as_str(),
            "pendingMixedDrop": pending,
            "rarAvailable": find_rar(&st.settings.rar_path).is_some(),
            "par2Available": find_par2(&st.settings.par2_path).is_some(),
            "packShare": share,
            "contextMenuRegistered": crate::context_menu::is_registered(),
            "fileAssociationsRegistered": crate::context_menu::associations_registered(),
        })
    }

    fn edit_blocked(job: &ArchiveJob) -> bool {
        if zip_inplace_editable(job) {
            return false;
        }
        let fmt = job.archive_format.as_deref().unwrap_or("");
        matches!(fmt, "zip" | "7z" | "rar" | "rar5")
            && job.kind != "skipped"
            && matches!(job.status.as_str(), "ready" | "warning" | "done")
    }

    pub fn note_initial_launch(&self, paths: Vec<PathBuf>, tab: GuiTab) {
        if paths.is_empty() && tab != GuiTab::Pack {
            return;
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.pending_initial_launch = Some((paths, tab));
    }

    fn drain_initial_launch(self: &Arc<Self>) {
        let pending = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.pending_initial_launch.take()
        };
        if let Some((paths, tab)) = pending {
            self.accept_shell_batch(&paths, tab);
        }
    }

    pub fn accept_shell_batch(self: &Arc<Self>, paths: &[PathBuf], tab: GuiTab) {
        if tab == GuiTab::Pack {
            let added = {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                // main.rs resizes the window, but the frontend hides #appShell
                // while this flag is true. Clear it in the same lock that
                // records the sources, before any emit, so a bootstrap read
                // during the emit already sees miniOrb: false. An empty batch
                // must clear it too.
                st.mini_orb = false;
                let mut added = 0usize;
                for path in paths {
                    if !st.pack_sources.iter().any(|have| have == path) {
                        st.pack_sources.push(path.clone());
                        added += 1;
                    }
                }
                Self::bump_state_rev(&mut st);
                added
            };
            if !paths.is_empty() {
                self.emit("state_changed", json!({ "packAdded": added }));
            }
            self.host().focus_tab("pack");
        } else if !paths.is_empty() {
            self.enqueue_paths(paths, true);
        }
    }

    pub fn get_bootstrap_state(&self, reveal_vault: bool) -> Value {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Self::build_bootstrap_state(&st, reveal_vault)
    }

    pub fn enqueue_paths(
        self: &Arc<Self>,
        raw_paths: &[PathBuf],
        emit_event: bool,
    ) -> (Vec<String>, usize) {
        let (settings_snap, existing_hashes, incomplete_sets) = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let mut hashes = HashSet::new();
            let mut incomplete_sets = Vec::new();
            for j in &st.jobs {
                if j.status == "done" {
                    continue;
                }
                for p in &j.parts {
                    hashes.insert(p.quick_hash.clone());
                }
                if j.status == "incomplete" {
                    let paths: HashSet<PathBuf> = j.parts.iter().map(|p| p.path.clone()).collect();
                    if !paths.is_empty() {
                        incomplete_sets.push(paths);
                    }
                }
            }
            (st.settings.clone(), hashes, incomplete_sets)
        };

        let mut expanded = Vec::new();
        for p in raw_paths {
            if p.is_dir() {
                if let Ok(rd) = fs::read_dir(p) {
                    for e in rd.flatten() {
                        if e.path().is_file() {
                            expanded.push(e.path());
                        }
                    }
                }
            } else if p.is_file() {
                expanded.push(p.clone());
            }
        }

        let mut group_inputs = expanded.clone();
        for set in &incomplete_sets {
            for path in set {
                if !group_inputs.iter().any(|p| p == path) {
                    group_inputs.push(path.clone());
                }
            }
        }

        let (grouped, dupes) = group_paths_into_jobs(&group_inputs, &settings_snap, 0, None);
        let expanded_set: HashSet<PathBuf> = expanded.iter().cloned().collect();
        let mut dupe_count = dupes.len();
        let mut new_jobs = Vec::new();
        for job in grouped {
            let paths: HashSet<PathBuf> = job.parts.iter().map(|p| p.path.clone()).collect();
            if paths.is_empty() || !paths.iter().any(|p| expanded_set.contains(p)) {
                continue;
            }
            if incomplete_sets.iter().any(|old| old == &paths) {
                dupe_count += 1;
                continue;
            }
            let supersedes = incomplete_sets
                .iter()
                .any(|old| old.is_subset(&paths) && paths.len() > old.len());
            if supersedes {
                new_jobs.push(job);
                continue;
            }
            let already = job
                .parts
                .iter()
                .all(|p| existing_hashes.contains(&p.quick_hash));
            if already {
                dupe_count += 1;
                continue;
            }
            new_jobs.push(job);
        }

        let mut added_ids = Vec::new();
        let mut auto_ids = Vec::new();
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let cfg = st.settings.clone();
            for j in &mut new_jobs {
                inspect_job(j, &mut st.vault, &cfg, &[]);
                added_ids.push(j.job_id.clone());
                if cfg.auto_extract_safe && j.status == "ready" && j.order_confidence == "high" {
                    auto_ids.push(j.job_id.clone());
                }
            }
            let new_sets: Vec<HashSet<PathBuf>> = new_jobs
                .iter()
                .map(|job| job.parts.iter().map(|p| p.path.clone()).collect())
                .collect();
            st.jobs.retain(|old| {
                if old.status != "incomplete" {
                    return true;
                }
                let old_set: HashSet<PathBuf> = old.parts.iter().map(|p| p.path.clone()).collect();
                if old_set.is_empty() {
                    return true;
                }
                !new_sets
                    .iter()
                    .any(|newer| old_set.is_subset(newer) && newer.len() > old_set.len())
            });
            // Insert newest first
            for j in new_jobs.into_iter().rev() {
                st.jobs.insert(0, j);
            }
            if !added_ids.is_empty() {
                Self::bump_state_rev(&mut st);
            }
        }

        if emit_event {
            self.emit(
                "state_changed",
                json!({ "added": added_ids.len(), "dupes": dupe_count }),
            );
        }
        if !auto_ids.is_empty() {
            let _ = self.extract_jobs_async(auto_ids, false, None);
        }
        (added_ids, dupe_count)
    }

    pub fn try_job_password(
        &self,
        job_id: &str,
        password: &str,
        save_to_vault: bool,
    ) -> (bool, Value) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let cfg = st.settings.clone();
        let Some(pos) = st.jobs.iter().position(|j| j.job_id == job_id) else {
            return (false, Self::build_bootstrap_state(&st, false));
        };
        let mut job = st.jobs[pos].clone();
        let title_hint = job.title.clone();
        let extra = vec![(password.to_string(), PW_ENTERED.to_string())];
        inspect_job(&mut job, &mut st.vault, &cfg, &extra);
        let ok = job.matched_password.as_deref() == Some(password);
        if ok {
            if save_to_vault && !password.trim().is_empty() {
                st.vault.add(password, &title_hint, vec![], false);
                st.vault.record_hit(password);
                job.matched_password_label = Some(title_hint);
            }
            st.jobs[pos] = job;
        }
        let state = if ok {
            Self::build_next_bootstrap_state(&mut st, false)
        } else {
            Self::build_bootstrap_state(&st, false)
        };
        (ok, state)
    }

    fn retest_locked_internal(st: &mut BridgeState, extra: &[(String, String)]) -> usize {
        let cfg = st.settings.clone();
        let mut unlocked = 0usize;
        for i in 0..st.jobs.len() {
            if st.jobs[i].status != "locked" {
                continue;
            }
            let mut job = st.jobs[i].clone();
            inspect_job(&mut job, &mut st.vault, &cfg, extra);
            if job.status != "locked" {
                unlocked += 1;
            }
            st.jobs[i] = job;
        }
        unlocked
    }

    pub fn extract_jobs_sync(
        &self,
        job_ids: &[String],
        override_root: Option<&Path>,
        selected_members: Option<Vec<MemberSelector>>,
    ) -> (usize, usize, Vec<String>) {
        let mut extracted = 0usize;
        let mut followups_added = 0usize;
        let mut errors = Vec::new();

        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.extracting = true;
            Self::bump_state_rev(&mut st);
        }

        for jid in job_ids {
            let (mut job, settings_snap, data_dir) = {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let data_dir = st.settings_path.parent().map(Path::to_path_buf);
                let Some(j) = st.jobs.iter_mut().find(|j| j.job_id == *jid) else {
                    continue;
                };
                if !matches!(j.status.as_str(), "ready" | "warning" | "extracting") {
                    continue;
                }
                j.status = "extracting".to_string();
                j.progress = 2;
                let snap = (j.clone(), st.settings.clone(), data_dir);
                Self::bump_state_rev(&mut st);
                snap
            };

            let host = self.host();
            let jid_clone = jid.clone();
            let mut vault_snap = self
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .vault
                .read_only_snapshot();

            let policy = match override_root {
                Some(root) => DestinationPolicy::OverrideRoot(root.to_path_buf()),
                None => DestinationPolicy::FromSettings,
            };
            let cancel = AtomicBool::new(false);
            let mut gate = crate::models::ProgressGate::new();
            let res = extract_job_single(
                &mut job,
                &mut vault_snap,
                &settings_snap,
                &policy,
                selected_members.clone(),
                &cancel,
                |progress| {
                    if !gate.allow(progress) {
                        return;
                    }
                    host.emit(
                        "job_progress",
                        json!({ "jobId": jid_clone, "progress": progress.percent }),
                    );
                },
            );

            let prepared = match res {
                Ok((final_dir, created_paths, blocked)) => {
                    let outcome = dispose_job_sources(
                        &job,
                        settings_snap.source_disposal(),
                        &final_dir,
                        &created_paths,
                        blocked,
                        data_dir.as_deref(),
                        selected_members.as_deref(),
                    );
                    Ok((final_dir, created_paths, blocked, outcome))
                }
                Err(err) => Err(err),
            };

            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            for secret in vault_snap.take_recorded_hits() {
                st.vault.record_hit(&secret);
            }
            match prepared {
                Ok((final_dir, created_paths, blocked, outcome)) => {
                    let src_paths: Vec<PathBuf> =
                        job.parts.iter().map(|p| p.path.clone()).collect();
                    let motw_kept = settings_snap.preserve_motw
                        && job.parts.iter().any(|p| p.motw_raw.is_some());
                    let pw_label = job.matched_password_label.clone().unwrap_or_default();
                    let followups = std::mem::take(&mut job.followup_jobs);
                    followups_added += followups.len();
                    st.history.append(
                        &job.job_id,
                        &job.title,
                        &history_disguise_key(&job),
                        job.archive_format.as_deref().unwrap_or(""),
                        &final_dir.to_string_lossy(),
                        src_paths
                            .iter()
                            .map(|p| p.to_string_lossy().into_owned())
                            .collect(),
                        created_paths,
                        &pw_label,
                        job.nested_reports.clone(),
                        blocked,
                        motw_kept,
                        outcome.recycled,
                        outcome.any_deleted,
                        "verified",
                    );
                    if let Some(slot) = st.jobs.iter_mut().find(|j| j.job_id == *jid) {
                        *slot = job;
                    }
                    for f in followups.into_iter().rev() {
                        st.jobs.insert(0, f);
                    }
                    extracted += 1;
                }
                Err(e) => {
                    let msg = e.message().to_string();
                    if let Some(slot) = st.jobs.iter_mut().find(|j| j.job_id == *jid) {
                        slot.status = "error".to_string();
                        slot.status_message = ui_error_from_engine(&msg);
                    }
                    errors.push(msg);
                }
            }
            Self::bump_state_rev(&mut st);
        }

        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.extracting = false;
            Self::bump_state_rev(&mut st);
        }
        (extracted, followups_added, errors)
    }

    pub fn extract_jobs_async(
        self: &Arc<Self>,
        job_ids: Vec<String>,
        pick_destination: bool,
        selected_members: Option<Vec<MemberSelector>>,
    ) -> Value {
        let override_root = if pick_destination {
            match self
                .host()
                .pick_folder(&self.dialog_title("dialog.pickDest"))
            {
                Some(p) => Some(p),
                None => return json!({ "started": false, "cancelled": true }),
            }
        } else {
            None
        };

        let state = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.extracting || job_ids.is_empty() {
                return json!({ "started": false, "state": Self::build_bootstrap_state(&st, false) });
            }
            let mut marked = 0usize;
            for job in st.jobs.iter_mut() {
                if job_ids.iter().any(|id| id == &job.job_id)
                    && matches!(job.status.as_str(), "ready" | "warning")
                {
                    job.status = "extracting".to_string();
                    job.progress = 2;
                    marked += 1;
                }
            }
            if marked == 0 {
                return json!({ "started": false, "state": Self::build_bootstrap_state(&st, false) });
            }
            st.extracting = true;
            Self::build_next_bootstrap_state(&mut st, false)
        };

        let this = Arc::clone(self);
        std::thread::Builder::new()
            .name("UnveilExtract".to_string())
            .spawn(move || {
                let (extracted, followups, errors) =
                    this.extract_jobs_sync(&job_ids, override_root.as_deref(), selected_members);
                this.emit(
                    "extraction_finished",
                    json!({
                        "extracted": extracted,
                        "followups": followups,
                        "errors": errors,
                    }),
                );
            })
            .ok();

        json!({ "started": true, "state": state })
    }

    pub fn toggle_mini_orb(&self, enabled: Option<bool>, reveal_vault: bool) -> Value {
        let (next, state) = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.mini_orb = enabled.unwrap_or(!st.mini_orb);
            (
                st.mini_orb,
                Self::build_next_bootstrap_state(&mut st, reveal_vault),
            )
        };
        // Non-blocking message post to the native event loop.
        self.host().set_mini_orb(next);
        json!({ "ok": true, "miniOrb": next, "state": state })
    }

    pub fn update_settings(&self, patch: &serde_json::Map<String, Value>) -> Value {
        let (watch_changed, watch_cfg, theme_dark_change, state, saved) = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(v) = patch.get("default_recipe_id").and_then(Value::as_str) {
                if !valid_slug(v) || st.recipes.get(v).is_none() {
                    return json!({
                        "ok": false,
                        "error": "missing recipe",
                        "state": Self::build_bootstrap_state(&st, false),
                    });
                }
            }
            let old_theme = st.settings.theme.clone();
            let old_language = st.settings.language.clone();
            let old_watch = (
                st.settings.watch_enabled,
                st.settings.watch_dir.clone(),
                st.settings.watch_debounce_sec,
            );
            let previous_settings = st.settings.clone();
            let s = &mut st.settings;
            if let Some(v) = patch.get("language").and_then(Value::as_str) {
                s.language = v.to_string();
            }
            if let Some(v) = patch.get("theme").and_then(Value::as_str) {
                s.theme = if v == "dark" { "dark" } else { "light" }.to_string();
            }
            if let Some(v) = patch.get("output_mode").and_then(Value::as_str) {
                s.output_mode = v.to_string();
            }
            if let Some(v) = patch.get("fixed_output_dir").and_then(Value::as_str) {
                s.fixed_output_dir = v.to_string();
            }
            if let Some(v) = patch.get("default_encoding").and_then(Value::as_str) {
                s.default_encoding = v.to_string();
            }
            if let Some(v) = patch.get("auto_extract_safe").and_then(Value::as_bool) {
                s.auto_extract_safe = v;
            }
            if let Some(v) = patch.get("extract_nested").and_then(Value::as_bool) {
                s.extract_nested = v;
            }
            if let Some(v) = patch.get("max_nested_depth").and_then(Value::as_u64) {
                s.max_nested_depth = (v as u32).clamp(1, 8);
            }
            if let Some(v) = patch
                .get("cleanup_intermediate_nested")
                .and_then(Value::as_bool)
            {
                s.cleanup_intermediate_nested = v;
            }
            let recycle_patch = patch.get("recycle_sources").and_then(Value::as_bool);
            let delete_patch = patch
                .get("delete_sources_permanently")
                .and_then(Value::as_bool);
            match (recycle_patch, delete_patch) {
                (Some(true), Some(true)) => {
                    s.recycle_sources = true;
                    s.delete_sources_permanently = false;
                }
                (Some(r), Some(d)) => {
                    s.recycle_sources = r;
                    s.delete_sources_permanently = d;
                }
                (Some(r), None) => {
                    s.recycle_sources = r;
                    if r {
                        s.delete_sources_permanently = false;
                    }
                }
                (None, Some(d)) => {
                    s.delete_sources_permanently = d;
                    if d {
                        s.recycle_sources = false;
                    }
                }
                (None, None) => {}
            }
            if let Some(v) = patch.get("max_polyglot_scan_mb").and_then(Value::as_u64) {
                s.max_polyglot_scan_mb = v.clamp(1, 64);
            }
            if let Some(v) = patch.get("block_zip_slip").and_then(Value::as_bool) {
                s.block_zip_slip = v;
            }
            if let Some(v) = patch.get("warn_executables").and_then(Value::as_bool) {
                s.warn_executables = v;
            }
            if let Some(v) = patch.get("preserve_motw").and_then(Value::as_bool) {
                s.preserve_motw = v;
            }
            if let Some(v) = patch.get("max_compression_ratio").and_then(Value::as_f64) {
                s.max_compression_ratio = v.clamp(10.0, 1000.0);
            }
            if let Some(v) = patch.get("watch_enabled").and_then(Value::as_bool) {
                s.watch_enabled = v;
            }
            if let Some(v) = patch.get("watch_dir").and_then(Value::as_str) {
                s.watch_dir = v.to_string();
            }
            if let Some(v) = patch.get("watch_debounce_sec").and_then(Value::as_f64) {
                s.watch_debounce_sec = v.clamp(0.5, 30.0);
            }
            if let Some(v) = patch.get("seven_zip_path").and_then(Value::as_str) {
                s.seven_zip_path = v.to_string();
            }
            if let Some(v) = patch.get("rar_path").and_then(Value::as_str) {
                s.rar_path = v.to_string();
            }
            if let Some(v) = patch.get("par2_path").and_then(Value::as_str) {
                s.par2_path = v.to_string();
            }
            if let Some(v) = patch.get("default_recipe_id").and_then(Value::as_str) {
                s.default_recipe_id = v.to_string();
            }
            if let Some(v) = patch.get("orb_drop_mode").and_then(Value::as_str) {
                s.orb_drop_mode = v.to_string();
            }
            if let Some(v) = patch
                .get("copy_share_card_on_shell_pack")
                .and_then(Value::as_bool)
            {
                s.copy_share_card_on_shell_pack = v;
            }
            if let Some(v) = patch
                .get("show_shell_pack_done_toast")
                .and_then(Value::as_bool)
            {
                s.show_shell_pack_done_toast = v;
            }
            s.normalize();
            let saved = Self::save_settings(&st);
            if !saved {
                st.settings = previous_settings;
            }
            let new_watch = (
                st.settings.watch_enabled,
                st.settings.watch_dir.clone(),
                st.settings.watch_debounce_sec,
            );
            let theme_changed =
                (st.settings.theme != old_theme).then(|| st.settings.theme == "dark");
            let reinspect = saved
                && [
                    "seven_zip_path",
                    "warn_executables",
                    "block_zip_slip",
                    "max_compression_ratio",
                    "default_encoding",
                ]
                .iter()
                .any(|key| patch.contains_key(*key));
            if reinspect {
                let cfg = st.settings.clone();
                for idx in 0..st.jobs.len() {
                    if matches!(st.jobs[idx].status.as_str(), "done" | "extracting") {
                        continue;
                    }
                    let mut job = st.jobs[idx].clone();
                    inspect_job(&mut job, &mut st.vault, &cfg, &[]);
                    st.jobs[idx] = job;
                }
            }
            if saved && st.settings.language != old_language {
                Self::sync_registered_menu(&st);
            }
            let state = if saved {
                Self::build_next_bootstrap_state(&mut st, false)
            } else {
                Self::build_bootstrap_state(&st, false)
            };
            (
                saved && old_watch != new_watch,
                new_watch,
                theme_changed,
                state,
                saved,
            )
        };
        if !saved {
            return json!({ "ok": false, "state": state });
        }
        if let Some(dark) = theme_dark_change {
            self.host().set_dark_titlebar(dark);
        }
        if watch_changed {
            if let Ok(guard) = self.watcher_hook.lock() {
                if let Some(hook) = guard.as_ref() {
                    hook(watch_cfg.0, watch_cfg.1, watch_cfg.2);
                }
            }
        }
        json!({ "ok": true, "state": state })
    }

    pub fn dispatch(self: &Arc<Self>, method: &str, args: Vec<Value>) -> Result<Value, String> {
        let arg_str = |i: usize| -> String {
            args.get(i)
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string()
        };
        let arg_bool = |i: usize| -> bool { args.get(i).and_then(Value::as_bool).unwrap_or(false) };
        let arg_i64 = |i: usize| -> i64 { args.get(i).and_then(Value::as_i64).unwrap_or(0) };

        match method {
            "sync_context_menu" => Ok(self.sync_context_menu(&arg_str(0))),
            "get_bootstrap_state" => {
                self.drain_initial_launch();
                Ok(self.get_bootstrap_state(arg_bool(0)))
            }
            "get_recipes" => Ok(self.recipe_state()),
            "save_recipe" => Ok(self.save_recipe(args.first())),
            "delete_recipe" => Ok(self.delete_recipe(&arg_str(0))),
            "duplicate_recipe" => {
                let reserved = args
                    .get(1)
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(String::from)
                    .collect::<Vec<_>>();
                Ok(self.duplicate_recipe(&arg_str(0), &reserved))
            }
            "import_recipe" => Ok(self.import_recipe(args.first())),
            "export_recipe" => Ok(self.export_recipe(&arg_str(0))),
            "add_pack_sources" => {
                if args.len() == 1 && args[0].as_str() == Some("folder") {
                    Ok(self.add_pack_folder())
                } else {
                    Ok(self.add_pack_sources(&paths_of(&args)))
                }
            }
            "remove_pack_source" => Ok(self.remove_pack_source(&arg_str(0))),
            "clear_pack_sources" => Ok(self.clear_pack_sources()),
            "restore_pack_sources" => Ok(self.restore_pack_sources()),
            "set_pack_re_mask" => Ok(self.set_pack_re_mask(arg_bool(0))),
            "preview_pack" => Ok(self.preview_pack(args.first(), &arg_str(1), &arg_str(2))),
            "pack_jobs_async" => Ok(self.pack_jobs_async(
                args.first(),
                &arg_str(1),
                &arg_str(2),
                args.get(3).and_then(Value::as_str).map(str::to_string),
                args.get(4)
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .map(|v| v.as_str().filter(|s| !s.is_empty()).map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default(),
                args.get(5).and_then(Value::as_array).map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(PathBuf::from)
                        .collect()
                }),
                args.get(6).and_then(Value::as_bool),
            )),
            "cancel_pack" => Ok(self.cancel_pack()),
            "resolve_mixed_drop" => Ok(self.resolve_mixed_drop(&arg_str(0))),
            "set_drop_mode" => Ok(self.set_drop_mode(&arg_str(0))),
            "remember_pack_recipe" => Ok(self.remember_pack_recipe(&arg_str(0))),
            "generate_password" => Ok(self.generate_password(arg_i64(0))),
            "copy_share_card" => Ok(self.copy_share_card()),
            "dismiss_pack_secret" => Ok(self.dismiss_pack_secret()),
            "pick_carrier" => Ok(self.pick_carrier()),
            "pick_pack_dest" => Ok(self.pick_pack_dest()),
            "pick_rar" => Ok(self.pick_tool("rar_path", "exe", "dialog.pickRar")),
            "pick_par2" => Ok(self.pick_tool("par2_path", "exe", "dialog.pickPar2")),
            "browse_files" => {
                let paths = self
                    .host()
                    .pick_files(&self.dialog_title("dialog.pickFiles"));
                if paths.is_empty() {
                    return Ok(json!({ "cancelled": true, "added_ids": [], "duplicates": 0 }));
                }
                let (added_ids, duplicates) = self.enqueue_paths(&paths, false);
                Ok(json!({
                    "added_ids": added_ids,
                    "duplicates": duplicates,
                    "state": self.get_bootstrap_state(false),
                }))
            }
            "browse_folder" => {
                let Some(dir) = self
                    .host()
                    .pick_folder(&self.dialog_title("dialog.pickFolder"))
                else {
                    return Ok(json!({ "cancelled": true, "added_ids": [], "duplicates": 0 }));
                };
                let (added_ids, duplicates) = self.enqueue_paths(&[dir], false);
                Ok(json!({
                    "added_ids": added_ids,
                    "duplicates": duplicates,
                    "state": self.get_bootstrap_state(false),
                }))
            }
            "pick_directory" => {
                let key = arg_str(0);
                let Some(dir) = self
                    .host()
                    .pick_folder(&self.dialog_title("dialog.pickDir"))
                else {
                    return Ok(json!({ "ok": false }));
                };
                let mut patch = serde_json::Map::new();
                patch.insert(key, Value::String(dir.to_string_lossy().into_owned()));
                Ok(self.update_settings(&patch))
            }
            "pick_seven_zip" => {
                let Some(file) = self
                    .host()
                    .pick_seven_zip_file(&self.dialog_title("dialog.pickSevenZip"))
                else {
                    return Ok(json!({ "ok": false }));
                };
                let mut patch = serde_json::Map::new();
                patch.insert(
                    "seven_zip_path".to_string(),
                    Value::String(file.to_string_lossy().into_owned()),
                );
                Ok(self.update_settings(&patch))
            }
            "retry_job" => {
                let jid = arg_str(0);
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let cfg = st.settings.clone();
                let mut ok = false;
                if let Some(pos) = st.jobs.iter().position(|j| j.job_id == jid) {
                    if st.jobs[pos].status == "error" {
                        let mut job = st.jobs[pos].clone();
                        job.status = "ready".to_string();
                        inspect_job(&mut job, &mut st.vault, &cfg, &[]);
                        st.jobs[pos] = job;
                        ok = true;
                    }
                }
                let state = if ok {
                    Self::build_next_bootstrap_state(&mut st, false)
                } else {
                    Self::build_bootstrap_state(&st, false)
                };
                Ok(json!({
                    "ok": ok,
                    "state": state,
                }))
            }
            "remove_job" => {
                let jid = arg_str(0);
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                st.jobs.retain(|j| j.job_id != jid);
                Ok(Self::build_next_bootstrap_state(&mut st, false))
            }
            "clear_queue" => {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                st.jobs.retain(|j| j.status == "extracting");
                Ok(Self::build_next_bootstrap_state(&mut st, false))
            }
            "set_job_encoding" => {
                let jid = arg_str(0);
                let enc = arg_str(1);
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let cfg = st.settings.clone();
                if let Some(job) = st.jobs.iter_mut().find(|j| j.job_id == jid) {
                    apply_encoding_to_job(job, &enc, &cfg);
                }
                Ok(Self::build_next_bootstrap_state(&mut st, false))
            }
            "move_split_part" => {
                let jid = arg_str(0);
                let idx = arg_i64(1);
                let delta = arg_i64(2);
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(job) = st.jobs.iter_mut().find(|j| j.job_id == jid) {
                    let target = idx + delta;
                    if idx >= 0
                        && target >= 0
                        && (idx as usize) < job.parts.len()
                        && (target as usize) < job.parts.len()
                    {
                        job.parts.swap(idx as usize, target as usize);
                    }
                }
                Ok(Self::build_next_bootstrap_state(&mut st, false))
            }
            "verify_split_order" => {
                let jid = arg_str(0);
                let auto_solve = arg_bool(1);
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let cfg = st.settings.clone();
                let Some(pos) = st.jobs.iter().position(|j| j.job_id == jid) else {
                    return Ok(
                        json!({ "ok": false, "matched": 0, "confidence": "manual", "state": Self::build_bootstrap_state(&st, false) }),
                    );
                };
                let mut job = st.jobs[pos].clone();
                let (ok, matched) = if auto_solve {
                    let (ordered, conf) = auto_solve_job_order(&job);
                    job.parts = ordered;
                    job.order_confidence = conf;
                    verify_job_part_order(&job, &job.parts)
                } else {
                    let r = verify_job_part_order(&job, &job.parts);
                    if r.0 {
                        job.order_confidence = "high".to_string();
                    }
                    r
                };
                if ok {
                    job.status = "ready".to_string();
                    inspect_job(&mut job, &mut st.vault, &cfg, &[]);
                } else {
                    job.status = "needs_order".to_string();
                }
                let conf = job.order_confidence.clone();
                st.jobs[pos] = job;
                Ok(json!({
                    "ok": ok,
                    "matched": matched,
                    "confidence": conf,
                    "state": Self::build_next_bootstrap_state(&mut st, false),
                }))
            }
            "try_job_password" => {
                let (ok, state) = self.try_job_password(&arg_str(0), &arg_str(1), arg_bool(2));
                Ok(json!({ "ok": ok, "state": state }))
            }
            "parse_forum_text" => Ok(json!(extract_passwords_from_text(&arg_str(0)))),
            "apply_forum_text" => {
                let tokens = extract_passwords_from_text(&arg_str(0));
                let save = arg_bool(1);
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if save {
                    for tok in &tokens {
                        st.vault
                            .add(tok, PW_FORUM, vec![PW_FORUM.to_string()], false);
                    }
                }
                let extra: Vec<(String, String)> = tokens
                    .iter()
                    .map(|tok| (tok.clone(), PW_FORUM.to_string()))
                    .collect();
                let unlocked = Self::retest_locked_internal(&mut st, &extra);
                Ok(json!({
                    "tokens": tokens,
                    "unlocked": unlocked,
                    "state": Self::build_next_bootstrap_state(&mut st, false),
                }))
            }
            "retest_locked_jobs" => {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let unlocked = Self::retest_locked_internal(&mut st, &[]);
                Ok(json!({
                    "unlocked": unlocked,
                    "state": Self::build_next_bootstrap_state(&mut st, false),
                }))
            }
            "extract_jobs_async" => {
                let ids: Vec<String> = args
                    .first()
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(String::from)
                            .collect()
                    })
                    .unwrap_or_default();
                let selected = args.get(2).and_then(parse_member_selectors);
                Ok(self.extract_jobs_async(ids, arg_bool(1), selected))
            }
            "list_job_members" => {
                Ok(self.list_members_cmd(&arg_str(0), arg_i64(1), arg_i64(2), &arg_str(3)))
            }
            "preview_member" => Ok(self.preview_member_cmd(&arg_str(0), arg_i64(1))),
            "test_archive" => Ok(self.test_archive_cmd(&arg_str(0))),
            "hash_file" => Ok(self.hash_file_cmd(&arg_str(0))),
            "zip_edit" => Ok(self.zip_edit_cmd(&arg_str(0), &arg_str(1), &args)),
            "sync_file_associations" => Ok(self.sync_file_associations(&arg_str(0))),
            "pick_add_path" => {
                let paths = self.host().pick_files(&self.dialog_title("insp.addToZip"));
                Ok(json!({
                    "path": paths.first().map(|path| path.to_string_lossy().into_owned()),
                }))
            }
            "add_password" => {
                let secret = arg_str(0);
                let label = arg_str(1);
                let tags: Vec<String> = arg_str(2)
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                let pinned = arg_bool(3);
                let reveal = arg_bool(4);
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let ok = st.vault.add(&secret, &label, tags, pinned);
                let unlocked = if ok {
                    Self::retest_locked_internal(&mut st, &[])
                } else {
                    0
                };
                let state = if ok {
                    Self::build_next_bootstrap_state(&mut st, reveal)
                } else {
                    Self::build_bootstrap_state(&st, reveal)
                };
                Ok(json!({
                    "ok": ok,
                    "unlocked": unlocked,
                    "state": state,
                }))
            }
            "toggle_pin_password" => {
                let id = arg_str(0);
                let reveal = arg_bool(1);
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                st.vault.toggle_pin(&id);
                Ok(Self::build_next_bootstrap_state(&mut st, reveal))
            }
            "delete_password" => {
                let id = arg_str(0);
                let reveal = arg_bool(1);
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                st.vault.remove(&id);
                Ok(Self::build_next_bootstrap_state(&mut st, reveal))
            }
            "get_password_secret" => {
                let id = arg_str(0);
                let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                Ok(Value::String(st.vault.get_secret(&id)))
            }
            "set_vault_passphrase" => {
                let pass = arg_str(0);
                let reveal = arg_bool(1);
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let res = st.vault.set_passphrase(&pass);
                let state = if res.is_ok() {
                    Self::build_next_bootstrap_state(&mut st, reveal)
                } else {
                    Self::build_bootstrap_state(&st, reveal)
                };
                Ok(json!({
                    "ok": res.is_ok(),
                    "error": res.err(),
                    "state": state,
                }))
            }
            "unlock_vault" => {
                let pass = arg_str(0);
                let reveal = arg_bool(1);
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let ok = st.vault.unlock(&pass);
                let unlocked = if ok {
                    Self::retest_locked_internal(&mut st, &[])
                } else {
                    0
                };
                let state = if ok {
                    Self::build_next_bootstrap_state(&mut st, reveal)
                } else {
                    Self::build_bootstrap_state(&st, reveal)
                };
                Ok(json!({
                    "ok": ok,
                    "unlocked": unlocked,
                    "state": state,
                }))
            }
            "undo_history" => Ok(self.undo_history(&arg_str(0))),
            "clear_history" => {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                st.history.clear();
                Ok(Self::build_next_bootstrap_state(&mut st, false))
            }
            "open_path" => Ok(Value::Bool(reveal_in_explorer(Path::new(&arg_str(0))))),
            "update_settings" => {
                let patch = args
                    .first()
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                Ok(self.update_settings(&patch))
            }
            "toggle_mini_orb" => {
                let enabled = args.first().and_then(Value::as_bool);
                Ok(self.toggle_mini_orb(enabled, arg_bool(1)))
            }
            other => Err(format!("Unknown RPC method: {other}")),
        }
    }

    fn undo_history(&self, id: &str) -> Value {
        let prepared = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.history.prepare_undo(id)
        };
        match prepared {
            Ok(snap) => {
                let io = perform_undo_io(&snap);
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let (ok, removed, skipped, rec) = st.history.finish_undo(id, &io);
                let title = rec.as_ref().map(|r| r.title.clone()).unwrap_or_default();
                json!({
                    "ok": ok,
                    "removed": removed,
                    "skipped": skipped,
                    "title": title,
                    "reason": if ok && skipped > 0 { Some("partial_undo") } else { None },
                    "state": Self::build_next_bootstrap_state(&mut st, false),
                })
            }
            Err(UndoRefuse::NotPack) => self.undo_extract(id),
            Err(UndoRefuse::OverwroteExisting) => self.undo_refused(id, "overwrote_existing"),
            Err(UndoRefuse::SourcesDeleted) => self.undo_refused(id, "sources_deleted"),
            Err(_) => self.undo_refused(id, "unavailable"),
        }
    }

    fn undo_refused(&self, id: &str, reason: &str) -> Value {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let title = st
            .history
            .list_recent(250)
            .into_iter()
            .find(|r| r.record_id == id)
            .map(|r| r.title)
            .unwrap_or_default();
        json!({
            "ok": false,
            "removed": 0,
            "skipped": 0,
            "title": title,
            "reason": reason,
            "state": Self::build_bootstrap_state(&st, false),
        })
    }

    fn undo_extract(&self, id: &str) -> Value {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let (ok, removed, rec) = st.history.undo(id);
        let sources_deleted = rec.as_ref().is_some_and(|r| r.sources_deleted);
        let overwrote = rec.as_ref().is_some_and(|r| r.overwrote_existing);
        if ok {
            if let Some(record) = rec.as_ref() {
                if let Some(job) = st.jobs.iter_mut().find(|j| j.job_id == record.job_id) {
                    job.output_dir = None;
                    job.created_paths.clear();
                    job.nested_reports.clear();
                    job.followup_jobs.clear();
                    if job.status == "done" && job.parts.iter().all(|p| p.path.exists()) {
                        job.progress = 0;
                        job.status = if job.warning_messages.is_empty() {
                            "ready".to_string()
                        } else {
                            "warning".to_string()
                        };
                        job.status_message =
                            ui_msg("msg.entriesReady").var("count", job.members.len());
                    }
                }
            }
        }
        let title = rec.map(|r| r.title).unwrap_or_default();
        let reason = if !ok && sources_deleted {
            Some("sources_deleted")
        } else if !ok && overwrote {
            Some("overwrote_existing")
        } else {
            None
        };
        let state = if ok {
            Self::build_next_bootstrap_state(&mut st, false)
        } else {
            Self::build_bootstrap_state(&st, false)
        };
        json!({
            "ok": ok,
            "removed": removed,
            "skipped": 0,
            "title": title,
            "reason": reason,
            "state": state,
        })
    }

    fn recipe_state(&self) -> Value {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        json!({ "ok": true, "state": Self::build_bootstrap_state(&st, false) })
    }

    fn save_recipe(&self, arg: Option<&Value>) -> Value {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(raw) = arg else {
            return json!({"ok": false, "error": "missing_recipe", "state": Self::build_bootstrap_state(&st, false)});
        };
        let Ok(recipe) = serde_json::from_value::<Recipe>(raw.clone()) else {
            return json!({"ok": false, "error": "invalid_recipe", "state": Self::build_bootstrap_state(&st, false)});
        };
        if recipe.id.trim().is_empty() {
            return json!({"ok": false, "error": "missing_recipe", "state": Self::build_bootstrap_state(&st, false)});
        }
        if !valid_slug(&recipe.id) {
            return json!({"ok": false, "error": "invalid_recipe", "state": Self::build_bootstrap_state(&st, false)});
        }
        let mut unpinned = false;
        if let Some(slot) = recipe.pinned_slot {
            let clashes: Vec<Recipe> = st
                .recipes
                .list()
                .iter()
                .filter(|r| r.pinned_slot == Some(slot) && r.id != recipe.id && !r.builtin)
                .cloned()
                .collect();
            for mut other in clashes {
                other.pinned_slot = None;
                if st.recipes.upsert(other).is_ok() {
                    unpinned = true;
                }
            }
        }
        let response = match st.recipes.upsert(recipe) {
            Ok(()) => {
                json!({"ok": true, "state": Self::build_next_bootstrap_state(&mut st, false)})
            }
            Err(err) => {
                let state = if unpinned {
                    Self::build_next_bootstrap_state(&mut st, false)
                } else {
                    Self::build_bootstrap_state(&st, false)
                };
                json!({"ok": false, "error": err, "state": state})
            }
        };
        Self::sync_registered_menu(&st);
        response
    }

    fn delete_recipe(&self, id: &str) -> Value {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match st.recipes.get(id) {
            None => {
                return json!({
                    "ok": false,
                    "error": "missing recipe",
                    "state": Self::build_bootstrap_state(&st, false),
                });
            }
            Some(recipe) if recipe.builtin => {
                return json!({
                    "ok": false,
                    "error": "builtin recipe is immutable",
                    "state": Self::build_bootstrap_state(&st, false),
                });
            }
            Some(_) => {}
        }
        let prev_default = if st.settings.default_recipe_id == id {
            let prev = st.settings.default_recipe_id.clone();
            st.settings.default_recipe_id = "standard-zip".to_string();
            if !Self::save_settings(&st) {
                st.settings.default_recipe_id = prev;
                return json!({
                    "ok": false,
                    "error": "settings_save_failed",
                    "state": Self::build_bootstrap_state(&st, false),
                });
            }
            Some(prev)
        } else {
            None
        };
        if let Err(err) = st.recipes.remove(id) {
            if let Some(prev) = prev_default {
                st.settings.default_recipe_id = prev;
                if !Self::save_settings(&st) {
                    st.settings.default_recipe_id = "standard-zip".to_string();
                }
            }
            return json!({
                "ok": false,
                "error": err,
                "state": Self::build_bootstrap_state(&st, false),
            });
        }
        Self::sync_registered_menu(&st);
        json!({
            "ok": true,
            "state": Self::build_next_bootstrap_state(&mut st, false),
        })
    }

    fn duplicate_recipe(&self, id: &str, reserved: &[String]) -> Value {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match st.recipes.duplicate(id, reserved) {
            Ok(copy) => json!({
                "ok": true,
                "id": copy.id,
                "state": Self::build_next_bootstrap_state(&mut st, false),
            }),
            Err(err) => {
                json!({"ok": false, "error": err, "state": Self::build_bootstrap_state(&st, false)})
            }
        }
    }

    fn import_recipe(&self, arg: Option<&Value>) -> Value {
        let text = match arg {
            Some(Value::String(s)) if !s.trim().is_empty() => Some(s.clone()),
            Some(Value::Object(_)) => Some(arg.unwrap_or(&Value::Null).to_string()),
            _ => None,
        };
        let text = if let Some(text) = text {
            text
        } else {
            let Some(path) = self
                .host()
                .pick_file_filtered(&self.dialog_title("pack.import"), "json")
            else {
                let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                return json!({"ok": false, "cancelled": true, "state": Self::build_bootstrap_state(&st, false)});
            };
            match fs::read_to_string(path) {
                Ok(text) => text,
                Err(err) => {
                    let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    return json!({"ok": false, "error": err.to_string(), "state": Self::build_bootstrap_state(&st, false)});
                }
            }
        };
        let portable = match serde_json::from_str(&text) {
            Ok(portable) => portable,
            Err(_) => {
                let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                return json!({"ok": false, "error": "invalid_recipe", "state": Self::build_bootstrap_state(&st, false)});
            }
        };
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let taken: Vec<String> = st.recipes.list().iter().map(|r| r.id.clone()).collect();
        match import_portable(portable, &taken) {
            Ok(recipe) => match st.recipes.upsert(recipe) {
                Ok(()) => {
                    Self::sync_registered_menu(&st);
                    json!({"ok": true, "state": Self::build_next_bootstrap_state(&mut st, false)})
                }
                Err(err) => {
                    json!({"ok": false, "error": err, "state": Self::build_bootstrap_state(&st, false)})
                }
            },
            Err(err) => {
                json!({"ok": false, "error": err, "state": Self::build_bootstrap_state(&st, false)})
            }
        }
    }

    fn export_recipe(&self, id: &str) -> Value {
        let recipe = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.recipes.get(id).cloned()
        };
        let Some(recipe) = recipe else {
            return json!({"ok": false, "error": "missing_recipe"});
        };
        let portable = export_portable(&recipe);
        let text = serde_json::to_string_pretty(&portable).unwrap_or_default();
        if let Some(path) = self.host().save_file_filtered(
            &self.dialog_title("pack.export"),
            &format!("{id}.json"),
            "json",
        ) {
            let _ = fs::write(path, &text);
        }
        json!({"ok": true, "recipe": portable, "text": text})
    }

    fn add_pack_sources(&self, paths: &[PathBuf]) -> Value {
        let mut incoming = paths.to_vec();
        if incoming.is_empty() {
            incoming = self.host().pick_files(&self.dialog_title("pack.addFiles"));
        }
        if incoming.is_empty() {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            return json!({"cancelled": true, "state": Self::build_bootstrap_state(&st, false)});
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        for path in incoming {
            if !st.pack_sources.iter().any(|have| have == &path) {
                st.pack_sources.push(path);
            }
        }
        json!({"ok": true, "state": Self::build_next_bootstrap_state(&mut st, false)})
    }

    fn add_pack_folder(&self) -> Value {
        let Some(dir) = self
            .host()
            .pick_folder(&self.dialog_title("pack.addFolder"))
        else {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            return json!({"cancelled": true, "state": Self::build_bootstrap_state(&st, false)});
        };
        self.add_pack_sources(std::slice::from_ref(&dir))
    }

    fn remove_pack_source(&self, path: &str) -> Value {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.pack_sources.retain(|p| p != Path::new(path));
        json!({"ok": true, "state": Self::build_next_bootstrap_state(&mut st, false)})
    }

    fn clear_pack_sources(&self) -> Value {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.pack_sources.clear();
        json!({"ok": true, "state": Self::build_next_bootstrap_state(&mut st, false)})
    }

    fn restore_pack_sources(&self) -> Value {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        for path in std::mem::take(&mut st.cleared_pack_sources) {
            if std::fs::symlink_metadata(&path).is_err() {
                continue;
            }
            if !st.pack_sources.iter().any(|have| have == &path) {
                st.pack_sources.push(path);
            }
        }
        json!({"ok": true, "state": Self::build_next_bootstrap_state(&mut st, false)})
    }

    fn set_pack_re_mask(&self, enabled: bool) -> Value {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.pack_re_mask = enabled;
        json!({"ok": true, "state": Self::build_next_bootstrap_state(&mut st, false)})
    }

    fn set_drop_mode(&self, raw: &str) -> Value {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.active_drop_mode = DropMode::parse(raw);
        json!({
            "ok": true,
            "dropMode": st.active_drop_mode.as_str(),
            "state": Self::build_next_bootstrap_state(&mut st, false),
        })
    }

    /// Remember the recipe the page will send with the next pack. A missing id
    /// stays remembered so the overlay can fall back to the saved default.
    fn remember_pack_recipe(&self, id: &str) -> Value {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let trimmed = id.trim();
        st.pack_recipe_id = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        };
        json!({"ok": true})
    }

    fn generate_password(&self, len: i64) -> Value {
        let n = if len <= 0 { 16 } else { len as usize };
        json!({"password": generate_safe_password(n)})
    }

    fn copy_share_card(&self) -> Value {
        let text = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.pack_share.as_ref().map(|share| share.text.clone())
        };
        let Some(text) = text else {
            return json!({"ok": false});
        };
        let copied = self.host().copy_clipboard(&text);
        json!({"ok": true, "copied": copied, "text": text})
    }

    fn dismiss_pack_secret(&self) -> Value {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(share) = st.pack_share.as_mut() {
            share.secret = None;
            share.vault_save_error = None;
        }
        json!({"ok": true, "state": Self::build_next_bootstrap_state(&mut st, false)})
    }

    fn pick_carrier(&self) -> Value {
        match self
            .host()
            .pick_file_filtered(&self.dialog_title("pack.pickCarrier"), "")
        {
            Some(path) => json!({"ok": true, "path": path.to_string_lossy()}),
            None => json!({"ok": false, "cancelled": true}),
        }
    }

    fn pick_pack_dest(&self) -> Value {
        match self
            .host()
            .pick_folder(&self.dialog_title("dialog.pickDest"))
        {
            Some(path) => json!({"ok": true, "path": path.to_string_lossy()}),
            None => json!({"ok": false, "cancelled": true}),
        }
    }

    fn pick_tool(&self, key: &str, filter: &str, title_key: &str) -> Value {
        let Some(path) = self
            .host()
            .pick_file_filtered(&self.dialog_title(title_key), filter)
        else {
            return json!({"ok": false});
        };
        let mut patch = serde_json::Map::new();
        patch.insert(
            key.to_string(),
            Value::String(path.to_string_lossy().into_owned()),
        );
        self.update_settings(&patch)
    }

    fn cancel_pack(&self) -> Value {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.pack_cancel.store(true, Ordering::Relaxed);
        json!({"ok": true})
    }

    /// While the orb is on screen its own mode drives drops; else the tab-driven mode.
    fn drop_mode_for(st: &BridgeState) -> DropMode {
        if st.mini_orb {
            DropMode::parse(&st.settings.orb_drop_mode)
        } else {
            st.active_drop_mode
        }
    }

    pub fn drop_overlay_hint(&self, shift: bool) -> Value {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mode = Self::drop_mode_for(&st).with_shift(shift);
        let recipe_name = if mode == DropMode::Unveil {
            String::new()
        } else {
            let id = st
                .pack_recipe_id
                .as_deref()
                .filter(|id| st.recipes.get(id).is_some())
                .unwrap_or(st.settings.default_recipe_id.as_str());
            st.recipes
                .get(id)
                .map(|recipe| recipe.name.clone())
                .unwrap_or_default()
        };
        json!({
            "mode": mode.as_str(),
            "recipeName": recipe_name,
            "shiftOverride": shift,
        })
    }

    pub fn route_drop(self: &Arc<Self>, paths: &[PathBuf], shift: bool) {
        if paths.is_empty() {
            return;
        }
        let (mode, settings) = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            (
                Self::drop_mode_for(&st).with_shift(shift),
                st.settings.clone(),
            )
        };
        match mode {
            DropMode::Unveil => {
                let files = expand_drop_files(paths);
                self.enqueue_paths(&files, true);
                self.host().focus_tab("queue");
            }
            DropMode::Pack => {
                self.add_pack_sources(paths);
                self.host().focus_tab("pack");
                self.emit("state_changed", json!({ "packAdded": paths.len() }));
            }
            DropMode::Auto => match classify_drop(paths, &settings) {
                (DropBatch::Unveil, expanded) => {
                    self.enqueue_paths(&expanded, true);
                    self.host().focus_tab("queue");
                }
                (DropBatch::Pack, _) => {
                    self.add_pack_sources(paths);
                    self.host().focus_tab("pack");
                    self.emit("state_changed", json!({ "packAdded": paths.len() }));
                }
                (DropBatch::Mixed, _) => {
                    {
                        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                        st.pending_mixed_drop = Some(MixedDropBatch {
                            paths: paths.to_vec(),
                        });
                        Self::bump_state_rev(&mut st);
                    }
                    self.emit("state_changed", json!({ "mixed": true }));
                }
            },
        }
    }

    fn resolve_mixed_drop(self: &Arc<Self>, choice: &str) -> Value {
        let paths = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let taken = st.pending_mixed_drop.take().map(|batch| batch.paths);
            if taken.is_some() && DropMode::parse(choice) != DropMode::Auto {
                Self::bump_state_rev(&mut st);
            }
            taken
        };
        let Some(paths) = paths else {
            return json!({"ok": false, "state": self.get_bootstrap_state(false)});
        };
        match DropMode::parse(choice) {
            DropMode::Unveil => {
                let files = expand_drop_files(&paths);
                self.enqueue_paths(&files, true);
                self.host().focus_tab("queue");
            }
            DropMode::Pack => {
                self.add_pack_sources(&paths);
                self.host().focus_tab("pack");
            }
            DropMode::Auto => {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                st.pending_mixed_drop = Some(MixedDropBatch { paths });
                return json!({"ok": false, "state": Self::build_bootstrap_state(&st, false)});
            }
        }
        json!({"ok": true, "state": self.get_bootstrap_state(false)})
    }

    fn preview_pack(&self, arg: Option<&Value>, dest: &str, stem: &str) -> Value {
        let (recipe, settings, sources, re_mask, vault) = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            match take_recipe(&st.recipes, arg) {
                Ok(recipe) => (
                    recipe,
                    st.settings.clone(),
                    st.pack_sources.clone(),
                    st.pack_re_mask,
                    st.vault.read_only_snapshot(),
                ),
                Err(status) => return missing_preview(status),
            }
        };
        let ctx = validate_ctx(&recipe, &settings, &sources, re_mask, &vault);
        let stem_owned = resolve_pack_stem(stem, &sources);
        let preview = preview_plan(&recipe, &ctx, &sources, Path::new(dest), &stem_owned);
        preview_value(&preview)
    }

    #[allow(clippy::too_many_arguments)]
    fn pack_jobs_async(
        self: &Arc<Self>,
        arg: Option<&Value>,
        dest: &str,
        stem: &str,
        password: Option<String>,
        layer_passwords: Vec<Option<String>>,
        explicit_sources: Option<Vec<PathBuf>>,
        explicit_re_mask: Option<bool>,
    ) -> Value {
        let snapshot = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.pack_busy {
                return json!({
                    "status": "busy",
                    "started": false,
                    "state": Self::build_bootstrap_state(&st, false),
                });
            }
            let recipe = match take_recipe(&st.recipes, arg) {
                Ok(recipe) => recipe,
                Err(status) => {
                    return json!({
                        "status": status,
                        "started": false,
                        "state": Self::build_bootstrap_state(&st, false),
                    });
                }
            };
            let sources = explicit_sources.unwrap_or_else(|| st.pack_sources.clone());
            let re_mask = explicit_re_mask.unwrap_or(st.pack_re_mask);
            if pack_needs_unlocked_vault(&recipe, re_mask) && st.vault.is_locked {
                return json!({
                    "status": "vault_locked",
                    "started": false,
                    "state": Self::build_bootstrap_state(&st, false),
                });
            }
            if compress_inherits_recipe_password(&recipe, re_mask)
                && matches!(recipe.password_policy, PasswordPolicy::PromptEachTime)
            {
                let secret = password.as_deref().unwrap_or("");
                if secret.is_empty() || secret != secret.trim() {
                    return json!({
                        "status": "password",
                        "started": false,
                        "state": Self::build_bootstrap_state(&st, false),
                    });
                }
            }
            let mut skip_compress = re_mask;
            let mut compress_idx = 0usize;
            for stage in recipe.stages.iter().filter(|stage| stage.enabled()) {
                if let RecipeStage::Compress {
                    password_policy, ..
                } = stage
                {
                    if skip_compress {
                        skip_compress = false;
                    } else if matches!(password_policy, Some(PasswordPolicy::PromptEachTime)) {
                        let secret = layer_passwords
                            .get(compress_idx)
                            .and_then(|value| value.as_deref())
                            .unwrap_or("");
                        if secret.is_empty() || secret != secret.trim() {
                            return json!({
                                "status": "password",
                                "started": false,
                                "state": Self::build_bootstrap_state(&st, false),
                            });
                        }
                    }
                    compress_idx += 1;
                }
            }
            if sources.is_empty() {
                return json!({
                    "status": "no_sources",
                    "started": false,
                    "state": Self::build_bootstrap_state(&st, false),
                });
            }
            st.pack_cancel.store(false, Ordering::Relaxed);
            let cancel = Arc::clone(&st.pack_cancel);
            st.pack_busy = true;
            st.next_pack_id = st.next_pack_id.wrapping_add(1).max(1);
            let pack_id = st.next_pack_id;
            let source_snapshot: Vec<String> = sources
                .iter()
                .map(|path| path.to_string_lossy().into_owned())
                .collect();
            let state = Self::build_next_bootstrap_state(&mut st, false);
            (
                pack_id,
                recipe,
                st.settings.clone(),
                sources,
                source_snapshot,
                re_mask,
                st.vault.read_only_snapshot(),
                st.settings_path
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| PathBuf::from(".")),
                cancel,
                state,
            )
        };
        let (
            pack_id,
            recipe,
            settings,
            sources,
            source_snapshot,
            re_mask,
            vault,
            data_dir,
            cancel,
            state,
        ) = snapshot;
        let dest_dir = pack_dest(dest, &sources, &settings);
        let stem_owned = resolve_pack_stem(stem, &sources);
        let locale = resolve_locale(&settings.language);
        let this = Arc::clone(self);
        let spawned = std::thread::Builder::new()
            .name("UnveilPack".to_string())
            .spawn(move || {
                this.host().emit(
                    "pack_progress",
                    json!({"percent": 0, "indeterminate": true}),
                );
                let payload = if re_mask {
                    sources
                        .first()
                        .and_then(|path| payload_format_of(path, &settings))
                } else {
                    None
                };
                let result = execute_pack(PackRequest {
                    recipe_id: Some(recipe.id.as_str()),
                    recipe: &recipe,
                    sources: &sources,
                    dest_dir: &dest_dir,
                    base_stem: &stem_owned,
                    password,
                    layer_passwords,
                    settings: &settings,
                    data_dir: &data_dir,
                    vault: Some(&vault),
                    start_mode: if re_mask {
                        StartMode::ReMaskOnly
                    } else {
                        StartMode::FullPipeline
                    },
                    payload_format: payload,
                    cancel,
                });
                this.finish_pack(pack_id, recipe, dest_dir, source_snapshot, &locale, result);
            });
        if spawned.is_err() {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.pack_busy = false;
            return json!({
                "status": "error",
                "started": false,
                "state": Self::build_next_bootstrap_state(&mut st, false),
            });
        }
        json!({"status": "started", "started": true, "packId": pack_id, "state": state})
    }

    fn finish_pack(
        &self,
        pack_id: u64,
        recipe: Recipe,
        dest_dir: PathBuf,
        source_snapshot: Vec<String>,
        locale: &str,
        result: Result<crate::packer::PackOutcome, PackError>,
    ) {
        let mut vault_save_error = None;
        let mut unsaved_parts = Vec::new();
        let mut restore_paths = Vec::new();
        let (status, created, card, record_id, diagnostics) = match result {
            Ok(outcome) => {
                let generated = generated_layer_secrets(&recipe, &outcome.layer_passwords);
                let generated_count = generated.len();
                for (layer_idx, secret) in &generated {
                    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    let label = if generated_count > 1 {
                        format!("{} (L{})", recipe.name, layer_idx + 1)
                    } else {
                        recipe.name.clone()
                    };
                    if let Err(err) =
                        st.vault
                            .add_checked(secret, &label, vec!["pack".into()], false)
                    {
                        vault_save_error = Some(err);
                        unsaved_parts.push(format!("L{}: {secret}", layer_idx + 1));
                    }
                }
                let passwords = if generated.is_empty() {
                    outcome.password.clone().into_iter().collect::<Vec<_>>()
                } else {
                    generated
                        .iter()
                        .map(|(_, secret)| secret.clone())
                        .collect::<Vec<_>>()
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
                let card = format_share_card(locale, &names, &outcome.digests, &passwords);
                let created: Vec<String> = outcome
                    .created
                    .iter()
                    .map(|path| path.to_string_lossy().into_owned())
                    .collect();
                restore_paths = source_snapshot.iter().map(PathBuf::from).collect();
                let record = {
                    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.history.append_pack(
                        &recipe.id,
                        &recipe.name,
                        &dest_dir.to_string_lossy(),
                        source_snapshot,
                        created.clone(),
                        outcome.digests,
                        outcome.overwrote,
                    )
                };
                (
                    "ok".to_string(),
                    created,
                    card,
                    record.record_id,
                    Vec::new(),
                )
            }
            Err(err) => {
                let diagnostics = match &err {
                    PackError::Diagnostics(items) => items.clone(),
                    _ => Vec::new(),
                };
                (
                    pack_error_status(&err),
                    Vec::new(),
                    String::new(),
                    String::new(),
                    diagnostics,
                )
            }
        };
        let (emitted_secret, state) = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.pack_busy = false;
            let emitted_secret = if status == "ok" {
                st.pack_sources
                    .retain(|path| !restore_paths.iter().any(|packed| packed == path));
                st.cleared_pack_sources = restore_paths;
                let prev_secret = st
                    .pack_share
                    .as_ref()
                    .and_then(|share| share.secret.as_deref());
                let prev_vault_error = st
                    .pack_share
                    .as_ref()
                    .and_then(|share| share.vault_save_error.clone());
                let merged_secret = merge_unsaved_secrets(prev_secret, &unsaved_parts);
                let merged_vault_error = vault_save_error.clone().or_else(|| {
                    if merged_secret.is_some() {
                        prev_vault_error
                    } else {
                        None
                    }
                });
                st.pack_share = Some(PackShare {
                    text: card.clone(),
                    output_dir: dest_dir.to_string_lossy().into_owned(),
                    record_id: record_id.clone(),
                    vault_save_error: merged_vault_error,
                    secret: merged_secret.clone(),
                });
                merged_secret
            } else {
                merge_unsaved_secrets(None, &unsaved_parts)
            };
            (
                emitted_secret,
                Self::build_next_bootstrap_state(&mut st, false),
            )
        };
        self.emit(
            "pack_finished",
            json!({
                "packId": pack_id,
                "status": status,
                "created": created,
                "shareCard": card,
                "recordId": record_id,
                "outputDir": dest_dir.to_string_lossy(),
                "vaultSaveError": vault_save_error,
                "secret": emitted_secret,
                "diagnostics": diagnostics.iter().map(diag_value).collect::<Vec<_>>(),
                "state": state,
            }),
        );
    }
}

fn paths_of(args: &[Value]) -> Vec<PathBuf> {
    let items: Vec<&Value> = match args.first() {
        Some(Value::Array(items)) if args.len() == 1 => items.iter().collect(),
        _ => args.iter().collect(),
    };
    items
        .into_iter()
        .filter_map(Value::as_str)
        .filter(|path| !path.is_empty())
        .map(PathBuf::from)
        .collect()
}

fn take_recipe(store: &RecipeStore, arg: Option<&Value>) -> Result<Recipe, &'static str> {
    match arg {
        None | Some(Value::Null) => Err("missing_recipe"),
        Some(Value::String(id)) => {
            let id = id.trim();
            if id.is_empty() {
                return Err("missing_recipe");
            }
            if !valid_slug(id) {
                return Err("invalid_recipe");
            }
            store.get(id).cloned().ok_or("missing_recipe")
        }
        Some(other) => {
            let recipe: Recipe =
                serde_json::from_value(other.clone()).map_err(|_| "invalid_recipe")?;
            if recipe.id.trim().is_empty() {
                return Err("missing_recipe");
            }
            if !valid_slug(&recipe.id) {
                return Err("invalid_recipe");
            }
            Ok(recipe)
        }
    }
}

pub(crate) fn merge_unsaved_secrets(previous: Option<&str>, added: &[String]) -> Option<String> {
    let mut lines: Vec<String> = Vec::new();
    let mut push_line = |line: &str| {
        if !line.trim().is_empty() && !lines.iter().any(|have| have == line) {
            lines.push(line.to_string());
        }
    };
    if let Some(prev) = previous {
        for line in prev.lines() {
            push_line(line);
        }
    }
    for item in added {
        for line in item.lines() {
            push_line(line);
        }
    }
    if lines.is_empty() {
        None
    } else {
        Some(lines.join("\n"))
    }
}

fn missing_preview(status: &str) -> Value {
    let code = if status == "missing_recipe" {
        "pack.missingRecipe"
    } else {
        "pack.invalidRecipe"
    };
    json!({
        "ok": false,
        "status": status,
        "diagnostics": [{
            "stageIndex": null,
            "severity": "error",
            "code": code,
            "message": {"key": code, "vars": {}},
            "quickFix": null,
        }],
        "names": [],
        "outputCount": 0,
        "layerCount": 0,
        "totalBytes": 0,
        "peakStagingBytes": 0,
        "freeBytes": null,
        "locked": [],
        "payloadFormat": null,
    })
}

fn preview_value(preview: &PackPreview) -> Value {
    let payload_format = match preview.payload_format {
        Some(PackFormat::Zip) => Some("zip"),
        Some(PackFormat::SevenZ) => Some("7z"),
        Some(PackFormat::Rar) => Some("rar"),
        None => None,
    };
    json!({
        "ok": true,
        "diagnostics": preview.diagnostics.iter().map(diag_value).collect::<Vec<_>>(),
        "names": preview.names.iter().map(|name| json!({"name": name.name, "bytes": name.bytes})).collect::<Vec<_>>(),
        "outputCount": preview.output_count,
        "layerCount": preview.layer_count,
        "totalBytes": preview.total_bytes,
        "peakStagingBytes": preview.peak_staging_bytes,
        "freeBytes": preview.free_bytes,
        "locked": preview.locked,
        "payloadFormat": payload_format,
    })
}

fn diag_value(diag: &StageDiagnostic) -> Value {
    json!({
        "stageIndex": diag.stage_index,
        "severity": match diag.severity {
            DiagSeverity::Error => "error",
            DiagSeverity::Warning => "warning",
        },
        "code": diag.code,
        "message": diag.message,
        "quickFix": match diag.quick_fix {
            Some(QuickFix::SetLevelStore) => Some("set_level_store"),
            Some(QuickFix::SwitchToSequential) => Some("switch_to_sequential"),
            None => None,
        },
    })
}

fn validate_ctx<'a>(
    _recipe: &Recipe,
    settings: &'a EngineSettings,
    sources: &[PathBuf],
    re_mask: bool,
    vault: &'a PasswordVault,
) -> ValidateCtx<'a> {
    ValidateCtx {
        start_mode: if re_mask {
            StartMode::ReMaskOnly
        } else {
            StartMode::FullPipeline
        },
        payload_format: if re_mask {
            sources
                .first()
                .and_then(|path| payload_format_of(path, settings))
        } else {
            None
        },
        vault: Some(vault),
        settings,
        carrier_path: None,
        input_risky: false,
    }
}

fn payload_format_of(path: &Path, settings: &EngineSettings) -> Option<PackFormat> {
    let probed = crate::detector::probe_file(path, settings).ok()?;
    match probed.detected_format.as_deref() {
        Some("zip") => Some(PackFormat::Zip),
        Some("7z") => Some(PackFormat::SevenZ),
        Some("rar" | "rar4" | "rar5") => Some(PackFormat::Rar),
        _ => None,
    }
}

pub(crate) fn pack_dest(explicit: &str, sources: &[PathBuf], settings: &EngineSettings) -> PathBuf {
    let explicit = explicit.trim();
    if !explicit.is_empty() {
        return PathBuf::from(explicit);
    }
    if settings.output_mode == "fixed" && !settings.fixed_output_dir.trim().is_empty() {
        return PathBuf::from(settings.fixed_output_dir.trim());
    }
    let Some(path) = sources.first() else {
        return PathBuf::from(".");
    };
    // `Path::new("photos").parent()` is `Some("")`. An empty parent is not a directory.
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn default_stem(sources: &[PathBuf]) -> String {
    sources
        .first()
        .and_then(|path| path.file_stem())
        .map(|stem| stem.to_string_lossy().into_owned())
        .filter(|stem| !stem.is_empty())
        .unwrap_or_else(|| "archive".to_string())
}

fn resolve_pack_stem(stem: &str, sources: &[PathBuf]) -> String {
    if stem.trim().is_empty() {
        default_stem(sources)
    } else {
        stem.to_string()
    }
}

fn pack_error_status(err: &PackError) -> String {
    match err {
        PackError::MissingRecipe => "missing_recipe".to_string(),
        PackError::InvalidRecipe => "invalid_recipe".to_string(),
        PackError::VaultLocked => "vault_locked".to_string(),
        PackError::Cancelled => "cancelled".to_string(),
        PackError::Diagnostics(_) => "invalid_recipe".to_string(),
        PackError::Message(msg) => msg.clone(),
    }
}

enum DropBatch {
    Unveil,
    Pack,
    Mixed,
}

fn classify_drop(paths: &[PathBuf], settings: &EngineSettings) -> (DropBatch, Vec<PathBuf>) {
    let expanded = expand_drop_files(paths);
    if expanded.is_empty() {
        return (DropBatch::Pack, expanded);
    }
    // One grouping call. A middle slice of a raw split has no signature alone.
    let (jobs, _) = group_paths_into_jobs(&expanded, settings, 0, None);
    let mut seen = HashSet::new();
    let mut unveil = false;
    let mut ordinary = false;
    for job in &jobs {
        for part in &job.parts {
            seen.insert(part.path.clone());
        }
        if job.kind == "skipped" || job.status == "skipped" {
            ordinary = true;
        } else {
            unveil = true;
        }
    }
    if expanded.iter().any(|path| !seen.contains(path)) {
        ordinary = true;
    }
    let batch = if unveil && ordinary {
        DropBatch::Mixed
    } else if unveil {
        DropBatch::Unveil
    } else {
        DropBatch::Pack
    };
    (batch, expanded)
}

fn expand_drop_files(paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut expanded = Vec::new();
    for path in paths {
        collect_drop_files(path, &mut expanded, 0);
    }
    expanded
}

fn collect_drop_files(path: &Path, out: &mut Vec<PathBuf>, depth: u32) {
    if depth > 64 || out.len() >= 20_000 || path_is_stage_artifact(path) {
        return;
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() {
        return;
    }
    if meta.is_file() {
        out.push(path.to_path_buf());
        return;
    }
    if !meta.is_dir() {
        return;
    }
    let Ok(rd) = fs::read_dir(path) else {
        return;
    };
    for ent in rd.flatten() {
        collect_drop_files(&ent.path(), out, depth + 1);
    }
}

fn parse_member_selectors(value: &Value) -> Option<Vec<MemberSelector>> {
    let items = value.as_array()?;
    Some(
        items
            .iter()
            .filter_map(Value::as_u64)
            .map(|index| MemberSelector {
                entry_index: index as usize,
            })
            .collect(),
    )
}

fn member_json(member: &ArchiveMember) -> Value {
    json!({
        "entryIndex": member.entry_index,
        "name": member.display_name,
        "size": member.uncompressed_size,
        "compressedSize": member.compressed_size,
        "isDir": member.is_dir,
        "encrypted": member.is_encrypted,
        "isAes": member.is_aes,
        "zipSlip": member.is_zip_slip,
        "risky": member.is_risky_ext,
        "symlink": member.is_symlink,
    })
}

fn base64_encode(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}
