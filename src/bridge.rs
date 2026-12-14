use crate::extractor::{
    apply_encoding_to_job, compute_destination_dir, dispose_job_sources, extract_job_single,
    inspect_job, DestinationPolicy,
};
use crate::grouper::{auto_solve_job_order, group_paths_into_jobs, verify_job_part_order};
use crate::history::HistoryStore;
use crate::i18n::{detect_system_locale, resolve_locale, t, translations};
use crate::models::{
    cover_format_of, has_legacy_encoding, history_disguise_key, is_disguised, ui_error_from_engine,
    ui_msg, ArchiveJob, EngineSettings, APP_VERSION, PW_ENTERED, PW_FORUM,
};
use crate::sevenz::find_seven_zip;
use crate::vault::{extract_passwords_from_text, PasswordVault};
use crate::win32::reveal_in_explorer;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

pub trait UiHost: Send + Sync {
    fn emit(&self, event: &str, payload: Value);
    fn set_mini_orb(&self, enabled: bool);
    fn set_dark_titlebar(&self, _dark: bool) {}
    fn pick_files(&self, title: &str) -> Vec<PathBuf>;
    fn pick_folder(&self, title: &str) -> Option<PathBuf>;
    fn pick_seven_zip_file(&self, title: &str) -> Option<PathBuf>;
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

struct BridgeState {
    settings: EngineSettings,
    settings_path: PathBuf,
    vault: PasswordVault,
    history: HistoryStore,
    jobs: Vec<ArchiveJob>,
    extracting: bool,
    mini_orb: bool,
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

        Arc::new(Self {
            state: Mutex::new(BridgeState {
                settings,
                settings_path,
                vault,
                history,
                jobs: Vec::new(),
                extracting: false,
                mini_orb: false,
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

    fn save_settings(st: &BridgeState) {
        if let Ok(data) = serde_json::to_vec_pretty(&st.settings) {
            let tmp = st.settings_path.with_extension("json.tmp");
            if fs::write(&tmp, data).is_ok() {
                let _ = fs::rename(&tmp, &st.settings_path).or_else(|_| {
                    let _ = fs::remove_file(&st.settings_path);
                    fs::rename(&tmp, &st.settings_path)
                });
            }
        }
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
        })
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

        json!({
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
        })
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
        }

        if emit_event {
            self.emit(
                "state_changed",
                json!({ "added": added_ids.len(), "dupes": dupe_count }),
            );
        }
        if !auto_ids.is_empty() {
            let _ = self.extract_jobs_async(auto_ids, false);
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
        (ok, Self::build_bootstrap_state(&st, false))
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
    ) -> (usize, usize, Vec<String>) {
        let mut extracted = 0usize;
        let mut followups_added = 0usize;
        let mut errors = Vec::new();

        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.extracting = true;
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
                (j.clone(), st.settings.clone(), data_dir)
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
        }

        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.extracting = false;
        }
        (extracted, followups_added, errors)
    }

    pub fn extract_jobs_async(
        self: &Arc<Self>,
        job_ids: Vec<String>,
        pick_destination: bool,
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
            Self::build_bootstrap_state(&st, false)
        };

        let this = Arc::clone(self);
        std::thread::Builder::new()
            .name("UnveilExtract".to_string())
            .spawn(move || {
                let (extracted, followups, errors) =
                    this.extract_jobs_sync(&job_ids, override_root.as_deref());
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
            (st.mini_orb, Self::build_bootstrap_state(&st, reveal_vault))
        };
        // Non-blocking message post to the native event loop.
        self.host().set_mini_orb(next);
        json!({ "ok": true, "miniOrb": next, "state": state })
    }

    pub fn update_settings(&self, patch: &serde_json::Map<String, Value>) -> Value {
        let (watch_changed, watch_cfg, theme_dark_change, state) = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let old_theme = st.settings.theme.clone();
            let old_watch = (
                st.settings.watch_enabled,
                st.settings.watch_dir.clone(),
                st.settings.watch_debounce_sec,
            );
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
            s.normalize();
            let new_watch = (s.watch_enabled, s.watch_dir.clone(), s.watch_debounce_sec);
            let theme_changed = (s.theme != old_theme).then(|| s.theme == "dark");
            let reinspect = [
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
            Self::save_settings(&st);
            (
                old_watch != new_watch,
                new_watch,
                theme_changed,
                Self::build_bootstrap_state(&st, false),
            )
        };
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
            "get_bootstrap_state" => Ok(self.get_bootstrap_state(arg_bool(0))),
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
                Ok(json!({
                    "ok": ok,
                    "state": Self::build_bootstrap_state(&st, false),
                }))
            }
            "remove_job" => {
                let jid = arg_str(0);
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                st.jobs.retain(|j| j.job_id != jid);
                Ok(Self::build_bootstrap_state(&st, false))
            }
            "clear_queue" => {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                st.jobs.retain(|j| j.status == "extracting");
                Ok(Self::build_bootstrap_state(&st, false))
            }
            "set_job_encoding" => {
                let jid = arg_str(0);
                let enc = arg_str(1);
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let cfg = st.settings.clone();
                if let Some(job) = st.jobs.iter_mut().find(|j| j.job_id == jid) {
                    apply_encoding_to_job(job, &enc, &cfg);
                }
                Ok(Self::build_bootstrap_state(&st, false))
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
                Ok(Self::build_bootstrap_state(&st, false))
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
                    "state": Self::build_bootstrap_state(&st, false),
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
                    "state": Self::build_bootstrap_state(&st, false),
                }))
            }
            "retest_locked_jobs" => {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let unlocked = Self::retest_locked_internal(&mut st, &[]);
                Ok(json!({
                    "unlocked": unlocked,
                    "state": Self::build_bootstrap_state(&st, false),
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
                Ok(self.extract_jobs_async(ids, arg_bool(1)))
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
                Ok(json!({
                    "ok": ok,
                    "unlocked": unlocked,
                    "state": Self::build_bootstrap_state(&st, reveal),
                }))
            }
            "toggle_pin_password" => {
                let id = arg_str(0);
                let reveal = arg_bool(1);
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                st.vault.toggle_pin(&id);
                Ok(Self::build_bootstrap_state(&st, reveal))
            }
            "delete_password" => {
                let id = arg_str(0);
                let reveal = arg_bool(1);
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                st.vault.remove(&id);
                Ok(Self::build_bootstrap_state(&st, reveal))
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
                Ok(json!({
                    "ok": res.is_ok(),
                    "error": res.err(),
                    "state": Self::build_bootstrap_state(&st, reveal),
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
                Ok(json!({
                    "ok": ok,
                    "unlocked": unlocked,
                    "state": Self::build_bootstrap_state(&st, reveal),
                }))
            }
            "undo_history" => {
                let id = arg_str(0);
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let (ok, removed, rec) = st.history.undo(&id);
                let sources_deleted = rec.as_ref().is_some_and(|r| r.sources_deleted);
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
                } else {
                    None
                };
                Ok(json!({
                    "ok": ok,
                    "removed": removed,
                    "title": title,
                    "reason": reason,
                    "state": Self::build_bootstrap_state(&st, false),
                }))
            }
            "clear_history" => {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                st.history.clear();
                Ok(Self::build_bootstrap_state(&st, false))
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
}
