use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

pub const PW_ENTERED: &str = "pwSource.entered";
pub const PW_FORUM: &str = "pwSource.forum";
pub const PW_OUTER: &str = "pwSource.outer";
pub const PW_SAVED: &str = "pwSource.saved";

pub const APP_NAME: &str = "UnveilZip";
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct EngineSettings {
    pub language: String,    // auto | en_US | zh_CN | zh_TW
    pub theme: String,       // light | dark
    pub output_mode: String, // sibling_smart | always_folder | fixed
    pub fixed_output_dir: String,
    pub default_encoding: String, // auto | utf-8 | big5 | gb18030 | shift_jis | euc_kr | cp437
    pub auto_extract_safe: bool,
    pub extract_nested: bool,
    pub max_nested_depth: u32,
    pub cleanup_intermediate_nested: bool,
    pub recycle_sources: bool,
    pub delete_sources_permanently: bool,
    pub max_polyglot_scan_mb: u64,
    pub block_zip_slip: bool,
    pub warn_executables: bool,
    pub preserve_motw: bool,
    pub max_compression_ratio: f64,
    pub max_total_uncompressed_bytes: u64,
    pub min_ratio_check_bytes: u64,
    pub vault_lock_mode: String, // dpapi_silent | passphrase
    pub watch_enabled: bool,
    pub watch_dir: String,
    pub watch_debounce_sec: f64,
    pub seven_zip_path: String,
    pub rar_path: String,
    pub par2_path: String,
    pub default_recipe_id: String,
    pub orb_drop_mode: String,
    pub copy_share_card_on_shell_pack: bool,
    pub show_shell_pack_done_toast: bool,
}

impl Default for EngineSettings {
    fn default() -> Self {
        Self {
            language: "auto".to_string(),
            theme: "light".to_string(),
            output_mode: "sibling_smart".to_string(),
            fixed_output_dir: String::new(),
            default_encoding: "auto".to_string(),
            auto_extract_safe: false,
            extract_nested: true,
            max_nested_depth: 5,
            cleanup_intermediate_nested: true,
            recycle_sources: false,
            delete_sources_permanently: false,
            max_polyglot_scan_mb: 8,
            block_zip_slip: true,
            warn_executables: true,
            preserve_motw: true,
            max_compression_ratio: 100.0,
            max_total_uncompressed_bytes: 16 * 1024 * 1024 * 1024,
            min_ratio_check_bytes: 10 * 1024 * 1024,
            vault_lock_mode: "dpapi_silent".to_string(),
            watch_enabled: false,
            watch_dir: String::new(),
            watch_debounce_sec: 3.0,
            seven_zip_path: String::new(),
            rar_path: String::new(),
            par2_path: String::new(),
            default_recipe_id: "standard-zip".to_string(),
            orb_drop_mode: "auto".to_string(),
            copy_share_card_on_shell_pack: false,
            show_shell_pack_done_toast: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceDisposal {
    Keep,
    Recycle,
    DeletePermanently,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SourceDisposalOutcome {
    pub recycled: bool,
    pub all_deleted: bool,
    pub any_deleted: bool,
}

impl EngineSettings {
    /// Recycle Bin wins when both disposal flags are set, because it is reversible.
    pub fn normalize(&mut self) {
        if self.recycle_sources && self.delete_sources_permanently {
            self.delete_sources_permanently = false;
        }
        if !matches!(self.orb_drop_mode.as_str(), "auto" | "unveil" | "pack") {
            self.orb_drop_mode = "auto".to_string();
        }
    }

    pub fn source_disposal(&self) -> SourceDisposal {
        if self.recycle_sources {
            SourceDisposal::Recycle
        } else if self.delete_sources_permanently {
            SourceDisposal::DeletePermanently
        } else {
            SourceDisposal::Keep
        }
    }

    pub fn max_polyglot_scan_bytes(&self) -> u64 {
        self.max_polyglot_scan_mb.max(1) * 1024 * 1024
    }
}

#[derive(Debug, Clone)]
pub struct FileProbe {
    pub path: PathBuf,
    pub size: u64,
    pub claimed_ext: String,
    pub mtime: f64,
    pub quick_hash: String,
    pub cover_format: Option<String>,
    pub detected_format: Option<String>,
    pub archive_offset: u64,
    pub is_polyglot: bool,
    pub missing_pk_prefix: bool,
    pub has_zip_eocd: bool,
    pub eocd_file_offset: Option<u64>,
    pub eocd_cd_size: Option<u64>,
    pub eocd_cd_offset: Option<u64>,
    pub eocd_zip64_offset: Option<u64>,
    pub eocd_disk_number: u32,
    pub eocd_cd_start_disk: u32,
    pub seven_zip_expected_total: Option<u64>,
    pub rar_is_volume: bool,
    pub rar_volume_number: Option<u32>,
    pub host_url: Option<String>,
    pub motw_raw: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ArchiveMember {
    pub entry_index: usize,
    pub raw_name_bytes: Vec<u8>,
    pub display_name: String,
    pub utf8_flag: bool,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub is_dir: bool,
    pub is_encrypted: bool,
    pub is_aes: bool,
    pub is_zip_slip: bool,
    pub is_risky_ext: bool,
    pub is_symlink: bool,
}

/// One archive entry chosen for a partial extract.
///
/// `entry_index` is the index in the archive, not the position in
/// `ArchiveJob::members`. `build_members` skips anti-items, so those two
/// numbers differ as soon as an anti-item is present.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemberSelector {
    pub entry_index: usize,
}

pub fn member_is_selected(selected: Option<&[MemberSelector]>, entry_index: usize) -> bool {
    selected
        .map(|list| list.iter().any(|item| item.entry_index == entry_index))
        .unwrap_or(true)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct UiMessage {
    #[serde(default)]
    pub key: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub vars: BTreeMap<String, String>,
}

impl UiMessage {
    pub fn new(key: &str) -> Self {
        Self {
            key: key.to_string(),
            vars: BTreeMap::new(),
        }
    }

    pub fn var(mut self, key: impl Into<String>, value: impl ToString) -> Self {
        self.vars.insert(key.into(), value.to_string());
        self
    }
}

pub fn ui_msg(key: &str) -> UiMessage {
    UiMessage::new(key)
}

/// One observation from a running extract. Percent is 0–100.
/// `indeterminate` keeps a bar in its marquee state while an external tool
/// has not reported a byte count yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractProgress {
    pub percent: u8,
    pub current_entry: String,
    pub completed_entries: usize,
    pub total_entries: usize,
    pub written_bytes: u64,
    pub total_bytes: u64,
    pub indeterminate: bool,
    pub stage_label: Option<String>,
    pub stage_index: Option<u8>,
    pub stage_total: Option<u8>,
}

impl ExtractProgress {
    pub fn idle() -> Self {
        Self {
            percent: 0,
            current_entry: String::new(),
            completed_entries: 0,
            total_entries: 0,
            written_bytes: 0,
            total_bytes: 0,
            indeterminate: false,
            stage_label: None,
            stage_index: None,
            stage_total: None,
        }
    }
}

/// UI progress gate. At most about ten updates a second, and the sample that
/// is published always carries the latest percent. 100% is never dropped.
/// A change into or out of the indeterminate marquee is never dropped, so an
/// external 7z sample that arrives inside the window still reaches the bar.
#[derive(Debug)]
pub struct ProgressGate {
    last_at: Option<Instant>,
    last_indeterminate: Option<bool>,
}

impl ProgressGate {
    pub fn new() -> Self {
        Self {
            last_at: None,
            last_indeterminate: None,
        }
    }

    pub fn allow(&mut self, progress: &ExtractProgress) -> bool {
        let now = Instant::now();
        let due = self
            .last_at
            .map(|at| now.saturating_duration_since(at) >= Duration::from_millis(100))
            .unwrap_or(true);
        let mode_changed = self.last_indeterminate != Some(progress.indeterminate);
        if progress.percent == 100 || due || mode_changed {
            self.last_at = Some(now);
            self.last_indeterminate = Some(progress.indeterminate);
            true
        } else {
            false
        }
    }
}

impl Default for ProgressGate {
    fn default() -> Self {
        Self::new()
    }
}

/// Cancel is a user stop, not an engine failure. Callers must not show it as a failure dialog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtractError {
    Cancelled,
    Engine(String),
}

impl ExtractError {
    pub fn engine(msg: impl Into<String>) -> Self {
        Self::Engine(msg.into())
    }

    pub fn message(&self) -> &str {
        match self {
            Self::Cancelled => "cancelled",
            Self::Engine(msg) => msg,
        }
    }
}

pub fn ui_error_from_engine(raw: &str) -> UiMessage {
    let l = raw.to_ascii_lowercase();
    if l.contains("password") || l.contains("decrypt") {
        return ui_msg("msg.wrongPassword");
    }
    if l.contains("bomb")
        || l.contains("ratio")
        || l.contains("exceeds")
        || l.contains("byte limit")
        || l.contains("safety ceiling")
    {
        return ui_msg("msg.bombAborted");
    }
    if l.contains("codec")
        || l.contains("not configured")
        || l.contains("install 7-zip")
        || (l.contains("7z.exe") && (l.contains("configur") || l.contains("set ")))
    {
        return ui_msg("msg.needSevenZip");
    }
    if l.contains("could not open")
        || l.contains("failed to open")
        || l.contains("could not parse")
        || l.contains("inspection failed")
    {
        return ui_msg("msg.openFailed");
    }
    ui_msg("msg.extractFailed")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NestedLayerReport {
    pub depth: u32,
    pub title: String,
    pub kind: String,
    pub archive_format: String,
    pub parts_count: usize,
    pub status: String,
    #[serde(default)]
    pub message: UiMessage,
    pub matched_password_label: Option<String>,
    pub output_dir: Option<String>,
    pub cleaned_intermediate: bool,
}

#[derive(Debug, Clone)]
pub struct ArchiveJob {
    pub job_id: String,
    pub title: String,
    pub parts: Vec<FileProbe>,
    pub archive_format: Option<String>,
    pub archive_offset: u64,
    pub total_bytes: u64,
    pub expected_total_bytes: Option<u64>,
    pub kind: String, // single | polyglot | raw_split | multi_disk | rar_volume | skipped
    pub missing_pk_prefix: bool,
    pub status: String, // ready | locked | needs_order | incomplete | warning | skipped | error | extracting | done
    pub status_message: UiMessage,
    pub order_confidence: String, // high | medium | manual | incomplete
    pub header_encrypted: bool,
    pub matched_password: Option<String>,
    pub matched_password_label: Option<String>,
    pub detected_encoding: String,
    pub selected_encoding: String,
    pub members: Vec<ArchiveMember>,
    pub warning_messages: Vec<UiMessage>,
    pub output_dir: Option<String>,
    pub created_paths: Vec<String>,
    pub progress: u8,
    pub depth: u32,
    pub parent_title: Option<String>,
    pub backend: String, // zip | sevenz_builtin | 7z
    pub nested_reports: Vec<NestedLayerReport>,
    pub followup_jobs: Vec<ArchiveJob>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultEntry {
    pub entry_id: String,
    pub label: String,
    pub secret: String,
    pub tags: Vec<String>,
    pub pinned: bool,
    pub hit_count: u64,
    pub last_used_utc: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileDigest {
    pub path: String,
    pub size: u64,
    pub sha256: String,
}

fn default_history_kind() -> String {
    "extract".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryRecord {
    pub record_id: String,
    #[serde(default = "default_history_kind")]
    pub kind: String,
    #[serde(default)]
    pub recipe_id: Option<String>,
    pub job_id: String,
    pub title: String,
    pub disguise_label: String,
    pub archive_format: String,
    pub output_dir: String,
    pub source_paths: Vec<String>,
    pub created_paths: Vec<String>,
    pub password_label: String,
    pub nested_layers: Vec<NestedLayerReport>,
    pub blocked_count: usize,
    pub motw_preserved: bool,
    pub sources_recycled: bool,
    #[serde(default)]
    pub sources_deleted: bool,
    #[serde(default)]
    pub overwrote_existing: bool,
    #[serde(default)]
    pub created_digests: Vec<FileDigest>,
    /// Files left in place because their bytes no longer match the pack record.
    #[serde(default)]
    pub undo_skipped: usize,
    pub status: String,
    pub created_utc: String,
}

pub fn extension_matches_archive(ext: &str, fmt: &str) -> bool {
    let ext = ext.trim_start_matches('.').to_ascii_lowercase();
    match fmt {
        "zip" => matches!(ext.as_str(), "zip" | "zipx"),
        "7z" => ext == "7z",
        "rar4" | "rar5" | "rar" => matches!(ext.as_str(), "rar" | "cbr"),
        "gzip" => matches!(ext.as_str(), "gz" | "gzip" | "tgz" | "tar.gz"),
        "bzip2" => matches!(ext.as_str(), "bz2" | "bzip2" | "tbz" | "tbz2" | "tar.bz2"),
        "xz" => matches!(ext.as_str(), "xz" | "txz" | "tar.xz"),
        "zstd" => matches!(ext.as_str(), "zst" | "zstd" | "tzst" | "tar.zst"),
        "tar" => ext == "tar",
        _ => false,
    }
}

fn is_split_suffix(ext: &str) -> bool {
    let ext = ext.trim_start_matches('.').to_ascii_lowercase();
    if !ext.is_empty() && ext.chars().all(|c| c.is_ascii_digit()) {
        return true;
    }
    (ext.starts_with('r') || ext.starts_with('z'))
        && ext.len() > 1
        && ext[1..].chars().all(|c| c.is_ascii_digit())
}

pub fn is_disguised(job: &ArchiveJob) -> bool {
    if job.kind == "polyglot" || job.kind == "skipped" || job.archive_format.is_none() {
        return false;
    }
    let ext = job
        .parts
        .first()
        .map(|p| p.claimed_ext.clone())
        .unwrap_or_default();
    if ext.is_empty() || is_split_suffix(&ext) {
        return false;
    }
    !extension_matches_archive(&ext, job.archive_format.as_deref().unwrap_or(""))
}

pub fn has_legacy_encoding(job: &ArchiveJob) -> bool {
    job.members
        .iter()
        .any(|m| !m.utf8_flag && m.raw_name_bytes.iter().any(|&b| b >= 0x80))
}

pub fn cover_format_of(job: &ArchiveJob) -> Option<String> {
    job.parts.first().and_then(|p| p.cover_format.clone())
}

pub fn history_disguise_key(job: &ArchiveJob) -> String {
    if job.kind == "polyglot" {
        "queue.tagHidden".to_string()
    } else if is_disguised(job) {
        "queue.tagRenamed".to_string()
    } else {
        String::new()
    }
}

pub fn new_id(prefix: &str) -> String {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    let v: u64 = rng.gen();
    format!("{prefix}_{v:012x}")
}

pub fn utc_now_str() -> String {
    chrono::Utc::now()
        .format("%Y-%m-%d %H:%M:%S UTC")
        .to_string()
}

pub const RISKY_EXTENSIONS: &[&str] = &[
    ".exe", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse", ".wsf", ".wsh", ".scr", ".com",
    ".pif", ".lnk", ".hta", ".dll", ".reg", ".inf", ".cpl", ".msc",
];

pub const WINDOWS_RESERVED_STEMS: &[&str] = &[
    "CON",
    "PRN",
    "AUX",
    "NUL",
    "COM1",
    "COM2",
    "COM3",
    "COM4",
    "COM5",
    "COM6",
    "COM7",
    "COM8",
    "COM9",
    "LPT1",
    "LPT2",
    "LPT3",
    "LPT4",
    "LPT5",
    "LPT6",
    "LPT7",
    "LPT8",
    "LPT9",
    // Windows also opens COM¹/²/³ and LPT¹/²/³ (U+00B9, U+00B2, U+00B3).
    "COM\u{00B9}",
    "COM\u{00B2}",
    "COM\u{00B3}",
    "LPT\u{00B9}",
    "LPT\u{00B2}",
    "LPT\u{00B3}",
];

/// Spaces Windows ignores when it decides a file stem is a DOS device.
const WINDOWS_DEVICE_SPACES: [char; 3] = [' ', '\u{00A0}', '\u{3000}'];

fn trim_end_device_spaces(name: &str) -> &str {
    let mut end = name.len();
    while end > 0 {
        let Some(ch) = name[..end].chars().next_back() else {
            break;
        };
        if WINDOWS_DEVICE_SPACES.contains(&ch) {
            end -= ch.len_utf8();
            continue;
        }
        break;
    }
    &name[..end]
}

/// `CON`, `CON .txt`, `CON` plus NBSP or ideographic space, `com²`, and the other
/// reserved stems. The stem is the text before the first dot, with those spaces
/// removed and ASCII case folded. Callers prefix a match so the stored name is
/// not the device.
pub fn is_windows_device_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or("");
    let stem = trim_end_device_spaces(stem);
    if stem.is_empty() {
        return false;
    }
    let folded = stem.to_ascii_uppercase();
    WINDOWS_RESERVED_STEMS
        .iter()
        .any(|reserved| *reserved == folded)
}

#[cfg(test)]
mod tests {
    use super::{ExtractProgress, ProgressGate};

    #[test]
    fn zero_percent_then_indeterminate_is_allowed() {
        let mut gate = ProgressGate::new();
        let zero = ExtractProgress::idle();
        assert_eq!(zero.percent, 0);
        assert!(!zero.indeterminate);
        assert!(gate.allow(&zero));
        let mut marquee = ExtractProgress::idle();
        marquee.indeterminate = true;
        assert!(gate.allow(&marquee));
        assert!(!gate.allow(&marquee));
    }
}
