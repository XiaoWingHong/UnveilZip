use serde::{Deserialize, Serialize};
use std::path::PathBuf;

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
        }
    }
}

impl EngineSettings {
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
    pub eocd_disk_number: u32,
    pub eocd_cd_start_disk: u32,
    pub eocd_total_entries: u32,
    pub seven_zip_expected_total: Option<u64>,
    pub rar_is_volume: bool,
    pub rar_volume_number: Option<u32>,
    pub host_url: Option<String>,
    pub motw_raw: Option<String>,
    pub motw_zone_label: String,
}

#[derive(Debug, Clone)]
pub struct ArchiveMember {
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NestedLayerReport {
    pub depth: u32,
    pub title: String,
    pub kind: String,
    pub archive_format: String,
    pub parts_count: usize,
    pub status: String,
    pub detail: String,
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
    pub status_detail: String,
    pub order_confidence: String, // high | medium | manual | incomplete
    pub header_encrypted: bool,
    pub matched_password: Option<String>,
    pub matched_password_label: Option<String>,
    pub detected_encoding: String,
    pub selected_encoding: String,
    pub members: Vec<ArchiveMember>,
    pub warnings: Vec<String>,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryRecord {
    pub record_id: String,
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
    pub status: String,
    pub created_utc: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct HexWindow {
    pub base: u64,
    pub bytes: Vec<u8>,
}

pub fn disguise_label(job: &ArchiveJob) -> String {
    let fmt = job.archive_format.as_deref().unwrap_or("").to_uppercase();
    if fmt.is_empty() {
        let ext = job
            .parts
            .first()
            .map(|p| {
                if p.claimed_ext.is_empty() {
                    "FILE".to_string()
                } else {
                    p.claimed_ext.to_uppercase()
                }
            })
            .unwrap_or_else(|| "FILE".to_string());
        return format!("{ext} (Not archive)");
    }
    if job.kind == "raw_split" {
        return format!("{}-Part Split → {fmt}", job.parts.len());
    }
    if job.kind == "multi_disk" {
        return format!("{}-Disk Spanned → {fmt}", job.parts.len());
    }
    if job.kind == "rar_volume" {
        return format!("{}-Vol → {fmt}", job.parts.len());
    }
    if job.kind == "polyglot" {
        let cover = job
            .parts
            .first()
            .and_then(|p| p.cover_format.clone())
            .unwrap_or_else(|| "FILE".to_string());
        return format!("{cover} + {fmt} (Polyglot)");
    }
    let ext = job
        .parts
        .first()
        .map(|p| {
            if p.claimed_ext.is_empty() {
                "NONE".to_string()
            } else {
                p.claimed_ext.to_uppercase()
            }
        })
        .unwrap_or_else(|| "NONE".to_string());
    if job.missing_pk_prefix {
        return format!("{ext} → {fmt} (+PK)");
    }
    if job.header_encrypted {
        return format!("{ext} → {fmt} (-mhe)");
    }
    format!("{ext} → {fmt}")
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
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];
