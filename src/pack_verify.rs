use crate::detector::{carrier_scan_start, mp4_carrier_rejected, probe_file};
use crate::ext_archivers::{find_par2, find_rar};
use crate::extractor::{clean_output_stem, inspect_job};
use crate::grouper::group_paths_into_jobs;
use crate::models::{ui_msg, EngineSettings, FileDigest, UiMessage};
use crate::recipes::{
    output_name_ok, rename_token_ok, CompressionLevel, PackFormat, PasswordPolicy, Recipe,
    RecipeStage, RenamePattern, SplitMode,
};
use crate::sevenz::{find_seven_zip, BUILTIN_7Z_SUPPORTS_MHE};
use crate::vault::{extract_passwords_from_text, PasswordVault, VaultResolveError};
use crate::win32::{available_disk_bytes, is_file_locked};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiagSeverity {
    Error,
    Warning,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuickFix {
    SetLevelStore,
    SwitchToSequential,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StageDiagnostic {
    pub stage_index: Option<u8>,
    pub severity: DiagSeverity,
    pub code: &'static str,
    pub message: UiMessage,
    pub quick_fix: Option<QuickFix>,
}

impl StageDiagnostic {
    fn error(index: Option<u8>, code: &'static str) -> Self {
        Self {
            stage_index: index,
            severity: DiagSeverity::Error,
            code,
            message: ui_msg(code),
            quick_fix: None,
        }
    }

    fn warn(index: Option<u8>, code: &'static str, fix: Option<QuickFix>) -> Self {
        Self {
            stage_index: index,
            severity: DiagSeverity::Warning,
            code,
            message: ui_msg(code),
            quick_fix: fix,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartMode {
    FullPipeline,
    ReMaskOnly,
}

pub struct ValidateCtx<'a> {
    pub start_mode: StartMode,
    pub payload_format: Option<PackFormat>,
    pub vault: Option<&'a PasswordVault>,
    pub settings: &'a EngineSettings,
    pub carrier_path: Option<&'a Path>,
    pub input_risky: bool,
}

impl<'a> ValidateCtx<'a> {
    pub fn bare(settings: &'a EngineSettings) -> Self {
        Self {
            start_mode: StartMode::FullPipeline,
            payload_format: None,
            vault: None,
            settings,
            carrier_path: None,
            input_risky: false,
        }
    }
}

pub fn validate_recipe(recipe: &Recipe, ctx: &ValidateCtx<'_>) -> Vec<StageDiagnostic> {
    let mut out = Vec::new();
    let enabled: Vec<(usize, &RecipeStage)> = recipe
        .stages
        .iter()
        .enumerate()
        .filter(|(_, s)| s.enabled())
        .collect();
    if enabled.is_empty() || recipe.stages.len() > 12 {
        out.push(StageDiagnostic::error(None, "pack.noStages"));
        return out;
    }
    if recipe.id.trim().is_empty() {
        out.push(StageDiagnostic::error(None, "pack.missingRecipe"));
    } else if !crate::recipes::valid_slug(&recipe.id) {
        out.push(StageDiagnostic::error(None, "pack.invalidRecipe"));
    }
    if ctx.start_mode == StartMode::ReMaskOnly {
        let payload = ctx.payload_format;
        if !matches!(payload, Some(PackFormat::Zip | PackFormat::SevenZ)) {
            out.push(StageDiagnostic::error(None, "pack.remaskPayload"));
        }
        let transforms = enabled
            .iter()
            .filter(|(_, s)| !matches!(s, RecipeStage::Compress { .. }))
            .count();
        if transforms == 0 {
            out.push(StageDiagnostic::error(None, "pack.remaskEmpty"));
        }
    }

    let mut saw_compress = false;
    let mut compress_above_store = false;
    for (idx, stage) in &enabled {
        let index = Some(*idx as u8);
        match stage {
            RecipeStage::Compress {
                format,
                level,
                encrypt_headers,
                ..
            } => {
                if saw_compress && *level != CompressionLevel::Store {
                    out.push(StageDiagnostic::warn(
                        index,
                        "pack.outerNotStore",
                        Some(QuickFix::SetLevelStore),
                    ));
                }
                if *level != CompressionLevel::Store {
                    compress_above_store = true;
                }
                saw_compress = true;
                if *encrypt_headers
                    && matches!(format, PackFormat::SevenZ | PackFormat::Rar)
                    && matches!(recipe.password_policy, PasswordPolicy::None)
                {
                    out.push(StageDiagnostic::error(index, "pack.headersNeedPassword"));
                }
                if *format == PackFormat::Rar && find_rar(&ctx.settings.rar_path).is_none() {
                    out.push(StageDiagnostic::error(index, "pack.missingRar"));
                }
                if *encrypt_headers
                    && *format == PackFormat::SevenZ
                    && !BUILTIN_7Z_SUPPORTS_MHE
                    && find_seven_zip(&ctx.settings.seven_zip_path).is_none()
                {
                    out.push(StageDiagnostic::error(index, "pack.missing7z"));
                }
            }
            RecipeStage::Split { mode, .. } => {
                let format = layer_format(recipe, *idx, ctx);
                match mode {
                    SplitMode::RawBytes { bytes } if *bytes < 65_536 => {
                        out.push(StageDiagnostic::error(index, "pack.partTooSmall"));
                    }
                    SplitMode::RawPartCount { count } if !(2..=999).contains(count) => {
                        out.push(StageDiagnostic::error(index, "pack.partCount"));
                    }
                    SplitMode::RawBytes { .. } | SplitMode::RawPartCount { .. }
                        if format == Some(PackFormat::Rar) =>
                    {
                        out.push(StageDiagnostic::error(index, "pack.rawSplitRar"));
                    }
                    SplitMode::RarVolumes { .. } if format != Some(PackFormat::Rar) => {
                        out.push(StageDiagnostic::error(index, "pack.rarVolumes"));
                    }
                    _ => {}
                }
            }
            RecipeStage::Rename {
                pattern, suffix, ..
            } => {
                if let RenamePattern::Sequential { prefix, .. } = pattern {
                    if !rename_token_ok(prefix) {
                        out.push(StageDiagnostic::error(index, "pack.renameToken"));
                    }
                }
                if let Some(suffix) = suffix {
                    if !rename_token_ok(suffix) {
                        out.push(StageDiagnostic::error(index, "pack.renameToken"));
                    }
                }
                let sample = sample_output_name(pattern, suffix.as_deref());
                if !output_name_ok(&sample) {
                    out.push(StageDiagnostic::error(index, "pack.deviceName"));
                }
                let width = split_name_width(recipe, *idx, ctx);
                let names = projected_names(pattern, suffix.as_deref(), width);
                if names.iter().any(|name| !output_name_ok(name)) {
                    out.push(StageDiagnostic::error(index, "pack.deviceName"));
                }
                let mut seen = std::collections::HashSet::new();
                if names
                    .into_iter()
                    .any(|name| !seen.insert(name.to_lowercase()))
                {
                    out.push(StageDiagnostic::error(index, "pack.duplicateName"));
                }
                if layer_has_rar_volumes(recipe, *idx, ctx)
                    && (!matches!(pattern, RenamePattern::KeepStem) || suffix.is_some())
                {
                    out.push(StageDiagnostic::error(index, "pack.renameRarVolumes"));
                }
                if matches!(
                    pattern,
                    RenamePattern::RandomHex { .. } | RenamePattern::Uuid
                ) && !already_sequential(recipe)
                {
                    out.push(StageDiagnostic::warn(
                        index,
                        "pack.switchSequential",
                        Some(QuickFix::SwitchToSequential),
                    ));
                }
            }
            RecipeStage::StripPk { .. } => {
                if layer_format(recipe, *idx, ctx) != Some(PackFormat::Zip) {
                    out.push(StageDiagnostic::error(index, "pack.stripPkZip"));
                }
                if layer_has(recipe, *idx, ctx, |s| {
                    matches!(
                        s,
                        RecipeStage::CarrierPrepend { .. } | RecipeStage::Split { .. }
                    )
                }) {
                    out.push(StageDiagnostic::error(index, "pack.stripPkSplit"));
                }
            }
            RecipeStage::CarrierPrepend { carrier_path, .. } => {
                let format = layer_format(recipe, *idx, ctx);
                let raw_split = layer_has(recipe, *idx, ctx, |s| {
                    matches!(
                        s,
                        RecipeStage::Split {
                            mode: SplitMode::RawBytes { .. } | SplitMode::RawPartCount { .. },
                            ..
                        }
                    )
                });
                let path = ctx
                    .carrier_path
                    .map(|p| p.to_path_buf())
                    .filter(|p| !p.as_os_str().is_empty())
                    .or_else(|| {
                        if carrier_path.is_empty() {
                            None
                        } else {
                            Some(PathBuf::from(carrier_path))
                        }
                    });
                let Some(path) = path else {
                    if matches!(format, Some(PackFormat::Rar)) || raw_split {
                        out.push(StageDiagnostic::error(index, "pack.carrierMissing"));
                    } else {
                        out.push(StageDiagnostic::warn(index, "pack.carrierMissing", None));
                    }
                    continue;
                };
                if mp4_carrier_rejected(&path) {
                    out.push(StageDiagnostic::error(index, "pack.carrierUnbounded"));
                    continue;
                }
                let recognized = carrier_scan_start(&path, ctx.settings.max_polyglot_scan_bytes());
                if recognized.is_none() && (format == Some(PackFormat::Rar) || raw_split) {
                    out.push(StageDiagnostic::error(index, "pack.carrierUnrecognized"));
                } else if recognized.is_none() {
                    out.push(StageDiagnostic::warn(
                        index,
                        "pack.carrierUnrecognized",
                        None,
                    ));
                }
                if ctx.input_risky {
                    out.push(StageDiagnostic::warn(index, "pack.riskyCarrier", None));
                }
            }
            RecipeStage::RandomZipComment { byte_len, .. } => {
                if layer_format(recipe, *idx, ctx) != Some(PackFormat::Zip) {
                    out.push(StageDiagnostic::error(index, "pack.commentZip"));
                }
                if !(1..=256).contains(byte_len) {
                    out.push(StageDiagnostic::error(index, "pack.commentLen"));
                }
            }
            RecipeStage::ParityPar2 { redundancy_pct, .. } => {
                if *idx + 1 != recipe.stages.len()
                    && recipe.stages[*idx + 1..].iter().any(|s| s.enabled())
                {
                    out.push(StageDiagnostic::error(index, "pack.par2Order"));
                }
                if !(1..=50).contains(redundancy_pct) {
                    out.push(StageDiagnostic::error(index, "pack.par2Pct"));
                }
                if find_par2(&ctx.settings.par2_path).is_none() {
                    out.push(StageDiagnostic::error(index, "pack.missingPar2"));
                }
            }
        }
    }
    let _ = compress_above_store;

    match &recipe.password_policy {
        PasswordPolicy::VaultEntry { id } => match ctx.vault {
            Some(vault) => match vault.resolve_entry(id) {
                Err(VaultResolveError::Locked) => {
                    out.push(StageDiagnostic::error(None, "pack.vaultLocked"));
                }
                Err(VaultResolveError::Missing) => {
                    out.push(StageDiagnostic::error(None, "pack.vaultMissing"));
                }
                Err(VaultResolveError::Empty) => {
                    out.push(StageDiagnostic::error(None, "pack.vaultEmpty"));
                }
                Ok(_) => {}
            },
            None => out.push(StageDiagnostic::error(None, "pack.vaultMissing")),
        },
        PasswordPolicy::GenerateAndSave { .. } => {
            if ctx.vault.is_some_and(|v| v.is_locked) || ctx.vault.is_none() {
                out.push(StageDiagnostic::error(None, "pack.vaultLocked"));
            }
        }
        PasswordPolicy::None | PasswordPolicy::PromptEachTime => {}
    }
    if matches!(recipe.password_policy, PasswordPolicy::None)
        && enabled.iter().any(|(_, s)| {
            matches!(
                s,
                RecipeStage::CarrierPrepend { .. }
                    | RecipeStage::StripPk { .. }
                    | RecipeStage::Rename { .. }
            )
        })
    {
        out.push(StageDiagnostic::warn(None, "pack.disguiseNoPassword", None));
    }
    out
}

fn enabled_compress(stage: &RecipeStage) -> bool {
    matches!(stage, RecipeStage::Compress { enabled: true, .. })
}

fn layer_format(recipe: &Recipe, index: usize, ctx: &ValidateCtx<'_>) -> Option<PackFormat> {
    let mut format = if ctx.start_mode == StartMode::ReMaskOnly {
        ctx.payload_format
    } else {
        None
    };
    let mut skipped_payload = ctx.start_mode != StartMode::ReMaskOnly;
    for stage in recipe.stages[..=index].iter() {
        if let RecipeStage::Compress {
            format: next,
            enabled: true,
            ..
        } = stage
        {
            if !skipped_payload {
                skipped_payload = true;
                continue;
            }
            format = Some(*next);
        }
    }
    format
}

fn layer_has(
    recipe: &Recipe,
    index: usize,
    ctx: &ValidateCtx<'_>,
    pred: impl Fn(&RecipeStage) -> bool,
) -> bool {
    let _ = ctx;
    let start = recipe.stages[..=index]
        .iter()
        .rposition(enabled_compress)
        .unwrap_or(0);
    let end = recipe.stages[index..]
        .iter()
        .position(enabled_compress)
        .map(|p| index + p)
        .unwrap_or(recipe.stages.len());
    recipe.stages[start..end]
        .iter()
        .filter(|stage| stage.enabled())
        .any(pred)
}

fn layer_has_rar_volumes(recipe: &Recipe, index: usize, ctx: &ValidateCtx<'_>) -> bool {
    layer_has(recipe, index, ctx, |s| {
        matches!(
            s,
            RecipeStage::Split {
                mode: SplitMode::RarVolumes { .. },
                ..
            }
        )
    })
}

fn split_name_width(recipe: &Recipe, index: usize, ctx: &ValidateCtx<'_>) -> u32 {
    let mut count = 1u32;
    let start = recipe.stages[..=index]
        .iter()
        .rposition(enabled_compress)
        .unwrap_or(0);
    let end = recipe.stages[index..]
        .iter()
        .position(enabled_compress)
        .map(|p| index + p)
        .unwrap_or(recipe.stages.len());
    for stage in recipe.stages[start..end].iter().filter(|s| s.enabled()) {
        if let RecipeStage::Split { mode, .. } = stage {
            count = match mode {
                SplitMode::RawPartCount { count } => (*count).max(2),
                SplitMode::RawBytes { .. } | SplitMode::RarVolumes { .. } => count.max(2),
            };
        }
    }
    let _ = ctx;
    count
}

fn projected_names(pattern: &RenamePattern, suffix: Option<&str>, count: u32) -> Vec<String> {
    let count = count.max(1);
    (0..count)
        .map(|i| {
            let stem = match pattern {
                RenamePattern::KeepStem => {
                    if count == 1 {
                        "clip".to_string()
                    } else {
                        format!("part_{i:04}")
                    }
                }
                RenamePattern::Sequential { prefix, pad } => {
                    format!("{prefix}{:0width$}", i + 1, width = *pad as usize)
                }
                RenamePattern::RandomHex { bytes } => {
                    if *bytes == 0 {
                        String::new()
                    } else {
                        format!("ab{i:02x}")
                    }
                }
                RenamePattern::Uuid => format!("id{i:04}"),
            };
            match suffix {
                None => format!("{stem}.bin"),
                Some("") => stem,
                Some(ext) => format!("{stem}.{ext}"),
            }
        })
        .collect()
}

fn already_sequential(recipe: &Recipe) -> bool {
    recipe.stages.iter().any(|s| {
        matches!(
            s,
            RecipeStage::Rename {
                pattern: RenamePattern::Sequential { .. },
                enabled: true,
                ..
            }
        )
    })
}

pub fn sample_output_name(pattern: &RenamePattern, suffix: Option<&str>) -> String {
    let stem = match pattern {
        RenamePattern::KeepStem => "clip".to_string(),
        RenamePattern::Sequential { prefix, pad } => {
            format!("{prefix}{:0width$}", 1, width = *pad as usize)
        }
        RenamePattern::RandomHex { bytes } => {
            if *bytes == 0 {
                String::new()
            } else {
                "abcd".to_string()
            }
        }
        RenamePattern::Uuid => "uuid".to_string(),
    };
    match suffix {
        None => format!("{stem}.zip"),
        Some("") => stem,
        Some(ext) => format!("{stem}.{ext}"),
    }
}

pub struct LayerExpect {
    pub password: Option<String>,
    pub password_required: bool,
    pub encrypt_headers: bool,
    pub sequential_names: bool,
}

pub fn verify_layer(
    dir: &Path,
    ordered: &[PathBuf],
    settings: &EngineSettings,
    expect: &LayerExpect,
) -> Vec<StageDiagnostic> {
    let ordered_files: Vec<PathBuf> = ordered
        .iter()
        .filter(|path| path.is_file())
        .cloned()
        .collect();
    // The producer passes the exact archives, including a `.par2` rename.
    // A missing ordered path still scans the directory so an order mismatch is visible.
    let paths = if !ordered.is_empty() && ordered_files.len() == ordered.len() {
        ordered_files
    } else {
        let mut scanned = Vec::new();
        if let Ok(rd) = std::fs::read_dir(dir) {
            for ent in rd.flatten() {
                let path = ent.path();
                if path.extension().and_then(|e| e.to_str()) == Some("par2") {
                    continue;
                }
                if path.is_file() {
                    scanned.push(path);
                }
            }
        }
        scanned.sort();
        scanned
    };
    let (jobs, _) = group_paths_into_jobs(&paths, settings, 0, None);
    let jobs: Vec<_> = jobs.into_iter().filter(|j| j.status != "skipped").collect();
    if jobs.len() != 1 {
        return vec![StageDiagnostic::error(None, "pack.verifyJobs")];
    }
    let mut job = jobs.into_iter().next().unwrap();
    if bad_layer_status(&job.status) {
        return vec![StageDiagnostic::error(None, "pack.verifyStatus")];
    }
    if part_order_mismatch(&job, ordered) {
        return vec![StageDiagnostic::error(None, "pack.verifyOrder")];
    }
    let mut vault = PasswordVault::open(ephemeral_vault_path());
    let extra: Vec<(String, String)> = expect
        .password
        .clone()
        .map(|p| vec![(p, "pack".to_string())])
        .unwrap_or_default();
    inspect_job(&mut job, &mut vault, settings, &extra);
    if bad_layer_status(&job.status) {
        return vec![StageDiagnostic::error(None, "pack.verifyStatus")];
    }
    if part_order_mismatch(&job, ordered) {
        return vec![StageDiagnostic::error(None, "pack.verifyOrder")];
    }
    let mut out = Vec::new();
    if expect.password_required && job.matched_password.is_none() {
        out.push(StageDiagnostic::error(None, "pack.verifyPassword"));
    }
    if expect.encrypt_headers && !job.header_encrypted {
        out.push(StageDiagnostic::error(None, "pack.verifyHeaders"));
    }
    if matches!(job.order_confidence.as_str(), "medium" | "manual") && !expect.sequential_names {
        out.push(StageDiagnostic::warn(
            None,
            "pack.switchSequential",
            Some(QuickFix::SwitchToSequential),
        ));
    }
    let _ = probe_file;
    out
}

fn bad_layer_status(status: &str) -> bool {
    matches!(status, "error" | "corrupt" | "incomplete" | "needs_order")
}

fn part_order_mismatch(job: &crate::models::ArchiveJob, ordered: &[PathBuf]) -> bool {
    if ordered.is_empty() {
        return false;
    }
    let got: Vec<_> = job.parts.iter().map(|p| p.path.clone()).collect();
    got != ordered
}

fn ephemeral_vault_path() -> &'static Path {
    #[cfg(windows)]
    {
        Path::new("NUL")
    }
    #[cfg(not(windows))]
    {
        Path::new("/dev/null")
    }
}

pub fn format_share_card(
    lang: &str,
    names: &[String],
    digests: &[FileDigest],
    password: Option<&str>,
) -> String {
    let mut lines = Vec::new();
    lines.push(names.join("\n"));
    let total: u64 = digests.iter().map(|d| d.size).sum();
    lines.push(format!("size: {total}"));
    lines.push(format!("slices: {}", names.len()));
    for digest in digests {
        lines.push(format!("sha256: {}", digest.sha256));
    }
    if let Some(password) = password {
        let label = match lang {
            "zh_CN" => "解压密码：",
            "zh_TW" => "解壓密碼：",
            _ => "pass: ",
        };
        lines.push(format!("{label}{password}"));
    }
    let card = lines.join("\n");
    if password.is_some() {
        let _ = extract_passwords_from_text(&card);
    }
    card
}

pub fn has_error(diags: &[StageDiagnostic]) -> bool {
    diags.iter().any(|d| d.severity == DiagSeverity::Error)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PredictedName {
    pub name: String,
    pub bytes: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackPreview {
    pub diagnostics: Vec<StageDiagnostic>,
    pub layer_count: u32,
    pub names: Vec<PredictedName>,
    pub output_count: u32,
    pub total_bytes: u64,
    pub peak_staging_bytes: u64,
    pub free_bytes: Option<u64>,
    pub locked: Vec<String>,
}

/// Dry-check numbers and diagnostics. Reads sizes of files that already exist
/// and does not create a directory or a file, including when `validate_recipe` fails.
pub fn preview_plan(
    recipe: &Recipe,
    ctx: &ValidateCtx<'_>,
    sources: &[PathBuf],
    dest: &Path,
    stem: &str,
) -> PackPreview {
    let diagnostics = validate_recipe(recipe, ctx);
    let total_bytes: u64 = sources.iter().map(|path| tree_bytes(path, 0)).sum();
    let mut ext = "zip".to_string();
    let mut parts = 1u32;
    let mut part_bytes: Option<u64> = None;
    let mut carrier_len = 0u64;
    let mut saw_carrier = false;
    let mut layers = 0u32;
    let mut parity = 0u64;
    let mut rename: Option<(&RenamePattern, Option<&str>)> = None;
    let mut enabled = 0u32;
    for stage in recipe.stages.iter().filter(|stage| stage.enabled()) {
        enabled += 1;
        match stage {
            RecipeStage::Compress { format, .. } => {
                layers += 1;
                ext = match format {
                    PackFormat::Zip => "zip",
                    PackFormat::SevenZ => "7z",
                    PackFormat::Rar => "rar",
                }
                .to_string();
            }
            RecipeStage::Split { mode, .. } => match mode {
                SplitMode::RawBytes { bytes } => {
                    part_bytes = Some(*bytes);
                    parts = if *bytes > 0 && total_bytes > 0 {
                        let count: u64 = total_bytes.div_ceil(*bytes);
                        count.max(1) as u32
                    } else {
                        2
                    };
                }
                SplitMode::RawPartCount { count } => {
                    parts = (*count).max(1);
                    if total_bytes > 0 && parts > 0 {
                        part_bytes = Some(total_bytes / u64::from(parts));
                    }
                }
                SplitMode::RarVolumes { bytes } => {
                    part_bytes = Some(*bytes);
                    parts = if *bytes > 0 && total_bytes > 0 {
                        let count: u64 = total_bytes.div_ceil(*bytes);
                        count.max(1) as u32
                    } else {
                        2
                    };
                }
            },
            RecipeStage::Rename {
                pattern, suffix, ..
            } => {
                rename = Some((pattern, suffix.as_deref()));
            }
            RecipeStage::CarrierPrepend { carrier_path, .. } => {
                saw_carrier = true;
                carrier_len = regular_len(Path::new(carrier_path)).unwrap_or(0);
            }
            RecipeStage::ParityPar2 { redundancy_pct, .. } => {
                parity = u64::from(*redundancy_pct);
            }
            RecipeStage::StripPk { .. } | RecipeStage::RandomZipComment { .. } => {}
        }
    }
    if layers == 0 {
        layers = u32::from(enabled > 0);
    }
    let output_count = parts.max(1);
    let slice0 = if saw_carrier {
        part_bytes.map(|part| carrier_len.saturating_add(part))
    } else {
        None
    };
    let stem = clean_output_stem(stem);
    let shown = output_count.min(50);
    let names = (0..shown)
        .map(|index| {
            let name = predicted_name(&stem, &ext, output_count, index, rename);
            let bytes = if index == 0 { slice0 } else { part_bytes };
            PredictedName { name, bytes }
        })
        .collect();
    let mut peak = total_bytes.saturating_mul(2);
    if parity > 0 {
        peak = peak.saturating_add(total_bytes.saturating_mul(parity) / 100);
    }
    if saw_carrier {
        peak = peak.saturating_add(carrier_len);
    }
    PackPreview {
        diagnostics,
        layer_count: layers,
        names,
        output_count,
        total_bytes,
        peak_staging_bytes: peak,
        free_bytes: if dest.as_os_str().is_empty() {
            None
        } else {
            available_disk_bytes(dest)
        },
        locked: locked_regular_files(sources),
    }
}

fn predicted_name(
    stem: &str,
    ext: &str,
    count: u32,
    index: u32,
    rename: Option<(&RenamePattern, Option<&str>)>,
) -> String {
    let (body, suffix) = if let Some((pattern, suffix)) = rename {
        let body = match pattern {
            RenamePattern::KeepStem => {
                if count == 1 {
                    stem.to_string()
                } else {
                    format!("{stem}.part_{index:04}")
                }
            }
            RenamePattern::Sequential { prefix, pad } => {
                format!("{prefix}{:0width$}", index + 1, width = *pad as usize)
            }
            RenamePattern::RandomHex { bytes } => {
                if *bytes == 0 {
                    String::new()
                } else {
                    format!("{stem}{index:02x}")
                }
            }
            RenamePattern::Uuid => format!("{stem}-{index:04}"),
        };
        (body, suffix)
    } else if count == 1 {
        (stem.to_string(), Some(ext))
    } else {
        (format!("{stem}.part_{index:04}"), Some(ext))
    };
    match suffix {
        None => format!("{body}.{ext}"),
        Some("") => body,
        Some(ext) => {
            if body.is_empty() {
                format!(".{ext}")
            } else {
                format!("{body}.{ext}")
            }
        }
    }
}

fn regular_len(path: &Path) -> Option<u64> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    Some(meta.len())
}

fn tree_bytes(path: &Path, depth: u32) -> u64 {
    if depth > 8 {
        return 0;
    }
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.file_type().is_symlink() {
        return 0;
    }
    if meta.is_file() {
        return meta.len();
    }
    if !meta.is_dir() {
        return 0;
    }
    let Ok(rd) = std::fs::read_dir(path) else {
        return 0;
    };
    let mut total = 0u64;
    for (n, ent) in rd.flatten().enumerate() {
        if n >= 20_000 {
            break;
        }
        total = total.saturating_add(tree_bytes(&ent.path(), depth + 1));
    }
    total
}

fn locked_regular_files(sources: &[PathBuf]) -> Vec<String> {
    let mut out = Vec::new();
    for path in sources {
        collect_locked(path, &mut out, 0);
        if out.len() >= 200 {
            break;
        }
    }
    out
}

fn collect_locked(path: &Path, out: &mut Vec<String>, depth: u32) {
    if out.len() >= 200 || depth > 8 {
        return;
    }
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() {
        return;
    }
    if meta.is_file() {
        if is_file_locked(path) {
            out.push(path.display().to_string());
        }
        return;
    }
    if !meta.is_dir() {
        return;
    }
    let Ok(rd) = std::fs::read_dir(path) else {
        return;
    };
    for ent in rd.flatten() {
        collect_locked(&ent.path(), out, depth + 1);
        if out.len() >= 200 {
            break;
        }
    }
}
