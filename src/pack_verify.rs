use crate::detector::{carrier_scan_start, mp4_carrier_rejected, probe_file};
use crate::ext_archivers::{find_par2, find_rar};
use crate::extractor::{clean_output_stem, inspect_job};
use crate::grouper::group_paths_into_jobs;
use crate::models::{ui_msg, EngineSettings, FileDigest, UiMessage};
use crate::recipes::{
    compress_inherits_recipe_password, output_name_ok, raw_split_part_name, rename_token_ok,
    CompressionLevel, PackFormat, PasswordPolicy, Recipe, RecipeStage, RenamePattern, SplitMode,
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
    let mut skip_first_compress = ctx.start_mode == StartMode::ReMaskOnly;
    let mut compress_above_store = false;
    for (idx, stage) in &enabled {
        let index = Some(*idx as u8);
        match stage {
            RecipeStage::Compress {
                format,
                level,
                encrypt_headers,
                password_policy: stage_pw,
                ..
            } => {
                if skip_first_compress {
                    skip_first_compress = false;
                    saw_compress = true;
                    continue;
                }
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
                let eff_pw = stage_pw.as_ref().unwrap_or(&recipe.password_policy);
                if *encrypt_headers
                    && matches!(format, PackFormat::SevenZ | PackFormat::Rar)
                    && matches!(eff_pw, PasswordPolicy::None)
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
                if let RenamePattern::Custom { name } = pattern {
                    if name.trim().is_empty() || !rename_token_ok(name) {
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
                if let Some(width) = split_name_width(recipe, *idx, ctx) {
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

    let re_mask = ctx.start_mode == StartMode::ReMaskOnly;
    if compress_inherits_recipe_password(recipe, re_mask) {
        password_needs_vault(&recipe.password_policy, ctx, &mut out);
    }
    let mut skip_compress = re_mask;
    for (_, stage) in &enabled {
        if let RecipeStage::Compress {
            password_policy, ..
        } = stage
        {
            if skip_compress {
                skip_compress = false;
                continue;
            }
            if let Some(policy) = password_policy {
                password_needs_vault(policy, ctx, &mut out);
            }
        }
    }
    let disguise = enabled.iter().any(|(_, stage)| {
        matches!(
            stage,
            RecipeStage::CarrierPrepend { .. }
                | RecipeStage::StripPk { .. }
                | RecipeStage::Rename { .. }
        )
    });
    if disguise && !enabled_compress_has_password(recipe, ctx.start_mode) {
        out.push(StageDiagnostic::warn(None, "pack.disguiseNoPassword", None));
    }
    out
}

fn enabled_compress_has_password(recipe: &Recipe, start_mode: StartMode) -> bool {
    let mut skip_compress = start_mode == StartMode::ReMaskOnly;
    recipe.stages.iter().any(|stage| match stage {
        RecipeStage::Compress {
            enabled: true,
            password_policy,
            ..
        } => {
            if skip_compress {
                skip_compress = false;
                return false;
            }
            let effective = password_policy.as_ref().unwrap_or(&recipe.password_policy);
            !matches!(effective, PasswordPolicy::None)
        }
        _ => false,
    })
}

fn password_needs_vault(
    policy: &PasswordPolicy,
    ctx: &ValidateCtx<'_>,
    out: &mut Vec<StageDiagnostic>,
) {
    match policy {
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

fn split_name_width(recipe: &Recipe, index: usize, ctx: &ValidateCtx<'_>) -> Option<u32> {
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
                SplitMode::RawPartCount { count } if !(2..=999).contains(count) => return None,
                SplitMode::RawPartCount { count } => *count,
                SplitMode::RawBytes { .. } | SplitMode::RarVolumes { .. } => count.max(2),
            };
        }
    }
    let _ = ctx;
    Some(count.min(999))
}

fn projected_names(pattern: &RenamePattern, suffix: Option<&str>, count: u32) -> Vec<String> {
    let count = count.clamp(1, 999);
    (0..count)
        .map(|i| {
            if count > 1 {
                match pattern {
                    RenamePattern::KeepStem => {
                        return match suffix {
                            None => raw_split_part_name("clip", "bin", i as usize),
                            Some("") => format!("clip_{:03}", i + 1),
                            Some(ext) => {
                                format!("{}.{ext}", raw_split_part_name("clip", "bin", i as usize))
                            }
                        };
                    }
                    RenamePattern::Custom { name } => {
                        return match suffix {
                            None => raw_split_part_name(name, "bin", i as usize),
                            Some("") => format!("{name}_{:02}", i + 1),
                            Some(ext) => format!("{name}_{:02}.{ext}", i + 1),
                        };
                    }
                    _ => {}
                }
            }
            let stem = match pattern {
                RenamePattern::KeepStem => "clip".to_string(),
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
                RenamePattern::Custom { name } => name.clone(),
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
        RenamePattern::Custom { name } => name.clone(),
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
    passwords: &[String],
) -> String {
    let mut lines = Vec::new();
    lines.push(names.join("\n"));
    let total: u64 = digests.iter().map(|d| d.size).sum();
    lines.push(format!("size: {total}"));
    lines.push(format!("slices: {}", names.len()));
    for digest in digests {
        lines.push(format!("sha256: {}", digest.sha256));
    }
    if !passwords.is_empty() {
        let label = match lang {
            "zh_CN" => "解压密码：",
            "zh_TW" => "解壓密碼：",
            _ => "pass: ",
        };
        for password in passwords {
            lines.push(format!("{label}{password}"));
        }
    }
    let card = lines.join("\n");
    if !passwords.is_empty() {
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
    pub payload_format: Option<PackFormat>,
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
    let mut ext = if ctx.start_mode == StartMode::ReMaskOnly {
        match ctx.payload_format {
            Some(PackFormat::SevenZ) => "7z",
            Some(PackFormat::Rar) => "rar",
            _ => "zip",
        }
    } else {
        "zip"
    }
    .to_string();
    let mut parts = 1u32;
    let mut part_bytes: Option<u64> = None;
    let mut is_rar_volumes = false;
    let mut layer_carrier = false;
    let mut layer_strip_pk = false;
    let mut layer_carrier_len = 0u64;
    let mut total_carrier_len = 0u64;
    let mut layers = 0u32;
    let mut parity = 0u64;
    let base_stem = clean_output_stem(stem);
    let initial_ext = if ctx.start_mode == StartMode::ReMaskOnly && sources.len() == 1 {
        sources[0]
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_string()
    } else {
        String::new()
    };
    let mut items = vec![PreviewItem {
        name: String::new(),
        stem: base_stem.clone(),
        ext: initial_ext,
        split_kind: PreviewSplitKind::None,
    }];
    let mut renamed = false;
    let mut enabled = 0u32;
    let mut skip_first_compress = ctx.start_mode == StartMode::ReMaskOnly;
    for stage in recipe.stages.iter().filter(|stage| stage.enabled()) {
        if let RecipeStage::Compress { .. } = stage {
            if skip_first_compress {
                skip_first_compress = false;
                continue;
            }
        }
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
                parts = 1;
                part_bytes = None;
                is_rar_volumes = false;
                layer_carrier = false;
                layer_strip_pk = false;
                layer_carrier_len = 0;
                renamed = false;
                items = reset_preview_items(&base_stem, 1, PreviewSplitKind::None);
            }
            RecipeStage::Split { mode, .. } => {
                match mode {
                    SplitMode::RawBytes { bytes } => {
                        part_bytes = Some(*bytes);
                        is_rar_volumes = false;
                        parts = if *bytes > 0 && total_bytes > 0 {
                            let count: u64 = total_bytes.div_ceil(*bytes);
                            count.max(1) as u32
                        } else {
                            1
                        };
                    }
                    SplitMode::RawPartCount { count } => {
                        is_rar_volumes = false;
                        parts = (*count).max(1);
                        if total_bytes > 0 && parts > 0 {
                            part_bytes = Some(total_bytes / u64::from(parts));
                        }
                    }
                    SplitMode::RarVolumes { bytes } => {
                        part_bytes = Some(*bytes);
                        is_rar_volumes = true;
                        parts = if *bytes > 0 && total_bytes > 0 {
                            let count: u64 = total_bytes.div_ceil(*bytes);
                            count.max(1) as u32
                        } else {
                            1
                        };
                    }
                }
                renamed = false;
                let split_kind = if is_rar_volumes && parts > 1 {
                    PreviewSplitKind::RarVolume
                } else if parts > 1 {
                    let payload_ext = if layer_carrier || layer_strip_pk {
                        "bin"
                    } else {
                        ext.as_str()
                    };
                    PreviewSplitKind::Raw {
                        payload_ext: payload_ext.to_string(),
                        base_stem: base_stem.clone(),
                    }
                } else {
                    PreviewSplitKind::None
                };
                items = reset_preview_items(&base_stem, parts, split_kind);
            }
            RecipeStage::Rename {
                pattern, suffix, ..
            } => {
                let count = parts.max(1);
                for (index, item) in items.iter_mut().enumerate() {
                    let (name, next_split_kind) = apply_preview_rename(
                        &base_stem,
                        &ext,
                        count,
                        index as u32,
                        item,
                        pattern,
                        suffix.as_deref(),
                    );
                    let path = Path::new(&name);
                    item.stem = path
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("")
                        .to_string();
                    item.ext = path
                        .extension()
                        .and_then(|e| e.to_str())
                        .unwrap_or("")
                        .to_string();
                    item.split_kind = next_split_kind;
                    item.name = name;
                }
                renamed = true;
            }
            RecipeStage::CarrierPrepend { carrier_path, .. } => {
                let path = ctx
                    .carrier_path
                    .filter(|p| !p.as_os_str().is_empty())
                    .or_else(|| {
                        if carrier_path.is_empty() {
                            None
                        } else {
                            Some(Path::new(carrier_path))
                        }
                    });
                if let Some(path) = path {
                    layer_carrier = true;
                    let len = regular_len(path).unwrap_or(0);
                    layer_carrier_len = len;
                    total_carrier_len = total_carrier_len.saturating_add(len);
                    renamed = false;
                    let split_kind = if parts > 1 && !is_rar_volumes {
                        PreviewSplitKind::Raw {
                            payload_ext: "bin".to_string(),
                            base_stem: base_stem.clone(),
                        }
                    } else {
                        PreviewSplitKind::None
                    };
                    items = reset_preview_items(&base_stem, parts, split_kind);
                }
            }
            RecipeStage::StripPk { .. } => {
                layer_strip_pk = true;
                renamed = false;
                let split_kind = if parts > 1 && !is_rar_volumes {
                    PreviewSplitKind::Raw {
                        payload_ext: "bin".to_string(),
                        base_stem: base_stem.clone(),
                    }
                } else {
                    PreviewSplitKind::None
                };
                items = reset_preview_items(&base_stem, parts, split_kind);
            }
            RecipeStage::ParityPar2 { redundancy_pct, .. } => {
                parity = u64::from(*redundancy_pct);
            }
            RecipeStage::RandomZipComment { .. } => {}
        }
    }
    if layers == 0 {
        layers = u32::from(enabled > 0);
    }
    let output_count = parts.max(1);
    let slice0 = if layer_carrier {
        part_bytes.map(|part| layer_carrier_len.saturating_add(part))
    } else {
        None
    };
    let sniffed_ext = if layer_carrier || layer_strip_pk {
        "bin"
    } else {
        ext.as_str()
    };
    let shown = output_count.min(50) as usize;
    let names = (0..shown)
        .map(|index| {
            let name = if renamed {
                items[index].name.clone()
            } else if output_count == 1 {
                format!("{base_stem}.{sniffed_ext}")
            } else if is_rar_volumes {
                format!("{base_stem}.part{}.rar", index + 1)
            } else {
                raw_split_part_name(&base_stem, sniffed_ext, index)
            };
            let bytes = if index == 0 { slice0 } else { part_bytes };
            PredictedName { name, bytes }
        })
        .collect();
    let mut peak = total_bytes.saturating_mul(2);
    if parity > 0 {
        peak = peak.saturating_add(total_bytes.saturating_mul(parity) / 100);
    }
    if total_carrier_len > 0 {
        peak = peak.saturating_add(total_carrier_len);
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
        payload_format: if ctx.start_mode == StartMode::ReMaskOnly {
            ctx.payload_format
        } else {
            None
        },
    }
}

#[derive(Clone, PartialEq, Eq)]
enum PreviewSplitKind {
    None,
    Raw {
        payload_ext: String,
        base_stem: String,
    },
    RarVolume,
}

struct PreviewItem {
    name: String,
    stem: String,
    ext: String,
    split_kind: PreviewSplitKind,
}

fn reset_preview_items(
    base_stem: &str,
    count: u32,
    split_kind: PreviewSplitKind,
) -> Vec<PreviewItem> {
    let shown = count.clamp(1, 50);
    (0..shown)
        .map(|index| match &split_kind {
            PreviewSplitKind::RarVolume if count > 1 => {
                let stem = format!("{base_stem}.part{}", index + 1);
                PreviewItem {
                    name: format!("{stem}.rar"),
                    stem,
                    ext: "rar".to_string(),
                    split_kind: PreviewSplitKind::RarVolume,
                }
            }
            PreviewSplitKind::Raw {
                payload_ext,
                base_stem: split_stem,
            } if count > 1 => PreviewItem {
                name: raw_split_part_name(split_stem, payload_ext, index as usize),
                stem: split_stem.clone(),
                ext: payload_ext.clone(),
                split_kind: PreviewSplitKind::Raw {
                    payload_ext: payload_ext.clone(),
                    base_stem: split_stem.clone(),
                },
            },
            _ => PreviewItem {
                name: String::new(),
                stem: base_stem.to_string(),
                ext: String::new(),
                split_kind: PreviewSplitKind::None,
            },
        })
        .collect()
}

fn apply_preview_rename(
    base_stem: &str,
    fallback_ext: &str,
    count: u32,
    index: u32,
    item: &PreviewItem,
    pattern: &RenamePattern,
    suffix: Option<&str>,
) -> (String, PreviewSplitKind) {
    if matches!(pattern, RenamePattern::KeepStem)
        && item.split_kind == PreviewSplitKind::RarVolume
        && count > 1
    {
        return (
            format!("{base_stem}.part{}.rar", index + 1),
            PreviewSplitKind::RarVolume,
        );
    }
    if count > 1 {
        if let PreviewSplitKind::Raw {
            payload_ext,
            base_stem: raw_stem,
        } = &item.split_kind
        {
            match pattern {
                RenamePattern::KeepStem => {
                    return match suffix {
                        None => (
                            raw_split_part_name(raw_stem, payload_ext, index as usize),
                            PreviewSplitKind::Raw {
                                payload_ext: payload_ext.clone(),
                                base_stem: raw_stem.clone(),
                            },
                        ),
                        Some("") => (
                            format!("{raw_stem}_{:03}", index + 1),
                            PreviewSplitKind::None,
                        ),
                        Some(ext) => (
                            format!(
                                "{}.{ext}",
                                raw_split_part_name(raw_stem, payload_ext, index as usize)
                            ),
                            PreviewSplitKind::None,
                        ),
                    };
                }
                RenamePattern::Custom { name } => {
                    let cleaned = clean_output_stem(name);
                    let base = if cleaned.is_empty() {
                        "archive".to_string()
                    } else {
                        cleaned
                    };
                    return match suffix {
                        None => (
                            raw_split_part_name(&base, payload_ext, index as usize),
                            PreviewSplitKind::Raw {
                                payload_ext: payload_ext.clone(),
                                base_stem: base,
                            },
                        ),
                        Some("") => (format!("{base}_{:02}", index + 1), PreviewSplitKind::None),
                        Some(ext) => (
                            format!("{base}_{:02}.{ext}", index + 1),
                            PreviewSplitKind::None,
                        ),
                    };
                }
                _ => {}
            }
        }
    }
    let body = match pattern {
        RenamePattern::KeepStem => {
            if count == 1 {
                base_stem.to_string()
            } else if item.stem.is_empty() {
                format!("part_{:03}", index + 1)
            } else {
                item.stem.clone()
            }
        }
        RenamePattern::Sequential { prefix, pad } => {
            format!("{prefix}{:0width$}", index + 1, width = *pad as usize)
        }
        RenamePattern::RandomHex { bytes } => {
            if *bytes == 0 {
                String::new()
            } else {
                format!("{base_stem}{index:02x}")
            }
        }
        RenamePattern::Uuid => format!("{base_stem}-{index:04}"),
        RenamePattern::Custom { name } => {
            let cleaned = clean_output_stem(name);
            let base = if cleaned.is_empty() {
                "archive".to_string()
            } else {
                cleaned
            };
            if count > 1 {
                format!("{base}_{:02}", index + 1)
            } else {
                base
            }
        }
    };
    let name = match suffix {
        None => {
            let chosen_ext = if item.ext.is_empty() {
                fallback_ext
            } else {
                item.ext.as_str()
            };
            format!("{body}.{chosen_ext}")
        }
        Some("") => body,
        Some(ext) => {
            if body.is_empty() {
                format!(".{ext}")
            } else {
                format!("{body}.{ext}")
            }
        }
    };
    (name, PreviewSplitKind::None)
}

fn regular_len(path: &Path) -> Option<u64> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    Some(meta.len())
}

pub(crate) fn tree_bytes(path: &Path, depth: u32) -> u64 {
    if crate::packer::path_is_stage_artifact(path) {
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
    if !meta.is_dir() || depth > 64 {
        return 0;
    }
    let Ok(rd) = std::fs::read_dir(path) else {
        return 0;
    };
    let mut total = 0u64;
    for ent in rd.flatten() {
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
