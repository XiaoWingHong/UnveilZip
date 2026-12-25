use crate::detector::rar_volume_number_from_name;
use crate::ext_archivers::{create_par2_sidecars, find_par2, find_rar, pack_with_external_rar};
use crate::extractor::{
    clean_output_stem, copy_without_following_dest_symlink, refuse_live_directory_symlink,
};
use crate::grouper::split_trailing_number;
use crate::models::{is_disguised, new_id, ArchiveJob, FileDigest};
use crate::pack_streams::{
    part_size_for_count, stream_uniform_cancellable, PackSink, SinkSplit, MIN_PART_BYTES,
};
use crate::pack_verify::{
    has_error, validate_recipe, verify_layer, LayerExpect, StartMode, ValidateCtx,
};
use crate::recipes::{
    output_name_ok, raw_split_part_name, require_recipe_id, valid_slug, CompressionLevel,
    ConflictPolicy, PackFormat, PasswordPolicy, Recipe, RecipeStage, RenamePattern, SplitMode,
};
use crate::sevenz::{pack_7z_builtin, sanitize_member_relpath, BUILTIN_7Z_SUPPORTS_MHE};
use crate::vault::{generate_safe_password, PasswordVault, VaultResolveError};
use crate::watcher::register_watch_ignores;
use crate::win32::{
    long_path_no_follow, remove_tree, replace_file_from_path, sibling_lock_path, CrossProcessLock,
};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

const STAGE_PREFIX: &str = ".unveilzip_stage_pack_";
const SWEEP_AGE: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Debug)]
pub enum PackError {
    MissingRecipe,
    InvalidRecipe,
    VaultLocked,
    Diagnostics(Vec<crate::pack_verify::StageDiagnostic>),
    Message(String),
    Cancelled,
}

#[derive(Debug)]
pub struct PackOutcome {
    pub created: Vec<PathBuf>,
    pub digests: Vec<FileDigest>,
    pub password: Option<String>,
    pub layer_passwords: Vec<Option<String>>,
    /// True only after a destination file was actually replaced.
    pub overwrote: bool,
}

pub struct PackRequest<'a> {
    pub recipe_id: Option<&'a str>,
    pub recipe: &'a Recipe,
    pub sources: &'a [PathBuf],
    pub dest_dir: &'a Path,
    pub base_stem: &'a str,
    pub password: Option<String>,
    pub layer_passwords: Vec<Option<String>>,
    pub settings: &'a crate::models::EngineSettings,
    pub data_dir: &'a Path,
    pub vault: Option<&'a PasswordVault>,
    pub start_mode: StartMode,
    pub payload_format: Option<PackFormat>,
    pub cancel: Arc<AtomicBool>,
}

pub fn execute_pack(req: PackRequest<'_>) -> Result<PackOutcome, PackError> {
    // A missing, blank, or non-slug id is MissingRecipe. recipe.id is not a fallback.
    match req.recipe_id.map(str::trim).filter(|id| !id.is_empty()) {
        Some(id) if valid_slug(id) && id == req.recipe.id => {}
        Some(id) if valid_slug(id) => return Err(PackError::InvalidRecipe),
        _ => return Err(PackError::MissingRecipe),
    }
    check_recipe_id(Some(req.recipe.id.as_str()))?;
    let ctx = ValidateCtx {
        start_mode: req.start_mode,
        payload_format: req.payload_format,
        vault: req.vault,
        settings: req.settings,
        carrier_path: None,
        input_risky: false,
    };
    let diags = validate_recipe(req.recipe, &ctx);
    if has_error(&diags) {
        return Err(PackError::Diagnostics(diags));
    }
    let password = if crate::recipes::compress_inherits_recipe_password(
        req.recipe,
        req.start_mode == StartMode::ReMaskOnly,
    ) {
        resolve_password(req.recipe, req.vault, req.password.clone())?
    } else {
        None
    };
    if req.cancel.load(Ordering::Relaxed) {
        return Err(PackError::Cancelled);
    }
    let stage_id = new_id("pack");
    let parent = nearest_real_dir(req.dest_dir)?;
    let stage_dir = parent.join(format!("{STAGE_PREFIX}{stage_id}"));
    // Refuse a symlink ancestor before staging-roots.json or the stage directory.
    refuse_symlink_ancestors(&stage_dir).map_err(pack_msg)?;
    register_staging_root(req.data_dir, &parent)?;
    let lock_path = sibling_lock_path(&stage_dir);
    let lock = CrossProcessLock::acquire(&lock_path).map_err(pack_msg)?;
    if let Err(err) = create_stage_dir(&stage_dir) {
        drop(lock);
        return Err(err);
    }
    let result = run_layers(&req, &stage_dir, password.as_deref());
    let _ = remove_tree(&stage_dir);
    drop(lock);
    let _ = std::fs::remove_file(&lock_path);
    unregister_staging_root(req.data_dir, &parent);
    result
}

fn check_recipe_id(recipe_id: Option<&str>) -> Result<(), PackError> {
    match require_recipe_id(recipe_id) {
        Ok(_) => Ok(()),
        Err("missing recipe id") => Err(PackError::MissingRecipe),
        Err(_) => Err(PackError::InvalidRecipe),
    }
}

fn resolve_password(
    recipe: &Recipe,
    vault: Option<&PasswordVault>,
    prompted: Option<String>,
) -> Result<Option<String>, PackError> {
    match &recipe.password_policy {
        PasswordPolicy::None => Ok(prompted.filter(|secret| !secret.is_empty())),
        PasswordPolicy::PromptEachTime => match prompted {
            Some(secret) if !secret.is_empty() => Ok(Some(secret)),
            _ => Err(PackError::Message("password required".into())),
        },
        PasswordPolicy::VaultEntry { id } => {
            let vault = vault.ok_or(PackError::VaultLocked)?;
            match vault.resolve_entry(id) {
                Ok(secret) => Ok(Some(secret.to_string())),
                Err(VaultResolveError::Locked) => Err(PackError::VaultLocked),
                Err(VaultResolveError::Missing) => Err(PackError::Message("vault missing".into())),
                Err(VaultResolveError::Empty) => Err(PackError::Message("vault empty".into())),
            }
        }
        PasswordPolicy::GenerateAndSave { length } => {
            let vault = vault.ok_or(PackError::VaultLocked)?;
            if vault.is_locked {
                return Err(PackError::VaultLocked);
            }
            Ok(Some(generate_safe_password(*length as usize)))
        }
    }
}

fn resolve_stage_password(
    policy: &PasswordPolicy,
    vault: Option<&PasswordVault>,
    prompted: Option<String>,
) -> Result<Option<String>, PackError> {
    match policy {
        PasswordPolicy::None => Ok(None),
        PasswordPolicy::PromptEachTime => match prompted {
            Some(secret) if !secret.is_empty() => Ok(Some(secret)),
            _ => Err(PackError::Message("password required".into())),
        },
        PasswordPolicy::VaultEntry { id } => {
            let vault = vault.ok_or(PackError::VaultLocked)?;
            match vault.resolve_entry(id) {
                Ok(secret) => Ok(Some(secret.to_string())),
                Err(VaultResolveError::Locked) => Err(PackError::VaultLocked),
                Err(VaultResolveError::Missing) => Err(PackError::Message("vault missing".into())),
                Err(VaultResolveError::Empty) => Err(PackError::Message("vault empty".into())),
            }
        }
        PasswordPolicy::GenerateAndSave { length } => {
            let vault = vault.ok_or(PackError::VaultLocked)?;
            if vault.is_locked {
                return Err(PackError::VaultLocked);
            }
            Ok(Some(generate_safe_password(*length as usize)))
        }
    }
}

struct FusePlan {
    raw_part: Option<u64>,
    raw_count: Option<u32>,
    rar_volume: Option<u64>,
    carrier: Option<PathBuf>,
    strip: bool,
    comment: Option<Vec<u8>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SplitNaming {
    None,
    Raw(&'static str),
    RarVolumes,
}

fn run_layers(
    req: &PackRequest<'_>,
    stage_dir: &Path,
    password: Option<&str>,
) -> Result<PackOutcome, PackError> {
    let mut current = req.sources.to_vec();
    let mut skip_compress = req.start_mode == StartMode::ReMaskOnly;
    let mut layer = 0u32;
    let mut renamed = false;
    let stages = req
        .recipe
        .stages
        .iter()
        .filter(|s| s.enabled())
        .collect::<Vec<_>>();
    if req.start_mode == StartMode::ReMaskOnly && remask_needs_source_copy(&stages, skip_compress) {
        current = copy_sources_into_stage(stage_dir, &current)?;
    }
    let mut i = 0usize;
    let mut parity: Option<u8> = None;
    let mut encrypt_headers = false;
    let mut produced_ext = if req.start_mode == StartMode::ReMaskOnly {
        match req.payload_format {
            Some(PackFormat::SevenZ) => "7z",
            Some(PackFormat::Rar) => "rar",
            _ => "zip",
        }
    } else {
        "zip"
    };
    let mut compress_layer_idx = 0usize;
    let mut resolved_layer_passwords: Vec<Option<String>> = Vec::new();
    let mut last_layer_password: Option<String> = if req.start_mode == StartMode::ReMaskOnly {
        None
    } else {
        password.map(|s| s.to_string())
    };
    let mut split_naming = SplitNaming::None;
    while i < stages.len() {
        if req.cancel.load(Ordering::Relaxed) {
            return Err(PackError::Cancelled);
        }
        match stages[i] {
            RecipeStage::Compress {
                format,
                level,
                encrypt_headers: headers,
                strip_metadata,
                rar_recovery_pct,
                password_policy: stage_pw_policy,
                ..
            } => {
                if skip_compress {
                    skip_compress = false;
                    compress_layer_idx += 1;
                    resolved_layer_passwords.push(None);
                    i += 1;
                    continue;
                }
                let layer_pw_owned: Option<String> = if let Some(policy) = stage_pw_policy {
                    let prompted_for_layer = req
                        .layer_passwords
                        .get(compress_layer_idx)
                        .cloned()
                        .flatten();
                    resolve_stage_password(policy, req.vault, prompted_for_layer)?
                } else {
                    password.map(|s| s.to_string())
                };
                compress_layer_idx += 1;
                resolved_layer_passwords.push(layer_pw_owned.clone());
                last_layer_password = layer_pw_owned.clone();
                let layer_pw = layer_pw_owned.as_deref();
                produced_ext = match format {
                    PackFormat::Zip => "zip",
                    PackFormat::SevenZ => "7z",
                    PackFormat::Rar => "rar",
                };
                encrypt_headers = *headers && *format != PackFormat::Zip;
                let mut plan = fuse_after(&stages[i + 1..]);
                if *format == PackFormat::SevenZ
                    && !BUILTIN_7Z_SUPPORTS_MHE
                    && (plan.carrier.is_some()
                        || plan.raw_part.is_some()
                        || plan.raw_count.is_some())
                {
                    return Err(PackError::Message(
                        "external 7z cannot fuse carrier or split".into(),
                    ));
                }
                let layer_dir = make_layer(stage_dir, layer)?;
                // A count needs the finished archive length. In that case prepend
                // the carrier during splitting so it stays outside the payload.
                let carrier = plan.carrier.as_deref().filter(|_| plan.raw_count.is_none());
                let mut produced = match format {
                    PackFormat::Zip => write_zip(
                        &layer_dir,
                        &current,
                        *level,
                        layer_pw,
                        *strip_metadata,
                        plan.strip,
                        carrier,
                        plan.raw_part,
                        plan.comment.take(),
                        &req.cancel,
                    )?,
                    PackFormat::SevenZ => write_7z(
                        &layer_dir,
                        &current,
                        *level,
                        layer_pw,
                        *headers,
                        carrier,
                        plan.raw_part,
                        &req.cancel,
                    )?,
                    PackFormat::Rar => pack_rar(
                        req,
                        &layer_dir,
                        &current,
                        *level,
                        layer_pw,
                        *headers,
                        *rar_recovery_pct,
                        plan.rar_volume,
                    )?,
                };
                if plan.raw_count.is_some() {
                    produced = stream_layer(
                        &layer_dir.join("parts"),
                        sole_file(&produced)?,
                        &plan,
                        &req.cancel,
                    )?;
                }
                if *format == PackFormat::Rar
                    && produced.len() > 1
                    && produced
                        .iter()
                        .all(|p| rar_volume_number_from_name(p).is_some())
                {
                    split_naming = SplitNaming::RarVolumes;
                } else if *format != PackFormat::Rar && produced.len() > 1 {
                    let split_ext = sniff_ext(&produced[0]);
                    produced = name_raw_split_parts(&produced, req.base_stem, split_ext)?;
                    split_naming = SplitNaming::Raw(split_ext);
                } else {
                    split_naming = SplitNaming::None;
                }
                verify_produced(req, &layer_dir, &produced, layer_pw, encrypt_headers)?;
                current = produced;
                renamed = false;
                layer += 1;
                i += 1;
                while i < stages.len() && fuse_stage(stages[i]) {
                    i += 1;
                }
            }
            RecipeStage::Split { .. }
            | RecipeStage::CarrierPrepend { .. }
            | RecipeStage::StripPk { .. }
            | RecipeStage::RandomZipComment { .. } => {
                let plan = fuse_after(&stages[i..]);
                if let Some(comment) = &plan.comment {
                    current = stage_working_set(stage_dir, &current)?;
                    let tail = current
                        .last()
                        .ok_or_else(|| PackError::Message("no input".into()))?;
                    replace_zip_comment(tail, comment)?;
                }
                while i < stages.len() && fuse_stage(stages[i]) {
                    i += 1;
                }
                if plan.raw_part.is_none()
                    && plan.raw_count.is_none()
                    && plan.carrier.is_none()
                    && !plan.strip
                {
                    continue;
                }
                let layer_dir = make_layer(stage_dir, layer)?;
                current = stream_layer(&layer_dir, sole_file(&current)?, &plan, &req.cancel)?;
                if current.len() > 1 {
                    let split_ext = sniff_ext(&current[0]);
                    current = name_raw_split_parts(&current, req.base_stem, split_ext)?;
                    split_naming = SplitNaming::Raw(split_ext);
                } else {
                    split_naming = SplitNaming::None;
                }
                verify_produced(
                    req,
                    &layer_dir,
                    &current,
                    last_layer_password.as_deref(),
                    false,
                )?;
                renamed = false;
                layer += 1;
            }
            RecipeStage::Rename {
                pattern, suffix, ..
            } => {
                current = stage_working_set(stage_dir, &current)?;
                let numbered = matches!(pattern, RenamePattern::Sequential { .. })
                    && req.recipe.conflict_policy == ConflictPolicy::AutoSuffix
                    && stages[i + 1..].iter().all(|s| {
                        matches!(
                            s,
                            RecipeStage::RandomZipComment { .. } | RecipeStage::ParityPar2 { .. }
                        )
                    });
                let mut first = 1;
                loop {
                    let planned = plan_rename(
                        &current,
                        pattern,
                        suffix.as_deref(),
                        req.base_stem,
                        first,
                        produced_ext,
                        split_naming,
                    )?;
                    if !numbered
                        || planned
                            .iter()
                            .all(|(_, name)| !req.dest_dir.join(name).exists())
                    {
                        current = rename_two_phase(&planned)?;
                        break;
                    }
                    if first == 10_000 {
                        return Err(PackError::Message("no free output name".into()));
                    }
                    first += 1;
                }
                split_naming = match split_naming {
                    SplitNaming::RarVolumes
                        if suffix.is_none() && matches!(pattern, RenamePattern::KeepStem) =>
                    {
                        SplitNaming::RarVolumes
                    }
                    SplitNaming::Raw(ext)
                        if suffix.is_none()
                            && matches!(
                                pattern,
                                RenamePattern::KeepStem | RenamePattern::Custom { .. }
                            ) =>
                    {
                        SplitNaming::Raw(ext)
                    }
                    _ => SplitNaming::None,
                };
                renamed = true;
                i += 1;
            }
            RecipeStage::ParityPar2 { redundancy_pct, .. } => {
                parity = Some(*redundancy_pct);
                i += 1;
            }
        }
    }
    if req.cancel.load(Ordering::Relaxed) {
        return Err(PackError::Cancelled);
    }
    let archives = if renamed || split_naming != SplitNaming::None {
        stage_working_set(stage_dir, &current)?
    } else {
        let staged = stage_working_set(stage_dir, &current)?;
        name_outputs(&staged, req.base_stem)?
    };
    let sidecars = if let Some(pct) = parity {
        let exe = find_par2(&req.settings.par2_path)
            .ok_or_else(|| PackError::Message("par2 is not available".into()))?;
        create_par2_sidecars(&exe, &archives, pct, &req.cancel).map_err(PackError::Message)?
    } else {
        Vec::new()
    };
    let Some(dir) = archives.first().and_then(|path| path.parent()) else {
        return Err(PackError::Message("no output".into()));
    };
    verify_produced(
        req,
        dir,
        &archives,
        last_layer_password.as_deref(),
        encrypt_headers,
    )?;
    let reveal = matches!(
        req.recipe.password_policy,
        PasswordPolicy::GenerateAndSave { .. }
    );
    let mut outcome = promote_pack_layer(
        req,
        stage_dir,
        &archives,
        &sidecars,
        if reveal {
            password.map(|s| s.to_string())
        } else {
            None
        },
    )?;
    outcome.layer_passwords = resolved_layer_passwords;
    Ok(outcome)
}

#[allow(clippy::too_many_arguments)]
fn pack_rar(
    req: &PackRequest<'_>,
    layer_dir: &Path,
    files: &[PathBuf],
    level: CompressionLevel,
    password: Option<&str>,
    encrypt_headers: bool,
    recovery_pct: Option<u8>,
    volume_bytes: Option<u64>,
) -> Result<Vec<PathBuf>, PackError> {
    let exe = find_rar(&req.settings.rar_path)
        .ok_or_else(|| PackError::Message("Rar.exe is not available".into()))?;
    let out_path = layer_dir.join(format!("{}.rar", clean_output_stem(req.base_stem)));
    // Regular files only. A directory handed to Rar.exe is walked by Rar, which
    // follows symlinks and would archive the live stage next to the listfile.
    let entries = pack_file_entries(files)?;
    let listed: Vec<PathBuf> = entries.into_iter().map(|(_, path)| path).collect();
    pack_with_external_rar(
        &exe,
        layer_dir,
        &listed,
        &out_path,
        rar_level(level),
        volume_bytes,
        password,
        encrypt_headers,
        recovery_pct,
        &req.cancel,
    )
    .map_err(PackError::Message)?;
    let produced = dir_outputs(layer_dir);
    if produced.is_empty() {
        return Err(PackError::Message("Rar.exe wrote no archive".into()));
    }
    Ok(produced)
}

fn rar_level(level: CompressionLevel) -> u8 {
    match level {
        CompressionLevel::Store => 0,
        CompressionLevel::Fast => 1,
        CompressionLevel::Normal => 3,
        CompressionLevel::Maximum => 5,
    }
}

fn make_layer(stage_dir: &Path, layer: u32) -> Result<PathBuf, PackError> {
    let layer_dir = stage_dir.join(format!("layer_{layer}"));
    std::fs::create_dir_all(long_path_no_follow(&layer_dir)).map_err(pack_msg)?;
    Ok(layer_dir)
}

fn stream_layer(
    dir: &Path,
    src: &Path,
    plan: &FusePlan,
    cancel: &Arc<AtomicBool>,
) -> Result<Vec<PathBuf>, PackError> {
    let size = if let Some(count) = plan.raw_count {
        part_size_for_count(std::fs::metadata(src).map_err(pack_io)?.len(), count)
    } else {
        plan.raw_part.unwrap_or(0)
    };
    let finished = stream_uniform_cancellable(
        dir,
        src,
        plan.carrier.as_deref(),
        size,
        if plan.strip { 2 } else { 0 },
        Some(Arc::clone(cancel)),
    )
    .map_err(pack_io)?;
    if plan
        .raw_count
        .is_some_and(|count| finished.parts.len() != count as usize)
    {
        return Err(PackError::Message(
            "archive cannot be split into the requested number of parts".into(),
        ));
    }
    Ok(finished.parts)
}

fn sole_file(files: &[PathBuf]) -> Result<&Path, PackError> {
    if files.len() != 1 {
        return Err(PackError::Message(
            "carrier and split need one archive".into(),
        ));
    }
    files
        .first()
        .map(PathBuf::as_path)
        .ok_or_else(|| PackError::Message("no input".into()))
}

fn dir_outputs(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for ent in rd.flatten() {
            let path = ent.path();
            if !path.is_file() {
                continue;
            }
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name == "rar-list.txt" || name == "7z-list.txt" || name.ends_with(".par2") {
                continue;
            }
            out.push(path);
        }
    }
    out.sort();
    out
}

fn verify_produced(
    req: &PackRequest<'_>,
    dir: &Path,
    parts: &[PathBuf],
    password: Option<&str>,
    encrypt_headers: bool,
) -> Result<(), PackError> {
    if req.cancel.load(Ordering::Relaxed) {
        return Err(PackError::Cancelled);
    }
    if parts.is_empty() {
        return Err(PackError::Message("no output".into()));
    }
    let diags = verify_layer(
        dir,
        parts,
        req.settings,
        &LayerExpect {
            password: password.map(|s| s.to_string()),
            password_required: password.is_some(),
            encrypt_headers,
            sequential_names: sequential_part_names(parts),
        },
    );
    if has_error(&diags) {
        return Err(PackError::Diagnostics(diags));
    }
    Ok(())
}

fn sequential_part_names(paths: &[PathBuf]) -> bool {
    if paths.len() < 2 {
        return false;
    }
    let mut parsed = Vec::with_capacity(paths.len());
    for path in paths {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            return false;
        };
        let Some(item) = split_trailing_number(&name.to_ascii_lowercase()) else {
            return false;
        };
        parsed.push(item);
    }
    let (prefix, _, suffix) = &parsed[0];
    parsed
        .iter()
        .all(|(pre, _, suf)| pre == prefix && suf == suffix)
        && parsed
            .windows(2)
            .all(|w| w[1].1 == w[0].1.saturating_add(1))
}

fn pack_io(err: io::Error) -> PackError {
    pack_msg(err)
}

fn pack_msg(err: impl ToString) -> PackError {
    let text = err.to_string();
    if text.contains("cancelled") {
        PackError::Cancelled
    } else {
        PackError::Message(text)
    }
}

fn fuse_stage(stage: &RecipeStage) -> bool {
    matches!(
        stage,
        RecipeStage::Split { .. }
            | RecipeStage::CarrierPrepend { .. }
            | RecipeStage::StripPk { .. }
            | RecipeStage::RandomZipComment { .. }
    )
}

fn fuse_after(rest: &[&RecipeStage]) -> FusePlan {
    let mut plan = FusePlan {
        raw_part: None,
        raw_count: None,
        rar_volume: None,
        carrier: None,
        strip: false,
        comment: None,
    };
    for stage in rest {
        if !fuse_stage(stage) {
            break;
        }
        match stage {
            RecipeStage::Split {
                mode: SplitMode::RawBytes { bytes },
                ..
            } => {
                plan.raw_part = Some(*bytes);
                plan.raw_count = None;
            }
            RecipeStage::Split {
                mode: SplitMode::RawPartCount { count },
                ..
            } => {
                plan.raw_part = None;
                plan.raw_count = Some(*count);
            }
            RecipeStage::Split {
                mode: SplitMode::RarVolumes { bytes },
                ..
            } => {
                plan.rar_volume = Some(*bytes);
            }
            RecipeStage::CarrierPrepend { carrier_path, .. } if !carrier_path.is_empty() => {
                plan.carrier = Some(PathBuf::from(carrier_path));
            }
            RecipeStage::StripPk { .. } => plan.strip = true,
            RecipeStage::RandomZipComment { byte_len, .. } => {
                plan.comment = Some(random_comment(*byte_len));
            }
            _ => {}
        }
    }
    plan
}

#[allow(clippy::too_many_arguments)]
fn write_zip(
    dir: &Path,
    sources: &[PathBuf],
    level: CompressionLevel,
    password: Option<&str>,
    strip_metadata: bool,
    strip_pk: bool,
    carrier: Option<&Path>,
    split: Option<u64>,
    comment: Option<Vec<u8>>,
    cancel: &Arc<AtomicBool>,
) -> Result<Vec<PathBuf>, PackError> {
    let carrier_len = carrier
        .and_then(|p| std::fs::metadata(p).ok())
        .map(|m| m.len())
        .unwrap_or(0);
    let split_mode = match split {
        Some(n) if n >= MIN_PART_BYTES => SinkSplit::UniformPayload(n),
        _ => SinkSplit::Single,
    };
    let mut sink = PackSink::create(dir, carrier_len, if strip_pk { 2 } else { 0 }, split_mode)
        .map_err(pack_msg)?;
    sink.set_cancel(Arc::clone(cancel));
    if let Some(path) = carrier {
        sink.copy_carrier(path).map_err(pack_io)?;
    }
    let mut zip = ZipWriter::new(sink);
    let method = if level == CompressionLevel::Store {
        CompressionMethod::Stored
    } else {
        CompressionMethod::Deflated
    };
    let level_n = match level {
        CompressionLevel::Store => None,
        CompressionLevel::Fast => Some(1),
        CompressionLevel::Normal => Some(6),
        CompressionLevel::Maximum => Some(9),
    };
    let entries = pack_file_entries(sources)?;
    for (name, src) in &entries {
        let mut opts = SimpleFileOptions::default().compression_method(method);
        if let Some(level_n) = level_n {
            opts = opts.compression_level(Some(level_n));
        }
        if strip_metadata {
            if let Ok(stamp) = zip::DateTime::from_date_and_time(1980, 1, 1, 0, 0, 0) {
                opts = opts.last_modified_time(stamp);
            }
        }
        if let Some(password) = password {
            opts = opts.with_aes_encryption(zip::AesMode::Aes256, password);
        }
        let meta_len = std::fs::metadata(src).map(|m| m.len()).unwrap_or(0);
        if meta_len >= 4 * 1024 * 1024 * 1024 {
            opts = opts.large_file(true);
        }
        zip.start_file(name.as_str(), opts).map_err(pack_msg)?;
        let mut input = File::open(src).map_err(pack_msg)?;
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = input.read(&mut buf).map_err(pack_msg)?;
            if n == 0 {
                break;
            }
            zip.write_all(&buf[..n]).map_err(pack_msg)?;
        }
    }
    if let Some(comment) = comment {
        zip.set_raw_comment(comment.into_boxed_slice())
            .map_err(pack_msg)?;
    }
    let sink = zip.finish().map_err(pack_msg)?;
    let finished = sink.finish().map_err(pack_msg)?;
    Ok(finished.parts)
}

#[allow(clippy::too_many_arguments)]
fn write_7z(
    dir: &Path,
    sources: &[PathBuf],
    level: CompressionLevel,
    password: Option<&str>,
    encrypt_headers: bool,
    carrier: Option<&Path>,
    split: Option<u64>,
    cancel: &Arc<AtomicBool>,
) -> Result<Vec<PathBuf>, PackError> {
    let carrier_len = carrier
        .and_then(|p| std::fs::metadata(p).ok())
        .map(|m| m.len())
        .unwrap_or(0);
    let split_mode = match split {
        Some(n) if n >= MIN_PART_BYTES => SinkSplit::UniformPayload(n),
        _ => SinkSplit::Single,
    };
    let mut sink = PackSink::create(dir, carrier_len, 0, split_mode).map_err(pack_msg)?;
    sink.set_cancel(Arc::clone(cancel));
    if let Some(path) = carrier {
        sink.copy_carrier(path).map_err(pack_io)?;
    }
    let entries = pack_file_entries(sources)?;
    let files = entries
        .iter()
        .map(|(name, path)| (name.clone(), path.as_path()))
        .collect::<Vec<_>>();
    let sink = pack_7z_builtin(
        sink,
        &files,
        level == CompressionLevel::Store,
        password,
        encrypt_headers,
    )
    .map_err(pack_msg)?;
    let finished = sink.finish().map_err(pack_msg)?;
    Ok(finished.parts)
}

fn name_raw_split_parts(
    files: &[PathBuf],
    base_stem: &str,
    payload_ext: &str,
) -> Result<Vec<PathBuf>, PackError> {
    let stem = clean_output_stem(base_stem);
    let mut seen = HashSet::new();
    let mut planned = Vec::with_capacity(files.len());
    for (i, src) in files.iter().enumerate() {
        let name = raw_split_part_name(&stem, payload_ext, i);
        if !output_name_ok(&name) || !seen.insert(name.to_lowercase()) {
            return Err(PackError::Message(format!("refusing output name {name}")));
        }
        planned.push((src.clone(), name));
    }
    rename_two_phase(&planned)
}

fn raw_split_base_stem(src: &Path, split_ext: &str, fallback_base_stem: &str) -> String {
    let file_name = src.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let without_num = match file_name.rsplit_once('.') {
        Some((head, tail)) if !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit()) => head,
        _ => file_name,
    };
    let without_ext = if !split_ext.is_empty() {
        match without_num.rsplit_once('.') {
            Some((head, tail)) if tail.eq_ignore_ascii_case(split_ext) => head,
            _ => without_num,
        }
    } else {
        without_num
    };
    if without_ext.is_empty() {
        clean_output_stem(fallback_base_stem)
    } else {
        without_ext.to_string()
    }
}

fn plan_rename(
    files: &[PathBuf],
    pattern: &RenamePattern,
    suffix: Option<&str>,
    base_stem: &str,
    first: usize,
    fallback_ext: &str,
    split_naming: SplitNaming,
) -> Result<Vec<(PathBuf, String)>, PackError> {
    let mut planned = Vec::new();
    let mut seen_names = HashSet::new();
    for (i, src) in files.iter().enumerate() {
        let raw_split_ext = match split_naming {
            SplitNaming::Raw(ext) if files.len() > 1 => Some(ext),
            _ => None,
        };
        let name = if split_naming == SplitNaming::RarVolumes
            && files.len() > 1
            && matches!(pattern, RenamePattern::KeepStem)
            && suffix.is_none()
        {
            src.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| format!("part{}.rar", i + 1))
        } else if let Some(split_ext) = raw_split_ext.filter(|_| {
            matches!(
                pattern,
                RenamePattern::KeepStem | RenamePattern::Custom { .. }
            )
        }) {
            match pattern {
                RenamePattern::KeepStem => match suffix {
                    None => src
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| {
                            raw_split_part_name(&clean_output_stem(base_stem), split_ext, i)
                        }),
                    Some("") => format!(
                        "{}_{:03}",
                        raw_split_base_stem(src, split_ext, base_stem),
                        i + 1
                    ),
                    Some(ext) => {
                        let full = src
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_else(|| {
                                raw_split_part_name(&clean_output_stem(base_stem), split_ext, i)
                            });
                        format!("{full}.{ext}")
                    }
                },
                RenamePattern::Custom { name } => {
                    let cleaned = clean_output_stem(name);
                    let base = if cleaned.is_empty() {
                        "archive".to_string()
                    } else {
                        cleaned
                    };
                    match suffix {
                        None => raw_split_part_name(&base, split_ext, i),
                        Some("") => format!("{base}_{:02}", i + first),
                        Some(ext) => format!("{base}_{:02}.{ext}", i + first),
                    }
                }
                _ => unreachable!(),
            }
        } else {
            let stem = match pattern {
                RenamePattern::KeepStem => {
                    if files.len() == 1 {
                        clean_output_stem(base_stem)
                    } else {
                        let own = src.file_stem().and_then(|s| s.to_str()).unwrap_or("");
                        if own.is_empty() {
                            format!("part_{:03}", i + 1)
                        } else {
                            own.to_string()
                        }
                    }
                }
                RenamePattern::Sequential { prefix, pad } => {
                    format!("{prefix}{:0width$}", i + first, width = *pad as usize)
                }
                RenamePattern::RandomHex { bytes } => {
                    if *bytes == 0 {
                        String::new()
                    } else {
                        let mut buf = vec![0u8; *bytes as usize];
                        rand::rngs::OsRng.fill_bytes(&mut buf);
                        buf.iter().map(|b| format!("{b:02x}")).collect()
                    }
                }
                RenamePattern::Uuid => new_id("name"),
                RenamePattern::Custom { name } => {
                    let cleaned = clean_output_stem(name);
                    let base = if cleaned.is_empty() {
                        "archive".to_string()
                    } else {
                        cleaned
                    };
                    if files.len() == 1 {
                        base
                    } else {
                        format!("{base}_{:02}", i + first)
                    }
                }
            };
            match suffix {
                None => {
                    let ext = raw_split_ext
                        .or_else(|| {
                            src.extension()
                                .and_then(|e| e.to_str())
                                .filter(|ext| !ext.is_empty())
                        })
                        .unwrap_or(fallback_ext);
                    format!("{stem}.{ext}")
                }
                Some("") => stem,
                Some(ext) => format!("{stem}.{ext}"),
            }
        };
        if !output_name_ok(&name) || !seen_names.insert(name.to_lowercase()) {
            return Err(PackError::Message(format!("refusing output name {name}")));
        }
        planned.push((src.clone(), name));
    }
    Ok(planned)
}

/// Move every source to a temporary name first, then to its final name.
/// An in-place pass renames `part_0000` onto `part_0001` before `part_0001` moves.
fn rename_two_phase(planned: &[(PathBuf, String)]) -> Result<Vec<PathBuf>, PackError> {
    let mut temps = Vec::with_capacity(planned.len());
    for (i, (src, _)) in planned.iter().enumerate() {
        let temp = src.with_file_name(format!(".uz_ren_{i}_{}", new_id("r")));
        if &temp != src {
            std::fs::rename(src, &temp).map_err(pack_msg)?;
        }
        temps.push(temp);
    }
    let mut out = Vec::with_capacity(temps.len());
    for (temp, (_, name)) in temps.iter().zip(planned) {
        let dest = temp.with_file_name(name);
        if &dest != temp {
            std::fs::rename(temp, &dest).map_err(pack_msg)?;
        }
        out.push(dest);
    }
    Ok(out)
}

fn name_outputs(files: &[PathBuf], base_stem: &str) -> Result<Vec<PathBuf>, PackError> {
    if files.is_empty() {
        return Err(PackError::Message("no output".into()));
    }
    let stem = clean_output_stem(base_stem);
    let mut names = Vec::new();
    if files.len() == 1 {
        names.push(format!("{stem}.{}", sniff_ext(&files[0])));
    } else {
        let ext = sniff_ext(&files[0]);
        for i in 0..files.len() {
            names.push(raw_split_part_name(&stem, ext, i));
        }
    }
    let mut seen = HashSet::new();
    let mut planned = Vec::new();
    for (src, name) in files.iter().zip(names) {
        if !output_name_ok(&name) || !seen.insert(name.to_lowercase()) {
            return Err(PackError::Message(format!("refusing output name {name}")));
        }
        planned.push((src.clone(), name));
    }
    rename_two_phase(&planned)
}

fn sniff_ext(path: &Path) -> &'static str {
    let mut buf = [0u8; 8];
    let n = File::open(path)
        .and_then(|mut f| f.read(&mut buf))
        .unwrap_or(0);
    if n >= 2 && &buf[..2] == b"PK" {
        "zip"
    } else if n >= 6 && &buf[..6] == b"7z\xBC\xAF\x27\x1C" {
        "7z"
    } else if n >= 4 && &buf[..4] == b"Rar!" {
        "rar"
    } else {
        "bin"
    }
}

fn retarget_stem(file_name: &str, old_stem: Option<&str>, new_stem: &str) -> String {
    let tail = match old_stem {
        Some(stem) => file_name
            .strip_prefix(stem)
            .filter(|rest| rest.is_empty() || rest.starts_with('.')),
        None => fixed_parity_tail(file_name),
    };
    match tail {
        Some(rest) => format!("{new_stem}{rest}"),
        None => file_name.to_string(),
    }
}

fn is_raw_volume_digits(s: &str) -> bool {
    s.len() >= 3 && s.bytes().all(|b| b.is_ascii_digit())
}

fn is_raw_payload_ext(s: &str) -> bool {
    s.eq_ignore_ascii_case("zip")
        || s.eq_ignore_ascii_case("7z")
        || s.eq_ignore_ascii_case("bin")
        || s.eq_ignore_ascii_case("rar")
}

fn split_raw_volume_tail(file_name: &str) -> Option<(&str, &str)> {
    let (before_last, last) = file_name.rsplit_once('.')?;
    if before_last.is_empty() || last.is_empty() {
        return None;
    }
    let before_num = if is_raw_volume_digits(last) {
        before_last
    } else if !last.bytes().all(|b| b.is_ascii_digit()) {
        let (head, num) = before_last.rsplit_once('.')?;
        if head.is_empty() || !is_raw_volume_digits(num) {
            return None;
        }
        head
    } else {
        return None;
    };
    let stem = match before_num.rsplit_once('.') {
        Some((head, ext)) if !head.is_empty() && is_raw_payload_ext(ext) => head,
        _ => before_num,
    };
    if stem.is_empty() {
        return None;
    }
    Some((stem, &file_name[stem.len()..]))
}

fn suffix_own_stem(file_name: &str, n: u32) -> String {
    if let Some((stem, tail)) = split_raw_volume_tail(file_name) {
        return format!("{stem} ({n}){tail}");
    }
    let (stem, ext) = match file_name.rfind('.') {
        Some(dot) if dot > 0 => (&file_name[..dot], &file_name[dot..]),
        _ => (file_name, ""),
    };
    if let Some(under) = stem.rfind('_') {
        let tail = &stem[under + 1..];
        if under > 0 && !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit()) {
            return format!("{} ({n}){}{ext}", &stem[..under], &stem[under..]);
        }
    }
    format!("{stem} ({n}){ext}")
}

fn fixed_parity_tail(file_name: &str) -> Option<&str> {
    const BASES: [&str; 4] = ["unveil-parity-extra", "unveil-parity", "recovery", "parity"];
    if !file_name.ends_with(".par2") {
        return None;
    }
    for base in BASES {
        let Some(rest) = file_name.strip_prefix(base) else {
            continue;
        };
        if rest.starts_with('.') && rest.ends_with(".par2") {
            return Some(rest);
        }
    }
    None
}

fn output_names(
    dir: &Path,
    stem: &str,
    archives: &[String],
    sidecars: &[String],
    policy: ConflictPolicy,
) -> Result<Vec<String>, PackError> {
    let candidates = std::iter::once((None, stem.to_string()))
        .chain((2..=10_000u32).map(|n| (Some(n), format!("{stem} ({n})"))));
    for (suffix_n, candidate) in candidates {
        let mut names: Vec<_> = archives
            .iter()
            .map(|name| {
                let retargeted = retarget_stem(name, Some(stem), &candidate);
                match suffix_n {
                    Some(n) if retargeted == *name => suffix_own_stem(name, n),
                    _ => retargeted,
                }
            })
            .collect();
        let mut seen: HashSet<_> = names.iter().map(|name| name.to_lowercase()).collect();
        let parity_stem = if sidecars
            .iter()
            .any(|name| seen.contains(&retarget_stem(name, None, &candidate).to_lowercase()))
        {
            format!("{candidate}.recovery")
        } else {
            candidate
        };
        names.extend(
            sidecars
                .iter()
                .map(|name| retarget_stem(name, None, &parity_stem)),
        );
        if seen.len() != archives.len()
            || names[archives.len()..]
                .iter()
                .any(|name| !seen.insert(name.to_lowercase()))
        {
            return Err(PackError::Message("duplicate output name".into()));
        }
        if policy == ConflictPolicy::RecycleAndReplace
            || names.iter().all(|name| !dir.join(name).exists())
        {
            return Ok(names);
        }
        if policy == ConflictPolicy::Ask {
            return Err(PackError::Message("collision".into()));
        }
    }
    Err(PackError::Message("no free output name".into()))
}

fn promote_pack_layer(
    req: &PackRequest<'_>,
    stage_dir: &Path,
    archives: &[PathBuf],
    sidecars: &[PathBuf],
    password: Option<String>,
) -> Result<PackOutcome, PackError> {
    ensure_dest(req.dest_dir).map_err(pack_msg)?;
    let names = output_names(
        req.dest_dir,
        &clean_output_stem(req.base_stem),
        &archives.iter().map(|p| file_label(p)).collect::<Vec<_>>(),
        &sidecars.iter().map(|p| file_label(p)).collect::<Vec<_>>(),
        req.recipe.conflict_policy,
    )?;
    let planned: Vec<_> = archives
        .iter()
        .chain(sidecars)
        .zip(names)
        .map(|(src, name)| (src.clone(), req.dest_dir.join(name)))
        .collect();
    if let Some((src, _)) = planned
        .iter()
        .find(|(src, _)| !path_in_stage(stage_dir, src))
    {
        return Err(PackError::Message(format!(
            "refusing to unlink {} outside the stage",
            src.display()
        )));
    }
    let mut overwrote = false;
    if req.recipe.conflict_policy == ConflictPolicy::RecycleAndReplace {
        for (_, dest) in &planned {
            let Ok(meta) = std::fs::symlink_metadata(dest) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(PackError::Message(format!(
                    "refusing to replace {}",
                    dest.display()
                )));
            }
            if !crate::win32::send_to_recycle_bin(std::slice::from_ref(dest)) {
                return Err(PackError::Message(format!(
                    "recycle failed {}",
                    dest.display()
                )));
            }
            overwrote = true;
        }
    }
    let ignores = planned
        .iter()
        .filter_map(|(src, dest)| std::fs::metadata(src).ok().map(|m| (dest.clone(), m.len())))
        .collect::<Vec<_>>();
    register_watch_ignores(req.data_dir, &ignores);
    let mut placed: Vec<PathBuf> = Vec::new();
    for (src, dest) in &planned {
        if let Err(err) = copy_without_following_dest_symlink(src, dest) {
            for path in &placed {
                let _ = std::fs::remove_file(long_path_no_follow(path));
            }
            return Err(PackError::Message(err.to_string()));
        }
        placed.push(dest.clone());
    }
    let mut digests = Vec::new();
    for path in &placed {
        let (size, sha) = hash_file(path).map_err(pack_msg)?;
        digests.push(FileDigest {
            path: path.to_string_lossy().into_owned(),
            size,
            sha256: sha,
        });
    }
    Ok(PackOutcome {
        created: placed,
        digests,
        password,
        layer_passwords: Vec::new(),
        overwrote,
    })
}

/// Files to store. Directories are walked. Symlinks, including a symlink directory, are not followed.
fn pack_file_entries(sources: &[PathBuf]) -> Result<Vec<(String, PathBuf)>, PackError> {
    let mut out = Vec::new();
    for src in sources {
        append_pack_source(src, None, &mut out, 0)?;
    }
    if out.is_empty()
        && sources
            .iter()
            .any(|path| directory_has_regular_file(path, 0))
    {
        return Err(PackError::Message(
            "refusing an empty archive for a folder that contains files".into(),
        ));
    }
    Ok(out)
}

fn append_pack_source(
    path: &Path,
    prefix: Option<&str>,
    out: &mut Vec<(String, PathBuf)>,
    depth: u32,
) -> Result<(), PackError> {
    if path_is_stage_artifact(path) {
        return Ok(());
    }
    let meta = std::fs::symlink_metadata(path).map_err(pack_msg)?;
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    if meta.is_file() {
        let base = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| "file".into());
        let name = match prefix {
            Some(prefix) if !prefix.is_empty() => format!("{prefix}/{base}"),
            _ => base,
        };
        out.push((name.replace('\\', "/"), path.to_path_buf()));
        return Ok(());
    }
    if !meta.is_dir() {
        return Ok(());
    }
    if depth > 64 {
        return Err(PackError::Message(format!(
            "folder too deep: {}",
            path.display()
        )));
    }
    let next_prefix = match prefix {
        Some(prefix) if !prefix.is_empty() => format!("{prefix}/{}", file_label(path)),
        _ => file_label(path),
    };
    let rd = std::fs::read_dir(path).map_err(pack_msg)?;
    for ent in rd {
        let ent = ent.map_err(pack_msg)?;
        append_pack_source(&ent.path(), Some(next_prefix.as_str()), out, depth + 1)?;
    }
    Ok(())
}

fn file_label(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "folder".into())
}

fn directory_has_regular_file(path: &Path, depth: u32) -> bool {
    if depth > 64 || path_is_stage_artifact(path) {
        return false;
    }
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        return false;
    }
    if meta.is_file() {
        return true;
    }
    if !meta.is_dir() {
        return false;
    }
    let Ok(rd) = std::fs::read_dir(path) else {
        return false;
    };
    for ent in rd.flatten() {
        if directory_has_regular_file(&ent.path(), depth + 1) {
            return true;
        }
    }
    false
}

fn ensure_dest(dest: &Path) -> io::Result<()> {
    let mut cursor = dest.to_path_buf();
    while !cursor.as_os_str().is_empty() && !cursor.exists() {
        if !cursor.pop() {
            break;
        }
    }
    if cursor.exists() {
        let mut anc = cursor;
        loop {
            refuse_live_directory_symlink(&anc)?;
            if !anc.pop() {
                break;
            }
        }
    }
    std::fs::create_dir_all(long_path_no_follow(dest))?;
    if dest.exists() {
        refuse_live_directory_symlink(dest)?;
    }
    Ok(())
}

fn hash_file(path: &Path) -> io::Result<(u64, String)> {
    let mut file = File::open(long_path_no_follow(path))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut n = 0u64;
    loop {
        let got = file.read(&mut buf)?;
        if got == 0 {
            break;
        }
        hasher.update(&buf[..got]);
        n += got as u64;
    }
    let sha = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok((n, sha))
}

fn random_comment(len: u16) -> Vec<u8> {
    let n = (len as usize).clamp(1, 256);
    let mut bytes = vec![0u8; n];
    for _ in 0..8 {
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        if memchr::memmem::find(&bytes, b"PK\x05\x06").is_none() {
            return bytes;
        }
    }
    bytes
}

// Only the final two bytes of the end record and the comment itself change.
// This also works on the last slice, without rewriting encrypted entries.
fn replace_zip_comment(path: &Path, comment: &[u8]) -> Result<(), PackError> {
    let mut file = File::options()
        .read(true)
        .write(true)
        .open(long_path_no_follow(path))
        .map_err(pack_io)?;
    let len = file.metadata().map_err(pack_io)?.len();
    let start = len.saturating_sub(22 + u16::MAX as u64);
    file.seek(SeekFrom::Start(start)).map_err(pack_io)?;
    let mut tail = Vec::new();
    file.read_to_end(&mut tail).map_err(pack_io)?;
    let eocd = crate::detector::parse_eocd_tail(&tail, start)
        .ok_or_else(|| PackError::Message("missing ZIP end record".into()))?;
    file.seek(SeekFrom::Start(eocd.file_offset + 20))
        .map_err(pack_io)?;
    file.write_all(&(comment.len() as u16).to_le_bytes())
        .map_err(pack_io)?;
    file.write_all(comment).map_err(pack_io)?;
    file.set_len(eocd.file_offset + 22 + comment.len() as u64)
        .map_err(pack_io)
}

fn nearest_real_dir(path: &Path) -> Result<PathBuf, PackError> {
    refuse_symlink_ancestors(path).map_err(pack_msg)?;
    let mut cursor = path.to_path_buf();
    loop {
        if let Ok(meta) = std::fs::symlink_metadata(&cursor) {
            if meta.is_dir() {
                return Ok(cursor);
            }
        }
        if !cursor.pop() {
            return Err(PackError::Message(format!(
                "no directory for {}",
                path.display()
            )));
        }
    }
}

fn refuse_symlink_ancestors(path: &Path) -> io::Result<()> {
    let mut cursor = path.to_path_buf();
    loop {
        if let Ok(meta) = std::fs::symlink_metadata(&cursor) {
            if meta.file_type().is_symlink() {
                return Err(io::Error::other(format!(
                    "refusing to follow directory symlink {}",
                    cursor.display()
                )));
            }
        }
        if !cursor.pop() {
            return Ok(());
        }
    }
}

fn create_stage_dir(stage_dir: &Path) -> Result<(), PackError> {
    refuse_symlink_ancestors(stage_dir).map_err(pack_msg)?;
    std::fs::create_dir_all(long_path_no_follow(stage_dir)).map_err(pack_msg)?;
    Ok(())
}

fn remask_needs_source_copy(stages: &[&RecipeStage], mut skip_compress: bool) -> bool {
    for stage in stages {
        match stage {
            RecipeStage::Compress { .. } => {
                if skip_compress {
                    skip_compress = false;
                    continue;
                }
                return false;
            }
            RecipeStage::Split { .. }
            | RecipeStage::CarrierPrepend { .. }
            | RecipeStage::StripPk { .. } => return false,
            RecipeStage::Rename { .. } | RecipeStage::ParityPar2 { .. } => return true,
            RecipeStage::RandomZipComment { .. } => {}
        }
    }
    false
}

/// The stage directory or its sibling lock, and only when this path is that entry.
/// The lock name is the stage directory name plus `.lock`, so the final component
/// still starts with the prefix. A file inside the stage, such as `part_0000`, does not.
pub(crate) fn path_is_stage_artifact(path: &Path) -> bool {
    match path.file_name() {
        Some(name) => name.to_string_lossy().starts_with(STAGE_PREFIX),
        None => false,
    }
}

fn path_in_stage(stage_dir: &Path, path: &Path) -> bool {
    match path.strip_prefix(stage_dir) {
        Ok(rel) => !rel.components().any(|c| c == Component::ParentDir),
        Err(_) => false,
    }
}

/// One check for every later step that renames or unlinks the working set.
/// A path already inside the stage stays put. A path outside is copied, and the
/// caller continues on the copy.
fn stage_working_set(stage_dir: &Path, files: &[PathBuf]) -> Result<Vec<PathBuf>, PackError> {
    if files.iter().all(|path| path_in_stage(stage_dir, path)) {
        return Ok(files.to_vec());
    }
    let dir = stage_dir.join("sources");
    create_stage_dir(&dir)?;
    let mut out = Vec::with_capacity(files.len());
    let mut seen = HashSet::new();
    for (i, src) in files.iter().enumerate() {
        if path_in_stage(stage_dir, src) {
            out.push(src.clone());
            continue;
        }
        let mut name = src
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| format!("file{i}"));
        if !seen.insert(name.to_lowercase()) || dir.join(&name).exists() {
            name = format!("{i}_{name}");
        }
        let dest = dir.join(name);
        std::fs::copy(src, &dest).map_err(pack_msg)?;
        out.push(dest);
    }
    Ok(out)
}

fn copy_sources_into_stage(stage_dir: &Path, files: &[PathBuf]) -> Result<Vec<PathBuf>, PackError> {
    let dir = stage_dir.join("sources");
    create_stage_dir(&dir)?;
    let mut out = Vec::with_capacity(files.len());
    let mut seen = HashSet::new();
    for (i, src) in files.iter().enumerate() {
        let mut name = src
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| format!("file{i}"));
        if !seen.insert(name.to_lowercase()) {
            name = format!("{i}_{name}");
        }
        let dest = dir.join(name);
        std::fs::copy(src, &dest).map_err(pack_msg)?;
        out.push(dest);
    }
    Ok(out)
}

fn roots_path(data_dir: &Path) -> PathBuf {
    data_dir.join("staging-roots.json")
}

pub fn register_staging_root(data_dir: &Path, root: &Path) -> Result<(), PackError> {
    let path = roots_path(data_dir);
    let lock = CrossProcessLock::acquire(&sibling_lock_path(&path)).map_err(pack_msg)?;
    let mut roots = read_roots(&path);
    let text = root.to_string_lossy().into_owned();
    if !roots.iter().any(|r| r == &text) {
        roots.push(text);
    }
    let data = serde_json::to_vec_pretty(&roots).map_err(pack_msg)?;
    crate::win32::replace_file_unique(&path, &data, None).map_err(pack_msg)?;
    drop(lock);
    Ok(())
}

fn unregister_staging_root(data_dir: &Path, root: &Path) {
    let path = roots_path(data_dir);
    let Ok(_lock) = CrossProcessLock::acquire(&sibling_lock_path(&path)) else {
        return;
    };
    let text = root.to_string_lossy();
    let roots = read_roots(&path)
        .into_iter()
        .filter(|r| r != text.as_ref())
        .collect::<Vec<_>>();
    if let Ok(data) = serde_json::to_vec_pretty(&roots) {
        let _ = crate::win32::replace_file_unique(&path, &data, None);
    }
}

fn read_roots(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn sweep_staging(data_dir: &Path, settings: &crate::models::EngineSettings) {
    let mut roots = read_roots(&roots_path(data_dir));
    if !settings.watch_dir.trim().is_empty() {
        roots.push(settings.watch_dir.clone());
    }
    if !settings.fixed_output_dir.trim().is_empty() {
        roots.push(settings.fixed_output_dir.clone());
    }
    for root in roots {
        sweep_one(Path::new(&root));
    }
}

fn sweep_one(root: &Path) {
    let Ok(meta) = std::fs::symlink_metadata(root) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return;
    }
    let Ok(rd) = std::fs::read_dir(root) else {
        return;
    };
    let now = SystemTime::now();
    for ent in rd.flatten() {
        let name = ent.file_name();
        let name = name.to_string_lossy();
        if !name.starts_with(STAGE_PREFIX) || name.ends_with(".lock") {
            continue;
        }
        let path = ent.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        let Ok(modified) = meta.modified() else {
            continue;
        };
        if now.duration_since(modified).unwrap_or_default() < SWEEP_AGE {
            continue;
        }
        let lock_path = sibling_lock_path(&path);
        let Ok(Some(lock)) = CrossProcessLock::try_acquire(&lock_path) else {
            continue;
        };
        let _ = remove_tree(&path);
        drop(lock);
        let _ = std::fs::remove_file(&lock_path);
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let dig = Sha256::digest(bytes);
    dig.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_zip_comment_keeps_byte_len() {
        let dir = std::env::temp_dir().join(format!("uz-cmt-{}", crate::models::new_id("c")));
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("a.txt");
        std::fs::write(&src, b"hi").unwrap();
        let comment = vec![0xFF, 0xFE, 0x80, 0x81];
        let parts = write_zip(
            &dir.join("layer"),
            &[src],
            CompressionLevel::Store,
            None,
            true,
            false,
            None,
            None,
            Some(comment.clone()),
            &Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        let bytes = std::fs::read(&parts[0]).unwrap();
        assert!(
            bytes.ends_with(&comment),
            "comment was expanded away from {} bytes",
            comment.len()
        );
        let n = bytes.len();
        let len = u16::from_le_bytes([bytes[n - comment.len() - 2], bytes[n - comment.len() - 1]]);
        assert_eq!(len as usize, comment.len());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn promote_refuses_to_unlink_outside_stage() {
        use crate::recipes::builtin_presets;
        let dir = std::env::temp_dir().join(format!("uz-prom-{}", crate::models::new_id("p")));
        std::fs::create_dir_all(&dir).unwrap();
        let stage = dir.join("stage");
        std::fs::create_dir(&stage).unwrap();
        let dest = dir.join("dest");
        std::fs::create_dir(&dest).unwrap();
        let data = dir.join("data");
        std::fs::create_dir(&data).unwrap();
        let src = dir.join("note.zip");
        std::fs::write(&src, b"PK-keep").unwrap();
        let recipe = builtin_presets().remove(0);
        let settings = crate::models::EngineSettings::default();
        let req = PackRequest {
            recipe_id: Some(recipe.id.as_str()),
            recipe: &recipe,
            sources: std::slice::from_ref(&src),
            dest_dir: &dest,
            base_stem: "clip",
            password: None,
            layer_passwords: Vec::new(),
            settings: &settings,
            data_dir: &data,
            vault: None,
            start_mode: StartMode::FullPipeline,
            payload_format: None,
            cancel: Arc::new(AtomicBool::new(false)),
        };
        let err = promote_pack_layer(&req, &stage, std::slice::from_ref(&src), &[], None);
        assert!(err.is_err(), "outside path was unlinked: {err:?}");
        assert_eq!(std::fs::read(&src).unwrap(), b"PK-keep");
        let inside = stage.join("clip.zip");
        std::fs::write(&inside, b"PK-move").unwrap();
        let moved =
            promote_pack_layer(&req, &stage, std::slice::from_ref(&inside), &[], None).unwrap();
        assert!(!inside.exists(), "a path inside the stage was not moved");
        assert_eq!(moved.created.len(), 1);
        assert_eq!(std::fs::read(&moved.created[0]).unwrap(), b"PK-move");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn autosuffix_retargets_fixed_parity_basename() {
        let dir = std::env::temp_dir().join(format!("uz-par-{}", crate::models::new_id("p")));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("clip.zip"), b"zip").unwrap();
        std::fs::write(dir.join("unveil-parity.par2"), b"par").unwrap();
        std::fs::write(dir.join("unveil-parity.vol000+01.par2"), b"vol").unwrap();
        assert_eq!(
            retarget_stem("unveil-parity.par2", None, "clip"),
            "clip.par2"
        );
        assert_eq!(
            retarget_stem("unveil-parity.vol000+01.par2", None, "clip (2)"),
            "clip (2).vol000+01.par2"
        );
        assert_eq!(
            retarget_stem("clip.par2", Some("clip"), "clip (2)"),
            "clip (2).par2"
        );
        assert_eq!(
            retarget_stem("notes.par2", Some("clip"), "clip (2)"),
            "notes.par2"
        );
        let names = [
            "clip.zip".to_string(),
            "unveil-parity.par2".to_string(),
            "unveil-parity.vol000+01.par2".to_string(),
        ];
        let planned = output_names(
            &dir,
            "clip",
            &names[..1],
            &names[1..],
            ConflictPolicy::AutoSuffix,
        )
        .unwrap();
        assert_eq!(
            planned,
            ["clip (2).zip", "clip (2).par2", "clip (2).vol000+01.par2"]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// In-place edits are only for one ordinary zip. Disguised, split, nested,
/// 7z, and RAR archives stay read-only here.
pub fn zip_inplace_editable(job: &ArchiveJob) -> bool {
    job.depth == 0
        && job.parts.len() == 1
        && job.archive_offset == 0
        && !job.missing_pk_prefix
        && job.kind == "single"
        && job.archive_format.as_deref() == Some("zip")
        && !is_disguised(job)
}

#[derive(Debug, Clone)]
pub enum ZipEdit {
    Add {
        archive_name: String,
        source: PathBuf,
    },
    Remove {
        entry_index: usize,
    },
    Rename {
        entry_index: usize,
        new_name: String,
    },
    SetComment {
        comment: String,
    },
}

/// An accepted rename is a fixed point of `sanitize_member_relpath`.
/// A name that sanitize would rewrite or reject is refused, so `CON`, a
/// trailing dot, and a drive prefix are not stored under a different path.
pub fn zip_rename_is_fixed_point(name: &str) -> bool {
    if name.is_empty() || name.chars().any(|ch| ch.is_control()) {
        return false;
    }
    let Some(once) = sanitized_zip_name(name) else {
        return false;
    };
    if once != name {
        return false;
    }
    sanitized_zip_name(&once).as_deref() == Some(once.as_str())
}

fn sanitized_zip_name(name: &str) -> Option<String> {
    let (rel, escaped, _) = sanitize_member_relpath(name, true);
    if escaped {
        return None;
    }
    let rel = rel?;
    let text = rel
        .components()
        .map(|component| component.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/");
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

fn zip_names_collide(left: &str, right: &str) -> bool {
    left.eq_ignore_ascii_case(right)
}

pub fn edit_zip_file(path: &Path, edit: &ZipEdit, password: Option<&str>) -> Result<(), String> {
    match edit {
        ZipEdit::Rename { new_name, .. }
        | ZipEdit::Add {
            archive_name: new_name,
            ..
        } if !zip_rename_is_fixed_point(new_name) => {
            return Err("name rejected".into());
        }
        ZipEdit::SetComment { comment } if comment.contains('\0') || comment.len() > 60_000 => {
            return Err("comment rejected".into());
        }
        _ => {}
    }
    let file = File::open(long_path_no_follow(path)).map_err(|err| err.to_string())?;
    let mut archive = ZipArchive::new(file).map_err(|err| err.to_string())?;
    let names = zip_entry_names(&mut archive)?;
    let mut add_options =
        SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    match edit {
        ZipEdit::Rename {
            entry_index,
            new_name,
        } => {
            if *entry_index >= names.len() {
                return Err("missing entry".into());
            }
            if names
                .iter()
                .enumerate()
                .any(|(index, name)| index != *entry_index && zip_names_collide(name, new_name))
            {
                return Err("duplicate name".into());
            }
        }
        ZipEdit::Add {
            archive_name,
            source,
        } => {
            if names
                .iter()
                .any(|name| zip_names_collide(name, archive_name))
            {
                return Err("duplicate name".into());
            }
            let meta = std::fs::symlink_metadata(long_path_no_follow(source))
                .map_err(|err| err.to_string())?;
            if !meta.file_type().is_file() {
                return Err("add source is not a file".into());
            }
            for index in 0..archive.len() {
                let entry = archive
                    .by_index_data(index)
                    .map_err(|err| err.to_string())?;
                if !entry.encrypted() || entry.is_dir() {
                    continue;
                }
                let password = password.ok_or("unlock the ZIP before adding files")?;
                let aes = archive
                    .get_aes_verification_key_and_salt(index)
                    .map_err(|err| err.to_string())?
                    .ok_or("unsupported ZIP encryption")?;
                add_options = add_options.with_aes_encryption(aes.aes_mode, password);
                break;
            }
        }
        ZipEdit::Remove { entry_index } if *entry_index >= names.len() => {
            return Err("missing entry".into());
        }
        _ => {}
    }
    let kept_comment = match edit {
        ZipEdit::SetComment { comment } => comment.clone(),
        _ => String::from_utf8_lossy(archive.comment()).into_owned(),
    };
    let parent = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let tmp = parent.join(format!(".unveilzip_zipedit_{}", new_id("z")));
    let write_result = (|| -> Result<(), String> {
        let out = File::create(long_path_no_follow(&tmp)).map_err(|err| err.to_string())?;
        let mut writer = ZipWriter::new(out);
        if !kept_comment.is_empty() {
            writer
                .set_comment(kept_comment)
                .map_err(|err| err.to_string())?;
        }
        for index in 0..archive.len() {
            if matches!(edit, ZipEdit::Remove { entry_index } if *entry_index == index) {
                continue;
            }
            let entry = archive.by_index_raw(index).map_err(|err| err.to_string())?;
            if let ZipEdit::Rename {
                entry_index,
                new_name,
            } = edit
            {
                if *entry_index == index {
                    writer
                        .raw_copy_file_rename(entry, new_name)
                        .map_err(|err| err.to_string())?;
                    continue;
                }
            }
            writer.raw_copy_file(entry).map_err(|err| err.to_string())?;
        }
        if let ZipEdit::Add {
            archive_name,
            source,
        } = edit
        {
            writer
                .start_file(archive_name.as_str(), add_options)
                .map_err(|err| err.to_string())?;
            let mut src = File::open(long_path_no_follow(source)).map_err(|err| err.to_string())?;
            io::copy(&mut src, &mut writer).map_err(|err| err.to_string())?;
        }
        writer.finish().map_err(|err| err.to_string())?;
        drop(archive);
        #[cfg(all(test, target_os = "linux"))]
        {
            // Linux permits renaming an open archive, so check before replacing it.
            let dest = path.canonicalize().unwrap();
            for fd in std::fs::read_dir("/proc/self/fd").unwrap() {
                if let Ok(target) = std::fs::read_link(fd.unwrap().path()) {
                    assert_ne!(target, dest, "ZIP still open at replacement");
                }
            }
        }
        replace_file_from_path(&tmp, path).map_err(|err| err.to_string())
    })();
    if write_result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    write_result
}

fn zip_entry_names<R: Read + Seek>(archive: &mut ZipArchive<R>) -> Result<Vec<String>, String> {
    let mut names = Vec::with_capacity(archive.len());
    for index in 0..archive.len() {
        let entry = archive.by_index_raw(index).map_err(|err| err.to_string())?;
        let name = entry
            .name()
            .map(|owned| owned.into_owned())
            .unwrap_or_else(|_| String::from_utf8_lossy(entry.name_raw()).into_owned());
        names.push(name);
    }
    Ok(names)
}
