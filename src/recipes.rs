use crate::models::is_windows_device_name;
use crate::win32::{replace_file_unique, sibling_lock_path, CrossProcessLock};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const RECIPE_SCHEMA: u32 = 1;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BundleMode {
    SingleBundle,
    PerTopLevelItem,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ConflictPolicy {
    AutoSuffix,
    Ask,
    RecycleAndReplace,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PasswordPolicy {
    None,
    PromptEachTime,
    VaultEntry { id: String },
    GenerateAndSave { length: u8 },
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PackFormat {
    Zip,
    SevenZ,
    Rar,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CompressionLevel {
    Store,
    Fast,
    Normal,
    Maximum,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum SplitMode {
    RawBytes { bytes: u64 },
    RawPartCount { count: u32 },
    RarVolumes { bytes: u64 },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "pattern", rename_all = "snake_case")]
pub enum RenamePattern {
    KeepStem,
    Sequential { prefix: String, pad: u8 },
    RandomHex { bytes: u8 },
    Uuid,
    Custom { name: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RecipeStage {
    Compress {
        enabled: bool,
        format: PackFormat,
        level: CompressionLevel,
        encrypt_headers: bool,
        exclude_globs: Vec<String>,
        strip_metadata: bool,
        rar_recovery_pct: Option<u8>,
        #[serde(default)]
        password_policy: Option<PasswordPolicy>,
    },
    Split {
        enabled: bool,
        mode: SplitMode,
    },
    Rename {
        enabled: bool,
        pattern: RenamePattern,
        suffix: Option<String>,
    },
    StripPk {
        enabled: bool,
    },
    CarrierPrepend {
        enabled: bool,
        carrier_path: String,
    },
    RandomZipComment {
        enabled: bool,
        byte_len: u16,
    },
    ParityPar2 {
        enabled: bool,
        redundancy_pct: u8,
    },
}

impl RecipeStage {
    pub fn enabled(&self) -> bool {
        match self {
            Self::Compress { enabled, .. }
            | Self::Split { enabled, .. }
            | Self::Rename { enabled, .. }
            | Self::StripPk { enabled }
            | Self::CarrierPrepend { enabled, .. }
            | Self::RandomZipComment { enabled, .. }
            | Self::ParityPar2 { enabled, .. } => *enabled,
        }
    }
}

pub fn compress_inherits_recipe_password(recipe: &Recipe, re_mask: bool) -> bool {
    let mut skip_compress = re_mask;
    recipe
        .stages
        .iter()
        .filter(|stage| stage.enabled())
        .any(|stage| match stage {
            RecipeStage::Compress {
                password_policy, ..
            } => {
                if skip_compress {
                    skip_compress = false;
                    return false;
                }
                password_policy.is_none()
            }
            _ => false,
        })
}

pub fn enabled_compress_policies(recipe: &Recipe) -> Vec<PasswordPolicy> {
    recipe
        .stages
        .iter()
        .filter(|stage| stage.enabled())
        .filter_map(|stage| match stage {
            RecipeStage::Compress {
                password_policy, ..
            } => Some(
                password_policy
                    .clone()
                    .unwrap_or_else(|| recipe.password_policy.clone()),
            ),
            _ => None,
        })
        .collect()
}

pub fn generated_layer_secrets(
    recipe: &Recipe,
    layer_passwords: &[Option<String>],
) -> Vec<(usize, String)> {
    let mut seen = std::collections::HashSet::new();
    enabled_compress_policies(recipe)
        .into_iter()
        .enumerate()
        .filter_map(|(idx, policy)| match policy {
            PasswordPolicy::GenerateAndSave { .. } => layer_passwords
                .get(idx)
                .and_then(|secret| secret.clone())
                .filter(|secret| seen.insert(secret.clone()))
                .map(|secret| (idx, secret)),
            _ => None,
        })
        .collect()
}

pub fn any_explicit_layer_prompt(recipe: &Recipe) -> bool {
    recipe
        .stages
        .iter()
        .filter(|stage| stage.enabled())
        .any(|stage| {
            matches!(
                stage,
                RecipeStage::Compress {
                    password_policy: Some(PasswordPolicy::PromptEachTime),
                    ..
                }
            )
        })
}

pub fn pack_needs_unlocked_vault(recipe: &Recipe, re_mask: bool) -> bool {
    let mut skip_compress = re_mask;
    let explicit = recipe
        .stages
        .iter()
        .filter(|stage| stage.enabled())
        .any(|stage| match stage {
            RecipeStage::Compress {
                password_policy, ..
            } => {
                if skip_compress {
                    skip_compress = false;
                    return false;
                }
                matches!(
                    password_policy,
                    Some(
                        PasswordPolicy::VaultEntry { .. } | PasswordPolicy::GenerateAndSave { .. }
                    )
                )
            }
            _ => false,
        });
    explicit
        || (compress_inherits_recipe_password(recipe, re_mask)
            && matches!(
                recipe.password_policy,
                PasswordPolicy::VaultEntry { .. } | PasswordPolicy::GenerateAndSave { .. }
            ))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Recipe {
    pub schema_version: u32,
    pub id: String,
    pub name: String,
    pub builtin: bool,
    pub pinned_slot: Option<u8>,
    pub bundle_mode: BundleMode,
    pub conflict_policy: ConflictPolicy,
    pub password_policy: PasswordPolicy,
    pub verify_before_promote: bool,
    pub auto_copy_share_card: bool,
    pub stages: Vec<RecipeStage>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PortableRecipe {
    pub schema_version: u32,
    pub id: String,
    pub name: String,
    pub bundle_mode: BundleMode,
    pub conflict_policy: ConflictPolicy,
    pub password_policy: PasswordPolicy,
    pub verify_before_promote: bool,
    pub auto_copy_share_card: bool,
    pub stages: Vec<RecipeStage>,
    pub carrier_required: bool,
}

pub struct RecipeStore {
    path: PathBuf,
    recipes: Vec<Recipe>,
}

impl RecipeStore {
    pub fn open(path: &Path) -> Self {
        let mut recipes = std::fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str::<Vec<Recipe>>(&s).ok())
            .unwrap_or_default();
        let mut changed = false;
        for preset in builtin_presets() {
            if !recipes.iter().any(|r| r.id == preset.id) {
                recipes.push(preset);
                changed = true;
            }
        }
        let store = Self {
            path: path.to_path_buf(),
            recipes,
        };
        if changed {
            let mut store = store;
            let _ = store.save();
            store
        } else {
            store
        }
    }

    pub fn list(&self) -> &[Recipe] {
        &self.recipes
    }

    pub fn get(&self, id: &str) -> Option<&Recipe> {
        self.recipes.iter().find(|r| r.id == id)
    }

    pub fn save(&mut self) -> Result<(), String> {
        let lock_path = sibling_lock_path(&self.path);
        let _lock = CrossProcessLock::acquire(&lock_path).map_err(|e| e.to_string())?;
        if let Some(parent) = self.path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let data = serde_json::to_vec_pretty(&self.recipes).map_err(|e| e.to_string())?;
        replace_file_unique(&self.path, &data, None).map_err(|e| e.to_string())
    }

    pub fn upsert(&mut self, mut recipe: Recipe) -> Result<(), String> {
        validate_recipe_shape(&recipe)?;
        if let Some(existing) = self.recipes.iter_mut().find(|r| r.id == recipe.id) {
            if existing.builtin {
                return Err("builtin recipe is immutable".to_string());
            }
            *existing = recipe;
        } else {
            recipe.builtin = false;
            self.recipes.push(recipe);
        }
        self.save()
    }

    pub fn remove(&mut self, id: &str) -> Result<(), String> {
        let Some(pos) = self.recipes.iter().position(|r| r.id == id) else {
            return Err("missing recipe".to_string());
        };
        if self.recipes[pos].builtin {
            return Err("builtin recipe is immutable".to_string());
        }
        let removed = self.recipes.remove(pos);
        if let Err(err) = self.save() {
            self.recipes.insert(pos, removed);
            return Err(err);
        }
        Ok(())
    }

    pub fn duplicate(&mut self, id: &str, reserved: &[String]) -> Result<Recipe, String> {
        let Some(src) = self.get(id).cloned() else {
            return Err("missing recipe".to_string());
        };
        let mut n = 2u32;
        let new_id = loop {
            let candidate = if src.id.len() + 1 + n.to_string().len() <= 40 {
                format!("{}-{n}", src.id)
            } else {
                format!("copy-{n}")
            };
            if valid_slug(&candidate)
                && self.get(&candidate).is_none()
                && !reserved.contains(&candidate)
            {
                break candidate;
            }
            n += 1;
            if n > 99 {
                return Err("duplicate recipe id".to_string());
            }
        };
        let mut name = format!("{} copy", src.name.trim());
        if name.chars().count() > 64 {
            name = name.chars().take(64).collect();
        }
        let copy = Recipe {
            schema_version: RECIPE_SCHEMA,
            id: new_id,
            name,
            builtin: false,
            pinned_slot: None,
            bundle_mode: src.bundle_mode,
            conflict_policy: src.conflict_policy,
            password_policy: src.password_policy,
            verify_before_promote: src.verify_before_promote,
            auto_copy_share_card: src.auto_copy_share_card,
            stages: src.stages,
        };
        let id = copy.id.clone();
        self.upsert(copy)?;
        self.get(&id)
            .cloned()
            .ok_or_else(|| "missing recipe".to_string())
    }
}

pub fn builtin_presets() -> Vec<Recipe> {
    vec![
        preset(
            "nested-split-wrap",
            "Nested Split & Wrap",
            PasswordPolicy::None,
            vec![
                RecipeStage::Compress {
                    enabled: true,
                    format: PackFormat::Zip,
                    level: CompressionLevel::Normal,
                    encrypt_headers: false,
                    exclude_globs: Vec::new(),
                    strip_metadata: true,
                    rar_recovery_pct: None,
                    password_policy: None,
                },
                RecipeStage::Split {
                    enabled: true,
                    mode: SplitMode::RawPartCount { count: 2 },
                },
                RecipeStage::Compress {
                    enabled: true,
                    format: PackFormat::Zip,
                    level: CompressionLevel::Store,
                    encrypt_headers: false,
                    exclude_globs: Vec::new(),
                    strip_metadata: false,
                    rar_recovery_pct: None,
                    password_policy: None,
                },
                RecipeStage::Rename {
                    enabled: true,
                    pattern: RenamePattern::KeepStem,
                    suffix: Some("jpg".to_string()),
                },
            ],
        ),
        preset(
            "standard-zip",
            "Standard ZIP",
            PasswordPolicy::None,
            vec![RecipeStage::Compress {
                enabled: true,
                format: PackFormat::Zip,
                level: CompressionLevel::Normal,
                encrypt_headers: false,
                exclude_globs: Vec::new(),
                strip_metadata: false,
                rar_recovery_pct: None,
                password_policy: None,
            }],
        ),
        preset(
            "quick-suffix",
            "Quick suffix",
            PasswordPolicy::None,
            vec![
                RecipeStage::Compress {
                    enabled: true,
                    format: PackFormat::Zip,
                    level: CompressionLevel::Fast,
                    encrypt_headers: false,
                    exclude_globs: Vec::new(),
                    strip_metadata: true,
                    rar_recovery_pct: None,
                    password_policy: None,
                },
                RecipeStage::Rename {
                    enabled: true,
                    pattern: RenamePattern::KeepStem,
                    suffix: Some("jpg".to_string()),
                },
            ],
        ),
        preset(
            "split-single-wrap",
            "Split single wrap",
            PasswordPolicy::None,
            vec![
                RecipeStage::Compress {
                    enabled: true,
                    format: PackFormat::Zip,
                    level: CompressionLevel::Store,
                    encrypt_headers: false,
                    exclude_globs: Vec::new(),
                    strip_metadata: true,
                    rar_recovery_pct: None,
                    password_policy: None,
                },
                RecipeStage::Split {
                    enabled: true,
                    mode: SplitMode::RawBytes {
                        bytes: 4 * 1024 * 1024,
                    },
                },
            ],
        ),
        preset(
            "encrypted-7z-carrier",
            "Encrypted 7z carrier",
            PasswordPolicy::PromptEachTime,
            vec![
                RecipeStage::Compress {
                    enabled: true,
                    format: PackFormat::SevenZ,
                    level: CompressionLevel::Normal,
                    encrypt_headers: true,
                    exclude_globs: Vec::new(),
                    strip_metadata: true,
                    rar_recovery_pct: None,
                    password_policy: None,
                },
                RecipeStage::CarrierPrepend {
                    enabled: true,
                    carrier_path: String::new(),
                },
            ],
        ),
    ]
}

fn preset(id: &str, name: &str, password: PasswordPolicy, stages: Vec<RecipeStage>) -> Recipe {
    Recipe {
        schema_version: RECIPE_SCHEMA,
        id: id.to_string(),
        name: name.to_string(),
        builtin: true,
        pinned_slot: None,
        bundle_mode: BundleMode::SingleBundle,
        conflict_policy: ConflictPolicy::AutoSuffix,
        password_policy: password,
        verify_before_promote: true,
        auto_copy_share_card: false,
        stages,
    }
}

pub fn valid_slug(id: &str) -> bool {
    let n = id.len();
    (1..=40).contains(&n)
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !is_windows_device_name(id)
}

pub fn rename_token_ok(token: &str) -> bool {
    if token.is_empty() {
        return true;
    }
    if token == "." || token == ".." {
        return false;
    }
    if token.ends_with(['.', ' ']) {
        return false;
    }
    if token.contains(['/', '\\', ':', '<', '>', '"', '|', '?', '*']) {
        return false;
    }
    if token.contains("..") {
        return false;
    }
    if token.chars().any(|c| c.is_control()) {
        return false;
    }
    !is_windows_device_name(token)
}

pub fn output_name_ok(name: &str) -> bool {
    if name.is_empty() || name == "." || name == ".." {
        return false;
    }
    if name.ends_with(['.', ' ']) {
        return false;
    }
    if name.contains(['/', '\\', ':']) || name.chars().any(|c| c.is_control()) {
        return false;
    }
    if name.split(['/', '\\']).any(|seg| seg == "." || seg == "..") {
        return false;
    }
    !is_windows_device_name(name)
}

pub fn raw_split_part_name(stem: &str, payload_ext: &str, index: usize) -> String {
    let part = index + 1;
    if payload_ext.is_empty() {
        format!("{stem}.{part:03}")
    } else {
        format!("{stem}.{payload_ext}.{part:03}")
    }
}

pub fn validate_recipe_shape(recipe: &Recipe) -> Result<(), String> {
    if recipe.schema_version != RECIPE_SCHEMA {
        return Err("unsupported schema".to_string());
    }
    if !valid_slug(&recipe.id) {
        return Err("invalid recipe id".to_string());
    }
    let name = recipe.name.trim();
    if name.is_empty() || name.chars().count() > 64 {
        return Err("invalid recipe name".to_string());
    }
    if recipe.stages.is_empty() || recipe.stages.len() > 12 {
        return Err("stage count".to_string());
    }
    if let Some(slot) = recipe.pinned_slot {
        if !(1..=3).contains(&slot) {
            return Err("pin slot".to_string());
        }
    }
    for stage in &recipe.stages {
        if let RecipeStage::Rename {
            enabled,
            pattern,
            suffix,
        } = stage
        {
            if !*enabled {
                continue;
            }
            if let RenamePattern::Sequential { prefix, .. } = pattern {
                if !rename_token_ok(prefix) {
                    return Err("rename prefix".to_string());
                }
            }
            if let RenamePattern::Custom { name } = pattern {
                if name.trim().is_empty() || !rename_token_ok(name) {
                    return Err("rename custom".to_string());
                }
            }
            if let Some(suffix) = suffix {
                if !rename_token_ok(suffix) {
                    return Err("rename suffix".to_string());
                }
            }
        }
    }
    Ok(())
}

pub fn export_portable(recipe: &Recipe) -> PortableRecipe {
    let mut stages = recipe.stages.clone();
    let mut carrier_required = false;
    for stage in &mut stages {
        if let RecipeStage::CarrierPrepend { carrier_path, .. } = stage {
            if !carrier_path.is_empty() {
                carrier_required = true;
            }
            carrier_path.clear();
        }
        if let RecipeStage::Compress {
            password_policy: Some(pw),
            ..
        } = stage
        {
            if matches!(pw, PasswordPolicy::VaultEntry { .. }) {
                *pw = PasswordPolicy::PromptEachTime;
            }
        }
    }
    let password_policy = match &recipe.password_policy {
        PasswordPolicy::VaultEntry { .. } => PasswordPolicy::PromptEachTime,
        other => other.clone(),
    };
    PortableRecipe {
        schema_version: recipe.schema_version,
        id: recipe.id.clone(),
        name: recipe.name.clone(),
        bundle_mode: recipe.bundle_mode,
        conflict_policy: recipe.conflict_policy,
        password_policy,
        verify_before_promote: recipe.verify_before_promote,
        auto_copy_share_card: recipe.auto_copy_share_card,
        stages,
        carrier_required,
    }
}

pub fn import_portable(portable: PortableRecipe, taken: &[String]) -> Result<Recipe, String> {
    if portable.schema_version != RECIPE_SCHEMA {
        return Err("unsupported schema".to_string());
    }
    for stage in &portable.stages {
        if let RecipeStage::CarrierPrepend { carrier_path, .. } = stage {
            if !carrier_path.is_empty() {
                return Err("carrier path".to_string());
            }
        }
    }
    let mut id = portable.id.clone();
    if !valid_slug(&id) {
        return Err("invalid recipe id".to_string());
    }
    if taken.iter().any(|t| t == &id) {
        let mut n = 2u32;
        loop {
            let candidate = format!("{id}-{n}");
            if candidate.len() <= 40 && !taken.iter().any(|t| t == &candidate) {
                id = candidate;
                break;
            }
            n += 1;
            if n > 99 {
                return Err("duplicate recipe id".to_string());
            }
        }
    }
    let recipe = Recipe {
        schema_version: RECIPE_SCHEMA,
        id,
        name: portable.name,
        builtin: false,
        pinned_slot: None,
        bundle_mode: portable.bundle_mode,
        conflict_policy: portable.conflict_policy,
        password_policy: portable.password_policy,
        verify_before_promote: portable.verify_before_promote,
        auto_copy_share_card: portable.auto_copy_share_card,
        stages: portable.stages,
    };
    validate_recipe_shape(&recipe)?;
    Ok(recipe)
}

/// A missing id is an error. Settings' `default_recipe_id` is not a fallback.
pub fn require_recipe_id(recipe_id: Option<&str>) -> Result<&str, &'static str> {
    match recipe_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(id) if valid_slug(id) => Ok(id),
        Some(_) => Err("invalid recipe id"),
        None => Err("missing recipe id"),
    }
}
