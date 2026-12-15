//! Explorer cascade under the two UnveilZip shell keys.
//! Registry writes exist only on Windows. Everywhere else, register and
//! unregister fail closed and sync does nothing because the root key is absent.

use crate::i18n::t;
use crate::recipes::Recipe;
use std::path::Path;

pub const ROOT_FILE: &str = r"Software\Classes\*\shell\UnveilZip";
pub const ROOT_DIR: &str = r"Software\Classes\Directory\shell\UnveilZip";

const PIN_KEYS: [(u8, &str); 3] = [
    (1, "6_pack_pin_1"),
    (2, "7_pack_pin_2"),
    (3, "8_pack_pin_3"),
];

#[cfg(not(windows))]
const WINDOWS_ONLY: &str = "Explorer context menus can only be changed on Windows";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedRecipe {
    pub slot: u8,
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MenuVerb {
    pub subkey: &'static str,
    pub label: String,
    pub command_flags: Option<u32>,
    pub arguments: String,
}

/// Strip CR, LF, and NUL, keep the first 64 characters, then escape `&` as `&&`.
pub fn escape_menu_label(name: &str) -> String {
    let stripped: String = name
        .chars()
        .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
        .take(64)
        .collect();
    stripped.replace('&', "&&")
}

pub fn pins_from_recipes(recipes: &[Recipe]) -> Vec<PinnedRecipe> {
    let mut pins: Vec<PinnedRecipe> = recipes
        .iter()
        .filter_map(|recipe| {
            let slot = recipe.pinned_slot?;
            if !(1..=3).contains(&slot) {
                return None;
            }
            Some(PinnedRecipe {
                slot,
                id: recipe.id.clone(),
                name: recipe.name.clone(),
            })
        })
        .collect();
    pins.sort_by_key(|pin| pin.slot);
    pins.dedup_by_key(|pin| pin.slot);
    pins.truncate(3);
    pins
}

/// Pin subkeys that are not in the current 3-slot set and must be removed.
pub fn stale_pin_subkeys(pins: &[PinnedRecipe]) -> Vec<&'static str> {
    PIN_KEYS
        .iter()
        .filter(|(slot, _)| !pins.iter().any(|pin| pin.slot == *slot))
        .map(|(_, key)| *key)
        .collect()
}

pub fn menu_verbs(locale: &str, pins: &[PinnedRecipe]) -> Vec<MenuVerb> {
    let mut verbs = vec![
        MenuVerb {
            subkey: "1_here",
            label: escape_menu_label(&t(locale, "menu.extractHere")),
            command_flags: None,
            arguments: "--action extract-here \"%1\"".to_string(),
        },
        MenuVerb {
            subkey: "2_to",
            label: escape_menu_label(&t(locale, "menu.extractTo")),
            command_flags: None,
            arguments: "--action extract-to-folder \"%1\"".to_string(),
        },
        MenuVerb {
            subkey: "3_files",
            label: escape_menu_label(&t(locale, "menu.extractFiles")),
            command_flags: None,
            arguments: "--action extract-files \"%1\"".to_string(),
        },
        MenuVerb {
            subkey: "4_pack_dialog",
            label: escape_menu_label(&t(locale, "menu.addArchive")),
            command_flags: Some(0x20),
            arguments: "--action pack-dialog \"%1\"".to_string(),
        },
        MenuVerb {
            subkey: "5_pack_default",
            label: escape_menu_label(&t(locale, "menu.quickPack")),
            command_flags: None,
            arguments: "--action pack-default \"%1\"".to_string(),
        },
    ];
    for pin in pins.iter().take(3) {
        let Some((_, subkey)) = PIN_KEYS.iter().find(|(slot, _)| *slot == pin.slot) else {
            continue;
        };
        verbs.push(MenuVerb {
            subkey,
            label: escape_menu_label(&pin.name),
            command_flags: None,
            arguments: format!("--action pack-recipe --recipe \"{}\" \"%1\"", pin.id),
        });
    }
    verbs
}

pub fn is_registered() -> bool {
    #[cfg(windows)]
    {
        key_exists(ROOT_FILE)
    }
    #[cfg(not(windows))]
    {
        false
    }
}

pub fn register(exe: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        let data_dir = crate::win32::get_app_data_dir();
        let settings = load_settings(&data_dir);
        let store = crate::recipes::RecipeStore::open(&data_dir.join("recipes.json"));
        let locale = crate::i18n::resolve_locale(&settings.language);
        write_menu(exe, &locale, store.list())
    }
    #[cfg(not(windows))]
    {
        let _ = exe;
        Err(WINDOWS_ONLY.to_string())
    }
}

pub fn unregister() -> Result<(), String> {
    #[cfg(windows)]
    {
        delete_root(ROOT_FILE)?;
        delete_root(ROOT_DIR)
    }
    #[cfg(not(windows))]
    {
        Err(WINDOWS_ONLY.to_string())
    }
}

pub const ASSOCIATION_PROGID: &str = r"Software\Classes\UnveilZip.Archive";
pub const ASSOCIATION_CAPABILITIES: &str = r"Software\UnveilZip\Capabilities";
pub const ASSOCIATION_FILE_TYPES: &str = r"Software\UnveilZip\Capabilities\FileAssociations";
pub const ASSOCIATION_REGISTERED: &str = r"Software\RegisteredApplications";

/// Keys written for the opt-in per-user association. `UserChoice` is absent
/// on purpose: Windows Default Apps is where the user confirms the default.
/// Test-only. The Windows bin writes these constants directly, and
/// `#![cfg_attr(not(windows), allow(dead_code))]` hides this on Linux.
#[cfg(test)]
fn association_registry_keys() -> &'static [&'static str] {
    &[
        ASSOCIATION_PROGID,
        ASSOCIATION_CAPABILITIES,
        ASSOCIATION_FILE_TYPES,
        ASSOCIATION_REGISTERED,
    ]
}

pub fn associations_registered() -> bool {
    #[cfg(windows)]
    {
        key_exists(ASSOCIATION_PROGID)
    }
    #[cfg(not(windows))]
    {
        false
    }
}

pub fn register_file_associations(exe: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        write_file_associations(exe)?;
        launch_default_apps()
    }
    #[cfg(not(windows))]
    {
        let _ = exe;
        Err(WINDOWS_ONLY.to_string())
    }
}

pub fn unregister_file_associations() -> Result<(), String> {
    #[cfg(windows)]
    {
        delete_root(ASSOCIATION_PROGID)?;
        delete_root(r"Software\UnveilZip")?;
        delete_value(ASSOCIATION_REGISTERED, "UnveilZip")
    }
    #[cfg(not(windows))]
    {
        Err(WINDOWS_ONLY.to_string())
    }
}

/// Rewrites the cascade from the current pins. No-op when the root key is absent.
pub fn sync_if_registered(exe: &Path, locale: &str, recipes: &[Recipe]) -> Result<(), String> {
    if !is_registered() {
        return Ok(());
    }
    #[cfg(windows)]
    {
        write_menu(exe, locale, recipes)
    }
    #[cfg(not(windows))]
    {
        let _ = (exe, locale, recipes);
        Ok(())
    }
}

#[cfg(windows)]
fn load_settings(data_dir: &Path) -> crate::models::EngineSettings {
    let mut settings: crate::models::EngineSettings =
        std::fs::read_to_string(data_dir.join("settings.json"))
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default();
    settings.normalize();
    settings
}

#[cfg(windows)]
fn write_menu(exe: &Path, locale: &str, recipes: &[Recipe]) -> Result<(), String> {
    let pins = pins_from_recipes(recipes);
    let verbs = menu_verbs(locale, &pins);
    let stale = stale_pin_subkeys(&pins);
    let icon = format!("\"{}\",0", exe.display());
    for root in [ROOT_FILE, ROOT_DIR] {
        let key = create_key(HKEY_CURRENT_USER, root)?;
        set_sz(key.0, Some("MUIVerb"), "UnveilZip")?;
        set_sz(key.0, Some("SubCommands"), "")?;
        set_sz(key.0, Some("MultiSelectModel"), "Player")?;
        set_sz(key.0, Some("Icon"), &icon)?;
        for verb in &verbs {
            let verb_key = create_key(key.0, &format!("shell\\{}", verb.subkey))?;
            set_sz(verb_key.0, None, &verb.label)?;
            if let Some(flags) = verb.command_flags {
                set_dword(verb_key.0, "CommandFlags", flags)?;
            }
            let command = create_key(verb_key.0, "command")?;
            let line = format!("\"{}\" {}", exe.display(), verb.arguments);
            set_sz(command.0, None, &line)?;
        }
        for child in &stale {
            delete_tree(&format!("{root}\\shell\\{child}"))?;
        }
    }
    Ok(())
}

#[cfg(windows)]
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegOpenKeyExW, RegSetValueExW, HKEY,
    HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_DWORD, REG_OPTION_NON_VOLATILE, REG_SZ,
};

#[cfg(windows)]
struct RegKey(HKEY);

#[cfg(windows)]
impl Drop for RegKey {
    fn drop(&mut self) {
        unsafe {
            RegCloseKey(self.0);
        }
    }
}

#[cfg(windows)]
fn wide_z(text: &str) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    let mut wide: Vec<u16> = std::ffi::OsStr::new(text).encode_wide().collect();
    wide.push(0);
    wide
}

#[cfg(windows)]
fn create_key(parent: HKEY, sub: &str) -> Result<RegKey, String> {
    let wide = wide_z(sub);
    let mut out = std::ptr::null_mut();
    let err = unsafe {
        RegCreateKeyExW(
            parent,
            wide.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            std::ptr::null(),
            &mut out,
            std::ptr::null_mut(),
        )
    };
    if err != 0 || out.is_null() {
        return Err(format!("could not create registry key {sub} ({err})"));
    }
    Ok(RegKey(out))
}

#[cfg(windows)]
fn set_sz(key: HKEY, name: Option<&str>, value: &str) -> Result<(), String> {
    let name_buf = name.map(wide_z);
    let name_ptr = name_buf
        .as_ref()
        .map(|wide| wide.as_ptr())
        .unwrap_or(std::ptr::null());
    let data = wide_z(value);
    let err = unsafe {
        RegSetValueExW(
            key,
            name_ptr,
            0,
            REG_SZ,
            data.as_ptr() as *const u8,
            (data.len() * 2) as u32,
        )
    };
    if err == 0 {
        Ok(())
    } else {
        Err(format!("registry value failed ({err})"))
    }
}

#[cfg(windows)]
fn set_dword(key: HKEY, name: &str, value: u32) -> Result<(), String> {
    let name_w = wide_z(name);
    let bytes = value.to_le_bytes();
    let err = unsafe { RegSetValueExW(key, name_w.as_ptr(), 0, REG_DWORD, bytes.as_ptr(), 4) };
    if err == 0 {
        Ok(())
    } else {
        Err(format!("registry value failed ({err})"))
    }
}

#[cfg(windows)]
fn key_exists(subkey: &str) -> bool {
    let wide = wide_z(subkey);
    let mut key = std::ptr::null_mut();
    let err = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, wide.as_ptr(), 0, KEY_READ, &mut key) };
    if err == 0 && !key.is_null() {
        unsafe { RegCloseKey(key) };
        true
    } else {
        false
    }
}

#[cfg(windows)]
fn delete_tree(subkey: &str) -> Result<(), String> {
    let wide = wide_z(subkey);
    let err = unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, wide.as_ptr()) };
    if err == 0 || err == 2 {
        Ok(())
    } else {
        Err(format!("could not remove registry key {subkey} ({err})"))
    }
}

#[cfg(windows)]
fn delete_root(subkey: &str) -> Result<(), String> {
    delete_tree(subkey)
}

#[cfg(windows)]
fn delete_value(subkey: &str, name: &str) -> Result<(), String> {
    use windows_sys::Win32::System::Registry::RegDeleteValueW;
    let wide = wide_z(subkey);
    let mut key = std::ptr::null_mut();
    let err = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, wide.as_ptr(), 0, KEY_WRITE, &mut key) };
    if err == 2 {
        return Ok(());
    }
    if err != 0 || key.is_null() {
        return Err(format!("could not open registry key {subkey} ({err})"));
    }
    let name_w = wide_z(name);
    let del = unsafe { RegDeleteValueW(key, name_w.as_ptr()) };
    unsafe { RegCloseKey(key) };
    if del == 0 || del == 2 {
        Ok(())
    } else {
        Err(format!("could not remove registry value {name} ({del})"))
    }
}

#[cfg(windows)]
fn write_file_associations(exe: &Path) -> Result<(), String> {
    let prog = create_key(HKEY_CURRENT_USER, ASSOCIATION_PROGID)?;
    set_sz(prog.0, None, "UnveilZip Archive")?;
    let command = create_key(prog.0, r"shell\open\command")?;
    set_sz(command.0, None, &format!("\"{}\" \"%1\"", exe.display()))?;
    let caps = create_key(HKEY_CURRENT_USER, ASSOCIATION_CAPABILITIES)?;
    set_sz(caps.0, Some("ApplicationName"), "UnveilZip")?;
    set_sz(
        caps.0,
        Some("ApplicationDescription"),
        "Open archives with UnveilZip",
    )?;
    let types = create_key(HKEY_CURRENT_USER, ASSOCIATION_FILE_TYPES)?;
    set_sz(types.0, Some(".zip"), "UnveilZip.Archive")?;
    set_sz(types.0, Some(".7z"), "UnveilZip.Archive")?;
    let registered = create_key(HKEY_CURRENT_USER, ASSOCIATION_REGISTERED)?;
    set_sz(registered.0, Some("UnveilZip"), ASSOCIATION_CAPABILITIES)?;
    Ok(())
}

#[cfg(windows)]
fn launch_default_apps() -> Result<(), String> {
    std::process::Command::new("explorer.exe")
        .arg("ms-settings:defaultapps")
        .spawn()
        .map(|_| ())
        .map_err(|err| err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_labels_strip_cap_and_escape_ampersand() {
        assert_eq!(escape_menu_label("A & B"), "A && B");
        assert_eq!(escape_menu_label("a\rb\nc\0d"), "abcd");
        assert_eq!(escape_menu_label("&\r&"), "&&&&");
        let long = "x".repeat(80);
        assert_eq!(escape_menu_label(&long).chars().count(), 64);
        let amps = "&".repeat(70);
        let escaped = escape_menu_label(&amps);
        assert_eq!(escaped.chars().filter(|c| *c == '&').count(), 128);
        assert!(escaped.chars().all(|c| c == '&'));
    }

    #[test]
    fn stale_pin_keys_cover_the_empty_slots() {
        assert_eq!(
            stale_pin_subkeys(&[]),
            vec!["6_pack_pin_1", "7_pack_pin_2", "8_pack_pin_3"]
        );
        let one = [PinnedRecipe {
            slot: 2,
            id: "quick-suffix".to_string(),
            name: "A & B\n".to_string(),
        }];
        assert_eq!(
            stale_pin_subkeys(&one),
            vec!["6_pack_pin_1", "8_pack_pin_3"]
        );
        let verbs = menu_verbs("en_US", &one);
        let pin = verbs
            .iter()
            .find(|verb| verb.subkey == "7_pack_pin_2")
            .expect("pinned slot");
        assert_eq!(pin.label, "A && B");
        assert!(pin.arguments.contains("--recipe \"quick-suffix\""));
        assert!(pin.command_flags.is_none());
        let dialog = verbs
            .iter()
            .find(|verb| verb.subkey == "4_pack_dialog")
            .expect("pack dialog");
        assert_eq!(dialog.command_flags, Some(0x20));
        assert!(verbs
            .iter()
            .filter(|verb| verb.subkey != "4_pack_dialog")
            .all(|verb| verb.command_flags.is_none()));
        let full = [
            PinnedRecipe {
                slot: 1,
                id: "a".into(),
                name: "A".into(),
            },
            PinnedRecipe {
                slot: 2,
                id: "b".into(),
                name: "B".into(),
            },
            PinnedRecipe {
                slot: 3,
                id: "c".into(),
                name: "C".into(),
            },
        ];
        assert!(stale_pin_subkeys(&full).is_empty());
        assert_eq!(
            menu_verbs("en_US", &full)
                .iter()
                .filter(|verb| verb.subkey.starts_with('6')
                    || verb.subkey.starts_with('7')
                    || verb.subkey.starts_with('8'))
                .count(),
            3
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn register_and_unregister_fail_closed_off_windows() {
        let err = register(Path::new("/tmp/UnveilZip.exe")).unwrap_err();
        assert!(err.contains("Windows"), "{err}");
        let err = unregister().unwrap_err();
        assert!(err.contains("Windows"), "{err}");
        assert!(!is_registered());
        assert!(sync_if_registered(Path::new("/tmp/UnveilZip.exe"), "en_US", &[]).is_ok());
        let err = register_file_associations(Path::new("/tmp/UnveilZip.exe")).unwrap_err();
        assert!(err.contains("Windows"), "{err}");
        let err = unregister_file_associations().unwrap_err();
        assert!(err.contains("Windows"), "{err}");
        assert!(!associations_registered());
    }

    #[test]
    fn file_associations_do_not_write_user_choice() {
        assert!(association_registry_keys()
            .iter()
            .all(|key| !key.to_ascii_lowercase().contains("userchoice")));
        assert!(association_registry_keys().contains(&ASSOCIATION_PROGID));
        assert!(association_registry_keys().contains(&ASSOCIATION_FILE_TYPES));
        assert!(association_registry_keys().contains(&ASSOCIATION_REGISTERED));
    }
}
