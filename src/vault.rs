use crate::models::{new_id, utc_now_str, VaultEntry, PW_SAVED};
use crate::win32::{
    dpapi_protect, dpapi_unprotect, replace_file_unique, sibling_lock_path, CrossProcessLock,
};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use hmac::Hmac;
use pbkdf2::pbkdf2;
use rand::RngCore;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

const PBKDF2_ITERS: u32 = 600_000;

#[derive(Debug, Serialize, Deserialize)]
struct VaultDiskFile {
    version: u32,
    scheme: String, // dpapi | passphrase_gcm | dpapi_gcm | plain_posix
    salt_b64: Option<String>,
    nonce_b64: Option<String>,
    payload_b64: String,
}

pub struct PasswordVault {
    path: PathBuf,
    pub entries: Vec<VaultEntry>,
    pub is_locked: bool,
    pub scheme: String,
    passphrase_key: Option<[u8; 32]>,
    passphrase_salt: Option<[u8; 16]>,
    locked_disk: Option<VaultDiskFile>,
    read_only: bool,
    recorded_hits: Vec<String>,
}

impl Drop for PasswordVault {
    fn drop(&mut self) {
        if let Some(ref mut key) = self.passphrase_key {
            for b in key.iter_mut() {
                unsafe { std::ptr::write_volatile(b, 0) };
            }
        }
    }
}

fn derive_key(passphrase: &str, salt: &[u8; 16]) -> [u8; 32] {
    let mut key = [0u8; 32];
    let _ = pbkdf2::<Hmac<Sha256>>(passphrase.as_bytes(), salt, PBKDF2_ITERS, &mut key);
    key
}

fn aes_encrypt(key: &[u8; 32], plaintext: &[u8]) -> Result<([u8; 12], Vec<u8>), String> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| "AES key init failed")?;
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let ct = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), plaintext)
        .map_err(|_| "AES-GCM encrypt failed")?;
    Ok((nonce_bytes, ct))
}

fn aes_decrypt(
    key: &[u8; 32],
    nonce_bytes: &[u8; 12],
    ciphertext: &[u8],
) -> Result<Vec<u8>, String> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| "AES key init failed")?;
    cipher
        .decrypt(Nonce::from_slice(nonce_bytes), ciphertext)
        .map_err(|_| "Invalid master passphrase or tampered vault".to_string())
}

impl PasswordVault {
    pub fn open(path: &Path) -> Self {
        let default_scheme = if cfg!(windows) {
            "dpapi"
        } else {
            "plain_posix"
        }
        .to_string();
        let mut vault = Self {
            path: path.to_path_buf(),
            entries: Vec::new(),
            is_locked: false,
            scheme: default_scheme,
            passphrase_key: None,
            passphrase_salt: None,
            locked_disk: None,
            read_only: false,
            recorded_hits: Vec::new(),
        };
        if let Ok(raw) = std::fs::read_to_string(path) {
            if let Ok(disk) = serde_json::from_str::<VaultDiskFile>(&raw) {
                vault.scheme = disk.scheme.clone();
                match disk.scheme.as_str() {
                    "dpapi" => {
                        if let Ok(blob) = B64.decode(&disk.payload_b64) {
                            if let Ok(plain) = dpapi_unprotect(&blob) {
                                if let Ok(list) = serde_json::from_slice(&plain) {
                                    vault.entries = list;
                                }
                            }
                        }
                    }
                    "plain_posix" => {
                        if let Ok(plain) = B64.decode(&disk.payload_b64) {
                            if let Ok(list) = serde_json::from_slice(&plain) {
                                vault.entries = list;
                            }
                        }
                    }
                    "passphrase_gcm" | "dpapi_gcm" => {
                        vault.is_locked = true;
                        vault.locked_disk = Some(disk);
                    }
                    _ => {}
                }
            }
        }
        vault
    }

    /// Creates an in-memory snapshot for background extraction threads.
    /// Saving is disabled so key material never needs to be duplicated and
    /// disk encryption cannot be downgraded; replay matches via `take_recorded_hits`.
    pub fn read_only_snapshot(&self) -> Self {
        Self {
            path: self.path.clone(),
            entries: self.entries.clone(),
            is_locked: self.is_locked,
            scheme: self.scheme.clone(),
            passphrase_key: None,
            passphrase_salt: None,
            locked_disk: None,
            read_only: true,
            recorded_hits: Vec::new(),
        }
    }

    pub fn take_recorded_hits(&mut self) -> Vec<String> {
        std::mem::take(&mut self.recorded_hits)
    }

    pub fn scheme_label(&self) -> &'static str {
        match self.scheme.as_str() {
            "dpapi" => "DPAPI",
            "dpapi_gcm" => "DPAPI + GCM",
            "passphrase_gcm" => "AES-256-GCM",
            _ => "Local",
        }
    }

    pub fn set_passphrase(&mut self, passphrase: &str) -> Result<(), String> {
        if self.read_only {
            return Ok(());
        }
        let mut salt = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut salt);
        let new_key = derive_key(passphrase, &salt);
        let new_scheme = if cfg!(windows) {
            "dpapi_gcm"
        } else {
            "passphrase_gcm"
        }
        .to_string();
        let _lock = CrossProcessLock::acquire(&self.lock_path()).map_err(|e| e.to_string())?;
        // Merge with the current key. save() would re-read the old file with
        // the new key and fail decryption.
        self.merge_disk_entries()?;
        let previous_key = self.passphrase_key;
        let previous_salt = self.passphrase_salt;
        let previous_scheme = self.scheme.clone();
        self.passphrase_key = Some(new_key);
        self.passphrase_salt = Some(salt);
        self.scheme = new_scheme;
        self.is_locked = false;
        self.locked_disk = None;
        if let Err(err) = self.write_entries(&self.entries) {
            self.passphrase_key = previous_key;
            self.passphrase_salt = previous_salt;
            self.scheme = previous_scheme;
            return Err(err);
        }
        Ok(())
    }

    pub fn unlock(&mut self, passphrase: &str) -> bool {
        let Some(disk) = self.locked_disk.as_ref() else {
            return true;
        };
        let (Some(salt_b64), Some(nonce_b64)) = (&disk.salt_b64, &disk.nonce_b64) else {
            return false;
        };
        let Ok(salt_vec) = B64.decode(salt_b64) else {
            return false;
        };
        let Ok(nonce_vec) = B64.decode(nonce_b64) else {
            return false;
        };
        let Ok(salt) = <[u8; 16]>::try_from(salt_vec.as_slice()) else {
            return false;
        };
        let Ok(nonce) = <[u8; 12]>::try_from(nonce_vec.as_slice()) else {
            return false;
        };
        let Ok(raw_payload) = B64.decode(&disk.payload_b64) else {
            return false;
        };
        let ct = if disk.scheme == "dpapi_gcm" {
            match dpapi_unprotect(&raw_payload) {
                Ok(v) => v,
                Err(_) => return false,
            }
        } else {
            raw_payload
        };
        let key = derive_key(passphrase, &salt);
        match aes_decrypt(&key, &nonce, &ct) {
            Ok(plain) => match serde_json::from_slice::<Vec<VaultEntry>>(&plain) {
                Ok(list) => {
                    self.entries = list;
                    self.passphrase_key = Some(key);
                    self.passphrase_salt = Some(salt);
                    self.is_locked = false;
                    self.locked_disk = None;
                    true
                }
                Err(_) => false,
            },
            Err(_) => false,
        }
    }

    fn lock_path(&self) -> PathBuf {
        sibling_lock_path(&self.path)
    }

    fn read_disk_entries(&self) -> Option<Vec<VaultEntry>> {
        let raw = std::fs::read_to_string(&self.path).ok()?;
        let disk: VaultDiskFile = serde_json::from_str(&raw).ok()?;
        let plain = match disk.scheme.as_str() {
            "plain_posix" => B64.decode(&disk.payload_b64).ok()?,
            "dpapi" => {
                let blob = B64.decode(&disk.payload_b64).ok()?;
                dpapi_unprotect(&blob).ok()?
            }
            "passphrase_gcm" | "dpapi_gcm" => {
                let key = self.passphrase_key?;
                let salt_b64 = disk.salt_b64.as_ref()?;
                let nonce_b64 = disk.nonce_b64.as_ref()?;
                let nonce_vec = B64.decode(nonce_b64).ok()?;
                let nonce: [u8; 12] = nonce_vec.as_slice().try_into().ok()?;
                let raw_payload = B64.decode(&disk.payload_b64).ok()?;
                let ct = if disk.scheme == "dpapi_gcm" {
                    dpapi_unprotect(&raw_payload).ok()?
                } else {
                    raw_payload
                };
                let _ = salt_b64;
                aes_decrypt(&key, &nonce, &ct).ok()?
            }
            _ => return None,
        };
        serde_json::from_slice(&plain).ok()
    }

    fn merge_disk_entries(&mut self) -> Result<(), String> {
        if !self.path.exists() {
            return Ok(());
        }
        let Some(disk_entries) = self.read_disk_entries() else {
            return Err("could not read vault".to_string());
        };
        for entry in disk_entries {
            if !self.entries.iter().any(|e| e.entry_id == entry.entry_id) {
                self.entries.push(entry);
            }
        }
        Ok(())
    }

    pub fn save(&mut self) -> Result<(), String> {
        if self.is_locked || self.read_only {
            return Ok(());
        }
        let _lock = CrossProcessLock::acquire(&self.lock_path()).map_err(|e| e.to_string())?;
        self.merge_disk_entries()?;
        self.write_entries(&self.entries)
    }

    fn write_entries(&self, entries: &[VaultEntry]) -> Result<(), String> {
        if let Some(parent) = self.path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let plain = serde_json::to_vec(entries).map_err(|e| e.to_string())?;
        let disk = if let (Some(key), Some(salt)) = (&self.passphrase_key, &self.passphrase_salt) {
            let (nonce, ct) = aes_encrypt(key, &plain)?;
            let wrapped = if cfg!(windows) {
                dpapi_protect(&ct)?
            } else {
                ct
            };
            VaultDiskFile {
                version: 2,
                scheme: if cfg!(windows) {
                    "dpapi_gcm"
                } else {
                    "passphrase_gcm"
                }
                .to_string(),
                salt_b64: Some(B64.encode(salt)),
                nonce_b64: Some(B64.encode(nonce)),
                payload_b64: B64.encode(wrapped),
            }
        } else {
            let wrapped = if cfg!(windows) {
                dpapi_protect(&plain)?
            } else {
                plain
            };
            VaultDiskFile {
                version: 2,
                scheme: if cfg!(windows) {
                    "dpapi"
                } else {
                    "plain_posix"
                }
                .to_string(),
                salt_b64: None,
                nonce_b64: None,
                payload_b64: B64.encode(wrapped),
            }
        };
        let data = serde_json::to_vec_pretty(&disk).map_err(|e| e.to_string())?;
        let mode = if cfg!(unix) { Some(0o600) } else { None };
        replace_file_unique(&self.path, &data, mode).map_err(|e| e.to_string())
    }

    fn normalize_tag(tag: &str) -> String {
        let trimmed = tag.trim();
        if trimmed.starts_with("pwSource.") {
            trimmed.to_string()
        } else {
            trimmed.to_lowercase()
        }
    }

    pub fn add(&mut self, secret: &str, label: &str, tags: Vec<String>, pinned: bool) -> bool {
        let sec = secret.trim();
        if sec.is_empty() || self.is_locked {
            return false;
        }
        let clean_tags: Vec<String> = tags
            .into_iter()
            .map(|t| Self::normalize_tag(&t))
            .filter(|t| !t.is_empty())
            .collect();
        if let Some(existing) = self.entries.iter_mut().find(|e| e.secret == sec) {
            if !label.trim().is_empty() {
                existing.label = label.trim().to_string();
            }
            for tg in clean_tags {
                if !existing.tags.contains(&tg) {
                    existing.tags.push(tg);
                }
            }
            existing.pinned = existing.pinned || pinned;
            let _ = self.save();
            return true;
        }
        let entry = VaultEntry {
            entry_id: new_id("pw"),
            label: if label.trim().is_empty() {
                PW_SAVED.to_string()
            } else {
                label.trim().to_string()
            },
            secret: sec.to_string(),
            tags: clean_tags,
            pinned,
            hit_count: 0,
            last_used_utc: String::new(),
        };
        self.entries.push(entry);
        let _ = self.save();
        true
    }

    pub fn toggle_pin(&mut self, entry_id: &str) {
        if let Some(e) = self.entries.iter_mut().find(|e| e.entry_id == entry_id) {
            e.pinned = !e.pinned;
            let _ = self.save();
        }
    }

    pub fn remove(&mut self, entry_id: &str) {
        let id = entry_id.to_string();
        if self.is_locked || self.read_only {
            self.entries.retain(|e| e.entry_id != id);
            return;
        }
        let Ok(_lock) = CrossProcessLock::acquire(&self.lock_path()) else {
            return;
        };
        let Some(mut disk) = self.read_disk_entries() else {
            return;
        };
        disk.retain(|entry| entry.entry_id != id);
        self.entries = disk;
        let _ = self.write_entries(&self.entries);
    }

    pub fn get_secret(&self, entry_id: &str) -> String {
        if self.is_locked {
            return String::new();
        }
        self.entries
            .iter()
            .find(|e| e.entry_id == entry_id)
            .map(|e| e.secret.clone())
            .unwrap_or_default()
    }

    #[allow(dead_code)]
    pub fn resolve_entry(&self, entry_id: &str) -> Result<&str, VaultResolveError> {
        if self.is_locked {
            return Err(VaultResolveError::Locked);
        }
        match self.entries.iter().find(|e| e.entry_id == entry_id) {
            None => Err(VaultResolveError::Missing),
            Some(entry) if entry.secret.is_empty() => Err(VaultResolveError::Empty),
            Some(entry) => Ok(entry.secret.as_str()),
        }
    }

    /// Rejects a locked or read-only vault, and an empty or padded secret,
    /// before any in-memory change. A failed `save` rolls the entry back.
    #[allow(dead_code)]
    pub fn add_checked(
        &mut self,
        secret: &str,
        label: &str,
        tags: Vec<String>,
        pinned: bool,
    ) -> Result<String, String> {
        if self.is_locked {
            return Err("vault locked".to_string());
        }
        if self.read_only {
            return Err("vault read only".to_string());
        }
        if secret.is_empty() || secret != secret.trim() {
            return Err("secret must be non-empty without surrounding whitespace".to_string());
        }
        let prior = self.entries.clone();
        let sec = secret;
        let clean_tags: Vec<String> = tags
            .into_iter()
            .map(|t| Self::normalize_tag(&t))
            .filter(|t| !t.is_empty())
            .collect();
        let entry_id = if let Some(existing) = self.entries.iter_mut().find(|e| e.secret == sec) {
            if !label.trim().is_empty() {
                existing.label = label.trim().to_string();
            }
            for tg in clean_tags {
                if !existing.tags.contains(&tg) {
                    existing.tags.push(tg);
                }
            }
            existing.pinned = existing.pinned || pinned;
            existing.entry_id.clone()
        } else {
            let entry_id = new_id("pw");
            self.entries.push(VaultEntry {
                entry_id: entry_id.clone(),
                label: if label.trim().is_empty() {
                    PW_SAVED.to_string()
                } else {
                    label.trim().to_string()
                },
                secret: sec.to_string(),
                tags: clean_tags,
                pinned,
                hit_count: 0,
                last_used_utc: String::new(),
            });
            entry_id
        };
        if let Err(err) = self.save() {
            self.entries = prior;
            return Err(err);
        }
        Ok(entry_id)
    }

    pub fn record_hit(&mut self, secret: &str) {
        if let Some(e) = self.entries.iter_mut().find(|e| e.secret == secret) {
            e.hit_count += 1;
            e.last_used_utc = utc_now_str();
            if self.read_only {
                self.recorded_hits.push(secret.to_string());
            } else {
                let _ = self.save();
            }
        }
    }

    pub fn ranked_candidates(&self, context_hint: &str) -> Vec<(String, String)> {
        if self.is_locked {
            return Vec::new();
        }
        let hint = context_hint.to_lowercase();
        let mut scored: Vec<(u8, u8, u64, &VaultEntry)> = self
            .entries
            .iter()
            .map(|e| {
                let tag_hit = u8::from(
                    !hint.is_empty()
                        && (e
                            .tags
                            .iter()
                            .any(|t| !t.is_empty() && hint.contains(t.as_str()))
                            || (!e.label.is_empty() && hint.contains(&e.label.to_lowercase()))),
                );
                (tag_hit, u8::from(e.pinned), e.hit_count, e)
            })
            .collect();
        scored.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| b.2.cmp(&a.2))
                .then_with(|| a.3.label.cmp(&b.3.label))
        });
        scored
            .into_iter()
            .map(|(_, _, _, e)| (e.secret.clone(), e.label.clone()))
            .collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultResolveError {
    Locked,
    Missing,
    Empty,
}

const PASSWORD_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";

#[allow(dead_code)]
pub fn generate_safe_password(len: usize) -> String {
    let n = if len == 0 { 16 } else { len.clamp(8, 64) };
    let mut out = String::with_capacity(n);
    let mut rng = rand::rngs::OsRng;
    for _ in 0..n {
        let idx = (rng.next_u32() as usize) % PASSWORD_ALPHABET.len();
        out.push(PASSWORD_ALPHABET[idx] as char);
    }
    out
}

#[allow(dead_code)]
pub fn scrub_secret(text: &str, secret: Option<&str>) -> String {
    let Some(secret) = secret.map(str::trim).filter(|s| !s.is_empty()) else {
        return text.to_string();
    };
    text.replace(secret, "[REDACTED]")
}

pub fn extract_passwords_from_text(text: &str) -> Vec<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(
            r#"(?ix)(?:解[压壓]密[码碼]|提取[码碼]|密[码碼]|访问[码碼]|存取[碼码]|口令|pass(?:word)?|pwd|pw|code|key|secret)\s*[:：=＝\-–—\s]\s*[「『【\["']?([^\s,，。;；、】」』\]"'<>！!？?()（）]{1,64})"#,
        )
        .unwrap()
    });
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for cap in re.captures_iter(text) {
        if let Some(m) = cap.get(1) {
            let tok = m.as_str().trim();
            if !tok.is_empty()
                && !tok.starts_with("http://")
                && !tok.starts_with("https://")
                && seen.insert(tok.to_string())
            {
                out.push(tok.to_string());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::PasswordVault;

    #[test]
    fn save_does_not_overwrite_a_vault_it_cannot_read() {
        let dir = std::env::temp_dir().join(format!("unveil_vault_{}", crate::models::new_id("v")));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("vault.json");
        let original = br#"{"version":2,"scheme":"dpapi","salt_b64":null,"nonce_b64":null,"payload_b64":"AAAA"}"#;
        std::fs::write(&path, original).unwrap();
        let mut vault = PasswordVault::open(&path);
        assert!(vault.save().is_err());
        assert_eq!(std::fs::read(&path).unwrap(), original);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn set_passphrase_rotates_an_existing_vault() {
        let dir = std::env::temp_dir().join(format!(
            "unveil_vault_rotate_{}",
            crate::models::new_id("v")
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("vault.json");
        {
            let mut vault = PasswordVault::open(&path);
            vault.set_passphrase("old-secret").unwrap();
            assert!(vault.add("stored-secret", "label", Vec::new(), false));
            vault.set_passphrase("new-secret").unwrap();
        }
        let mut opened = PasswordVault::open(&path);
        assert!(opened.is_locked);
        assert!(opened.unlock("new-secret"));
        assert!(opened.entries.iter().any(|e| e.secret == "stored-secret"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn remove_does_not_write_when_the_file_cannot_be_read() {
        let dir = std::env::temp_dir().join(format!(
            "unveil_vault_remove_{}",
            crate::models::new_id("v")
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("vault.json");
        let original = br#"{"version":2,"scheme":"dpapi","salt_b64":null,"nonce_b64":null,"payload_b64":"AAAA"}"#;
        std::fs::write(&path, original).unwrap();
        let mut vault = PasswordVault::open(&path);
        vault.remove("missing");
        assert_eq!(std::fs::read(&path).unwrap(), original);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
