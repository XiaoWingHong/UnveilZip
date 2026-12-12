use std::path::{Path, PathBuf};

pub fn get_app_data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(base) = std::env::var("LOCALAPPDATA") {
            return PathBuf::from(base).join("UnveilZip");
        }
        if let Ok(profile) = std::env::var("USERPROFILE") {
            return PathBuf::from(profile)
                .join("AppData")
                .join("Local")
                .join("UnveilZip");
        }
    }
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        return PathBuf::from(xdg).join("unveilzip");
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".config").join("unveilzip");
    }
    std::env::temp_dir().join("unveilzip")
}

#[cfg(windows)]
pub fn long_path(path: &Path) -> PathBuf {
    let abs = std::fs::canonicalize(path).unwrap_or_else(|_| {
        if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(path))
                .unwrap_or_else(|_| path.to_path_buf())
        }
    });
    let s = abs.to_string_lossy().replace('/', r"\");
    if s.len() >= 248 && !s.starts_with(r"\\?\") {
        if let Some(rest) = s.strip_prefix(r"\\") {
            return PathBuf::from(format!(r"\\?\UNC\{rest}"));
        }
        return PathBuf::from(format!(r"\\?\{s}"));
    }
    abs
}

#[cfg(not(windows))]
pub fn long_path(path: &Path) -> PathBuf {
    path.to_path_buf()
}

pub fn get_windows_ui_lcid() -> Option<u32> {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::Globalization::GetUserDefaultUILanguage;
        let lang = GetUserDefaultUILanguage();
        if lang != 0 {
            return Some(lang as u32);
        }
        None
    }
    #[cfg(not(windows))]
    {
        None
    }
}

pub fn read_zone_identifier(path: &Path) -> (Option<String>, Option<String>, String) {
    #[cfg(windows)]
    {
        let ads = format!("{}:Zone.Identifier", long_path(path).to_string_lossy());
        if let Ok(bytes) = std::fs::read(&ads) {
            let take = bytes.len().min(4096);
            let raw = String::from_utf8_lossy(&bytes[..take]).into_owned();
            let mut host_url = None;
            let mut zone_id = "";
            for line in raw.lines() {
                if let Some(v) = line.strip_prefix("HostUrl=") {
                    let t = v.trim();
                    if !t.is_empty() {
                        host_url = Some(t.to_string());
                    }
                } else if let Some(v) = line.strip_prefix("ZoneId=") {
                    zone_id = v.trim();
                }
            }
            let label = match zone_id {
                "0" => "Zone 0 (Local)",
                "1" => "Zone 1 (Intranet)",
                "2" => "Zone 2 (Trusted)",
                "4" => "Zone 4 (Restricted)",
                _ => "Zone 3 (Internet)",
            };
            return (Some(raw), host_url, label.to_string());
        }
    }
    let _ = path;
    (None, None, "Local".to_string())
}

pub fn write_zone_identifier(path: &Path, raw_motw: Option<&str>) {
    #[cfg(windows)]
    if let Some(raw) = raw_motw {
        let ads = format!("{}:Zone.Identifier", long_path(path).to_string_lossy());
        let _ = std::fs::write(ads, raw.as_bytes());
    }
    #[cfg(not(windows))]
    {
        let _ = (path, raw_motw);
    }
}

#[cfg(windows)]
const DPAPI_ENTROPY: &[u8] = b"UnveilZip.Vault.v2";

#[cfg(windows)]
pub fn dpapi_protect(data: &[u8]) -> Result<Vec<u8>, String> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    };
    let ent_blob = CRYPT_INTEGER_BLOB {
        cbData: DPAPI_ENTROPY.len() as u32,
        pbData: DPAPI_ENTROPY.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
    let desc: Vec<u16> = "UnveilZipVault\0".encode_utf16().collect();
    let ok = unsafe {
        CryptProtectData(
            &in_blob,
            desc.as_ptr(),
            &ent_blob,
            null_mut(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 {
        return Err("Win32 CryptProtectData failed".to_string());
    }
    let out = unsafe {
        let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
        let vec = slice.to_vec();
        LocalFree(out_blob.pbData as _);
        vec
    };
    Ok(out)
}

#[cfg(not(windows))]
pub fn dpapi_protect(data: &[u8]) -> Result<Vec<u8>, String> {
    Ok(data.to_vec())
}

#[cfg(windows)]
pub fn dpapi_unprotect(data: &[u8]) -> Result<Vec<u8>, String> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    };
    let ent_blob = CRYPT_INTEGER_BLOB {
        cbData: DPAPI_ENTROPY.len() as u32,
        pbData: DPAPI_ENTROPY.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
    let ok = unsafe {
        CryptUnprotectData(
            &in_blob,
            null_mut(),
            &ent_blob,
            null_mut(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 {
        return Err("Win32 CryptUnprotectData failed".to_string());
    }
    let out = unsafe {
        let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
        let vec = slice.to_vec();
        LocalFree(out_blob.pbData as _);
        vec
    };
    Ok(out)
}

#[cfg(not(windows))]
pub fn dpapi_unprotect(data: &[u8]) -> Result<Vec<u8>, String> {
    Ok(data.to_vec())
}

pub fn send_to_recycle_bin(paths: &[PathBuf]) -> bool {
    let existing: Vec<PathBuf> = paths
        .iter()
        .filter(|p| p.exists())
        .map(|p| std::fs::canonicalize(p).unwrap_or_else(|_| p.clone()))
        .collect();
    if existing.is_empty() {
        return true;
    }
    #[cfg(windows)]
    unsafe {
        use std::os::windows::ffi::OsStrExt;
        use std::ptr::{null, null_mut};
        use windows_sys::Win32::UI::Shell::{
            SHFileOperationW, FOF_ALLOWUNDO, FOF_NOCONFIRMATION, FOF_SILENT, FO_DELETE,
            SHFILEOPSTRUCTW,
        };
        let mut wide: Vec<u16> = Vec::new();
        for p in &existing {
            // Strip \\?\ prefix because SHFileOperationW expects classic paths when under MAX_PATH
            let s = p.to_string_lossy();
            let clean = s.strip_prefix(r"\\?\").unwrap_or(&s);
            wide.extend(std::ffi::OsStr::new(clean).encode_wide());
            wide.push(0);
        }
        wide.push(0);
        let mut op = SHFILEOPSTRUCTW {
            hwnd: null_mut(),
            wFunc: FO_DELETE,
            pFrom: wide.as_ptr(),
            pTo: null(),
            fFlags: (FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT) as u16,
            fAnyOperationsAborted: 0,
            hNameMappings: null_mut(),
            lpszProgressTitle: null(),
        };
        let rc = SHFileOperationW(&mut op);
        rc == 0 && op.fAnyOperationsAborted == 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}

pub fn reveal_in_explorer(path: &Path) -> bool {
    if !path.exists() {
        return false;
    }
    #[cfg(windows)]
    {
        let resolved = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let s = resolved.to_string_lossy();
        let clean = s.strip_prefix(r"\\?\").unwrap_or(&s);
        let res = if path.is_file() {
            std::process::Command::new("explorer.exe")
                .arg(format!("/select,{clean}"))
                .spawn()
        } else {
            std::process::Command::new("explorer.exe")
                .arg(clean)
                .spawn()
        };
        res.is_ok()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

pub fn is_file_locked(path: &Path) -> bool {
    if !path.exists() {
        return true;
    }
    #[cfg(windows)]
    unsafe {
        use std::os::windows::ffi::OsStrExt;
        use std::ptr::{null, null_mut};
        use windows_sys::Win32::Foundation::{CloseHandle, GENERIC_READ, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, FILE_SHARE_READ, OPEN_EXISTING,
        };
        let lp = long_path(path);
        let wide: Vec<u16> = lp.as_os_str().encode_wide().chain(Some(0)).collect();
        let h = CreateFileW(
            wide.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ,
            null(),
            OPEN_EXISTING,
            0,
            null_mut(),
        );
        if h == INVALID_HANDLE_VALUE {
            return true;
        }
        CloseHandle(h);
        false
    }
    #[cfg(not(windows))]
    {
        std::fs::File::open(path).is_err()
    }
}

#[cfg(windows)]
pub fn show_error_dialog(title: &str, message: &str) {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::null_mut;
    use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};

    let t: Vec<u16> = OsStr::new(title).encode_wide().chain(Some(0)).collect();
    let m: Vec<u16> = OsStr::new(message).encode_wide().chain(Some(0)).collect();
    unsafe {
        MessageBoxW(null_mut(), m.as_ptr(), t.as_ptr(), MB_OK | MB_ICONERROR);
    }
}

#[cfg(windows)]
pub fn set_window_dark_titlebar(hwnd: isize, dark: bool) {
    use windows_sys::Win32::Graphics::Dwm::DwmSetWindowAttribute;
    let value: i32 = i32::from(dark);
    let size = std::mem::size_of::<i32>() as u32;
    unsafe {
        // Attribute 20 works on Windows 10 20H1+ and Windows 11; 19 covers older Windows 10 1903/1909 builds.
        let rc = DwmSetWindowAttribute(hwnd as _, 20, (&value as *const i32).cast(), size);
        if rc != 0 {
            let _ = DwmSetWindowAttribute(hwnd as _, 19, (&value as *const i32).cast(), size);
        }
    }
}
