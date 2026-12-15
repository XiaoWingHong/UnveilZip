use std::fs::{File, OpenOptions};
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

/// Absolute extended path that never calls `canonicalize`, so symlinks stay symlinks.
#[cfg(windows)]
pub fn long_path_no_follow(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    };
    let s = abs.to_string_lossy().replace('/', r"\");
    if s.len() >= 248 && !s.starts_with(r"\\?\") {
        if let Some(rest) = s.strip_prefix(r"\\") {
            return PathBuf::from(format!(r"\\?\UNC\{rest}"));
        }
        return PathBuf::from(format!(r"\\?\{s}"));
    }
    PathBuf::from(s)
}

#[cfg(not(windows))]
pub fn long_path_no_follow(path: &Path) -> PathBuf {
    path.to_path_buf()
}

/// Unlink a regular file. Directories and symlinks are refused without being followed.
pub fn remove_regular_file_no_follow(path: &Path) -> std::io::Result<()> {
    let probed = long_path_no_follow(path);
    let meta = std::fs::symlink_metadata(&probed)?;
    let kind = meta.file_type();
    if kind.is_dir() || kind.is_symlink() || !kind.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing to remove a non-regular file",
        ));
    }
    std::fs::remove_file(&probed)
}

/// Remove a stage directory. Uses the same long-path prefix as extraction.
pub fn remove_tree(path: &Path) -> std::io::Result<()> {
    std::fs::remove_dir_all(long_path(path))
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

pub fn read_zone_identifier(path: &Path) -> (Option<String>, Option<String>) {
    #[cfg(windows)]
    {
        let ads = format!("{}:Zone.Identifier", long_path(path).to_string_lossy());
        if let Ok(bytes) = std::fs::read(&ads) {
            let take = bytes.len().min(4096);
            let raw = String::from_utf8_lossy(&bytes[..take]).into_owned();
            let mut host_url = None;
            for line in raw.lines() {
                if let Some(v) = line.strip_prefix("HostUrl=") {
                    let t = v.trim();
                    if !t.is_empty() {
                        host_url = Some(t.to_string());
                    }
                }
            }
            return (Some(raw), host_url);
        }
    }
    let _ = path;
    (None, None)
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

pub fn sibling_lock_path(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "data".to_string());
    path.with_file_name(format!("{name}.lock"))
}

/// Exclusive cross-process lock. Released when dropped, including on crash
/// (the OS drops flock / LockFileEx with the handle).
pub struct CrossProcessLock {
    file: File,
}

impl CrossProcessLock {
    pub fn acquire(path: &Path) -> std::io::Result<Self> {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        lock_exclusive(&file, true)?;
        Ok(Self { file })
    }

    pub fn try_acquire(path: &Path) -> std::io::Result<Option<Self>> {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        match lock_exclusive(&file, false) {
            Ok(()) => Ok(Some(Self { file })),
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => Ok(None),
            Err(err) => Err(err),
        }
    }
}

impl Drop for CrossProcessLock {
    fn drop(&mut self) {
        let _ = unlock_exclusive(&self.file);
    }
}

#[allow(dead_code)]
pub fn replace_file_from_path(src_tmp: &Path, dest: &Path) -> std::io::Result<()> {
    let src = long_path_no_follow(src_tmp);
    let dst = long_path_no_follow(dest);
    if let Ok(meta) = std::fs::symlink_metadata(&dst) {
        let kind = meta.file_type();
        if kind.is_symlink() || kind.is_dir() || !kind.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "refusing to replace a non-regular destination",
            ));
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{
            MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
        };
        let src_w: Vec<u16> = src.as_os_str().encode_wide().chain(Some(0)).collect();
        let dst_w: Vec<u16> = dst.as_os_str().encode_wide().chain(Some(0)).collect();
        let flags = MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH;
        let rc = unsafe { MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), flags) };
        if rc == 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
    #[cfg(not(windows))]
    {
        std::fs::rename(&src, &dst)
    }
}

pub fn replace_file_unique(
    dest: &Path,
    bytes: &[u8],
    unix_mode: Option<u32>,
) -> std::io::Result<()> {
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(long_path_no_follow(parent))?;
    }
    let file_name = dest
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "data".to_string());
    let tmp_name = format!(
        ".{file_name}.{}.{}.tmp",
        std::process::id(),
        crate::models::new_id("w")
    );
    let tmp = dest.with_file_name(tmp_name);
    let tmp_lp = long_path_no_follow(&tmp);
    if let Err(err) = write_bytes(&tmp_lp, bytes, unix_mode) {
        let _ = std::fs::remove_file(&tmp_lp);
        return Err(err);
    }
    if let Err(err) = replace_file_from_path(&tmp, dest) {
        let _ = std::fs::remove_file(long_path_no_follow(&tmp));
        return Err(err);
    }
    Ok(())
}

/// Canonical when the path exists. When it does not, canonicalize the parent
/// and rejoin the file name so a pre-promotion key matches the later watcher key.
#[allow(dead_code)]
pub fn normalize_watch_key(path: &Path) -> String {
    let resolved = if path.exists() {
        std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
    } else if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
        match std::fs::canonicalize(parent) {
            Ok(parent) => parent.join(name),
            Err(_) => path.to_path_buf(),
        }
    } else {
        path.to_path_buf()
    };
    #[cfg(windows)]
    {
        let mut s = resolved.to_string_lossy().replace('/', r"\");
        if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
            s = format!(r"\\{rest}");
        } else if let Some(rest) = s.strip_prefix(r"\\?\") {
            s = rest.to_string();
        }
        s.to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        resolved.to_string_lossy().into_owned()
    }
}

#[allow(dead_code)]
pub fn is_shift_pressed() -> bool {
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetAsyncKeyState, VK_SHIFT};
        unsafe { (GetAsyncKeyState(VK_SHIFT as i32) as u16 & 0x8000) != 0 }
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[allow(dead_code)]
pub fn available_disk_bytes(path: &Path) -> Option<u64> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
        let mut cursor = path.to_path_buf();
        loop {
            if cursor.exists() {
                break;
            }
            if !cursor.pop() {
                return None;
            }
        }
        let wide: Vec<u16> = long_path_no_follow(&cursor)
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect();
        let mut free = 0u64;
        let ok = unsafe {
            GetDiskFreeSpaceExW(
                wide.as_ptr(),
                &mut free,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            None
        } else {
            Some(free)
        }
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        None
    }
}

#[allow(dead_code)]
pub fn copy_text_to_clipboard(hwnd: isize, text: &str) -> bool {
    if hwnd == 0 {
        return false;
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::{GlobalFree, HWND};
        use windows_sys::Win32::System::DataExchange::{
            CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
        };
        use windows_sys::Win32::System::Memory::{
            GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE,
        };
        const CF_UNICODETEXT: u32 = 13;
        let mut wide: Vec<u16> = std::ffi::OsStr::new(text).encode_wide().collect();
        wide.push(0);
        let bytes = wide.len() * 2;
        unsafe {
            let owner = hwnd as HWND;
            if OpenClipboard(owner) == 0 {
                return false;
            }
            if EmptyClipboard() == 0 {
                CloseClipboard();
                return false;
            }
            let hmem = GlobalAlloc(GMEM_MOVEABLE, bytes);
            if hmem.is_null() {
                CloseClipboard();
                return false;
            }
            let locked = GlobalLock(hmem);
            if locked.is_null() {
                GlobalFree(hmem);
                CloseClipboard();
                return false;
            }
            std::ptr::copy_nonoverlapping(wide.as_ptr(), locked as *mut u16, wide.len());
            GlobalUnlock(hmem);
            if SetClipboardData(CF_UNICODETEXT, hmem).is_null() {
                GlobalFree(hmem);
                CloseClipboard();
                return false;
            }
            CloseClipboard();
            true
        }
    }
    #[cfg(not(windows))]
    {
        let _ = text;
        false
    }
}

fn write_bytes(path: &Path, bytes: &[u8], unix_mode: Option<u32>) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        if let Some(mode) = unix_mode {
            opts.mode(mode);
        }
        let mut file = opts.open(path)?;
        file.write_all(bytes)?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = unix_mode;
        std::fs::write(path, bytes)
    }
}

#[cfg(unix)]
fn lock_exclusive(file: &File, blocking: bool) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;
    let flags = if blocking { 2 } else { 2 | 4 };
    let rc = unsafe { flock(file.as_raw_fd(), flags) };
    if rc == 0 {
        Ok(())
    } else {
        let err = std::io::Error::last_os_error();
        if !blocking {
            Err(std::io::Error::new(std::io::ErrorKind::WouldBlock, err))
        } else {
            Err(err)
        }
    }
}

#[cfg(unix)]
fn unlock_exclusive(file: &File) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;
    let rc = unsafe { flock(file.as_raw_fd(), 8) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(unix)]
unsafe extern "C" {
    fn flock(fd: i32, op: i32) -> i32;
}

#[cfg(windows)]
fn lock_exclusive(file: &File, blocking: bool) -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    let mut overlapped = zero_overlapped();
    let mut flags = 2u32;
    if !blocking {
        flags |= 1;
    }
    let rc = unsafe { LockFileEx(file.as_raw_handle() as _, flags, 0, 1, 0, &mut overlapped) };
    if rc != 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    if !blocking && err.raw_os_error() == Some(33) {
        Err(std::io::Error::new(std::io::ErrorKind::WouldBlock, err))
    } else {
        Err(err)
    }
}

#[cfg(windows)]
fn unlock_exclusive(file: &File) -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    let mut overlapped = zero_overlapped();
    let rc = unsafe { UnlockFileEx(file.as_raw_handle() as _, 0, 1, 0, &mut overlapped) };
    if rc != 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(windows)]
fn zero_overlapped() -> WinOverlapped {
    WinOverlapped {
        internal: 0,
        internal_high: 0,
        offset: 0,
        offset_high: 0,
        h_event: std::ptr::null_mut(),
    }
}

#[cfg(windows)]
#[repr(C)]
struct WinOverlapped {
    internal: usize,
    internal_high: usize,
    offset: u32,
    offset_high: u32,
    h_event: *mut core::ffi::c_void,
}

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn LockFileEx(
        hfile: *mut core::ffi::c_void,
        flags: u32,
        reserved: u32,
        bytes_low: u32,
        bytes_high: u32,
        overlapped: *mut WinOverlapped,
    ) -> i32;
    fn UnlockFileEx(
        hfile: *mut core::ffi::c_void,
        reserved: u32,
        bytes_low: u32,
        bytes_high: u32,
        overlapped: *mut WinOverlapped,
    ) -> i32;
}
