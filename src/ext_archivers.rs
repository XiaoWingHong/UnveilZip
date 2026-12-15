use crate::sevenz::{assign_kill_job, stop_child};
use crate::vault::scrub_secret;
use std::collections::HashSet;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub fn find_rar(configured: &str) -> Option<String> {
    find_tool(
        configured,
        &["rar.exe", "rar", "Rar.exe"],
        &[r"C:\Program Files\WinRAR\Rar.exe"],
    )
}

pub fn find_par2(configured: &str) -> Option<String> {
    find_tool(configured, &["par2", "par2.exe"], &[])
}

fn find_tool(configured: &str, names: &[&str], abs: &[&str]) -> Option<String> {
    let trimmed = configured.trim();
    if !trimmed.is_empty() && Path::new(trimmed).is_file() {
        return Some(trimmed.to_string());
    }
    for cand in abs.iter().chain(names.iter()) {
        let p = Path::new(cand);
        if p.is_absolute() && p.is_file() {
            return Some((*cand).to_string());
        }
        if let Some(found) = which_in_path(cand) {
            return Some(found.to_string_lossy().into_owned());
        }
    }
    None
}

fn which_in_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(name);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

fn hidden(cmd: &mut Command) {
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    #[cfg(not(windows))]
    let _ = cmd;
}

#[allow(dead_code, clippy::too_many_arguments)]
pub fn pack_with_external_rar(
    exe: &str,
    stage: &Path,
    files: &[PathBuf],
    out_path: &Path,
    level: u8,
    volume_bytes: Option<u64>,
    password: Option<&str>,
    encrypt_headers: bool,
    recovery_pct: Option<u8>,
    cancel: &AtomicBool,
) -> Result<(), String> {
    let list_path = stage.join("rar-list.txt");
    let mut list = vec![0xFFu8, 0xFE];
    for path in files {
        let wide: Vec<u16> = path.to_string_lossy().encode_utf16().collect();
        for unit in wide {
            list.extend_from_slice(&unit.to_le_bytes());
        }
        list.extend_from_slice(&(b'\n' as u16).to_le_bytes());
    }
    std::fs::write(&list_path, list).map_err(|e| e.to_string())?;
    let mut args = vec![
        "a".to_string(),
        "-ep1".to_string(),
        format!("-m{level}"),
        "-scul".to_string(),
    ];
    if let Some(bytes) = volume_bytes {
        args.push(format!("-v{bytes}b"));
    }
    if let Some(pct) = recovery_pct {
        args.push(format!("-rr{pct}p"));
    }
    if password.is_some() {
        args.push(if encrypt_headers {
            "-hp".into()
        } else {
            "-p".into()
        });
    }
    // `a` switches, then `--`, then the archive, then `@listfile`.
    // `@list` before the archive makes Rar.exe treat the list as the archive.
    args.push("--".into());
    args.push(out_path.to_string_lossy().into_owned());
    args.push(format!("@{}", list_path.display()));
    run_tool(exe, &args, password, cancel)
}

#[allow(dead_code)]
pub fn create_par2_sidecars(
    exe: &str,
    files: &[PathBuf],
    redundancy_pct: u8,
    cancel: &AtomicBool,
) -> Result<Vec<PathBuf>, String> {
    if files.is_empty() {
        return Err("no files for par2".into());
    }
    let help = par2_help(exe);
    let base = parity_basename(files)?;
    let dir = base
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| "par2 output directory".to_string())?;
    let before = dir_files(&dir);
    let mut args = vec!["create".to_string(), format!("-r{redundancy_pct}")];
    let base_arg = base.to_string_lossy().into_owned();
    let file_args = files
        .iter()
        .map(|file| file.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    args.push("--".into());
    if par2_basename_before_files(&help) {
        args.push(base_arg);
        args.extend(file_args);
    } else {
        args.extend(file_args);
        args.push(base_arg);
    }
    run_tool(exe, &args, None, cancel)?;
    let created = dir_files(&dir)
        .into_iter()
        .filter(|path| !before.contains(path))
        .collect::<Vec<_>>();
    if created.is_empty() {
        return Err("par2 wrote no recovery files".into());
    }
    Ok(created)
}

fn par2_help(exe: &str) -> String {
    let mut text = String::new();
    for args in [vec!["-h"], vec!["--help"], vec![]] {
        let mut cmd = Command::new(exe);
        hidden(&mut cmd);
        cmd.args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Ok(output) = cmd.output() {
            text.push_str(&String::from_utf8_lossy(&output.stdout));
            text.push_str(&String::from_utf8_lossy(&output.stderr));
        }
    }
    text
}

/// par2cmdline's create synopsis puts `<par2 file>` before `[files]`.
/// When help does not say, the basename still goes first so `file0` is not the output name.
pub(crate) fn par2_basename_before_files(help: &str) -> bool {
    let lower = help.to_ascii_lowercase();
    let Some(start) = lower.find("reate") else {
        return true;
    };
    let window = &lower[start..lower.len().min(start + 240)];
    let par2_pos = ["<par2 file>", "<par2file>", "par2 file", "<par2-file>"]
        .iter()
        .filter_map(|token| window.find(token))
        .min();
    let files_pos = ["[files]", "<files>", " files"]
        .iter()
        .filter_map(|token| window.find(token))
        .min();
    match (par2_pos, files_pos) {
        (Some(par2_at), Some(files_at)) => par2_at < files_at,
        _ => true,
    }
}

fn parity_basename(files: &[PathBuf]) -> Result<PathBuf, String> {
    let dir = files
        .first()
        .and_then(|path| path.parent())
        .ok_or_else(|| "par2 output directory".to_string())?;
    let taken = files.iter().cloned().collect::<HashSet<_>>();
    for name in ["unveil-parity.par2", "parity.par2", "recovery.par2"] {
        let path = dir.join(name);
        if !taken.contains(&path) {
            return Ok(path);
        }
    }
    let path = dir.join("unveil-parity-extra.par2");
    if taken.contains(&path) {
        return Err("par2 basename collides with a data file".into());
    }
    Ok(path)
}

fn dir_files(dir: &Path) -> HashSet<PathBuf> {
    let mut out = HashSet::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for ent in rd.flatten() {
            out.insert(ent.path());
        }
    }
    out
}

fn run_tool(
    exe: &str,
    args: &[String],
    password: Option<&str>,
    cancel: &AtomicBool,
) -> Result<(), String> {
    let mut cmd = Command::new(exe);
    hidden(&mut cmd);
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| e.to_string())?;
    let _job = assign_kill_job(&child);
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let out_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stdout {
            let _ = pipe.read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).into_owned()
    });
    let err_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stderr {
            let _ = pipe.read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).into_owned()
    });
    if let Some(password) = password {
        if let Some(mut stdin) = child.stdin.take() {
            let line = format!("{password}\n");
            thread::spawn(move || {
                for _ in 0..16 {
                    if stdin.write_all(line.as_bytes()).is_err() || stdin.flush().is_err() {
                        break;
                    }
                }
            });
        }
    }
    let status = loop {
        if cancel.load(Ordering::Relaxed) {
            stop_child(&mut child);
            let _ = child.wait();
            return Err("cancelled".to_string());
        }
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => thread::sleep(std::time::Duration::from_millis(30)),
            Err(err) => return Err(err.to_string()),
        }
    };
    let out = scrub_secret(&out_handle.join().unwrap_or_default(), password);
    let err = scrub_secret(&err_handle.join().unwrap_or_default(), password);
    if status.success() {
        Ok(())
    } else {
        Err(format!("external archiver failed\n{out}\n{err}"))
    }
}
