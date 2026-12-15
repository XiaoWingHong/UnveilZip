use crate::grouper::group_paths_into_jobs;
use crate::models::{
    is_windows_device_name, member_is_selected, ui_error_from_engine, ui_msg, ArchiveJob,
    ArchiveMember, EngineSettings, ExtractError, ExtractProgress, MemberSelector,
    NestedLayerReport, SourceDisposal, SourceDisposalOutcome, PW_OUTER, PW_SAVED,
};
use crate::sevenz::{
    extract_7z_builtin, extract_with_external_7z, find_seven_zip, inspect_7z_builtin,
    inspect_with_external_7z, is_risky_filename, read_7z_entry_capped, sanitize_member_relpath,
    test_7z_external_job, Builtin7zExtractFail, Builtin7zInspect,
};
use crate::streams::{open_raw_stream, open_spanned_zip_stream, VirtualSplitStream};
use crate::vault::PasswordVault;
use crate::win32::{
    long_path, long_path_no_follow, remove_regular_file_no_follow, remove_tree,
    send_to_recycle_bin, write_zone_identifier,
};
use crc32fast::Hasher as Crc32Hasher;
use encoding_rs::{BIG5, EUC_KR, GB18030, SHIFT_JIS};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use zip::ZipArchive;

#[rustfmt::skip]
const CP437_HIGH: [char; 128] = [
    '\u{00C7}', '\u{00FC}', '\u{00E9}', '\u{00E2}', '\u{00E4}', '\u{00E0}', '\u{00E5}', '\u{00E7}',
    '\u{00EA}', '\u{00EB}', '\u{00E8}', '\u{00EF}', '\u{00EE}', '\u{00EC}', '\u{00C4}', '\u{00C5}',
    '\u{00C9}', '\u{00E6}', '\u{00C6}', '\u{00F4}', '\u{00F6}', '\u{00F2}', '\u{00FB}', '\u{00F9}',
    '\u{00FF}', '\u{00D6}', '\u{00DC}', '\u{00A2}', '\u{00A3}', '\u{00A5}', '\u{20A7}', '\u{0192}',
    '\u{00E1}', '\u{00ED}', '\u{00F3}', '\u{00FA}', '\u{00F1}', '\u{00D1}', '\u{00AA}', '\u{00BA}',
    '\u{00BF}', '\u{2310}', '\u{00AC}', '\u{00BD}', '\u{00BC}', '\u{00A1}', '\u{00AB}', '\u{00BB}',
    '\u{2591}', '\u{2592}', '\u{2593}', '\u{2502}', '\u{2524}', '\u{2561}', '\u{2562}', '\u{2556}',
    '\u{2555}', '\u{2563}', '\u{2551}', '\u{2557}', '\u{255D}', '\u{255C}', '\u{255B}', '\u{2510}',
    '\u{2514}', '\u{2534}', '\u{252C}', '\u{251C}', '\u{2500}', '\u{253C}', '\u{255E}', '\u{255F}',
    '\u{255A}', '\u{2554}', '\u{2569}', '\u{2566}', '\u{2560}', '\u{2550}', '\u{256C}', '\u{2567}',
    '\u{2568}', '\u{2564}', '\u{2565}', '\u{2559}', '\u{2558}', '\u{2552}', '\u{2553}', '\u{256B}',
    '\u{256A}', '\u{2518}', '\u{250C}', '\u{2588}', '\u{2584}', '\u{258C}', '\u{2590}', '\u{2580}',
    '\u{03B1}', '\u{00DF}', '\u{0393}', '\u{03C0}', '\u{03A3}', '\u{03C3}', '\u{00B5}', '\u{03C4}',
    '\u{03A6}', '\u{0398}', '\u{03A9}', '\u{03B4}', '\u{221E}', '\u{03C6}', '\u{03B5}', '\u{2229}',
    '\u{2261}', '\u{00B1}', '\u{2265}', '\u{2264}', '\u{2320}', '\u{2321}', '\u{00F7}', '\u{2248}',
    '\u{00B0}', '\u{2219}', '\u{00B7}', '\u{221A}', '\u{207F}', '\u{00B2}', '\u{25A0}', '\u{00A0}',
];

pub fn decode_bytes(raw: &[u8], enc: &str) -> (String, bool) {
    match enc.to_ascii_lowercase().replace('_', "-").as_str() {
        "utf-8" | "utf8" => match std::str::from_utf8(raw) {
            Ok(s) => (s.to_string(), false),
            Err(_) => (String::from_utf8_lossy(raw).into_owned(), true),
        },
        "big5" => {
            let (s, _, had_err) = BIG5.decode(raw);
            (s.into_owned(), had_err)
        }
        "gb18030" | "gbk" | "gb2312" => {
            let (s, _, had_err) = GB18030.decode(raw);
            (s.into_owned(), had_err)
        }
        "shift-jis" | "sjis" => {
            let (s, _, had_err) = SHIFT_JIS.decode(raw);
            (s.into_owned(), had_err)
        }
        "euc-kr" | "cp949" => {
            let (s, _, had_err) = EUC_KR.decode(raw);
            (s.into_owned(), had_err)
        }
        _ => {
            let mut out = String::with_capacity(raw.len());
            for &b in raw {
                if b < 0x80 {
                    out.push(b as char);
                } else {
                    out.push(CP437_HIGH[(b - 0x80) as usize]);
                }
            }
            (out, false)
        }
    }
}

fn score_decoded_text(s: &str, enc: &str) -> i64 {
    let mut score = 0i64;
    let mut cjk = 0i64;
    let mut kana = 0i64;
    let mut hangul = 0i64;
    let mut weird = 0i64;
    for ch in s.chars() {
        let cp = ch as u32;
        if ch == '\u{FFFD}' || (cp < 0x20 && ch != '\t') {
            return -10_000;
        }
        if (0x4E00..=0x9FFF).contains(&cp) {
            cjk += 1;
            score += 6;
        } else if (0x3040..=0x30FF).contains(&cp) {
            kana += 1;
            score += 8;
        } else if (0xAC00..=0xD7AF).contains(&cp) {
            hangul += 1;
            score += 8;
        } else if (0xFF00..=0xFFEF).contains(&cp) || (0x3000..=0x303F).contains(&cp) {
            score += 2;
        } else if cp < 0x7F {
            score += 1;
        } else {
            weird += 1;
            score -= 5;
        }
    }
    // Slight preference for Big5 on Traditional Chinese common characters when both Big5 & GB18030 decode cleanly.
    const TRAD_HINT: &str = "繁體記筆檔案資夾開關壓縮密碼語言點畫書圖樂東國學經會實業發電";
    const SIMP_HINT: &str = "简体记笔档案资夹开关压缩密码语言点画书图乐东国学经会实业发电";
    if enc == "big5" {
        for ch in s.chars() {
            if TRAD_HINT.contains(ch) {
                score += 12;
            }
            // Big5 high-plane obscure CJK penalty when GB18030 is cleaner
            if (0xF900..=0xFAFF).contains(&(ch as u32)) {
                score -= 10;
            }
        }
    } else if enc == "gb18030" {
        for ch in s.chars() {
            if SIMP_HINT.contains(ch) {
                score += 12;
            }
        }
    } else if (enc == "shift_jis" && kana == 0 && cjk > 0)
        || (enc == "euc-kr" && hangul == 0 && cjk > 0)
    {
        score -= 8;
    }
    let _ = weird;
    score
}

pub fn detect_legacy_encoding(raw_names: &[Vec<u8>], preferred: &str) -> String {
    let non_ascii: Vec<&[u8]> = raw_names
        .iter()
        .map(|v| v.as_slice())
        .filter(|b| b.iter().any(|&x| x >= 0x80))
        .collect();
    if non_ascii.is_empty() {
        return "utf-8".to_string();
    }
    if non_ascii.iter().all(|b| std::str::from_utf8(b).is_ok()) {
        return "utf-8".to_string();
    }
    if preferred != "auto" && !preferred.is_empty() {
        let ok = non_ascii.iter().all(|b| !decode_bytes(b, preferred).1);
        if ok {
            return preferred.to_string();
        }
    }
    let order = ["big5", "gb18030", "shift_jis", "euc-kr"];
    let mut best_enc = "cp437";
    let mut best_score = i64::MIN;
    for enc in order {
        let mut total = 0i64;
        let mut valid = true;
        for raw in &non_ascii {
            let (txt, had_err) = decode_bytes(raw, enc);
            if had_err {
                valid = false;
                break;
            }
            total += score_decoded_text(&txt, enc);
        }
        if valid && total > best_score {
            best_score = total;
            best_enc = enc;
        }
    }
    best_enc.to_string()
}

pub fn apply_encoding_to_job(job: &mut ArchiveJob, encoding: &str, settings: &EngineSettings) {
    let enc = if encoding == "auto" {
        job.detected_encoding.clone()
    } else {
        encoding.to_string()
    };
    job.selected_encoding = encoding.to_string();
    for m in &mut job.members {
        if m.utf8_flag {
            continue;
        }
        let (decoded, _) = decode_bytes(&m.raw_name_bytes, &enc);
        m.display_name = decoded;
        let (_, zip_slip, risky) =
            sanitize_member_relpath(&m.display_name, settings.block_zip_slip);
        m.is_zip_slip = zip_slip;
        m.is_risky_ext = risky || is_risky_filename(&m.display_name);
    }
    refresh_job_warnings(job, settings);
    if matches!(job.status.as_str(), "ready" | "warning") {
        job.status = if job.warning_messages.is_empty() {
            "ready".to_string()
        } else {
            "warning".to_string()
        };
    }
}

fn blank_member(index: usize) -> ArchiveMember {
    ArchiveMember {
        entry_index: index,
        raw_name_bytes: Vec::new(),
        display_name: String::new(),
        utf8_flag: true,
        compressed_size: 0,
        uncompressed_size: 0,
        is_dir: true,
        is_encrypted: false,
        is_aes: false,
        is_zip_slip: false,
        is_risky_ext: false,
        is_symlink: false,
    }
}

fn open_job_zip_stream(job: &ArchiveJob) -> io::Result<VirtualSplitStream> {
    if job.kind == "multi_disk" {
        open_spanned_zip_stream(&job.parts, job.archive_offset)
    } else {
        Ok(open_raw_stream(
            &job.parts,
            job.archive_offset,
            job.missing_pk_prefix,
        ))
    }
}

fn extra_has_winzip_aes(extra: &[u8]) -> bool {
    let mut i = 0usize;
    while i + 4 <= extra.len() {
        let tag = u16::from_le_bytes([extra[i], extra[i + 1]]);
        let sz = u16::from_le_bytes([extra[i + 2], extra[i + 3]]) as usize;
        if tag == 0x9901 {
            return true;
        }
        i = i.saturating_add(4).saturating_add(sz);
    }
    false
}

fn read_lfh_utf8_flag(stream: &mut VirtualSplitStream, header_start: u64) -> bool {
    let mut hdr = [0u8; 8];
    if stream.seek(SeekFrom::Start(header_start)).is_ok()
        && stream.read_exact(&mut hdr).is_ok()
        && &hdr[0..4] == b"PK\x03\x04"
    {
        let flags = u16::from_le_bytes([hdr[6], hdr[7]]);
        return (flags & 0x0800) != 0;
    }
    false
}

fn verify_zip_password(
    job: &ArchiveJob,
    enc_index: usize,
    uncompressed_size: u64,
    password: &str,
) -> bool {
    let Ok(stream) = open_job_zip_stream(job) else {
        return false;
    };
    let Ok(mut archive) = ZipArchive::new(stream) else {
        return false;
    };
    let Ok(mut file) = archive.by_index_decrypt(enc_index, password.as_bytes()) else {
        return false;
    };
    let cap = if uncompressed_size <= 8 * 1024 * 1024 {
        uncompressed_size + 1
    } else {
        256 * 1024
    };
    let mut buf = [0u8; 16384];
    let mut total = 0u64;
    loop {
        match file.read(&mut buf) {
            Ok(0) => return true,
            Ok(n) => {
                total += n as u64;
                if total >= cap && uncompressed_size > 8 * 1024 * 1024 {
                    return true;
                }
            }
            Err(_) => return false,
        }
    }
}

fn format_ratio(ratio: f64) -> String {
    if (ratio - ratio.round()).abs() < 0.05 {
        format!("{}", ratio.round() as i64)
    } else {
        format!("{ratio:.1}")
    }
}

pub fn refresh_job_warnings(job: &mut ArchiveJob, settings: &EngineSettings) {
    let mut warnings = Vec::new();
    let slip_count = job.members.iter().filter(|m| m.is_zip_slip).count();
    let sym_count = job.members.iter().filter(|m| m.is_symlink).count();
    let exec_count = job.members.iter().filter(|m| m.is_risky_ext).count();
    if slip_count > 0 {
        let key = if settings.block_zip_slip {
            "warn.zipSlipBlocked"
        } else {
            "warn.zipSlipSanitized"
        };
        warnings.push(ui_msg(key).var("count", slip_count));
    }
    if sym_count > 0 {
        warnings.push(ui_msg("warn.symlinksSkipped").var("count", sym_count));
    }
    if exec_count > 0 && settings.warn_executables {
        warnings.push(ui_msg("warn.executables").var("count", exec_count));
    }
    let total_uncomp: u64 = job.members.iter().map(|m| m.uncompressed_size).sum();
    let total_comp = job.total_bytes.max(1);
    if total_uncomp > settings.max_total_uncompressed_bytes {
        warnings.push(ui_msg("warn.sizeLimit"));
    } else if total_uncomp >= settings.min_ratio_check_bytes {
        let ratio = total_uncomp as f64 / total_comp as f64;
        if ratio > settings.max_compression_ratio {
            warnings.push(ui_msg("warn.highRatio").var("ratio", format_ratio(ratio)));
        }
    }
    job.warning_messages = warnings;
}

fn status_from_warnings(job: &ArchiveJob) -> String {
    if job.warning_messages.is_empty() {
        "ready".to_string()
    } else {
        "warning".to_string()
    }
}

fn fill_listing_message(job: &mut ArchiveJob) {
    let count = job.members.len();
    job.status_message = if job.matched_password.is_some() {
        ui_msg("msg.unlockedReady").var("count", count)
    } else {
        ui_msg("msg.entriesReady").var("count", count)
    };
}

fn fill_locked_message(job: &mut ArchiveJob, header_encrypted: bool) {
    job.status_message = ui_msg(if header_encrypted {
        "msg.passwordRequiredPreview"
    } else {
        "msg.passwordRequired"
    });
}

pub fn build_candidates(
    job: &ArchiveJob,
    vault: &PasswordVault,
    extra: &[(String, String)],
) -> Vec<(String, String)> {
    let mut hint = job.title.clone();
    for p in &job.parts {
        if let Some(u) = &p.host_url {
            hint.push(' ');
            hint.push_str(u);
        }
        if let Some(name) = p.path.file_name() {
            hint.push(' ');
            hint.push_str(&name.to_string_lossy());
        }
    }
    let mut out: Vec<(String, String)> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for (pw, label) in extra {
        if seen.insert(pw.clone()) {
            out.push((pw.clone(), label.clone()));
        }
    }
    if let Some(pw) = &job.matched_password {
        if seen.insert(pw.clone()) {
            out.push((
                pw.clone(),
                job.matched_password_label
                    .clone()
                    .unwrap_or_else(|| PW_SAVED.to_string()),
            ));
        }
    }
    for (pw, label) in vault.ranked_candidates(&hint) {
        if seen.insert(pw.clone()) {
            out.push((pw, label));
        }
    }
    out
}

pub fn inspect_job(
    job: &mut ArchiveJob,
    vault: &mut PasswordVault,
    settings: &EngineSettings,
    extra_candidates: &[(String, String)],
) {
    if matches!(
        job.status.as_str(),
        "needs_order" | "incomplete" | "skipped"
    ) {
        return;
    }
    let Some(fmt) = job.archive_format.clone() else {
        job.status = "skipped".to_string();
        job.status_message = ui_msg("msg.notArchive");
        return;
    };

    let candidates = build_candidates(job, vault, extra_candidates);

    if fmt == "zip" {
        job.backend = "zip".to_string();
        let stream = match open_job_zip_stream(job) {
            Ok(s) => s,
            Err(e) => {
                job.status = "error".to_string();
                job.status_message =
                    ui_error_from_engine(&format!("Failed to open ZIP virtual stream: {e}"));
                return;
            }
        };
        let mut archive = match ZipArchive::new(stream) {
            Ok(a) => a,
            Err(e) => {
                if job.parts.len() > 1 {
                    job.status = "needs_order".to_string();
                    job.status_message = ui_msg("msg.needsOrder");
                } else {
                    job.status = "error".to_string();
                    job.status_message =
                        ui_error_from_engine(&format!("Could not parse ZIP directory: {e}"));
                }
                return;
            }
        };

        let mut header_starts = Vec::with_capacity(archive.len());
        let mut members = Vec::with_capacity(archive.len());
        let mut smallest_enc: Option<(usize, u64)> = None;
        let mut fallback_empty_enc: Option<(usize, bool)> = None;

        for i in 0..archive.len() {
            let Ok(raw_f) = archive.by_index_raw(i) else {
                header_starts.push(0);
                members.push(blank_member(i));
                continue;
            };
            let raw_bytes = raw_f.name_raw().to_vec();
            let source_name = raw_f
                .name()
                .map(|n| n.into_owned())
                .unwrap_or_else(|_| String::from_utf8_lossy(&raw_bytes).into_owned());
            let is_dir = raw_f.is_dir();
            let is_encrypted = raw_f.encrypted();
            let is_aes = extra_has_winzip_aes(raw_f.extra_data().as_deref().unwrap_or(&[]));
            let is_symlink = raw_f
                .unix_mode()
                .map(|m| (m & 0o170000) == 0o120000)
                .unwrap_or(false);
            let uncomp = raw_f.size();
            let comp = raw_f.compressed_size();
            header_starts.push(raw_f.header_start());

            if is_encrypted && !is_dir {
                if uncomp > 0 {
                    match smallest_enc {
                        None => smallest_enc = Some((i, uncomp)),
                        Some((_, best_sz)) if uncomp < best_sz => smallest_enc = Some((i, uncomp)),
                        _ => {}
                    }
                } else if fallback_empty_enc
                    .map(|(_, aes)| !aes && is_aes)
                    .unwrap_or(true)
                {
                    fallback_empty_enc = Some((i, is_aes));
                }
            }
            members.push(ArchiveMember {
                entry_index: i,
                raw_name_bytes: raw_bytes,
                display_name: source_name.clone(),
                utf8_flag: false,
                compressed_size: comp,
                uncompressed_size: uncomp,
                is_dir,
                is_encrypted,
                is_aes,
                is_zip_slip: false,
                is_risky_ext: false,
                is_symlink,
            });
        }
        let mut inner_stream = archive.into_inner();
        let mut legacy_raw = Vec::new();
        for (m, hs) in members.iter_mut().zip(header_starts) {
            if m.raw_name_bytes.is_empty() {
                continue;
            }
            let utf8 = read_lfh_utf8_flag(&mut inner_stream, hs);
            m.utf8_flag = utf8;
            if !utf8 {
                legacy_raw.push(m.raw_name_bytes.clone());
            } else {
                m.display_name = String::from_utf8_lossy(&m.raw_name_bytes).into_owned();
                let (_, slip, risky) =
                    sanitize_member_relpath(&m.display_name, settings.block_zip_slip);
                m.is_zip_slip = slip;
                m.is_risky_ext = risky;
            }
        }
        drop(inner_stream);

        let detected = detect_legacy_encoding(&legacy_raw, &settings.default_encoding);
        job.detected_encoding = detected;
        job.members = members;
        let sel = if job.selected_encoding.is_empty() {
            settings.default_encoding.clone()
        } else {
            job.selected_encoding.clone()
        };
        apply_encoding_to_job(job, &sel, settings);
        refresh_job_warnings(job, settings);

        let probe_enc = smallest_enc.or_else(|| fallback_empty_enc.map(|(i, _)| (i, 0)));
        if let Some((enc_idx, enc_sz)) = probe_enc {
            let mut matched = None;
            for (pw, label) in &candidates {
                if verify_zip_password(job, enc_idx, enc_sz, pw) {
                    matched = Some((pw.clone(), label.clone()));
                    break;
                }
            }
            if let Some((pw, label)) = matched {
                job.matched_password = Some(pw.clone());
                job.matched_password_label = Some(label);
                vault.record_hit(&pw);
                job.status = status_from_warnings(job);
                fill_listing_message(job);
            } else {
                job.matched_password = None;
                job.matched_password_label = None;
                job.status = "locked".to_string();
                fill_locked_message(job, false);
            }
        } else {
            job.status = status_from_warnings(job);
            fill_listing_message(job);
        }
        return;
    }

    if fmt == "7z" {
        match inspect_7z_builtin(job, &candidates, settings) {
            Builtin7zInspect::Ready {
                members,
                header_encrypted,
                matched_password,
                matched_label,
            } => {
                job.backend = "sevenz_builtin".to_string();
                job.header_encrypted = header_encrypted;
                job.detected_encoding = "utf-8".to_string();
                job.members = members;
                job.matched_password = matched_password.clone();
                job.matched_password_label = matched_label;
                if let Some(pw) = &matched_password {
                    vault.record_hit(pw);
                }
                refresh_job_warnings(job, settings);
                job.status = status_from_warnings(job);
                fill_listing_message(job);
                return;
            }
            Builtin7zInspect::Locked {
                members,
                header_encrypted,
            } => {
                job.backend = "sevenz_builtin".to_string();
                job.header_encrypted = header_encrypted;
                job.detected_encoding = "utf-8".to_string();
                job.members = members;
                refresh_job_warnings(job, settings);
                job.status = "locked".to_string();
                fill_locked_message(job, header_encrypted);
                return;
            }
            Builtin7zInspect::Unsupported(_reason) | Builtin7zInspect::Error(_reason) => {}
        }
    }

    // External 7z.exe fallback (RAR4/RAR5, exotic 7z codecs).
    let Some(exe) = find_seven_zip(&settings.seven_zip_path) else {
        job.backend = "7z".to_string();
        job.status = "error".to_string();
        job.status_message = ui_msg("msg.needSevenZip");
        return;
    };
    job.backend = "7z".to_string();
    match inspect_with_external_7z(&exe, job, &candidates, settings) {
        Ok((members, hdr_enc, locked, pw, lbl)) => {
            job.header_encrypted = hdr_enc;
            job.detected_encoding = "utf-8".to_string();
            job.members = members;
            job.matched_password = pw.clone();
            job.matched_password_label = lbl;
            if let Some(p) = &pw {
                vault.record_hit(p);
            }
            refresh_job_warnings(job, settings);
            if locked {
                job.status = "locked".to_string();
                fill_locked_message(job, hdr_enc);
            } else {
                job.status = status_from_warnings(job);
                fill_listing_message(job);
            }
        }
        Err(msg) => {
            job.status = "error".to_string();
            job.status_message = ui_error_from_engine(&msg);
        }
    }
}

fn strip_output_suffix(raw: &str) -> Option<String> {
    let lower = raw.to_ascii_lowercase();
    const SUFFIXES: &[&str] = &[
        ".tar.gz", ".tar.xz", ".tar.bz2", ".zip", ".7z", ".rar", ".mp4", ".mkv", ".mov", ".avi",
        ".jpg", ".jpeg", ".png", ".gif", ".webp", ".pdf", ".mp3", ".wav", ".bin", ".dat", ".txt",
        ".001", ".z01",
    ];
    for suffix in SUFFIXES {
        if lower.ends_with(suffix) && raw.len() > suffix.len() {
            return Some(raw[..raw.len() - suffix.len()].to_string());
        }
    }
    if let Some(idx) = lower.rfind(".part") {
        let tail = &lower[idx + 5..];
        if idx > 0 && !tail.is_empty() && tail.chars().all(|c| c.is_ascii_digit()) {
            return Some(raw[..idx].to_string());
        }
    }
    if let Some(idx) = lower.rfind('.') {
        let ext = &lower[idx + 1..];
        if idx > 0
            && (2..=4).contains(&ext.len())
            && ext.starts_with('r')
            && ext[1..].chars().all(|c| c.is_ascii_digit())
        {
            return Some(raw[..idx].to_string());
        }
    }
    None
}

pub fn clean_output_stem(raw_title: &str) -> String {
    let mut s = raw_title.trim().to_string();
    loop {
        let trimmed = s.trim();
        if let Some(start) = trimmed.rfind(" (+") {
            if trimmed.ends_with(')') {
                let inner = &trimmed[start + 3..trimmed.len() - 1];
                if !inner.is_empty() && inner.chars().all(|c| c.is_ascii_digit()) {
                    s = trimmed[..start].trim().to_string();
                    continue;
                }
            }
        }
        break;
    }
    while let Some(next) = strip_output_suffix(s.trim()) {
        s = next;
    }
    let cleaned: String = s
        .chars()
        .map(|c| {
            if matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') {
                '_'
            } else {
                c
            }
        })
        .collect();
    let edge = cleaned.trim();
    // `".. "` and `".. ."` still name the parent after a trailing space/dot
    // run is stripped. Those titles use the same fallback as an empty stem.
    if collapses_to_dot_dir(edge) {
        return "Unveiled".to_string();
    }
    // `"CON ."` still has a trailing dot after the first trim, so a dot-only
    // strip leaves `"CON "` and the device prefix would keep that space.
    // Strip trailing spaces and dots until the stem stops changing, then prefix.
    let trimmed = trim_trailing_spaces_and_dots(edge);
    if trimmed.is_empty() || collapses_to_dot_dir(trimmed) {
        return "Unveiled".to_string();
    }
    if is_windows_device_name(trimmed) {
        format!("_{trimmed}")
    } else {
        trimmed.to_string()
    }
}

/// Trailing ASCII spaces, NBSP, ideographic spaces, and dots, repeated until
/// another pass removes nothing.
fn trim_trailing_spaces_and_dots(value: &str) -> &str {
    let mut rest = value;
    loop {
        let next = rest.trim_end_matches([' ', '.', '\u{00A0}', '\u{3000}']);
        if next.len() == rest.len() {
            return rest;
        }
        rest = next;
    }
}

/// True when stripping a trailing run of spaces, NBSP, ideographic spaces, and
/// dots leaves `..`, `.`, or nothing. The walk stops on a value that is
/// already exactly `.` or `..`, so `".. "` is `..` rather than empty.
fn collapses_to_dot_dir(value: &str) -> bool {
    let mut rest = value;
    loop {
        if rest.is_empty() || rest == "." || rest == ".." {
            return true;
        }
        let Some(ch) = rest.chars().next_back() else {
            return true;
        };
        if matches!(ch, ' ' | '.' | '\u{00A0}' | '\u{3000}') {
            rest = &rest[..rest.len() - ch.len_utf8()];
            continue;
        }
        return false;
    }
}

fn has_single_top_folder(members: &[ArchiveMember]) -> bool {
    let mut roots: HashSet<String> = HashSet::new();
    let mut has_root_file = false;
    for m in members {
        if m.is_zip_slip || m.is_symlink {
            continue;
        }
        let norm = m.display_name.replace('\\', "/");
        let trimmed = norm.trim_matches('/');
        if trimmed.is_empty() {
            continue;
        }
        if let Some((first, _)) = trimmed.split_once('/') {
            roots.insert(first.to_string());
        } else if m.is_dir {
            roots.insert(trimmed.to_string());
        } else {
            has_root_file = true;
        }
    }
    !has_root_file && roots.len() == 1
}

fn unique_dir_path(base: PathBuf) -> PathBuf {
    if !base.exists() {
        return base;
    }
    let parent = base.parent().map(Path::to_path_buf).unwrap_or_default();
    let stem = base
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "Unveiled".to_string());
    for i in 2..1000 {
        let cand = parent.join(format!("{stem} ({i})"));
        if !cand.exists() {
            return cand;
        }
    }
    parent.join(format!("{stem}_{}", crate::models::new_id("d")))
}

fn unique_file_path(base: PathBuf) -> PathBuf {
    if !base.exists() {
        return base;
    }
    let parent = base.parent().map(Path::to_path_buf).unwrap_or_default();
    let stem = base
        .file_stem()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let ext = base
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy()))
        .unwrap_or_default();
    for i in 2..1000 {
        let cand = parent.join(format!("{stem} ({i}){ext}"));
        if !cand.exists() {
            return cand;
        }
    }
    parent.join(format!("{stem}_{}{ext}", crate::models::new_id("f")))
}

/// Where a shell or GUI extract writes. Settings-driven modes stay on the GUI path.
/// Explorer verbs use the three explicit policies and ignore `output_mode`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DestinationPolicy {
    FromSettings,
    OverrideRoot(PathBuf),
    FlatInParent,
    SubfolderInParent,
    FlatInDirectory(PathBuf),
}

pub fn job_parent_dir(job: &ArchiveJob) -> PathBuf {
    job.parts
        .first()
        .and_then(|p| p.path.parent())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn resolve_destination(
    job: &ArchiveJob,
    settings: &EngineSettings,
    policy: &DestinationPolicy,
) -> (PathBuf, bool) {
    match policy {
        DestinationPolicy::FromSettings => compute_destination_dir(job, settings, None),
        DestinationPolicy::OverrideRoot(root) => compute_destination_dir(job, settings, Some(root)),
        DestinationPolicy::FlatInParent => (job_parent_dir(job), false),
        DestinationPolicy::SubfolderInParent => (
            job_parent_dir(job).join(clean_output_stem(&job.title)),
            true,
        ),
        DestinationPolicy::FlatInDirectory(dir) => (dir.clone(), false),
    }
}

pub fn compute_destination_dir(
    job: &ArchiveJob,
    settings: &EngineSettings,
    override_root: Option<&Path>,
) -> (PathBuf, bool) {
    let base_root = if let Some(ov) = override_root {
        ov.to_path_buf()
    } else if settings.output_mode == "fixed" && !settings.fixed_output_dir.trim().is_empty() {
        PathBuf::from(settings.fixed_output_dir.trim())
    } else {
        job.parts
            .first()
            .and_then(|p| p.path.parent())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."))
    };

    if settings.output_mode == "sibling_smart" && has_single_top_folder(&job.members) {
        (base_root, false)
    } else {
        (base_root.join(clean_output_stem(&job.title)), true)
    }
}

fn collect_tree(root: &Path, created: &mut Vec<String>) -> io::Result<()> {
    for entry in fs::read_dir(long_path(root))? {
        let entry = entry?;
        // `read_dir` on a `\\?\` directory returns that prefix. Nested-clean
        // paths are `final_dir.join(name)`, so record the same shape and keep
        // the prefix on the filesystem call only.
        let path = root.join(entry.file_name());
        let meta = fs::symlink_metadata(long_path(&path))?;
        created.push(path.to_string_lossy().into_owned());
        if meta.is_dir() && !meta.file_type().is_symlink() {
            collect_tree(&path, created)?;
        }
    }
    Ok(())
}

fn sole_directory_name(stage_dir: &Path) -> Option<std::ffi::OsString> {
    let mut only = None;
    for entry in fs::read_dir(long_path(stage_dir)).ok()? {
        let entry = entry.ok()?;
        if only.is_some() {
            return None;
        }
        let path = stage_dir.join(entry.file_name());
        let meta = fs::symlink_metadata(long_path(&path)).ok()?;
        if !meta.is_dir() || meta.file_type().is_symlink() {
            return None;
        }
        only = Some(entry.file_name());
    }
    only
}

fn finish_renamed(dir: &Path) -> io::Result<Vec<String>> {
    let mut created = vec![dir.to_string_lossy().into_owned()];
    collect_tree(dir, &mut created)?;
    Ok(created)
}

/// Drop a trailing `/` or `\` so `lstat` sees the final component. On Unix,
/// `lstat("link/")` follows a directory symlink and the refusal would miss it.
/// A root path (`/` or `C:\`) is left unchanged.
fn strip_trailing_separators(path: &Path) -> PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        let bytes = path.as_os_str().as_bytes();
        let mut end = bytes.len();
        while end > 1 && (bytes[end - 1] == b'/' || bytes[end - 1] == b'\\') {
            end -= 1;
        }
        if end == bytes.len() {
            path.to_path_buf()
        } else {
            std::ffi::OsString::from_vec(bytes[..end].to_vec()).into()
        }
    }
    #[cfg(not(unix))]
    {
        let text = path.as_os_str().to_string_lossy();
        let trimmed = text.trim_end_matches(['/', '\\']);
        if trimmed.is_empty() || trimmed.len() == text.len() || trimmed.ends_with(':') {
            path.to_path_buf()
        } else {
            PathBuf::from(trimmed)
        }
    }
}

/// A symlink whose ultimate target is a directory. `symlink_metadata` and
/// `read_link` are used so the link is not followed into that directory.
fn live_directory_symlink(path: &Path) -> io::Result<bool> {
    let path = strip_trailing_separators(path);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err),
    };
    if !meta.file_type().is_symlink() {
        return Ok(false);
    }
    let mut current = path.to_path_buf();
    for _ in 0..40 {
        let target = fs::read_link(&current)?;
        let joined = if target.is_absolute() {
            target
        } else {
            current
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(target)
        };
        current = strip_trailing_separators(&joined);
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => continue,
            Ok(meta) => return Ok(meta.is_dir()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::other("refusing to follow a directory symlink"))
}

pub(crate) fn refuse_live_directory_symlink(path: &Path) -> io::Result<()> {
    if live_directory_symlink(path)? {
        Err(io::Error::other(format!(
            "refusing to follow directory symlink {}",
            path.display()
        )))
    } else {
        Ok(())
    }
}

/// Cross-filesystem fallback for `promote_stage`. `fs::copy` follows a symlink
/// at `dst` and would create a dangling target outside the destination. If
/// `dst` is a symlink, unlink that link and copy onto the name it occupied.
pub(crate) fn copy_without_following_dest_symlink(src: &Path, dst: &Path) -> io::Result<()> {
    let dst = strip_trailing_separators(dst);
    if let Ok(meta) = fs::symlink_metadata(long_path_no_follow(&dst)) {
        if meta.file_type().is_symlink() {
            fs::remove_file(long_path_no_follow(&dst))?;
        }
    }
    fs::copy(long_path(src), long_path(&dst))?;
    let _ = fs::remove_file(long_path(src));
    Ok(())
}

fn promote_stage(
    stage_dir: &Path,
    dest_dir: &Path,
    create_unique_folder: bool,
) -> io::Result<(PathBuf, Vec<String>)> {
    refuse_live_directory_symlink(dest_dir)?;
    if let Some(parent) = dest_dir.parent() {
        fs::create_dir_all(long_path(parent))?;
    }
    if create_unique_folder || !dest_dir.exists() {
        let final_dir = if create_unique_folder {
            unique_dir_path(dest_dir.to_path_buf())
        } else {
            dest_dir.to_path_buf()
        };
        if fs::rename(long_path(stage_dir), long_path(&final_dir)).is_ok() {
            let created = finish_renamed(&final_dir)?;
            return Ok((final_dir, created));
        }
    } else if let Some(name) = sole_directory_name(stage_dir) {
        // sibling_smart leaves one top folder in the stage. Rename that folder
        // when the destination does not already have it, instead of copying
        // every file out of the stage.
        let dest_child = dest_dir.join(&name);
        if !dest_child.exists()
            && fs::rename(long_path(&stage_dir.join(&name)), long_path(&dest_child)).is_ok()
        {
            let created = finish_renamed(&dest_child)?;
            let _ = fs::remove_dir(long_path(stage_dir));
            return Ok((dest_dir.to_path_buf(), created));
        }
    }
    let final_dir = if create_unique_folder {
        unique_dir_path(dest_dir.to_path_buf())
    } else {
        dest_dir.to_path_buf()
    };
    fs::create_dir_all(long_path(&final_dir))?;

    let mut created_strings = Vec::new();
    if create_unique_folder {
        created_strings.push(final_dir.to_string_lossy().into_owned());
    }

    fn move_recursive(
        src_root: &Path,
        dst_root: &Path,
        created: &mut Vec<String>,
    ) -> io::Result<()> {
        for entry in fs::read_dir(long_path(src_root))? {
            let entry = entry?;
            let src = entry.path();
            let name = entry.file_name();
            let raw_dst = dst_root.join(&name);
            let meta = fs::symlink_metadata(&src)?;
            if meta.is_dir() {
                refuse_live_directory_symlink(&raw_dst)?;
                let existed = raw_dst.exists();
                fs::create_dir_all(long_path(&raw_dst))?;
                if !existed {
                    created.push(raw_dst.to_string_lossy().into_owned());
                }
                move_recursive(&src, &raw_dst, created)?;
            } else {
                if let Some(parent) = raw_dst.parent() {
                    refuse_live_directory_symlink(parent)?;
                }
                let dst = unique_file_path(raw_dst);
                fs::rename(long_path(&src), long_path(&dst))
                    .or_else(|_| copy_without_following_dest_symlink(&src, &dst))?;
                created.push(dst.to_string_lossy().into_owned());
            }
        }
        Ok(())
    }

    move_recursive(stage_dir, &final_dir, &mut created_strings)?;
    Ok((final_dir, created_strings))
}

fn file_totals(job: &ArchiveJob) -> (usize, u64) {
    let files: Vec<_> = job.members.iter().filter(|m| !m.is_dir).collect();
    let total_entries = files.len();
    let total_bytes = files.iter().map(|m| m.uncompressed_size).sum();
    (total_entries, total_bytes)
}

fn progress_percent(written: u64, total_bytes: u64, completed: usize, total_entries: usize) -> u8 {
    written
        .saturating_mul(100)
        .checked_div(total_bytes)
        .or_else(|| {
            (completed as u64)
                .saturating_mul(100)
                .checked_div(total_entries as u64)
        })
        .map(|value| value.min(100) as u8)
        .unwrap_or(0)
}

fn emit_progress(
    on_progress: &mut dyn FnMut(&ExtractProgress),
    current_entry: &str,
    completed: usize,
    total_entries: usize,
    written: u64,
    total_bytes: u64,
) {
    on_progress(&ExtractProgress {
        percent: progress_percent(written, total_bytes, completed, total_entries),
        current_entry: current_entry.to_string(),
        completed_entries: completed,
        total_entries,
        written_bytes: written,
        total_bytes,
        indeterminate: false,
        stage_label: None,
        stage_index: None,
        stage_total: None,
    });
}

fn check_cancel(cancel: &AtomicBool) -> Result<(), ExtractError> {
    if cancel.load(Ordering::Relaxed) {
        Err(ExtractError::Cancelled)
    } else {
        Ok(())
    }
}

fn extract_zip_to_stage(
    job: &ArchiveJob,
    stage_dir: &Path,
    settings: &EngineSettings,
    motw_raw: Option<&str>,
    cancel: &AtomicBool,
    selected: Option<&[MemberSelector]>,
    on_progress: &mut dyn FnMut(&ExtractProgress),
) -> Result<usize, ExtractError> {
    let stream = open_job_zip_stream(job).map_err(|e| ExtractError::engine(e.to_string()))?;
    let total_compressed = stream.total_size.max(1);
    let mut archive = ZipArchive::new(stream).map_err(|e| ExtractError::engine(e.to_string()))?;
    let (total_entries, total_bytes) = file_totals(job);
    let total_entries = total_entries.max(1);
    let mut blocked = 0usize;
    let mut written_bytes = 0u64;
    let mut completed = 0usize;

    for i in 0..archive.len() {
        check_cancel(cancel)?;
        if !member_is_selected(selected, i) {
            continue;
        }
        let member_opt = job.members.iter().find(|m| m.entry_index == i);
        // A decoded blank name must not fall back to the zip crate's raw-byte
        // name. That fallback is what wrote NBSP+U+25A0 for a bare BOM.
        if member_opt.is_some_and(|m| m.display_name.is_empty()) {
            continue;
        }
        let display_name = member_opt
            .map(|m| m.display_name.clone())
            .unwrap_or_default();
        if let Some(m) = member_opt {
            if m.is_symlink || (m.is_zip_slip && settings.block_zip_slip) {
                blocked += 1;
                continue;
            }
        }

        let mut zf = match &job.matched_password {
            Some(pw) if member_opt.map(|m| m.is_encrypted).unwrap_or(false) => archive
                .by_index_decrypt(i, pw.as_bytes())
                .map_err(|e| ExtractError::engine(format!("Failed to decrypt entry: {e}")))?,
            _ => archive
                .by_index(i)
                .map_err(|e| ExtractError::engine(format!("Failed to read entry: {e}")))?,
        };
        let effective_name = if display_name.is_empty() {
            zf.name()
                .map(|n| n.into_owned())
                .unwrap_or_else(|_| String::from_utf8_lossy(zf.name_raw()).into_owned())
        } else {
            display_name
        };
        let (rel_opt, escaped, _) =
            sanitize_member_relpath(&effective_name, settings.block_zip_slip);
        if escaped && settings.block_zip_slip {
            blocked += 1;
            continue;
        }
        let Some(rel) = rel_opt else {
            continue;
        };
        let target = stage_dir.join(&rel);
        let lp = long_path(&target);
        if zf.is_dir() {
            fs::create_dir_all(&lp).map_err(|e| ExtractError::engine(e.to_string()))?;
        } else {
            emit_progress(
                on_progress,
                &effective_name,
                completed,
                total_entries,
                written_bytes,
                total_bytes,
            );
            if let Some(parent) = lp.parent() {
                fs::create_dir_all(parent).map_err(|e| ExtractError::engine(e.to_string()))?;
            }
            let mut out = File::create(&lp).map_err(|e| ExtractError::engine(e.to_string()))?;
            let mut buf = [0u8; 65536];
            loop {
                check_cancel(cancel)?;
                let n = zf
                    .read(&mut buf)
                    .map_err(|e| ExtractError::engine(e.to_string()))?;
                if n == 0 {
                    break;
                }
                out.write_all(&buf[..n])
                    .map_err(|e| ExtractError::engine(e.to_string()))?;
                written_bytes += n as u64;
                emit_progress(
                    on_progress,
                    &effective_name,
                    completed,
                    total_entries,
                    written_bytes,
                    total_bytes,
                );
                if written_bytes > settings.max_total_uncompressed_bytes {
                    return Err(ExtractError::engine(format!(
                        "Extraction aborted: output exceeds {} MB limit.",
                        settings.max_total_uncompressed_bytes / (1024 * 1024)
                    )));
                }
                if written_bytes >= settings.min_ratio_check_bytes {
                    let ratio = written_bytes as f64 / total_compressed as f64;
                    if ratio > settings.max_compression_ratio {
                        return Err(ExtractError::engine(format!(
                            "Zip-bomb guard triggered: expansion ratio {ratio:.1}x exceeds {:.0}x.",
                            settings.max_compression_ratio
                        )));
                    }
                }
            }
            drop(out);
            if settings.preserve_motw {
                write_zone_identifier(&target, motw_raw);
            }
            completed += 1;
            emit_progress(
                on_progress,
                &effective_name,
                completed,
                total_entries,
                written_bytes,
                total_bytes,
            );
        }
    }

    Ok(blocked)
}

fn job_signature(job: &ArchiveJob) -> Vec<String> {
    let mut hashes: Vec<String> = job.parts.iter().map(|p| p.quick_hash.clone()).collect();
    hashes.sort();
    hashes
}

pub fn extract_job_single(
    job: &mut ArchiveJob,
    vault: &mut PasswordVault,
    settings: &EngineSettings,
    policy: &DestinationPolicy,
    selected_members: Option<Vec<MemberSelector>>,
    cancel: &AtomicBool,
    mut on_progress: impl FnMut(&ExtractProgress),
) -> Result<(PathBuf, Vec<String>, usize), ExtractError> {
    let mut visited = HashSet::new();
    visited.insert(job_signature(job));
    let mut inherited = Vec::new();
    if let Some(pw) = &job.matched_password {
        inherited.push((
            pw.clone(),
            job.matched_password_label
                .clone()
                .unwrap_or_else(|| PW_OUTER.to_string()),
        ));
    }
    extract_job_recursive(
        job,
        vault,
        settings,
        policy,
        selected_members.as_deref(),
        cancel,
        &mut visited,
        &inherited,
        &mut on_progress,
    )
}

#[allow(clippy::too_many_arguments)]
fn extract_job_recursive(
    job: &mut ArchiveJob,
    vault: &mut PasswordVault,
    settings: &EngineSettings,
    policy: &DestinationPolicy,
    selected_members: Option<&[MemberSelector]>,
    cancel: &AtomicBool,
    visited_sigs: &mut HashSet<Vec<String>>,
    inherited_passwords: &[(String, String)],
    on_progress: &mut dyn FnMut(&ExtractProgress),
) -> Result<(PathBuf, Vec<String>, usize), ExtractError> {
    check_cancel(cancel)?;
    if !matches!(job.status.as_str(), "ready" | "warning" | "extracting") {
        return Err(ExtractError::engine(format!(
            "Job is not ready ({}).",
            job.status
        )));
    }
    let status_before = job.status.clone();
    job.status = "extracting".to_string();
    job.progress = 0;
    let (total_entries, total_bytes) = file_totals(job);
    emit_progress(on_progress, "", 0, total_entries, 0, total_bytes);

    let (dest_base, create_unique) = resolve_destination(job, settings, policy);
    // The stage has to live on the destination filesystem, or the final rename
    // fails and every extracted byte is copied. Create the destination parent
    // first so that directory exists before the stage is placed beside it.
    let stage_parent = match dest_base.parent() {
        Some(parent)
            if !parent.as_os_str().is_empty() && fs::create_dir_all(long_path(parent)).is_ok() =>
        {
            parent.to_path_buf()
        }
        // A drive root or mount has no creatable parent. Stage inside it so
        // the final rename stays on the same filesystem.
        _ if dest_base.is_dir() => dest_base.clone(),
        _ => std::env::temp_dir(),
    };
    let mut stage_dir =
        stage_parent.join(format!(".unveilzip_stage_{}", crate::models::new_id("s")));
    if fs::create_dir_all(long_path(&stage_dir)).is_err() {
        stage_dir =
            std::env::temp_dir().join(format!("unveilzip_stage_{}", crate::models::new_id("s")));
        fs::create_dir_all(long_path(&stage_dir))
            .map_err(|e| ExtractError::engine(e.to_string()))?;
    }

    let motw_raw = job.parts.iter().find_map(|p| p.motw_raw.clone());
    let fmt = job.archive_format.as_deref().unwrap_or("");

    let fail_stage = |job: &mut ArchiveJob, err: ExtractError| -> ExtractError {
        let _ = remove_tree(&stage_dir);
        match &err {
            ExtractError::Engine(msg) => {
                job.status = "error".to_string();
                job.status_message = ui_error_from_engine(msg);
            }
            ExtractError::Cancelled => {
                // Same restoration as a cancel during the nested pass. An
                // outer cancel must not leave the job in `extracting`.
                job.status = if matches!(status_before.as_str(), "ready" | "warning") {
                    status_before.clone()
                } else {
                    "ready".to_string()
                };
                job.progress = 0;
            }
        }
        err
    };

    let mut nested_clean: HashSet<PathBuf> = HashSet::new();
    let blocked = if fmt == "zip" {
        match extract_zip_to_stage(
            job,
            &stage_dir,
            settings,
            motw_raw.as_deref(),
            cancel,
            selected_members,
            on_progress,
        ) {
            Ok(b) => b,
            Err(e) => return Err(fail_stage(job, e)),
        }
    } else if fmt == "7z" && job.backend != "7z" {
        match extract_7z_builtin(
            job,
            &stage_dir,
            job.matched_password.as_deref(),
            settings,
            motw_raw.as_deref(),
            cancel,
            selected_members,
            on_progress,
        ) {
            Ok((_files, b, clean)) => {
                nested_clean = clean;
                b
            }
            Err(Builtin7zExtractFail::Unsupported(reason)) => {
                let _ = remove_tree(&stage_dir);
                let _ = fs::create_dir_all(long_path(&stage_dir));
                let Some(exe) = find_seven_zip(&settings.seven_zip_path) else {
                    let msg =
                        format!("7z archive uses a codec requiring external 7z.exe. {reason}");
                    return Err(fail_stage(job, ExtractError::engine(msg)));
                };
                job.backend = "7z".to_string();
                match extract_with_external_7z(
                    &exe,
                    job,
                    &stage_dir,
                    job.matched_password.as_deref(),
                    settings,
                    motw_raw.as_deref(),
                    cancel,
                    selected_members,
                    on_progress,
                ) {
                    Ok((_files, b)) => b,
                    Err(e) => return Err(fail_stage(job, e)),
                }
            }
            Err(Builtin7zExtractFail::Cancelled) => {
                return Err(fail_stage(job, ExtractError::Cancelled))
            }
            Err(Builtin7zExtractFail::Engine(e)) => {
                return Err(fail_stage(job, ExtractError::engine(e)))
            }
        }
    } else {
        let Some(exe) = find_seven_zip(&settings.seven_zip_path) else {
            let msg = "External 7z.exe not configured.".to_string();
            return Err(fail_stage(job, ExtractError::engine(msg)));
        };
        match extract_with_external_7z(
            &exe,
            job,
            &stage_dir,
            job.matched_password.as_deref(),
            settings,
            motw_raw.as_deref(),
            cancel,
            selected_members,
            on_progress,
        ) {
            Ok((_files, b)) => b,
            Err(e) => return Err(fail_stage(job, e)),
        }
    };

    if let Err(err) = check_cancel(cancel) {
        return Err(fail_stage(job, err));
    }

    let (final_dir, mut created_paths) = promote_stage(&stage_dir, &dest_base, create_unique)
        .map_err(|e| fail_stage(job, ExtractError::engine(e.to_string())))?;
    let nested_clean: HashSet<PathBuf> = nested_clean
        .into_iter()
        .map(|rel| final_dir.join(rel))
        .collect();
    let _ = remove_tree(&stage_dir);

    let mut total_blocked = blocked;
    if settings.extract_nested {
        let mut next_inherited = inherited_passwords.to_vec();
        if let Some(pw) = &job.matched_password {
            next_inherited.push((
                pw.clone(),
                job.matched_password_label
                    .clone()
                    .unwrap_or_else(|| PW_OUTER.to_string()),
            ));
        }
        let extra_blocked = match run_nested_pass(
            job,
            &mut created_paths,
            vault,
            settings,
            visited_sigs,
            &next_inherited,
            cancel,
            &nested_clean,
            on_progress,
        ) {
            Ok(blocked) => blocked,
            Err(ExtractError::Cancelled) => {
                // The outer archive is already in the destination. A cancel
                // while a nested member is unpacked has to remove that
                // promoted archive and must not stay in `extracting`.
                discard_promoted_outputs(&created_paths);
                job.status = if matches!(status_before.as_str(), "ready" | "warning") {
                    status_before
                } else {
                    "ready".to_string()
                };
                job.progress = 0;
                return Err(ExtractError::Cancelled);
            }
            Err(err) => return Err(err),
        };
        total_blocked += extra_blocked;
    }

    job.output_dir = Some(final_dir.to_string_lossy().into_owned());
    job.created_paths = created_paths.clone();
    job.progress = 100;
    job.status = "done".to_string();
    let dir = final_dir.display().to_string();
    let unpacked = unpacked_nested_count(&job.nested_reports);
    job.status_message = if unpacked == 0 {
        ui_msg("msg.extractedTo").var("dir", &dir)
    } else {
        ui_msg("msg.extractedNested")
            .var("dir", &dir)
            .var("count", unpacked)
    };
    on_progress(&ExtractProgress {
        percent: 100,
        current_entry: String::new(),
        completed_entries: total_entries,
        total_entries,
        written_bytes: total_bytes,
        total_bytes,
        indeterminate: false,
        stage_label: None,
        stage_index: None,
        stage_total: None,
    });
    Ok((final_dir, created_paths, total_blocked))
}

fn unpacked_nested_count(reports: &[NestedLayerReport]) -> usize {
    reports.iter().filter(|r| r.status == "done").count()
}

fn discard_promoted_outputs(paths: &[String]) {
    let mut ordered: Vec<&String> = paths.iter().collect();
    ordered.sort_by_key(|path| std::cmp::Reverse(Path::new(path.as_str()).components().count()));
    for raw in ordered {
        let path = Path::new(raw);
        let Ok(meta) = fs::symlink_metadata(long_path_no_follow(path)) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            let _ = remove_tree(path);
        } else if meta.is_file() {
            let _ = fs::remove_file(long_path_no_follow(path));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_nested_pass(
    parent_job: &mut ArchiveJob,
    created_paths: &mut Vec<String>,
    vault: &mut PasswordVault,
    settings: &EngineSettings,
    visited_sigs: &mut HashSet<Vec<String>>,
    inherited_passwords: &[(String, String)],
    cancel: &AtomicBool,
    proven_plain: &HashSet<PathBuf>,
    on_progress: &mut dyn FnMut(&ExtractProgress),
) -> Result<usize, ExtractError> {
    let mut by_dir: BTreeMap<PathBuf, Vec<PathBuf>> = BTreeMap::new();
    for raw in created_paths.iter() {
        let p = PathBuf::from(raw);
        if p.is_file() {
            if let Some(dir) = p.parent() {
                by_dir.entry(dir.to_path_buf()).or_default().push(p);
            }
        }
    }

    let mut total_blocked = 0usize;
    let next_depth = parent_job.depth + 1;

    for (dir, files) in by_dir {
        if !files.is_empty() && files.iter().all(|path| proven_plain.contains(path)) {
            continue;
        }
        let (children, _dupes) =
            group_paths_into_jobs(&files, settings, next_depth, Some(parent_job.title.clone()));
        for mut child in children {
            if child.status == "skipped" || child.archive_format.is_none() {
                continue;
            }
            let sig = job_signature(&child);
            if !visited_sigs.insert(sig) {
                parent_job.nested_reports.push(NestedLayerReport {
                    depth: next_depth,
                    title: child.title.clone(),
                    kind: child.kind.clone(),
                    archive_format: child.archive_format.clone().unwrap_or_default(),
                    parts_count: child.parts.len(),
                    status: "skipped_cycle".to_string(),
                    message: ui_msg("msg.nestedCycle"),
                    matched_password_label: None,
                    output_dir: None,
                    cleaned_intermediate: false,
                });
                continue;
            }

            inspect_job(&mut child, vault, settings, inherited_passwords);

            if next_depth > settings.max_nested_depth {
                child.status_message =
                    ui_msg("msg.nestedDepthLimit").var("depth", settings.max_nested_depth);
                parent_job.nested_reports.push(NestedLayerReport {
                    depth: next_depth,
                    title: child.title.clone(),
                    kind: child.kind.clone(),
                    archive_format: child.archive_format.clone().unwrap_or_default(),
                    parts_count: child.parts.len(),
                    status: "depth_capped".to_string(),
                    message: child.status_message.clone(),
                    matched_password_label: child.matched_password_label.clone(),
                    output_dir: None,
                    cleaned_intermediate: false,
                });
                parent_job.followup_jobs.push(child);
                continue;
            }

            if child.status == "ready" {
                check_cancel(cancel)?;
                let policy = DestinationPolicy::OverrideRoot(dir.clone());
                match extract_job_recursive(
                    &mut child,
                    vault,
                    settings,
                    &policy,
                    None,
                    cancel,
                    visited_sigs,
                    inherited_passwords,
                    on_progress,
                ) {
                    Ok((child_out, child_created, child_blocked)) => {
                        total_blocked += child_blocked;
                        created_paths.extend(child_created);
                        let mut cleaned = false;
                        if settings.cleanup_intermediate_nested {
                            let mut all_removed = true;
                            let mut removed_set = HashSet::new();
                            for part in &child.parts {
                                if fs::remove_file(long_path(&part.path)).is_ok() {
                                    removed_set.insert(part.path.to_string_lossy().into_owned());
                                } else {
                                    all_removed = false;
                                }
                            }
                            if !removed_set.is_empty() {
                                created_paths.retain(|p| !removed_set.contains(p));
                            }
                            cleaned = all_removed;
                        }
                        parent_job.nested_reports.push(NestedLayerReport {
                            depth: next_depth,
                            title: child.title.clone(),
                            kind: child.kind.clone(),
                            archive_format: child.archive_format.clone().unwrap_or_default(),
                            parts_count: child.parts.len(),
                            status: "done".to_string(),
                            message: child.status_message.clone(),
                            matched_password_label: child.matched_password_label.clone(),
                            output_dir: Some(child_out.to_string_lossy().into_owned()),
                            cleaned_intermediate: cleaned,
                        });
                        parent_job.nested_reports.extend(child.nested_reports);
                        parent_job.followup_jobs.extend(child.followup_jobs);
                    }
                    Err(ExtractError::Cancelled) => return Err(ExtractError::Cancelled),
                    Err(ExtractError::Engine(err)) => {
                        parent_job.nested_reports.push(NestedLayerReport {
                            depth: next_depth,
                            title: child.title.clone(),
                            kind: child.kind.clone(),
                            archive_format: child.archive_format.clone().unwrap_or_default(),
                            parts_count: child.parts.len(),
                            status: "error".to_string(),
                            message: ui_error_from_engine(&err),
                            matched_password_label: child.matched_password_label.clone(),
                            output_dir: None,
                            cleaned_intermediate: false,
                        });
                        parent_job.followup_jobs.push(child);
                    }
                }
            } else {
                parent_job.nested_reports.push(NestedLayerReport {
                    depth: next_depth,
                    title: child.title.clone(),
                    kind: child.kind.clone(),
                    archive_format: child.archive_format.clone().unwrap_or_default(),
                    parts_count: child.parts.len(),
                    status: child.status.clone(),
                    message: child.status_message.clone(),
                    matched_password_label: child.matched_password_label.clone(),
                    output_dir: None,
                    cleaned_intermediate: false,
                });
                parent_job.followup_jobs.push(child);
            }
        }
    }

    Ok(total_blocked)
}

/// Drop or delete top-level source files only after extraction has committed.
pub fn dispose_job_sources(
    job: &ArchiveJob,
    disposal: SourceDisposal,
    final_dir: &Path,
    created_paths: &[String],
    blocked: usize,
    app_data_dir: Option<&Path>,
    selected_members: Option<&[MemberSelector]>,
) -> SourceDisposalOutcome {
    // A partial extract did not write every member. Recycling or deleting the
    // only copy would destroy the entries the user left in the archive.
    if selected_members.is_some() {
        return SourceDisposalOutcome::default();
    }
    match disposal {
        SourceDisposal::Keep => SourceDisposalOutcome::default(),
        SourceDisposal::Recycle => {
            let src_paths: Vec<PathBuf> = job.parts.iter().map(|p| p.path.clone()).collect();
            SourceDisposalOutcome {
                recycled: send_to_recycle_bin(&src_paths),
                all_deleted: false,
                any_deleted: false,
            }
        }
        SourceDisposal::DeletePermanently => {
            delete_sources_permanently(job, final_dir, created_paths, blocked, app_data_dir)
        }
    }
}

fn delete_sources_permanently(
    job: &ArchiveJob,
    final_dir: &Path,
    created_paths: &[String],
    blocked: usize,
    app_data_dir: Option<&Path>,
) -> SourceDisposalOutcome {
    if job.status != "done" || job.output_dir.is_none() || !long_path_no_follow(final_dir).exists()
    {
        return SourceDisposalOutcome::default();
    }
    // All-blocked archives stay on disk so the user can still inspect them.
    if blocked > 0
        && !created_paths.iter().any(|raw| {
            fs::metadata(long_path_no_follow(Path::new(raw)))
                .map(|meta| meta.is_file())
                .unwrap_or(false)
        })
    {
        return SourceDisposalOutcome::default();
    }
    if job.depth != 0 || job.parts.is_empty() {
        return SourceDisposalOutcome::default();
    }

    let sources = unique_part_paths(job);
    let Some((protected_exact, protected_dirs)) = output_protection(created_paths) else {
        return SourceDisposalOutcome::default();
    };
    let Some(exe) = std::env::current_exe()
        .ok()
        .and_then(|p| fs::canonicalize(long_path_no_follow(&p)).ok())
    else {
        return SourceDisposalOutcome::default();
    };
    let app_root = match app_data_dir {
        Some(dir) => match fs::canonicalize(long_path_no_follow(dir)) {
            Ok(path) => Some(path),
            // A missing config directory cannot contain the source.
            Err(err) if err.kind() == io::ErrorKind::NotFound => None,
            Err(_) => return SourceDisposalOutcome::default(),
        },
        None => None,
    };

    let mut validated = Vec::with_capacity(sources.len());
    for src in &sources {
        let prefixed = long_path_no_follow(src);
        let meta = match fs::symlink_metadata(&prefixed) {
            Ok(meta) => meta,
            Err(_) => return SourceDisposalOutcome::default(),
        };
        let kind = meta.file_type();
        if kind.is_dir() || kind.is_symlink() || !kind.is_file() {
            return SourceDisposalOutcome::default();
        }
        let Ok(src_canon) = fs::canonicalize(&prefixed) else {
            return SourceDisposalOutcome::default();
        };
        if src_canon == exe {
            return SourceDisposalOutcome::default();
        }
        if app_root
            .as_ref()
            .is_some_and(|root| src_canon.starts_with(root))
        {
            return SourceDisposalOutcome::default();
        }
        // Created files and newly created directories only. A pre-existing
        // final_dir (Extract Here) is not a deletion boundary.
        if protected_exact.contains(&src_canon)
            || protected_dirs.iter().any(|dir| src_canon.starts_with(dir))
        {
            return SourceDisposalOutcome::default();
        }
        validated.push(src.clone());
    }

    let mut removed = 0usize;
    for src in &validated {
        if remove_regular_file_no_follow(src).is_ok() {
            removed += 1;
        }
    }
    SourceDisposalOutcome {
        recycled: false,
        all_deleted: !validated.is_empty() && removed == validated.len(),
        any_deleted: removed > 0,
    }
}

fn unique_part_paths(job: &ArchiveJob) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for part in &job.parts {
        if !out.iter().any(|existing| existing == &part.path) {
            out.push(part.path.clone());
        }
    }
    out
}

/// `None` means a created path exists but cannot be compared safely, so deletion must not run.
fn output_protection(created_paths: &[String]) -> Option<(HashSet<PathBuf>, Vec<PathBuf>)> {
    let mut exact = HashSet::new();
    let mut dirs = Vec::new();
    for raw in created_paths {
        if raw.is_empty() {
            continue;
        }
        let path = Path::new(raw);
        let prefixed = long_path_no_follow(path);
        let meta = match fs::symlink_metadata(&prefixed) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => return None,
        };
        if meta.file_type().is_symlink() {
            return None;
        }
        let canon = fs::canonicalize(&prefixed).ok()?;
        if meta.is_dir() {
            dirs.push(canon.clone());
        }
        exact.insert(canon);
    }
    Some((exact, dirs))
}

pub const PREVIEW_LIMIT: u64 = 2 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemberPreview {
    Text(String),
    Image { mime: &'static str, bytes: Vec<u8> },
    Rejected,
    TooLarge,
    Missing,
}

#[derive(Debug, Clone)]
pub struct MemberPage {
    pub total: usize,
    pub members: Vec<ArchiveMember>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamHash {
    pub size: u64,
    pub crc32: u32,
    pub sha256: String,
}

pub fn list_job_members(
    members: &[ArchiveMember],
    offset: usize,
    limit: usize,
    query: &str,
) -> MemberPage {
    let limit = limit.clamp(1, 500);
    let needle = query.trim().to_lowercase();
    let matched: Vec<&ArchiveMember> = members
        .iter()
        .filter(|member| needle.is_empty() || member.display_name.to_lowercase().contains(&needle))
        .collect();
    let total = matched.len();
    let page = matched
        .into_iter()
        .skip(offset)
        .take(limit)
        .cloned()
        .collect();
    MemberPage {
        total,
        members: page,
    }
}

pub fn hash_file(path: &Path) -> io::Result<StreamHash> {
    let mut file = File::open(long_path_no_follow(path))?;
    let mut crc = Crc32Hasher::new();
    let mut sha = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut size = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        crc.update(&buf[..n]);
        sha.update(&buf[..n]);
        size += n as u64;
    }
    let sha256 = sha
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Ok(StreamHash {
        size,
        crc32: crc.finalize(),
        sha256,
    })
}

pub fn preview_archive_member(
    job: &ArchiveJob,
    entry_index: usize,
) -> Result<MemberPreview, ExtractError> {
    let Some(member) = job.members.iter().find(|m| m.entry_index == entry_index) else {
        return Ok(MemberPreview::Missing);
    };
    if member.is_dir || member.is_symlink {
        return Ok(MemberPreview::Rejected);
    }
    let fmt = job.archive_format.as_deref().unwrap_or("");
    let capped = if fmt == "zip" {
        read_zip_entry_capped(job, entry_index)?
    } else if fmt == "7z" && job.backend != "7z" {
        read_7z_entry_capped(job, entry_index, PREVIEW_LIMIT)?
    } else {
        return Ok(MemberPreview::Rejected);
    };
    match capped {
        None => Ok(MemberPreview::Missing),
        Some(Err(())) => Ok(MemberPreview::TooLarge),
        Some(Ok(bytes)) => Ok(classify_preview_bytes(
            &member.display_name,
            &bytes,
            preview_encoding(job),
        )),
    }
}

pub fn classify_preview_bytes(name: &str, bytes: &[u8], encoding: &str) -> MemberPreview {
    if looks_like_markup(name, bytes) {
        return MemberPreview::Rejected;
    }
    if let Some(mime) = image_mime(bytes) {
        return MemberPreview::Image {
            mime,
            bytes: bytes.to_vec(),
        };
    }
    let (text, _) = decode_bytes(bytes, encoding);
    MemberPreview::Text(text)
}

fn preview_encoding(job: &ArchiveJob) -> &str {
    if !job.selected_encoding.is_empty() && job.selected_encoding != "auto" {
        return job.selected_encoding.as_str();
    }
    if job.detected_encoding.is_empty() {
        "utf-8"
    } else {
        job.detected_encoding.as_str()
    }
}

fn looks_like_markup(name: &str, bytes: &[u8]) -> bool {
    let leaf = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let ext = leaf.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    if matches!(ext.as_str(), "svg" | "svgz" | "html" | "htm" | "xhtml") {
        return true;
    }
    let trimmed = trim_preview_head(bytes);
    let head = &trimmed[..trimmed.len().min(64)];
    let lower = head.to_ascii_lowercase();
    lower.starts_with(b"<svg")
        || lower.starts_with(b"<html")
        || lower.starts_with(b"<!doctype")
        || lower.starts_with(b"<head")
        || lower.starts_with(b"<body")
        || lower.starts_with(b"<script")
        || (lower.starts_with(b"<?xml")
            && trimmed
                .windows(4)
                .any(|window| window.eq_ignore_ascii_case(b"<svg")))
}

fn trim_preview_head(bytes: &[u8]) -> &[u8] {
    let mut rest = bytes;
    if rest.starts_with(&[0xEF, 0xBB, 0xBF]) {
        rest = &rest[3..];
    }
    while rest.first().is_some_and(|byte| byte.is_ascii_whitespace()) {
        rest = &rest[1..];
    }
    rest
}

fn image_mime(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        Some("image/png")
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("image/jpeg")
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        None
    }
}

fn read_capped<R: Read>(reader: &mut R, limit: u64) -> io::Result<Result<Vec<u8>, ()>> {
    let mut limited = Read::take(reader, limit + 1);
    let mut buf = Vec::new();
    limited.read_to_end(&mut buf)?;
    if buf.len() as u64 > limit {
        Ok(Err(()))
    } else {
        Ok(Ok(buf))
    }
}

fn read_zip_entry_capped(
    job: &ArchiveJob,
    entry_index: usize,
) -> Result<Option<Result<Vec<u8>, ()>>, ExtractError> {
    let stream = open_job_zip_stream(job).map_err(|err| ExtractError::engine(err.to_string()))?;
    let mut archive =
        ZipArchive::new(stream).map_err(|err| ExtractError::engine(err.to_string()))?;
    if entry_index >= archive.len() {
        return Ok(None);
    }
    let encrypted = job
        .members
        .iter()
        .find(|member| member.entry_index == entry_index)
        .is_some_and(|member| member.is_encrypted);
    let mut zf = match (&job.matched_password, encrypted) {
        (Some(password), true) => archive
            .by_index_decrypt(entry_index, password.as_bytes())
            .map_err(|err| ExtractError::engine(err.to_string()))?,
        _ => archive
            .by_index(entry_index)
            .map_err(|err| ExtractError::engine(err.to_string()))?,
    };
    read_capped(&mut zf, PREVIEW_LIMIT)
        .map(Some)
        .map_err(|err| ExtractError::engine(err.to_string()))
}

pub fn test_archive_job(
    job: &ArchiveJob,
    settings: &EngineSettings,
    cancel: &AtomicBool,
) -> Result<bool, ExtractError> {
    check_cancel(cancel)?;
    let fmt = job.archive_format.as_deref().unwrap_or("");
    if fmt == "zip" {
        return test_zip_job(job, cancel);
    }
    if fmt == "7z" && job.backend != "7z" {
        return crate::sevenz::test_7z_builtin_job(job, cancel);
    }
    let Some(exe) = find_seven_zip(&settings.seven_zip_path) else {
        return Err(ExtractError::engine("External 7z.exe not configured."));
    };
    test_7z_external_job(
        &exe,
        job,
        job.matched_password.as_deref().unwrap_or(""),
        cancel,
    )
}

fn copy_to_sink<R: Read>(reader: &mut R, cancel: &AtomicBool) -> Result<(), ExtractError> {
    let mut buf = [0u8; 65536];
    let mut sink = std::io::sink();
    loop {
        check_cancel(cancel)?;
        let n = reader
            .read(&mut buf)
            .map_err(|err| ExtractError::engine(err.to_string()))?;
        if n == 0 {
            break;
        }
        sink.write_all(&buf[..n])
            .map_err(|err| ExtractError::engine(err.to_string()))?;
    }
    Ok(())
}

fn test_zip_job(job: &ArchiveJob, cancel: &AtomicBool) -> Result<bool, ExtractError> {
    let stream = open_job_zip_stream(job).map_err(|err| ExtractError::engine(err.to_string()))?;
    let mut archive =
        ZipArchive::new(stream).map_err(|err| ExtractError::engine(err.to_string()))?;
    for index in 0..archive.len() {
        check_cancel(cancel)?;
        let encrypted = job
            .members
            .iter()
            .find(|member| member.entry_index == index)
            .is_some_and(|member| member.is_encrypted);
        let mut zf = match (&job.matched_password, encrypted) {
            (Some(password), true) => archive
                .by_index_decrypt(index, password.as_bytes())
                .map_err(|err| ExtractError::engine(err.to_string()))?,
            _ => archive
                .by_index(index)
                .map_err(|err| ExtractError::engine(err.to_string()))?,
        };
        if zf.is_dir() {
            continue;
        }
        copy_to_sink(&mut zf, cancel)?;
    }
    Ok(true)
}

#[cfg(all(test, unix))]
mod dest_symlink_copy_tests {
    use super::copy_without_following_dest_symlink;
    use std::fs;
    use std::os::unix::fs::symlink;

    fn scratch() -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("unveil_copylink_{}", crate::models::new_id("c")));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn copy_fallback_replaces_dangling_symlink_without_creating_target() {
        let dir = scratch();
        let src = dir.join("src.txt");
        fs::write(&src, b"pwned").unwrap();
        let outside = dir.join("outside.txt");
        let link = dir.join("dangling.txt");
        symlink(&outside, &link).unwrap();
        copy_without_following_dest_symlink(&src, &link).unwrap();
        assert!(
            !outside.exists(),
            "copy followed the dangling symlink and created {}",
            outside.display()
        );
        assert!(!fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(fs::read(&link).unwrap(), b"pwned");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn copy_fallback_replaces_live_symlink_without_changing_target() {
        let dir = scratch();
        let src = dir.join("src.txt");
        fs::write(&src, b"pwned").unwrap();
        let outside = dir.join("outside.txt");
        fs::write(&outside, b"original").unwrap();
        let link = dir.join("live.txt");
        symlink(&outside, &link).unwrap();
        copy_without_following_dest_symlink(&src, &link).unwrap();
        assert_eq!(fs::read(&outside).unwrap(), b"original");
        assert!(!fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(fs::read(&link).unwrap(), b"pwned");
        let _ = fs::remove_dir_all(&dir);
    }
}
