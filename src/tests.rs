use crate::bridge::{AppBridge, UiHost};
use crate::detector::parse_7z_start_header;
use crate::extractor::{
    apply_encoding_to_job, clean_output_stem, decode_bytes, detect_legacy_encoding,
    dispose_job_sources, extract_job_single, hash_file, inspect_job, list_job_members,
    preview_archive_member, test_archive_job, DestinationPolicy, MemberPreview, PREVIEW_LIMIT,
};
use crate::grouper::group_paths_into_jobs;
use crate::i18n::{locale_from_lcid, normalize_locale, t, translations};
use crate::models::ExtractError;
use crate::models::{
    has_legacy_encoding, new_id, ArchiveJob, ArchiveMember, EngineSettings, FileProbe,
    MemberSelector, SourceDisposal, UiMessage,
};
use crate::packer::{edit_zip_file, ZipEdit};
use crate::sevenz::external_member_list_line;
use crate::sevenz::sanitize_member_relpath;
use crate::vault::{extract_passwords_from_text, PasswordVault};
use crate::win32::{long_path_no_follow, remove_regular_file_no_follow};
use encoding_rs::BIG5;
use rand::{RngCore, SeedableRng};
use serde_json::Value;
use sevenz_turbo::{ArchiveEntry, ArchiveWriter};
use std::fs;
use std::io::{Cursor, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;
use zip::write::SimpleFileOptions;
use zip::{AesMode, CompressionMethod, ZipWriter};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!("unveilzip_rs_{tag}_{}", new_id("t")));
        fs::create_dir_all(&p).unwrap();
        Self { path: p }
    }
    fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn make_zip_bytes(entries: &[(&str, &[u8])], password: Option<&str>, store: bool) -> Vec<u8> {
    let mut cur = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut cur);
        let method = if store {
            CompressionMethod::Stored
        } else {
            CompressionMethod::Deflated
        };
        for (name, data) in entries {
            let mut opts = SimpleFileOptions::default().compression_method(method);
            if let Some(pw) = password {
                opts = opts.with_aes_encryption(AesMode::Aes256, pw);
            }
            zw.start_file(*name, opts).unwrap();
            zw.write_all(data).unwrap();
        }
        zw.finish().unwrap();
    }
    cur.into_inner()
}

fn make_7z_file(dst: &Path, entries: &[(&str, &[u8])]) {
    let mut sz = ArchiveWriter::create(dst).unwrap();
    for (name, data) in entries {
        let directory = name.ends_with('/');
        let mut entry = if directory {
            ArchiveEntry::new_directory(name)
        } else {
            ArchiveEntry::new_file(name)
        };
        entry.size = data.len() as u64;
        let reader = if directory || data.is_empty() {
            None
        } else {
            Some(Cursor::new(*data))
        };
        sz.push_archive_entry(entry, reader).unwrap();
    }
    sz.finish().unwrap();
}

#[test]
fn test_01_locale_and_i18n_parity() {
    assert_eq!(locale_from_lcid(0x0C04), "zh_TW"); // Hong Kong
    assert_eq!(locale_from_lcid(0x1404), "zh_TW"); // Macao
    assert_eq!(locale_from_lcid(0x0404), "zh_TW"); // Taiwan
    assert_eq!(locale_from_lcid(0x0804), "zh_CN"); // Simplified China
    assert_eq!(locale_from_lcid(0x1004), "zh_CN"); // Singapore
    assert_eq!(locale_from_lcid(0x0409), "en_US");
    assert_eq!(normalize_locale("zh-HK"), "zh_TW");
    assert_eq!(normalize_locale("zh_Hant_MO"), "zh_TW");
    assert_eq!(normalize_locale("zh-Hans-CN"), "zh_CN");
    assert_eq!(normalize_locale("en-GB"), "en_US");

    let tr = translations().as_object().unwrap();
    let en = tr["en_US"].as_object().unwrap();
    let cn = tr["zh_CN"].as_object().unwrap();
    let tw = tr["zh_TW"].as_object().unwrap();
    assert!(
        en.len() > 100,
        "expected a full string table, got {}",
        en.len()
    );
    assert_eq!(en.len(), cn.len());
    assert_eq!(en.len(), tw.len());
    let placeholder = regex::Regex::new(r"\{([A-Za-z_][A-Za-z0-9_]*)\}").unwrap();
    let ph = |s: &str| -> std::collections::BTreeSet<String> {
        placeholder
            .captures_iter(s)
            .map(|c| c[1].to_string())
            .collect()
    };
    for (k, v) in en {
        assert!(cn.contains_key(k), "missing zh_CN key {k}");
        assert!(tw.contains_key(k), "missing zh_TW key {k}");
        let ev = v.as_str().unwrap_or("");
        let cv = cn[k].as_str().unwrap_or("");
        let tv = tw[k].as_str().unwrap_or("");
        assert!(!ev.trim().is_empty(), "empty en_US {k}");
        assert!(!cv.trim().is_empty(), "empty zh_CN {k}");
        assert!(!tv.trim().is_empty(), "empty zh_TW {k}");
        assert_eq!(ph(ev), ph(cv), "placeholder mismatch zh_CN {k}");
        assert_eq!(ph(ev), ph(tv), "placeholder mismatch zh_TW {k}");
    }
    for status in [
        "ready",
        "locked",
        "needs_order",
        "incomplete",
        "warning",
        "skipped",
        "extracting",
        "done",
        "error",
        "skipped_cycle",
        "depth_capped",
    ] {
        let key = format!("status.{status}");
        assert!(en.contains_key(&key), "missing {key}");
        assert!(cn.contains_key(&key), "missing zh_CN {key}");
        assert!(tw.contains_key(&key), "missing zh_TW {key}");
    }
    assert!(!en.contains_key("status.extracted"));
    for dead in [
        "app.addFolder",
        "app.title",
        "btn.installMenu",
        "btn.save",
        "rail.vaultUnlocked",
        "rail.watchFolder",
        "insp.tabHex",
    ] {
        assert!(!en.contains_key(dead), "dead key still present: {dead}");
    }
    assert_eq!(t("zh_TW", "status.done"), "已完成");
    assert_eq!(t("en_US", "status.done"), "Done");
    assert_eq!(t("zh_CN", "status.skipped_cycle"), "已跳过重复");

    let key_re =
        regex::Regex::new(r#""((?:status|msg|warn|pwSource|dialog|queue)\.[A-Za-z0-9_]+)""#)
            .unwrap();
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut emitted = std::collections::BTreeSet::new();
    for entry in fs::read_dir(&src).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        if path.file_name().and_then(|n| n.to_str()) == Some("tests.rs") {
            continue;
        }
        let text = fs::read_to_string(&path).unwrap();
        for cap in key_re.captures_iter(&text) {
            emitted.insert(cap[1].to_string());
        }
    }
    assert!(
        emitted.contains("msg.entriesReady"),
        "scanner missed emitted keys"
    );
    assert!(emitted.contains("status.done") || en.contains_key("status.done"));
    for key in &emitted {
        assert!(en.contains_key(key), "emitted {key} missing from en_US");
        assert!(cn.contains_key(key), "emitted {key} missing from zh_CN");
        assert!(tw.contains_key(key), "emitted {key} missing from zh_TW");
    }
}

#[test]
fn test_02_polyglot_jpeg_zip_detection_and_extract() {
    let tmp = TempDir::new("poly");
    let data_dir = tmp.join("data");
    let mut decoy = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10];
    decoy.extend_from_slice(b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00");
    decoy.extend_from_slice(&[0xAB; 512]);
    decoy.extend_from_slice(&[0xFF, 0xD9]);
    let zip_bytes = make_zip_bytes(&[("readme.txt", b"hidden inside jpeg!")], None, false);
    let expected_off = decoy.len() as u64;
    decoy.extend_from_slice(&zip_bytes);

    let disguised = tmp.join("sunset_cover.jpg");
    fs::write(&disguised, &decoy).unwrap();

    let bridge = AppBridge::new(&data_dir);
    let (ids, _) = bridge.enqueue_paths(&[disguised], false);
    assert_eq!(ids.len(), 1);
    let st = bridge.get_bootstrap_state(false);
    let job = &st["jobs"][0];
    assert_eq!(job["kind"], "polyglot");
    assert_eq!(job["archiveOffset"].as_u64(), Some(expected_off));
    assert_eq!(job["status"], "ready");

    let out = tmp.join("out");
    let (ok, _, errs) = bridge.extract_jobs_sync(&ids, Some(&out), None);
    assert_eq!(ok, 1);
    assert!(errs.is_empty());
    assert_eq!(
        fs::read_to_string(out.join("sunset_cover").join("readme.txt")).unwrap(),
        "hidden inside jpeg!"
    );
}

#[test]
fn test_03_missing_pk_prefix_repair() {
    let tmp = TempDir::new("nopk");
    let zip_bytes = make_zip_bytes(&[("doc.txt", b"restored magic bytes")], None, false);
    assert_eq!(&zip_bytes[0..2], b"PK");
    let masked = tmp.join("clip_trailer.mp4");
    fs::write(&masked, &zip_bytes[2..]).unwrap();

    let bridge = AppBridge::new(&tmp.join("data"));
    let (ids, _) = bridge.enqueue_paths(&[masked], false);
    let st = bridge.get_bootstrap_state(false);
    assert_eq!(st["jobs"][0]["status"], "ready");
    let out = tmp.join("out");
    let (ok, _, errs) = bridge.extract_jobs_sync(&ids, Some(&out), None);
    assert_eq!(ok, 1);
    assert!(errs.is_empty());
    assert_eq!(
        fs::read_to_string(out.join("clip_trailer").join("doc.txt")).unwrap(),
        "restored magic bytes"
    );
}

#[test]
fn test_04_scrambled_raw_4part_multifile_zip() {
    let tmp = TempDir::new("raw4m");
    let mut rng = rand::rngs::StdRng::seed_from_u64(42);
    let mut b1 = vec![0u8; 4200];
    let mut b2 = vec![0u8; 4500];
    let mut b3 = vec![0u8; 4100];
    rng.fill_bytes(&mut b1);
    rng.fill_bytes(&mut b2);
    rng.fill_bytes(&mut b3);
    let zip_bytes = make_zip_bytes(
        &[
            ("pack/a.bin", &b1),
            ("pack/b.bin", &b2),
            ("pack/c.bin", &b3),
        ],
        None,
        true,
    );
    let q = zip_bytes.len() / 4;
    let p0 = tmp.join("zebra_vid.mp4");
    let p1 = tmp.join("mango_pic.jpg");
    let p2 = tmp.join("alpha_doc.png");
    let p3 = tmp.join("omega_log.dat");
    fs::write(&p0, &zip_bytes[..q]).unwrap();
    fs::write(&p1, &zip_bytes[q..2 * q]).unwrap();
    fs::write(&p2, &zip_bytes[2 * q..3 * q]).unwrap();
    fs::write(&p3, &zip_bytes[3 * q..]).unwrap();

    let bridge = AppBridge::new(&tmp.join("data"));
    let (ids, _) = bridge.enqueue_paths(&[p2, p0, p3, p1], false);
    assert_eq!(ids.len(), 1);
    let st = bridge.get_bootstrap_state(false);
    assert_eq!(st["jobs"][0]["kind"], "raw_split");
    assert_eq!(st["jobs"][0]["status"], "ready");

    let out = tmp.join("out");
    let (ok, _, errs) = bridge.extract_jobs_sync(&ids, Some(&out), None);
    assert_eq!(ok, 1, "errs={errs:?}");
    assert_eq!(fs::read(out.join("pack/a.bin")).unwrap(), b1);
    assert_eq!(fs::read(out.join("pack/b.bin")).unwrap(), b2);
    assert_eq!(fs::read(out.join("pack/c.bin")).unwrap(), b3);
}

#[test]
fn test_05_scrambled_raw_4part_singlefile_zip_crc() {
    let tmp = TempDir::new("raw4s");
    let mut rng = rand::rngs::StdRng::seed_from_u64(99);
    let mut payload = vec![0u8; 16384];
    rng.fill_bytes(&mut payload);
    let zip_bytes = make_zip_bytes(&[("solo.bin", &payload)], None, true);
    let chunk = 4500;
    let cuts = [0, chunk, chunk * 2, chunk * 3, zip_bytes.len()];
    let names = ["x1.jpg", "k9.mp4", "b3.png", "q7.bin"];
    let mut files = Vec::new();
    for i in 0..4 {
        let p = tmp.join(names[i]);
        fs::write(&p, &zip_bytes[cuts[i]..cuts[i + 1]]).unwrap();
        files.push(p);
    }

    let bridge = AppBridge::new(&tmp.join("data"));
    let (ids, _) = bridge.enqueue_paths(
        &[
            files[2].clone(),
            files[3].clone(),
            files[0].clone(),
            files[1].clone(),
        ],
        false,
    );
    assert_eq!(ids.len(), 1);
    let st = bridge.get_bootstrap_state(false);
    assert_eq!(st["jobs"][0]["status"], "ready", "job={}", st["jobs"][0]);
    let out = tmp.join("out");
    let (ok, _, _) = bridge.extract_jobs_sync(&ids, Some(&out), None);
    assert_eq!(ok, 1);
    let extracted_dir = PathBuf::from(
        bridge.get_bootstrap_state(false)["jobs"][0]["outputDir"]
            .as_str()
            .unwrap(),
    );
    assert_eq!(fs::read(extracted_dir.join("solo.bin")).unwrap(), payload);
}

#[test]
fn test_06_native_spanned_3disk_zip() {
    let tmp = TempDir::new("span3");
    let f1 = b"disk zero file payload ---- hello spanned world 1111";
    let f2 = b"disk one file starts RIGHT on PK0304 boundary! 22222";

    fn build_lfh(name: &[u8], data: &[u8]) -> (Vec<u8>, u32) {
        let crc = crc32fast::hash(data);
        let mut v = Vec::new();
        v.extend_from_slice(b"PK\x03\x04");
        v.extend_from_slice(&20u16.to_le_bytes()); // ver
        v.extend_from_slice(&0x0800u16.to_le_bytes()); // utf8
        v.extend_from_slice(&0u16.to_le_bytes()); // stored
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&crc.to_le_bytes());
        v.extend_from_slice(&(data.len() as u32).to_le_bytes());
        v.extend_from_slice(&(data.len() as u32).to_le_bytes());
        v.extend_from_slice(&(name.len() as u16).to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(name);
        v.extend_from_slice(data);
        (v, crc)
    }
    fn build_cdh(name: &[u8], data: &[u8], crc: u32, disk: u16, rel_off: u32) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(b"PK\x01\x02");
        v.extend_from_slice(&20u16.to_le_bytes());
        v.extend_from_slice(&20u16.to_le_bytes());
        v.extend_from_slice(&0x0800u16.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&crc.to_le_bytes());
        v.extend_from_slice(&(data.len() as u32).to_le_bytes());
        v.extend_from_slice(&(data.len() as u32).to_le_bytes());
        v.extend_from_slice(&(name.len() as u16).to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&disk.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&0u32.to_le_bytes());
        v.extend_from_slice(&rel_off.to_le_bytes());
        v.extend_from_slice(name);
        v
    }

    let (lfh1, crc1) = build_lfh(b"one.txt", f1);
    let (lfh2, crc2) = build_lfh(b"two.txt", f2);

    let mut d0 = b"PK\x07\x08".to_vec();
    d0.extend_from_slice(&lfh1);
    // Middle disk starts right on PK\x03\x04 boundary
    let d1 = lfh2[..38].to_vec();
    let mut d2 = lfh2[38..].to_vec();
    let cd_offset = d2.len() as u32;
    let mut cd = Vec::new();
    cd.extend_from_slice(&build_cdh(b"one.txt", f1, crc1, 0, 4));
    cd.extend_from_slice(&build_cdh(b"two.txt", f2, crc2, 1, 0));
    d2.extend_from_slice(&cd);
    // EOCD
    d2.extend_from_slice(b"PK\x05\x06");
    d2.extend_from_slice(&2u16.to_le_bytes()); // disk_num
    d2.extend_from_slice(&2u16.to_le_bytes()); // cd_start_disk
    d2.extend_from_slice(&2u16.to_le_bytes());
    d2.extend_from_slice(&2u16.to_le_bytes());
    d2.extend_from_slice(&(cd.len() as u32).to_le_bytes());
    d2.extend_from_slice(&cd_offset.to_le_bytes());
    d2.extend_from_slice(&0u16.to_le_bytes());

    let p0 = tmp.join("cat.mp4");
    let p1 = tmp.join("dog.jpg");
    let p2 = tmp.join("bird.png");
    fs::write(&p0, &d0).unwrap();
    fs::write(&p1, &d1).unwrap();
    fs::write(&p2, &d2).unwrap();

    let bridge = AppBridge::new(&tmp.join("data"));
    let (ids, _) = bridge.enqueue_paths(&[p1, p2, p0], false);
    assert_eq!(ids.len(), 1);
    let st = bridge.get_bootstrap_state(false);
    assert_eq!(st["jobs"][0]["kind"], "multi_disk");
    assert_eq!(st["jobs"][0]["status"], "ready");

    let out = tmp.join("out");
    let (ok, _, errs) = bridge.extract_jobs_sync(&ids, Some(&out), None);
    assert_eq!(ok, 1, "errs={errs:?}");
    let dir = PathBuf::from(
        bridge.get_bootstrap_state(false)["jobs"][0]["outputDir"]
            .as_str()
            .unwrap(),
    );
    assert_eq!(fs::read(dir.join("one.txt")).unwrap(), f1);
    assert_eq!(fs::read(dir.join("two.txt")).unwrap(), f2);
}

#[test]
fn test_07_7z_start_header_and_raw_3part_split() {
    let tmp = TempDir::new("sz3");
    let sz_path = tmp.join("raw.7z");
    let mut payload = b"Pure Rust 7z raw split extraction payload!".repeat(200);
    make_7z_file(&sz_path, &[("folder/hello.txt", &payload)]);
    let mut raw = fs::read(&sz_path).unwrap();
    while !raw.len().is_multiple_of(3) {
        payload.push(b'x');
        make_7z_file(&sz_path, &[("folder/hello.txt", &payload)]);
        raw = fs::read(&sz_path).unwrap();
    }
    assert_eq!(parse_7z_start_header(&raw[..32]), Some(raw.len() as u64));

    let c1 = raw.len() / 3;
    let c2 = (raw.len() * 2) / 3;
    let p0 = tmp.join("part_1.mp4");
    let p1 = tmp.join("part_2.mp4");
    let p2 = tmp.join("part_3.mp4");
    fs::write(&p0, &raw[..c1]).unwrap();
    fs::write(&p1, &raw[c1..c2]).unwrap();
    fs::write(&p2, &raw[c2..]).unwrap();

    let bridge = AppBridge::new(&tmp.join("data"));
    let (ids, _) = bridge.enqueue_paths(&[p2, p0, p1], false);
    assert_eq!(ids.len(), 1);
    let st = bridge.get_bootstrap_state(false);
    assert_eq!(st["jobs"][0]["archiveFormat"], "7z");
    assert_eq!(st["jobs"][0]["backend"], "sevenz_builtin");
    assert_eq!(st["jobs"][0]["status"], "ready");

    let out = tmp.join("out");
    let (ok, _, errs) = bridge.extract_jobs_sync(&ids, Some(&out), None);
    assert_eq!(ok, 1, "errs={errs:?}");
    assert_eq!(fs::read(out.join("folder/hello.txt")).unwrap(), payload);
}

#[test]
fn test_08_nested_7z_containing_3_scrambled_zip_splits() {
    let tmp = TempDir::new("nested_7z_zip3");
    let mut rng = rand::rngs::StdRng::seed_from_u64(777);
    let mut secret_bin = vec![0u8; 9000];
    rng.fill_bytes(&mut secret_bin);
    let inner_zip = make_zip_bytes(
        &[
            (
                "final_docs/report.txt",
                b"Nested 7z -> 3 ZIP splits works natively in Rust!",
            ),
            ("final_docs/data.bin", &secret_bin),
        ],
        None,
        true,
    );
    let s1 = inner_zip.len() / 3;
    let s2 = (inner_zip.len() * 2) / 3;

    let outer_7z = tmp.join("holiday_video.mp4");
    make_7z_file(
        &outer_7z,
        &[
            ("photo_mid.jpg", &inner_zip[s1..s2]),
            ("note_tail.bin", &inner_zip[s2..]),
            ("clip_head.mp4", &inner_zip[..s1]),
        ],
    );

    let bridge = AppBridge::new(&tmp.join("data"));
    let (ids, _) = bridge.enqueue_paths(&[outer_7z], false);
    assert_eq!(ids.len(), 1);
    let out = tmp.join("out");
    let (ok, followups, errs) = bridge.extract_jobs_sync(&ids, Some(&out), None);
    assert_eq!(ok, 1, "errs={errs:?}");
    assert_eq!(followups, 0);

    let st = bridge.get_bootstrap_state(false);
    let job = &st["jobs"][0];
    assert_eq!(job["backend"], "sevenz_builtin");
    let reports = job["nestedReports"].as_array().unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0]["depth"], 1);
    assert_eq!(reports[0]["parts_count"], 3);
    assert_eq!(reports[0]["status"], "done");
    assert_eq!(reports[0]["cleaned_intermediate"], true);

    let out_folder = out.join("holiday_video");
    assert_eq!(
        fs::read_to_string(out_folder.join("final_docs/report.txt")).unwrap(),
        "Nested 7z -> 3 ZIP splits works natively in Rust!"
    );
    assert_eq!(
        fs::read(out_folder.join("final_docs/data.bin")).unwrap(),
        secret_bin
    );
    // Intermediate disguised slices removed after verified inner extract
    assert!(!out_folder.join("clip_head.mp4").exists());
    assert!(!out_folder.join("photo_mid.jpg").exists());
    assert!(!out_folder.join("note_tail.bin").exists());
}

#[test]
fn test_09_encrypted_nested_zip_unlock_followup() {
    let tmp = TempDir::new("enc_nest");
    let inner_zip = make_zip_bytes(
        &[("vault_note.txt", b"top secret aes256")],
        Some("dragon88"),
        false,
    );
    let outer_zip = make_zip_bytes(&[("cache.dat", &inner_zip)], None, true);
    let outer_path = tmp.join("bundle.jpg");
    fs::write(&outer_path, &outer_zip).unwrap();

    let bridge = AppBridge::new(&tmp.join("data"));
    let (ids, _) = bridge.enqueue_paths(&[outer_path], false);
    let out = tmp.join("out");
    let (ok, followups, errs) = bridge.extract_jobs_sync(&ids, Some(&out), None);
    assert_eq!(ok, 1, "errs={errs:?}");
    assert_eq!(followups, 1);

    let st = bridge.get_bootstrap_state(false);
    let child = &st["jobs"][0];
    assert_eq!(child["status"], "locked");
    let child_id = child["id"].as_str().unwrap().to_string();

    let (wrong, _) = bridge.try_job_password(&child_id, "nope", false);
    assert!(!wrong);
    let (right, st2) = bridge.try_job_password(&child_id, "dragon88", true);
    assert!(right);
    assert_eq!(st2["jobs"][0]["status"], "ready");

    let (ok2, _, errs2) = bridge.extract_jobs_sync(&[child_id], Some(&out), None);
    assert_eq!(ok2, 1, "errs2={errs2:?}");
    assert_eq!(
        fs::read_to_string(out.join("cache/vault_note.txt")).unwrap(),
        "top secret aes256"
    );
}

#[test]
fn test_10_3level_nested_zip_and_depth_cap() {
    let tmp = TempDir::new("nest3");
    let l3 = make_zip_bytes(&[("deep.txt", b"level three")], None, false);
    let l2 = make_zip_bytes(&[("layer3.png", &l3)], None, true);
    let l1 = make_zip_bytes(&[("layer2.mp4", &l2)], None, true);
    let p = tmp.join("layer1.jpg");
    fs::write(&p, &l1).unwrap();

    // Full unpack (default max_nested_depth = 5)
    let bridge = AppBridge::new(&tmp.join("data1"));
    let (ids, _) = bridge.enqueue_paths(std::slice::from_ref(&p), false);
    let out1 = tmp.join("out1");
    let (ok, follow, _) = bridge.extract_jobs_sync(&ids, Some(&out1), None);
    assert_eq!(ok, 1);
    assert_eq!(follow, 0);
    assert_eq!(
        fs::read_to_string(out1.join("layer1/layer2/layer3/deep.txt")).unwrap(),
        "level three"
    );

    // Depth capped at 1
    let bridge2 = AppBridge::new(&tmp.join("data2"));
    let mut patch = serde_json::Map::new();
    patch.insert("max_nested_depth".into(), Value::from(1));
    bridge2.update_settings(&patch);
    let (ids2, _) = bridge2.enqueue_paths(&[p], false);
    let out2 = tmp.join("out2");
    let (ok2, follow2, _) = bridge2.extract_jobs_sync(&ids2, Some(&out2), None);
    assert_eq!(ok2, 1);
    assert_eq!(follow2, 1);
    let st2 = bridge2.get_bootstrap_state(false);
    assert_eq!(st2["jobs"][0]["depth"], 2);
}

#[test]
fn test_11_vault_passphrase_lock_and_priority_ranking() {
    let tmp = TempDir::new("vault");
    let vp = tmp.join("vault.json");
    let mut v = PasswordVault::open(&vp);
    v.set_passphrase("master-secret-99").unwrap();
    v.add("pw_plain", "General", vec![], false);
    v.add("pw_pin", "Pinned Forum", vec![], true);
    v.add("pw_domain", "Site Match", vec!["example.org".into()], false);

    let ranked = v.ranked_candidates("https://dl.example.org/file.mp4");
    assert_eq!(ranked[0].0, "pw_domain");
    assert_eq!(ranked[1].0, "pw_pin");

    let mut reopened = PasswordVault::open(&vp);
    assert!(reopened.is_locked);
    assert!(!reopened.unlock("wrong"));
    assert!(reopened.unlock("master-secret-99"));
    assert_eq!(reopened.entries.len(), 3);
}

#[test]
fn test_12_big5_cjk_decode_and_forum_parser() {
    let (encoded, _, had_err) = BIG5.encode("京都筆記.txt");
    assert!(!had_err);
    let detected = detect_legacy_encoding(&[encoded.into_owned()], "auto");
    assert_eq!(detected, "big5");

    let post =
        "分享档案：demo.mp4\n提取码: k9f2\n解压密码：dragon88\n解壓密碼：Taipei2026\npwd=alpha_7";
    let tokens = extract_passwords_from_text(post);
    assert!(tokens.contains(&"k9f2".to_string()));
    assert!(tokens.contains(&"dragon88".to_string()));
    assert!(tokens.contains(&"Taipei2026".to_string()));
    assert!(tokens.contains(&"alpha_7".to_string()));
}

#[test]
fn test_13_zip_slip_reserved_name_and_undo() {
    let (rel_slip, escaped, _) = sanitize_member_relpath("../../Windows/evil.dll", true);
    assert!(escaped);
    assert!(rel_slip.is_none());

    let (rel_res, escaped2, _) = sanitize_member_relpath("sub/CON.txt", true);
    assert!(!escaped2);
    assert_eq!(rel_res.unwrap(), PathBuf::from("sub/_CON.txt"));

    let tmp = TempDir::new("undo");
    let out = tmp.join("out");
    fs::create_dir_all(&out).unwrap();
    let bystander = out.join("keep_me.txt");
    fs::write(&bystander, "untouched").unwrap();

    let zb = make_zip_bytes(
        &[("fresh/a.txt", b"one"), ("fresh/b.txt", b"two")],
        None,
        false,
    );
    let arc = tmp.join("sample.jpg");
    fs::write(&arc, &zb).unwrap();

    let bridge = AppBridge::new(&tmp.join("data"));
    let (ids, _) = bridge.enqueue_paths(&[arc], false);
    bridge.extract_jobs_sync(&ids, Some(&out), None);
    assert!(out.join("fresh/a.txt").exists());

    let st = bridge.get_bootstrap_state(false);
    let rec_id = st["history"][0]["record_id"].as_str().unwrap().to_string();
    let res = bridge
        .dispatch("undo_history", vec![Value::String(rec_id)])
        .unwrap();
    assert_eq!(res["ok"], true);
    assert!(!out.join("fresh/a.txt").exists());
    assert!(bystander.exists());
    let _ = EngineSettings::default();
}

#[test]
fn test_14_toggle_mini_orb_nonblocking() {
    struct MockHost {
        orb_calls: AtomicUsize,
        last_orb: AtomicBool,
    }
    impl UiHost for MockHost {
        fn emit(&self, _event: &str, _payload: Value) {}
        fn set_mini_orb(&self, enabled: bool) {
            self.last_orb.store(enabled, Ordering::SeqCst);
            self.orb_calls.fetch_add(1, Ordering::SeqCst);
        }
        fn pick_files(&self, _title: &str) -> Vec<PathBuf> {
            Vec::new()
        }
        fn pick_folder(&self, _title: &str) -> Option<PathBuf> {
            None
        }
        fn pick_seven_zip_file(&self, _title: &str) -> Option<PathBuf> {
            None
        }
    }

    let tmp = TempDir::new("orb");
    let bridge = AppBridge::new(&tmp.join("data"));
    let host = Arc::new(MockHost {
        orb_calls: AtomicUsize::new(0),
        last_orb: AtomicBool::new(false),
    });
    bridge.set_host(host.clone());

    let t0 = Instant::now();
    let r1 = bridge.toggle_mini_orb(Some(true), false);
    let elapsed = t0.elapsed();
    assert_eq!(r1["ok"], true);
    assert_eq!(r1["miniOrb"], true);
    assert!(host.last_orb.load(Ordering::SeqCst));
    assert_eq!(host.orb_calls.load(Ordering::SeqCst), 1);
    assert!(elapsed.as_millis() < 200);

    let r2 = bridge.toggle_mini_orb(Some(false), false);
    assert_eq!(r2["miniOrb"], false);
    assert!(!host.last_orb.load(Ordering::SeqCst));
}

#[test]
fn test_pack_batch_clears_mini_orb_before_emit() {
    struct EmitProbeHost {
        bridge: std::sync::OnceLock<Arc<AppBridge>>,
        mini_orb_at_emit: AtomicBool,
        state_emits: AtomicUsize,
    }
    impl UiHost for EmitProbeHost {
        fn emit(&self, event: &str, _payload: Value) {
            if event == "state_changed" {
                self.state_emits.fetch_add(1, Ordering::SeqCst);
                if let Some(b) = self.bridge.get() {
                    let st = b.get_bootstrap_state(false);
                    self.mini_orb_at_emit
                        .store(st["miniOrb"].as_bool().unwrap_or(true), Ordering::SeqCst);
                }
            }
        }
        fn set_mini_orb(&self, _enabled: bool) {}
        fn pick_files(&self, _title: &str) -> Vec<PathBuf> {
            Vec::new()
        }
        fn pick_folder(&self, _title: &str) -> Option<PathBuf> {
            None
        }
        fn pick_seven_zip_file(&self, _title: &str) -> Option<PathBuf> {
            None
        }
    }

    let tmp = TempDir::new("packorb");
    let bridge = AppBridge::new(&tmp.join("data"));
    let host = Arc::new(EmitProbeHost {
        bridge: std::sync::OnceLock::new(),
        mini_orb_at_emit: AtomicBool::new(true),
        state_emits: AtomicUsize::new(0),
    });
    host.bridge.set(bridge.clone()).ok();
    bridge.set_host(host.clone());

    // Batch with files: the flag must be cleared in the same lock that
    // records the sources, so the state_changed emit already sees miniOrb
    // false.
    assert_eq!(bridge.toggle_mini_orb(Some(true), false)["miniOrb"], true);
    let file = tmp.join("notes.zip");
    fs::write(&file, b"x").unwrap();
    bridge.accept_shell_batch(std::slice::from_ref(&file), crate::cli::GuiTab::Pack);

    let st = bridge.get_bootstrap_state(false);
    assert_eq!(st["miniOrb"], false);
    assert_eq!(host.state_emits.load(Ordering::SeqCst), 1);
    assert!(!host.mini_orb_at_emit.load(Ordering::SeqCst));
    let sources: Vec<String> = st["packSources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["path"].as_str().unwrap().to_string())
        .collect();
    assert!(sources.iter().any(|p| p == file.to_str().unwrap()));

    // Empty batch: no files, but the flag must still be cleared.
    assert_eq!(bridge.toggle_mini_orb(Some(true), false)["miniOrb"], true);
    bridge.accept_shell_batch(&[], crate::cli::GuiTab::Pack);
    assert_eq!(bridge.get_bootstrap_state(false)["miniOrb"], false);
}

#[test]
fn test_15_zip_bomb_ratio_guard() {
    let tmp = TempDir::new("bomb");
    let zeros = vec![0u8; 2 * 1024 * 1024]; // 2 MiB zeros compresses to ~2 KiB (>500x ratio)
    let zb = make_zip_bytes(&[("zeros.bin", &zeros)], None, false);
    assert!(zb.len() < 10_000);
    let p = tmp.join("tiny_bomb.jpg");
    fs::write(&p, &zb).unwrap();

    let settings = EngineSettings {
        min_ratio_check_bytes: 256 * 1024,
        max_compression_ratio: 50.0,
        ..Default::default()
    };
    let data_dir = tmp.join("data");
    fs::create_dir_all(&data_dir).unwrap();
    fs::write(
        data_dir.join("settings.json"),
        serde_json::to_vec(&settings).unwrap(),
    )
    .unwrap();

    let bridge = AppBridge::new(&data_dir);
    let (ids, _) = bridge.enqueue_paths(&[p], false);
    let st = bridge.get_bootstrap_state(false);
    assert_eq!(st["jobs"][0]["status"], "warning");
    let out = tmp.join("out");
    let (ok, _, errs) = bridge.extract_jobs_sync(&ids, Some(&out), None);
    assert_eq!(ok, 0);
    assert!(!errs.is_empty());
    assert!(errs[0].to_ascii_lowercase().contains("ratio"));
}

#[test]
fn test_16_encrypted_7z_builtin_aes256() {
    use sevenz_turbo::encoder_options::{AesEncoderOptions, Lzma2Options};
    use sevenz_turbo::Password;
    let tmp = TempDir::new("enc7z");
    let sz_path = tmp.join("secret_clip.mp4");
    let mut sz = ArchiveWriter::create(&sz_path).unwrap();
    sz.set_content_methods(vec![
        AesEncoderOptions::new(Password::from("hk2026!")).into(),
        Lzma2Options::from_level(3).into(),
    ]);
    let payload = b"Pure Rust AES-256 7z decryption verified!";
    let mut entry = ArchiveEntry::new_file("memo.txt");
    entry.size = payload.len() as u64;
    sz.push_archive_entry(entry, Some(Cursor::new(payload.as_slice())))
        .unwrap();
    sz.finish().unwrap();

    let bridge = AppBridge::new(&tmp.join("data"));
    let (ids, _) = bridge.enqueue_paths(&[sz_path], false);
    let st = bridge.get_bootstrap_state(false);
    assert_eq!(st["jobs"][0]["backend"], "sevenz_builtin");
    assert_eq!(st["jobs"][0]["status"], "locked");

    let (bad, _) = bridge.try_job_password(&ids[0], "wrongpw", false);
    assert!(!bad);
    let (good, st2) = bridge.try_job_password(&ids[0], "hk2026!", true);
    assert!(good, "failed to unlock 7z: {}", st2["jobs"][0]);
    let out = tmp.join("out");
    let (ok, _, errs) = bridge.extract_jobs_sync(&ids, Some(&out), None);
    assert_eq!(ok, 1, "errs={errs:?}");
    assert_eq!(fs::read(out.join("secret_clip/memo.txt")).unwrap(), payload);
}

#[test]
fn test_16_solid_aes256_smallest_file_not_first() {
    use sevenz_turbo::encoder_options::{AesEncoderOptions, Lzma2Options};
    use sevenz_turbo::{Password, SourceReader};
    let tmp = TempDir::new("solid7z");
    let sz_path = tmp.join("solid_order.7z");
    let mut sz = ArchiveWriter::create(&sz_path).unwrap();
    sz.set_encrypt_header(false);
    sz.set_content_methods(vec![
        AesEncoderOptions::new(Password::from("123")).into(),
        Lzma2Options::from_level(3).into(),
    ]);
    let a: &[u8] = b"0123456789";
    let b: &[u8] = b"123456789";
    let mut entry_a = ArchiveEntry::new_file("a.txt");
    entry_a.size = a.len() as u64;
    let mut entry_b = ArchiveEntry::new_file("b.txt");
    entry_b.size = b.len() as u64;
    sz.push_archive_entries(
        vec![entry_a, entry_b],
        vec![
            SourceReader::new(Cursor::new(a)),
            SourceReader::new(Cursor::new(b)),
        ],
    )
    .unwrap();
    sz.finish().unwrap();

    let bridge = AppBridge::new(&tmp.join("data"));
    let (ids, _) = bridge.enqueue_paths(&[sz_path], false);
    let st = bridge.get_bootstrap_state(false);
    assert_eq!(st["jobs"][0]["status"], "locked");

    let (bad, _) = bridge.try_job_password(&ids[0], "wrong", false);
    assert!(!bad);
    let (good, st2) = bridge.try_job_password(&ids[0], "123", false);
    assert!(good, "status={}", st2["jobs"][0]["status"]);
    assert_eq!(st2["jobs"][0]["status"], "ready");

    let out = tmp.join("out");
    let (ok, _, errs) = bridge.extract_jobs_sync(&ids, Some(&out), None);
    assert_eq!(ok, 1, "errs={errs:?}");
    assert!(errs.is_empty(), "errs={errs:?}");
    assert_eq!(fs::read(out.join("solid_order/a.txt")).unwrap(), a);
    assert_eq!(fs::read(out.join("solid_order/b.txt")).unwrap(), b);
}

#[test]
fn test_16_solid_aes256_zero_salt_rejects_wrong_password() {
    use sevenz_turbo::encoder_options::{AesEncoderOptions, Lzma2Options};
    use sevenz_turbo::{Password, SourceReader};
    let tmp = TempDir::new("solid0");
    let sz_path = tmp.join("solid_zero.7z");
    let mut sz = ArchiveWriter::create(&sz_path).unwrap();
    sz.set_encrypt_header(false);
    let mut aes = AesEncoderOptions::new(Password::from("123"));
    aes.salt = [0; 16];
    aes.iv = [0; 16];
    sz.set_content_methods(vec![aes.into(), Lzma2Options::from_level(3).into()]);
    let a: &[u8] = b"0123456789";
    let b: &[u8] = b"123456789";
    let mut entry_a = ArchiveEntry::new_file("a.txt");
    entry_a.size = a.len() as u64;
    let mut entry_b = ArchiveEntry::new_file("b.txt");
    entry_b.size = b.len() as u64;
    sz.push_archive_entries(
        vec![entry_a, entry_b],
        vec![
            SourceReader::new(Cursor::new(a)),
            SourceReader::new(Cursor::new(b)),
        ],
    )
    .unwrap();
    sz.finish().unwrap();

    let bridge = AppBridge::new(&tmp.join("data"));
    let (ids, _) = bridge.enqueue_paths(&[sz_path], false);
    let st = bridge.get_bootstrap_state(false);
    assert_eq!(st["jobs"][0]["status"], "locked");

    let (bad, st_bad) = bridge.try_job_password(&ids[0], "wrong_103", false);
    assert!(
        !bad,
        "wrong password accepted, status={}",
        st_bad["jobs"][0]["status"]
    );
    assert_eq!(st_bad["jobs"][0]["status"], "locked");

    let (good, st2) = bridge.try_job_password(&ids[0], "123", false);
    assert!(good, "status={}", st2["jobs"][0]["status"]);
    assert_eq!(st2["jobs"][0]["status"], "ready");

    let out = tmp.join("out");
    let (ok, _, errs) = bridge.extract_jobs_sync(&ids, Some(&out), None);
    assert_eq!(ok, 1, "errs={errs:?}");
    assert!(errs.is_empty(), "errs={errs:?}");
    assert_eq!(fs::read(out.join("solid_zero/a.txt")).unwrap(), a);
    assert_eq!(fs::read(out.join("solid_zero/b.txt")).unwrap(), b);
}

#[test]
fn test_17_nested_extract_preserves_passphrase_vault() {
    let tmp = TempDir::new("vault_preserve");
    let data_dir = tmp.join("data");
    fs::create_dir_all(&data_dir).unwrap();

    // Seed a passphrase-encrypted vault containing the inner archive's password
    {
        let mut v = PasswordVault::open(&data_dir.join("vault.json"));
        v.set_passphrase("master-keep-locked").unwrap();
        v.add("innerkey42", "Inner Secret", vec![], true);
    }

    let inner_zip = make_zip_bytes(
        &[("ok.txt", b"still encrypted vault")],
        Some("innerkey42"),
        false,
    );
    let outer_zip = make_zip_bytes(&[("payload.dat", &inner_zip)], None, true);
    let outer_path = tmp.join("outer.mp4");
    fs::write(&outer_path, &outer_zip).unwrap();

    let bridge = AppBridge::new(&data_dir);
    let unlock_res = bridge
        .dispatch(
            "unlock_vault",
            vec![
                Value::String("master-keep-locked".into()),
                Value::Bool(false),
            ],
        )
        .unwrap();
    assert_eq!(unlock_res["ok"], true);

    let (ids, _) = bridge.enqueue_paths(&[outer_path], false);
    let out = tmp.join("out");
    let (ok, followups, errs) = bridge.extract_jobs_sync(&ids, Some(&out), None);
    assert_eq!(ok, 1, "errs={errs:?}");
    assert_eq!(followups, 0);
    assert_eq!(
        fs::read_to_string(out.join("outer/payload/ok.txt")).unwrap(),
        "still encrypted vault"
    );

    // Reopen vault from disk: must remain locked under the master passphrase with hit_count == 1
    let mut reopened = PasswordVault::open(&data_dir.join("vault.json"));
    assert!(
        reopened.is_locked,
        "vault encryption on disk was downgraded!"
    );
    assert!(reopened.unlock("master-keep-locked"));
    assert_eq!(reopened.entries[0].hit_count, 1);
}

#[test]
fn test_18_ipc_single_instance_roundtrip() {
    use crate::ipc::SingleInstanceIpc;
    use std::sync::Mutex;
    use std::time::Duration;

    let tmp = TempDir::new("ipc");
    let lock = tmp.join("instance.json");
    let received: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let rx = Arc::clone(&received);

    let server = SingleInstanceIpc::start(lock.clone(), move |paths, mode| {
        assert_eq!(mode, crate::cli::GuiTab::Unveil);
        rx.lock().unwrap().extend(paths);
    });
    assert!(lock.is_file());
    assert!(SingleInstanceIpc::try_forward(
        &lock,
        &["/tmp/a.mp4".to_string(), "/tmp/b.jpg".to_string()],
        crate::cli::GuiTab::Unveil
    ));

    // Wait past the 350ms batch coalesce window
    for _ in 0..30 {
        if received.lock().unwrap().len() == 2 {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    server.shutdown();
    assert_eq!(
        *received.lock().unwrap(),
        vec!["/tmp/a.mp4".to_string(), "/tmp/b.jpg".to_string()]
    );
    assert!(!lock.exists());
}

fn bare_member(name: &str) -> ArchiveMember {
    ArchiveMember {
        entry_index: 0,
        raw_name_bytes: name.as_bytes().to_vec(),
        display_name: name.to_string(),
        utf8_flag: false,
        compressed_size: 1,
        uncompressed_size: 1,
        is_dir: false,
        is_encrypted: false,
        is_aes: false,
        is_zip_slip: false,
        is_risky_ext: false,
        is_symlink: false,
    }
}

fn bare_job(member: ArchiveMember) -> ArchiveJob {
    ArchiveJob {
        job_id: "job_test".to_string(),
        title: "sample.zip".to_string(),
        parts: Vec::new(),
        archive_format: Some("zip".to_string()),
        archive_offset: 0,
        total_bytes: 100,
        expected_total_bytes: None,
        kind: "single".to_string(),
        missing_pk_prefix: false,
        status: "ready".to_string(),
        status_message: UiMessage::default(),
        order_confidence: "high".to_string(),
        header_encrypted: false,
        matched_password: None,
        matched_password_label: None,
        detected_encoding: "cp437".to_string(),
        selected_encoding: "auto".to_string(),
        members: vec![member],
        warning_messages: Vec::new(),
        output_dir: None,
        created_paths: Vec::new(),
        progress: 0,
        depth: 0,
        parent_title: None,
        backend: "zip".to_string(),
        nested_reports: Vec::new(),
        followup_jobs: Vec::new(),
    }
}

fn wait_until_idle(bridge: &AppBridge) {
    for _ in 0..200 {
        let st = bridge.get_bootstrap_state(false);
        let extracting = st["extracting"].as_bool().unwrap_or(false);
        let job_busy = st["jobs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|j| j["status"] == "extracting");
        if !extracting && !job_busy {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    panic!("extraction did not finish");
}

#[test]
fn test_20_extract_async_sets_extracting_before_return() {
    let tmp = TempDir::new("async_state");
    let payload = vec![0u8; 4 * 1024 * 1024];
    let zip_bytes = make_zip_bytes(&[("blob.bin", &payload)], None, true);
    let path = tmp.join("blob.zip");
    fs::write(&path, zip_bytes).unwrap();
    let bridge = AppBridge::new(&tmp.join("data"));
    let (ids, _) = bridge.enqueue_paths(&[path], false);
    assert_eq!(
        bridge.get_bootstrap_state(false)["jobs"][0]["status"],
        "ready"
    );

    let barrier = Arc::new(std::sync::Barrier::new(2));
    let bridge_b = Arc::clone(&bridge);
    let ids_b = ids.clone();
    let bar_b = Arc::clone(&barrier);
    let other = std::thread::spawn(move || {
        bar_b.wait();
        bridge_b.extract_jobs_async(ids_b, false, None)
    });
    barrier.wait();
    let first = bridge.extract_jobs_async(ids, false, None);
    let second = other.join().unwrap();
    let started = [
        first["started"].as_bool().unwrap(),
        second["started"].as_bool().unwrap(),
    ];
    assert_eq!(
        started.iter().filter(|s| **s).count(),
        1,
        "two extracts started: {first} {second}"
    );
    let winner = if first["started"].as_bool().unwrap() {
        &first
    } else {
        &second
    };
    assert_eq!(winner["state"]["extracting"], true);
    assert_eq!(winner["state"]["jobs"][0]["status"], "extracting");
    wait_until_idle(&bridge);
}

#[test]
fn test_21_settings_change_reinspects_queued_job() {
    let tmp = TempDir::new("reinspect");
    let zip_bytes = make_zip_bytes(&[("tool.exe", b"hello")], None, true);
    let path = tmp.join("tools.zip");
    fs::write(&path, zip_bytes).unwrap();
    let bridge = AppBridge::new(&tmp.join("data"));
    let (_ids, _) = bridge.enqueue_paths(&[path], false);
    let st = bridge.get_bootstrap_state(false);
    assert_eq!(st["jobs"][0]["status"], "warning");
    assert_eq!(
        st["jobs"][0]["warningMessages"][0]["key"],
        "warn.executables"
    );

    let mut patch = serde_json::Map::new();
    patch.insert("warn_executables".into(), Value::Bool(false));
    let res = bridge.update_settings(&patch);
    assert_eq!(res["state"]["jobs"][0]["status"], "ready");
    assert!(res["state"]["jobs"][0]["warningMessages"]
        .as_array()
        .unwrap()
        .is_empty());

    patch.insert("warn_executables".into(), Value::Bool(true));
    let res = bridge.update_settings(&patch);
    assert_eq!(res["state"]["jobs"][0]["status"], "warning");
    assert_eq!(
        res["state"]["jobs"][0]["warningMessages"][0]["key"],
        "warn.executables"
    );
}

#[test]
fn test_22_set_job_encoding_refreshes_ready_versus_warning() {
    let mut settings = EngineSettings {
        warn_executables: true,
        ..Default::default()
    };
    let mut job = bare_job(bare_member("tool.exe"));
    apply_encoding_to_job(&mut job, "cp437", &settings);
    assert_eq!(job.status, "warning");
    assert_eq!(job.warning_messages[0].key, "warn.executables");
    assert_eq!(job.selected_encoding, "cp437");

    settings.warn_executables = false;
    apply_encoding_to_job(&mut job, "cp437", &settings);
    assert_eq!(job.status, "ready");
    assert!(job.warning_messages.is_empty());

    let tmp = TempDir::new("enc_rpc");
    let zip_bytes = make_zip_bytes(&[("../note.txt", b"x")], None, true);
    let path = tmp.join("slip.zip");
    fs::write(&path, zip_bytes).unwrap();
    let bridge = AppBridge::new(&tmp.join("data"));
    let (ids, _) = bridge.enqueue_paths(&[path], false);
    let st = bridge.get_bootstrap_state(false);
    assert_eq!(st["jobs"][0]["status"], "warning");
    assert_eq!(
        st["jobs"][0]["warningMessages"][0]["key"],
        "warn.zipSlipBlocked"
    );
    let res = bridge
        .dispatch(
            "set_job_encoding",
            vec![Value::String(ids[0].clone()), Value::String("cp437".into())],
        )
        .unwrap();
    assert_eq!(res["jobs"][0]["status"], "warning");
    assert_eq!(res["jobs"][0]["selectedEncoding"], "cp437");
    assert_eq!(
        res["jobs"][0]["warningMessages"][0]["key"],
        "warn.zipSlipBlocked"
    );
}

#[test]
fn test_23_retry_job_reinspects_failed_extract() {
    let tmp = TempDir::new("retry");
    let data_dir = tmp.join("data");
    fs::create_dir_all(&data_dir).unwrap();
    let settings = EngineSettings {
        min_ratio_check_bytes: 256 * 1024,
        max_compression_ratio: 50.0,
        ..Default::default()
    };
    fs::write(
        data_dir.join("settings.json"),
        serde_json::to_vec(&settings).unwrap(),
    )
    .unwrap();
    let zeros = vec![0u8; 2 * 1024 * 1024];
    let bomb = make_zip_bytes(&[("zeros.bin", &zeros)], None, false);
    let path = tmp.join("tiny.jpg");
    fs::write(&path, &bomb).unwrap();
    let bridge = AppBridge::new(&data_dir);
    let (ids, _) = bridge.enqueue_paths(std::slice::from_ref(&path), false);
    let (ok, _, errs) = bridge.extract_jobs_sync(&ids, Some(&tmp.join("out")), None);
    assert_eq!(ok, 0);
    assert!(!errs.is_empty());
    let st = bridge.get_bootstrap_state(false);
    assert_eq!(st["jobs"][0]["status"], "error");
    assert_eq!(st["jobs"][0]["statusMessage"]["key"], "msg.bombAborted");

    let res = bridge
        .dispatch("retry_job", vec![Value::String(ids[0].clone())])
        .unwrap();
    assert_eq!(res["ok"], true);
    assert_eq!(res["state"]["jobs"][0]["status"], "warning");
    assert_eq!(
        res["state"]["jobs"][0]["warningMessages"][0]["key"],
        "warn.highRatio"
    );
    assert_ne!(res["state"]["jobs"][0]["status"], "error");
}

#[test]
fn test_19_i18n_no_stale_sqlite_text() {
    let tr = translations().as_object().unwrap();
    for (loc, map) in tr {
        let hist = map["history.sub"].as_str().unwrap();
        assert!(
            !hist.to_ascii_lowercase().contains("sqlite"),
            "stale SQLite reference in {loc} history.sub"
        );
    }
}

#[test]
fn test_24_output_stem_strips_split_and_count_suffixes() {
    assert_eq!(clean_output_stem("movie.zip.001"), "movie");
    assert_eq!(clean_output_stem("cat.mp4 (+2)"), "cat");
    assert_eq!(clean_output_stem("holiday.part1.rar"), "holiday");
    assert_eq!(clean_output_stem("show.r00"), "show");
    assert_eq!(clean_output_stem("notes.zip"), "notes");
}

#[test]
fn test_25_undo_keeps_preexisting_folder_and_clears_job() {
    let tmp = TempDir::new("undo_keep");
    let downloads = tmp.join("downloads");
    fs::create_dir_all(&downloads).unwrap();
    let zip_bytes = make_zip_bytes(&[("album/song.txt", b"track")], None, true);
    let arc = tmp.join("album.zip");
    fs::write(&arc, zip_bytes).unwrap();
    let bridge = AppBridge::new(&tmp.join("data"));
    let (ids, _) = bridge.enqueue_paths(&[arc], false);
    let (ok, _, errs) = bridge.extract_jobs_sync(&ids, Some(&downloads), None);
    assert_eq!(ok, 1, "errs={errs:?}");
    assert!(downloads.join("album/song.txt").exists());
    let st = bridge.get_bootstrap_state(false);
    assert_eq!(
        st["jobs"][0]["outputDir"].as_str().unwrap(),
        downloads.to_string_lossy()
    );
    let rec_id = st["history"][0]["record_id"].as_str().unwrap().to_string();
    let res = bridge
        .dispatch("undo_history", vec![Value::String(rec_id)])
        .unwrap();
    assert_eq!(res["ok"], true);
    assert!(downloads.is_dir(), "pre-existing folder was deleted");
    assert!(!downloads.join("album/song.txt").exists());
    assert!(res["state"]["jobs"][0]["outputDir"].is_null());
    assert_ne!(res["state"]["jobs"][0]["status"], "done");
}

fn rar4_volume(first: bool, tag: u8) -> Vec<u8> {
    let mut bytes = vec![0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00, 0, 0, 0x73];
    let flags: u16 = if first { 0x0101 } else { 0x0001 };
    bytes.extend_from_slice(&flags.to_le_bytes());
    bytes.extend_from_slice(&[tag, tag, tag, tag]);
    bytes
}

#[test]
fn test_26_rar_volumes_group_by_stem_and_lone_is_incomplete() {
    let tmp = TempDir::new("rarsets");
    let a1 = tmp.join("movie.part1.rar");
    let a2 = tmp.join("movie.part2.rar");
    let b1 = tmp.join("other.part1.rar");
    let b2 = tmp.join("other.part2.rar");
    let lone = tmp.join("solo.part1.rar");
    fs::write(&a1, rar4_volume(true, 1)).unwrap();
    fs::write(&a2, rar4_volume(false, 2)).unwrap();
    fs::write(&b1, rar4_volume(true, 3)).unwrap();
    fs::write(&b2, rar4_volume(false, 4)).unwrap();
    fs::write(&lone, rar4_volume(true, 5)).unwrap();
    let bridge = AppBridge::new(&tmp.join("data"));
    let (ids, _) = bridge.enqueue_paths(&[a1, a2, b1, b2, lone], false);
    assert_eq!(ids.len(), 3, "two complete sets and one lone volume");
    let st = bridge.get_bootstrap_state(false);
    let jobs = st["jobs"].as_array().unwrap();
    assert_eq!(jobs.len(), 3);
    let mut paired = 0;
    let mut incomplete = 0;
    for job in jobs {
        assert_eq!(job["kind"], "rar_volume");
        let title = job["title"].as_str().unwrap();
        assert!(!title.contains("(+"));
        let parts = job["parts"].as_array().unwrap().len();
        if parts == 1 {
            incomplete += 1;
            assert_eq!(job["status"], "incomplete");
            assert_eq!(job["statusMessage"]["key"], "msg.missingPartsUnknown");
            assert!(title.starts_with("solo"));
        } else {
            paired += 1;
            assert_eq!(parts, 2);
            assert!(title.starts_with("movie") || title.starts_with("other"));
        }
    }
    assert_eq!(paired, 2);
    assert_eq!(incomplete, 1);
}

#[test]
fn test_27_password_probe_skips_empty_encrypted_member() {
    let tmp = TempDir::new("empty_enc");
    let data_dir = tmp.join("data");
    fs::create_dir_all(&data_dir).unwrap();
    {
        let mut vault = PasswordVault::open(&data_dir.join("vault.json"));
        assert!(vault.add("wrongpw", "note", vec![], false));
    }
    let zip_bytes = make_zip_bytes(
        &[("empty.txt", b""), ("secret.txt", b"real payload bytes")],
        Some("correct"),
        true,
    );
    let path = tmp.join("locked.zip");
    fs::write(&path, zip_bytes).unwrap();
    let bridge = AppBridge::new(&data_dir);
    let (_ids, _) = bridge.enqueue_paths(&[path], false);
    let st = bridge.get_bootstrap_state(false);
    assert_eq!(st["jobs"][0]["status"], "locked");
    let indexes: Vec<u64> = st["jobs"][0]["members"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
        .map(|(i, _)| i as u64)
        .collect();
    assert_eq!(indexes, vec![0, 1]);
}

#[test]
fn test_35_empty_aes_zip_with_only_zero_byte_member_extracts() {
    let tmp = TempDir::new("empty_aes_only");
    let data_dir = tmp.join("data");
    fs::create_dir_all(&data_dir).unwrap();
    {
        let mut vault = PasswordVault::open(&data_dir.join("vault.json"));
        assert!(vault.add("wrongpw", "note", vec![], false));
    }
    let zip_bytes = make_zip_bytes(&[("empty.txt", b"")], Some("123"), true);
    let path = tmp.join("locked.zip");
    fs::write(&path, zip_bytes).unwrap();
    let bridge = AppBridge::new(&data_dir);
    let (ids, _) = bridge.enqueue_paths(&[path], false);
    let out = tmp.join("out");

    let st = bridge.get_bootstrap_state(false);
    assert_eq!(st["jobs"][0]["status"], "locked");
    let job_id = st["jobs"][0]["id"].as_str().unwrap().to_string();
    let (_ok, _, _errs) = bridge.extract_jobs_sync(&ids, Some(&out), None);
    assert!(!out.join("locked/empty.txt").exists());

    let (wrong, _) = bridge.try_job_password(&job_id, "nope", false);
    assert!(!wrong);
    let (ok_w, _, _) = bridge.extract_jobs_sync(std::slice::from_ref(&job_id), Some(&out), None);
    assert_eq!(ok_w, 0);
    assert!(!out.join("locked/empty.txt").exists());

    let (right, st2) = bridge.try_job_password(&job_id, "123", false);
    assert!(right);
    assert_eq!(st2["jobs"][0]["status"], "ready");
    let (ok2, _, errs2) = bridge.extract_jobs_sync(&[job_id], Some(&out), None);
    assert_eq!(ok2, 1, "errs2={errs2:?}");
    let st3 = bridge.get_bootstrap_state(false);
    let out_dir = PathBuf::from(st3["jobs"][0]["outputDir"].as_str().unwrap());
    let extracted = out_dir.join("empty.txt");
    assert!(extracted.exists(), "missing {extracted:?}");
    assert_eq!(fs::metadata(&extracted).unwrap().len(), 0);
}

#[test]
fn test_28_redrop_complete_set_removes_incomplete_card() {
    let tmp = TempDir::new("redrop");
    let zip_bytes = make_zip_bytes(&[("note.txt", b"hello split")], None, true);
    let mid = zip_bytes.len() / 2;
    let head = tmp.join("clip.part1.bin");
    let tail = tmp.join("clip.part2.bin");
    fs::write(&head, &zip_bytes[..mid]).unwrap();
    fs::write(&tail, &zip_bytes[mid..]).unwrap();
    let bridge = AppBridge::new(&tmp.join("data"));
    let (first, _) = bridge.enqueue_paths(std::slice::from_ref(&head), false);
    assert_eq!(first.len(), 1);
    assert_eq!(
        bridge.get_bootstrap_state(false)["jobs"][0]["status"],
        "incomplete"
    );
    let (second, dupes) = bridge.enqueue_paths(&[head.clone(), tail.clone()], false);
    assert_eq!(dupes, 0, "completing the set is not a duplicate");
    assert_eq!(second.len(), 1);
    let st = bridge.get_bootstrap_state(false);
    let jobs = st["jobs"].as_array().unwrap();
    assert_eq!(
        jobs.len(),
        1,
        "incomplete card should be replaced: {jobs:?}"
    );
    assert_ne!(jobs[0]["status"], "incomplete");
    assert!(jobs[0]["parts"].as_array().unwrap().len() >= 2);
}

#[test]
fn test_29_ascii_zip_is_not_legacy_and_high_bytes_are() {
    let mut ascii = bare_member("readme.txt");
    ascii.utf8_flag = false;
    assert!(!has_legacy_encoding(&bare_job(ascii)));

    let mut flagged = bare_member("readme.txt");
    flagged.utf8_flag = true;
    assert!(!has_legacy_encoding(&bare_job(flagged)));

    let mut utf8_name = bare_member("名字.txt");
    utf8_name.utf8_flag = true;
    assert!(utf8_name.raw_name_bytes.iter().any(|&b| b >= 0x80));
    assert!(!has_legacy_encoding(&bare_job(utf8_name)));

    let mut legacy = bare_member("name");
    legacy.utf8_flag = false;
    legacy.raw_name_bytes = vec![0xC4, 0xE3];
    assert!(has_legacy_encoding(&bare_job(legacy)));

    let tmp = TempDir::new("ascii_zip");
    let path = tmp.join("readme.zip");
    fs::write(
        &path,
        make_zip_bytes(&[("readme.txt", b"hello")], None, true),
    )
    .unwrap();
    let bridge = AppBridge::new(&tmp.join("data"));
    let (_ids, _) = bridge.enqueue_paths(&[path], false);
    let st = bridge.get_bootstrap_state(false);
    assert_eq!(st["jobs"][0]["hasLegacyEncoding"], false);
    assert_eq!(st["jobs"][0]["archiveFormat"], "zip");
}

#[test]
fn test_30_plain_jpeg_is_not_a_hidden_archive() {
    let tmp = TempDir::new("plain_jpeg");
    let path = tmp.join("vacation.jpg");
    let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xE0];
    jpeg.extend_from_slice(&[0u8; 64]);
    jpeg.extend_from_slice(&[0xFF, 0xD9]);
    fs::write(&path, jpeg).unwrap();
    let bridge = AppBridge::new(&tmp.join("data"));
    let (_ids, _) = bridge.enqueue_paths(&[path], false);
    let st = bridge.get_bootstrap_state(false);
    let job = &st["jobs"][0];
    assert_eq!(job["kind"], "skipped");
    assert_eq!(job["status"], "skipped");
    assert_eq!(job["coverFormat"], "JPEG");
    assert_eq!(job["isDisguised"], false);
    assert_ne!(job["kind"], "polyglot");
}

#[test]
fn test_31_real_archive_extensions_are_not_renamed() {
    let tmp = TempDir::new("real_ext");
    let mut tar = vec![0u8; 262];
    tar[257..262].copy_from_slice(b"ustar");
    let files: &[(&str, &[u8])] = &[
        ("backup.tar.gz", &[0x1F, 0x8B, 0x08, 0x00]),
        ("notes.tar", tar.as_slice()),
        ("plain.gz", &[0x1F, 0x8B, 0x08]),
        ("plain.bz2", b"BZh9"),
        ("plain.xz", &[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00]),
        ("plain.zst", &[0x28, 0xB5, 0x2F, 0xFD]),
    ];
    let mut paths = Vec::new();
    for (name, bytes) in files {
        let path = tmp.join(name);
        fs::write(&path, bytes).unwrap();
        paths.push(path);
    }
    let disguised = tmp.join("holiday.jpg");
    fs::write(
        &disguised,
        make_zip_bytes(&[("note.txt", b"not a photo")], None, true),
    )
    .unwrap();
    paths.push(disguised);
    let bridge = AppBridge::new(&tmp.join("data"));
    let (_ids, _) = bridge.enqueue_paths(&paths, false);
    let st = bridge.get_bootstrap_state(false);
    let jobs = st["jobs"].as_array().unwrap();
    for name in [
        "backup.tar.gz",
        "notes.tar",
        "plain.gz",
        "plain.bz2",
        "plain.xz",
        "plain.zst",
    ] {
        let job = jobs
            .iter()
            .find(|j| j["title"] == name)
            .unwrap_or_else(|| panic!("missing {name} in {jobs:?}"));
        assert_ne!(job["kind"], "skipped", "{name} was not detected");
        assert!(job["archiveFormat"].is_string(), "{name} has no format");
        assert_eq!(job["isDisguised"], false, "{name} tagged renamed: {job}");
    }
    let renamed = jobs.iter().find(|j| j["title"] == "holiday.jpg").unwrap();
    assert_eq!(renamed["archiveFormat"], "zip");
    assert_eq!(renamed["isDisguised"], true);
}

#[test]
fn test_32_drop_remaining_split_part_completes_the_set() {
    let tmp = TempDir::new("split_rest");
    let zip_bytes = make_zip_bytes(&[("note.txt", b"hello split")], None, true);
    let mid = zip_bytes.len() / 2;
    let head = tmp.join("clip.part1.bin");
    let tail = tmp.join("clip.part2.bin");
    fs::write(&head, &zip_bytes[..mid]).unwrap();
    fs::write(&tail, &zip_bytes[mid..]).unwrap();
    let bridge = AppBridge::new(&tmp.join("data"));
    let (_first, _) = bridge.enqueue_paths(std::slice::from_ref(&head), false);
    assert_eq!(
        bridge.get_bootstrap_state(false)["jobs"][0]["status"],
        "incomplete"
    );
    let (added, dupes) = bridge.enqueue_paths(std::slice::from_ref(&tail), false);
    assert_eq!(dupes, 0, "the remaining part is not already listed");
    assert_eq!(added.len(), 1);
    let jobs = bridge.get_bootstrap_state(false)["jobs"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(jobs.len(), 1, "part 2 opened a second card: {jobs:?}");
    assert_ne!(jobs[0]["status"], "incomplete");
    assert!(jobs[0]["parts"].as_array().unwrap().len() >= 2);
}

#[test]
fn test_33_redrop_of_listed_parts_replaces_incomplete_cards() {
    let tmp = TempDir::new("split_stuck");
    let zip_bytes = make_zip_bytes(&[("note.txt", b"hello split")], None, true);
    let mid = zip_bytes.len() / 2;
    let head = tmp.join("clip.part1.bin");
    let tail = tmp.join("clip.part2.bin");
    let parked = tmp.join("clip.part1.parked");
    fs::write(&head, &zip_bytes[..mid]).unwrap();
    fs::write(&tail, &zip_bytes[mid..]).unwrap();
    let bridge = AppBridge::new(&tmp.join("data"));
    let (_first, _) = bridge.enqueue_paths(std::slice::from_ref(&head), false);
    fs::rename(&head, &parked).unwrap();
    let (_second, _) = bridge.enqueue_paths(std::slice::from_ref(&tail), false);
    fs::rename(&parked, &head).unwrap();
    let stuck = bridge.get_bootstrap_state(false)["jobs"]
        .as_array()
        .unwrap()
        .len();
    assert_eq!(
        stuck, 2,
        "setup should leave both parts on incomplete cards"
    );
    let (added, dupes) = bridge.enqueue_paths(&[head, tail], false);
    assert_eq!(dupes, 0, "a complete set must not toast as already listed");
    assert_eq!(added.len(), 1);
    let jobs = bridge.get_bootstrap_state(false)["jobs"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(jobs.len(), 1, "incomplete cards were kept: {jobs:?}");
    assert_ne!(jobs[0]["status"], "incomplete");
    assert!(jobs[0]["parts"].as_array().unwrap().len() >= 2);
}

#[test]
fn test_34_nested_count_ignores_unpacked_failures_and_undo_clears_reports() {
    let tmp = TempDir::new("nest_count");
    let inner_ok = make_zip_bytes(&[("note.txt", b"inside")], None, true);
    let inner_lock = make_zip_bytes(&[("secret.txt", b"hidden")], Some("dragon88"), true);
    let outer = make_zip_bytes(
        &[("open.zip", &inner_ok), ("locked.zip", &inner_lock)],
        None,
        true,
    );
    let path = tmp.join("bundle.zip");
    fs::write(&path, outer).unwrap();
    let bridge = AppBridge::new(&tmp.join("data"));
    let (ids, _) = bridge.enqueue_paths(&[path], false);
    let out = tmp.join("out");
    let (ok, followups, errs) = bridge.extract_jobs_sync(&ids, Some(&out), None);
    assert_eq!(ok, 1, "errs={errs:?}");
    assert_eq!(followups, 1);
    let st = bridge.get_bootstrap_state(false);
    let jobs = st["jobs"].as_array().unwrap();
    let parent = jobs
        .iter()
        .find(|j| j["title"] == "bundle.zip")
        .expect("parent job");
    assert_eq!(parent["depth"], 0);
    let reports = parent["nestedReports"].as_array().unwrap();
    assert!(
        reports.len() > 1,
        "expected a locked inner report: {reports:?}"
    );
    assert_eq!(reports.iter().filter(|r| r["status"] == "done").count(), 1);
    assert!(reports.iter().any(|r| r["status"] != "done"));
    assert!(reports
        .iter()
        .any(|r| r["status"] == "done" && r["depth"] == 1));
    assert_eq!(parent["statusMessage"]["key"], "msg.extractedNested");
    assert_eq!(parent["statusMessage"]["vars"]["count"], "1");
    let parent_id = parent["id"].as_str().unwrap().to_string();
    let rec_id = st["history"][0]["record_id"].as_str().unwrap().to_string();
    let res = bridge
        .dispatch("undo_history", vec![Value::String(rec_id)])
        .unwrap();
    assert_eq!(res["ok"], true);
    let st2 = bridge.get_bootstrap_state(false);
    let parent2 = st2["jobs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|j| j["id"] == parent_id)
        .expect("parent after undo");
    assert!(
        parent2["nestedReports"].as_array().unwrap().is_empty(),
        "undo left nested reports: {}",
        parent2["nestedReports"]
    );
}

fn ready_job(path: &Path) -> (ArchiveJob, PasswordVault, EngineSettings) {
    let settings = EngineSettings {
        extract_nested: false,
        ..EngineSettings::default()
    };
    let (mut jobs, _) = group_paths_into_jobs(&[path.to_path_buf()], &settings, 0, None);
    let mut job = jobs.pop().expect("grouped job");
    let mut vault = PasswordVault::open(&path.with_file_name("vault-unused.json"));
    inspect_job(&mut job, &mut vault, &settings, &[]);
    assert_eq!(job.status, "ready", "inspect status {}", job.status);
    (job, vault, settings)
}

fn assert_no_stage_dirs(dir: &Path) {
    if !dir.is_dir() {
        return;
    }
    for entry in fs::read_dir(dir).unwrap() {
        let name = entry.unwrap().file_name();
        let n = name.to_string_lossy();
        assert!(
            !n.contains("unveilzip_stage")
                && !n.contains("unveilzip_7zraw")
                && !n.contains("unveilzip_vol"),
            "stage dir left behind: {n} in {}",
            dir.display()
        );
    }
}

#[test]
fn destination_flat_in_parent_subfolder_and_directory() {
    let tmp = TempDir::new("destpol");
    let zip_bytes = make_zip_bytes(&[("hello.txt", b"hi")], None, true);
    let here = tmp.join("notes.zip");
    fs::write(&here, &zip_bytes).unwrap();
    let (mut job, mut vault, settings) = ready_job(&here);
    let cancel = AtomicBool::new(false);
    extract_job_single(
        &mut job,
        &mut vault,
        &settings,
        &DestinationPolicy::FlatInParent,
        None,
        &cancel,
        |_| {},
    )
    .unwrap();
    assert_eq!(fs::read_to_string(tmp.join("hello.txt")).unwrap(), "hi");
    assert!(!tmp.join("notes").exists());

    let sub = tmp.join("bundle.zip");
    fs::write(&sub, &zip_bytes).unwrap();
    let (mut job, mut vault, settings) = ready_job(&sub);
    extract_job_single(
        &mut job,
        &mut vault,
        &settings,
        &DestinationPolicy::SubfolderInParent,
        None,
        &cancel,
        |_| {},
    )
    .unwrap();
    assert_eq!(
        fs::read_to_string(tmp.join("bundle").join("hello.txt")).unwrap(),
        "hi"
    );

    let picked = tmp.join("picked");
    fs::create_dir_all(&picked).unwrap();
    let named = tmp.join("elsewhere.zip");
    fs::write(&named, &zip_bytes).unwrap();
    let (mut job, mut vault, settings) = ready_job(&named);
    extract_job_single(
        &mut job,
        &mut vault,
        &settings,
        &DestinationPolicy::FlatInDirectory(picked.clone()),
        None,
        &cancel,
        |_| {},
    )
    .unwrap();
    assert_eq!(fs::read_to_string(picked.join("hello.txt")).unwrap(), "hi");
    assert!(!picked.join("elsewhere").exists());
}

#[test]
fn extract_reports_per_entry_progress() {
    let tmp = TempDir::new("progress");
    let zip_bytes = make_zip_bytes(&[("a.txt", b"aaa"), ("b.txt", b"bbbb")], None, true);
    let path = tmp.join("two.zip");
    fs::write(&path, zip_bytes).unwrap();
    let (mut job, mut vault, settings) = ready_job(&path);
    let cancel = AtomicBool::new(false);
    let mut seen = Vec::new();
    extract_job_single(
        &mut job,
        &mut vault,
        &settings,
        &DestinationPolicy::FlatInParent,
        None,
        &cancel,
        |p| seen.push(p.clone()),
    )
    .unwrap();
    let names: Vec<_> = seen
        .iter()
        .map(|p| p.current_entry.as_str())
        .filter(|n| !n.is_empty())
        .collect();
    assert!(names.iter().any(|n| n.contains("a.txt")), "{names:?}");
    assert!(names.iter().any(|n| n.contains("b.txt")), "{names:?}");
    assert!(seen.iter().any(|p| p.completed_entries >= 1));
    let last = seen.last().unwrap();
    assert_eq!(last.percent, 100);
    assert_eq!(last.completed_entries, last.total_entries);
    assert!(last.total_bytes >= 7);
}

#[test]
fn extract_cancel_leaves_no_destination_files_or_stage_dirs() {
    let tmp = TempDir::new("cancel");
    let work = tmp.join("work");
    fs::create_dir_all(&work).unwrap();
    let payload = vec![7u8; 1024 * 1024];
    let zip_bytes = make_zip_bytes(&[("blob.bin", &payload)], None, true);
    let path = work.join("big.zip");
    fs::write(&path, zip_bytes).unwrap();
    let (mut job, mut vault, settings) = ready_job(&path);
    let cancel = AtomicBool::new(false);
    let res = extract_job_single(
        &mut job,
        &mut vault,
        &settings,
        &DestinationPolicy::FlatInParent,
        None,
        &cancel,
        |_| cancel.store(true, Ordering::Relaxed),
    );
    assert_eq!(res, Err(ExtractError::Cancelled));
    assert!(!work.join("blob.bin").exists());
    assert_no_stage_dirs(&tmp.path);
    assert_no_stage_dirs(&work);
}

fn disposal_probe(path: PathBuf) -> FileProbe {
    FileProbe {
        path,
        size: 4,
        claimed_ext: ".zip".into(),
        mtime: 0.0,
        quick_hash: "x".into(),
        cover_format: None,
        detected_format: Some("zip".into()),
        archive_offset: 0,
        is_polyglot: false,
        missing_pk_prefix: false,
        has_zip_eocd: true,
        eocd_file_offset: None,
        eocd_cd_size: None,
        eocd_cd_offset: None,
        eocd_zip64_offset: None,
        eocd_disk_number: 0,
        eocd_cd_start_disk: 0,
        seven_zip_expected_total: None,
        rar_is_volume: false,
        rar_volume_number: None,
        host_url: None,
        motw_raw: None,
    }
}

fn disposal_job(paths: Vec<PathBuf>, output: &Path, created: &[PathBuf]) -> ArchiveJob {
    let mut job = bare_job(bare_member("note.txt"));
    job.parts = paths.into_iter().map(disposal_probe).collect();
    job.status = "done".to_string();
    job.output_dir = Some(output.to_string_lossy().into_owned());
    job.depth = 0;
    job.created_paths = created
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    job
}

fn dispose_permanent(
    job: &ArchiveJob,
    final_dir: &Path,
    created: &[PathBuf],
    blocked: usize,
    app_data: &Path,
) -> crate::models::SourceDisposalOutcome {
    let created_paths: Vec<String> = created
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    dispose_job_sources(
        job,
        SourceDisposal::DeletePermanently,
        final_dir,
        &created_paths,
        blocked,
        Some(app_data),
        None,
    )
}

fn write_delete_flag(data: &Path, delete: bool) {
    fs::create_dir_all(data).unwrap();
    let settings = EngineSettings {
        delete_sources_permanently: delete,
        recycle_sources: false,
        extract_nested: false,
        ..EngineSettings::default()
    };
    fs::write(
        data.join("settings.json"),
        serde_json::to_vec_pretty(&settings).unwrap(),
    )
    .unwrap();
}

fn contains_file(dir: &Path, name: &str) -> bool {
    if !dir.is_dir() {
        return false;
    }
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.is_file() && entry.file_name() == name {
            return true;
        }
        if path.is_dir() && contains_file(&path, name) {
            return true;
        }
    }
    false
}

#[test]
fn test_35_delete_sources_settings_mutual_exclusion_and_default() {
    let defaults = EngineSettings::default();
    assert!(!defaults.delete_sources_permanently);
    assert!(!defaults.recycle_sources);
    assert_eq!(defaults.source_disposal(), SourceDisposal::Keep);

    let tmp = TempDir::new("disp_set");
    let data = tmp.join("data");
    fs::create_dir_all(&data).unwrap();
    fs::write(
        data.join("settings.json"),
        r#"{"recycle_sources":true,"delete_sources_permanently":true}"#,
    )
    .unwrap();
    let bridge = AppBridge::new(&data);
    let st = bridge.get_bootstrap_state(false);
    assert_eq!(st["settings"]["recycle_sources"], true);
    assert_eq!(st["settings"]["delete_sources_permanently"], false);
    assert_eq!(
        st["settings"]["delete_sources_permanently"], false,
        "load normalizes a hand-edited conflict"
    );

    let data2 = tmp.join("data2");
    let bridge = AppBridge::new(&data2);
    let st = bridge.get_bootstrap_state(false);
    assert_eq!(st["settings"]["delete_sources_permanently"], false);
    assert_eq!(st["settings"]["recycle_sources"], false);

    let mut patch = serde_json::Map::new();
    patch.insert("delete_sources_permanently".into(), Value::Bool(true));
    let res = bridge.update_settings(&patch);
    assert_eq!(res["state"]["settings"]["delete_sources_permanently"], true);
    assert_eq!(res["state"]["settings"]["recycle_sources"], false);

    patch.clear();
    patch.insert("recycle_sources".into(), Value::Bool(true));
    let res = bridge.update_settings(&patch);
    assert_eq!(res["state"]["settings"]["recycle_sources"], true);
    assert_eq!(
        res["state"]["settings"]["delete_sources_permanently"],
        false
    );

    patch.clear();
    patch.insert("delete_sources_permanently".into(), Value::Bool(true));
    patch.insert("recycle_sources".into(), Value::Bool(true));
    let res = bridge.update_settings(&patch);
    assert_eq!(res["state"]["settings"]["recycle_sources"], true);
    assert_eq!(
        res["state"]["settings"]["delete_sources_permanently"],
        false
    );
    let saved: EngineSettings =
        serde_json::from_slice(&fs::read(data2.join("settings.json")).unwrap()).unwrap();
    assert!(saved.recycle_sources);
    assert!(!saved.delete_sources_permanently);

    patch.clear();
    patch.insert("recycle_sources".into(), Value::Bool(false));
    patch.insert("delete_sources_permanently".into(), Value::Bool(true));
    let res = bridge.update_settings(&patch);
    assert_eq!(res["state"]["settings"]["recycle_sources"], false);
    assert_eq!(res["state"]["settings"]["delete_sources_permanently"], true);
}

#[test]
fn test_36_delete_sources_permanently_single_split_and_flag_off() {
    let tmp = TempDir::new("del36");
    let data = tmp.join("data");
    write_delete_flag(&data, true);
    let zip_bytes = make_zip_bytes(&[("note.txt", b"hello split")], None, true);
    let single = tmp.join("single.zip");
    fs::write(&single, &zip_bytes).unwrap();
    let bridge = AppBridge::new(&data);
    let (ids, _) = bridge.enqueue_paths(std::slice::from_ref(&single), false);
    let out = tmp.join("out");
    let (ok, _, errs) = bridge.extract_jobs_sync(&ids, Some(&out), None);
    assert_eq!(ok, 1, "{errs:?}");
    assert!(!single.exists());
    assert_eq!(
        fs::read(out.join("single").join("note.txt")).unwrap(),
        b"hello split"
    );
    let st = bridge.get_bootstrap_state(false);
    assert_eq!(st["history"][0]["sources_deleted"], true);
    assert_eq!(st["history"][0]["sources_recycled"], false);
    let rec_id = st["history"][0]["record_id"].as_str().unwrap().to_string();
    let undone = bridge
        .dispatch("undo_history", vec![Value::String(rec_id)])
        .unwrap();
    assert_eq!(undone["ok"], false);
    assert_eq!(undone["reason"], "sources_deleted");
    assert_eq!(undone["removed"], 0);
    assert_eq!(
        fs::read(out.join("single").join("note.txt")).unwrap(),
        b"hello split"
    );
    assert_eq!(undone["state"]["jobs"][0]["status"], "done");

    let mid = zip_bytes.len() / 2;
    let head = tmp.join("clip.part1.bin");
    let tail = tmp.join("clip.part2.bin");
    fs::write(&head, &zip_bytes[..mid]).unwrap();
    fs::write(&tail, &zip_bytes[mid..]).unwrap();
    let (ids, _) = bridge.enqueue_paths(&[head.clone(), tail.clone()], false);
    let split_out = tmp.join("split_out");
    let (ok, _, errs) = bridge.extract_jobs_sync(&ids, Some(&split_out), None);
    assert_eq!(ok, 1, "{errs:?}");
    assert!(!head.exists());
    assert!(!tail.exists());
    assert!(contains_file(&split_out, "note.txt"));

    let data_off = tmp.join("data_off");
    write_delete_flag(&data_off, false);
    let kept = tmp.join("kept.zip");
    fs::write(&kept, &zip_bytes).unwrap();
    let bridge = AppBridge::new(&data_off);
    let (ids, _) = bridge.enqueue_paths(std::slice::from_ref(&kept), false);
    let off_out = tmp.join("off_out");
    let (ok, _, errs) = bridge.extract_jobs_sync(&ids, Some(&off_out), None);
    assert_eq!(ok, 1, "{errs:?}");
    assert!(kept.exists());
    assert!(contains_file(&off_out, "note.txt"));
    let st = bridge.get_bootstrap_state(false);
    assert_eq!(st["history"][0]["sources_deleted"], false);
    let rec_id = st["history"][0]["record_id"].as_str().unwrap().to_string();
    let undone = bridge
        .dispatch("undo_history", vec![Value::String(rec_id)])
        .unwrap();
    assert_eq!(undone["ok"], true);
    assert!(undone["reason"].is_null());
}

#[test]
fn test_37_delete_sources_permanently_untouched_on_extract_failure() {
    let tmp = TempDir::new("del37");
    let data = tmp.join("data");
    write_delete_flag(&data, true);
    let mut bytes = make_zip_bytes(&[("ok.txt", b"hello world intact")], None, true);
    if let Some(i) = bytes.windows(5).position(|w| w == b"hello") {
        bytes[i] = b'X';
    }
    let broken = tmp.join("broken.zip");
    fs::write(&broken, &bytes).unwrap();
    let bridge = AppBridge::new(&data);
    let (ids, _) = bridge.enqueue_paths(std::slice::from_ref(&broken), false);
    let out = tmp.join("out");
    let (ok, _, errs) = bridge.extract_jobs_sync(&ids, Some(&out), None);
    assert_eq!(ok, 0);
    assert!(!errs.is_empty());
    assert!(broken.exists());
    assert!(bridge.get_bootstrap_state(false)["history"]
        .as_array()
        .unwrap()
        .is_empty());

    let locked = tmp.join("locked.zip");
    fs::write(
        &locked,
        make_zip_bytes(&[("secret.txt", b"nope")], Some("right"), true),
    )
    .unwrap();
    let (ids, _) = bridge.enqueue_paths(std::slice::from_ref(&locked), false);
    let (ok, _, _) = bridge.extract_jobs_sync(&ids, Some(&out), None);
    assert_eq!(ok, 0);
    assert!(locked.exists());
    assert_eq!(
        bridge.get_bootstrap_state(false)["jobs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|j| j["title"] == "locked.zip")
            .unwrap()["status"],
        "locked"
    );
}

#[test]
fn test_38_delete_sources_permanently_safety_guards_dir_symlink_and_exe() {
    let tmp = TempDir::new("del38");
    let data = tmp.join("data");
    fs::create_dir_all(&data).unwrap();
    let final_dir = tmp.join("final");
    fs::create_dir_all(&final_dir).unwrap();
    let created = final_dir.join("note.txt");
    fs::write(&created, b"out").unwrap();

    let missing = tmp.join("does-not-exist.bin");
    assert_eq!(long_path_no_follow(&missing), missing);

    let sibling = tmp.join("notes.zip");
    fs::write(&sibling, b"zip").unwrap();
    let job = disposal_job(
        vec![sibling.clone()],
        &tmp.path,
        std::slice::from_ref(&created),
    );
    let outcome = dispose_permanent(&job, &tmp.path, std::slice::from_ref(&created), 0, &data);
    assert!(outcome.all_deleted, "{outcome:?}");
    assert!(outcome.any_deleted);
    assert!(
        !sibling.exists(),
        "pre-existing final dir must not block deletion"
    );
    assert_eq!(fs::read(&created).unwrap(), b"out");

    let nested_src = final_dir.join("inner.zip");
    fs::write(&nested_src, b"inner").unwrap();
    let job = disposal_job(
        vec![nested_src.clone()],
        &final_dir,
        &[final_dir.clone(), created.clone()],
    );
    let outcome = dispose_permanent(
        &job,
        &final_dir,
        &[final_dir.clone(), created.clone()],
        0,
        &data,
    );
    assert!(!outcome.any_deleted);
    assert!(
        nested_src.exists(),
        "source inside a created directory stays"
    );

    let same = created.clone();
    let job = disposal_job(
        vec![same.clone()],
        &final_dir,
        std::slice::from_ref(&created),
    );
    let outcome = dispose_permanent(&job, &final_dir, std::slice::from_ref(&created), 0, &data);
    assert!(!outcome.any_deleted);
    assert!(same.exists(), "a created path is not a source to delete");

    let dir_part = tmp.join("dropped");
    fs::create_dir_all(&dir_part).unwrap();
    let job = disposal_job(
        vec![dir_part.clone()],
        &final_dir,
        std::slice::from_ref(&created),
    );
    let outcome = dispose_permanent(&job, &final_dir, std::slice::from_ref(&created), 0, &data);
    assert!(!outcome.any_deleted);
    assert!(dir_part.is_dir());

    let file_and_dir = tmp.join("with-dir.bin");
    fs::write(&file_and_dir, b"a").unwrap();
    let job = disposal_job(
        vec![file_and_dir.clone(), dir_part.clone()],
        &final_dir,
        std::slice::from_ref(&created),
    );
    let outcome = dispose_permanent(&job, &final_dir, std::slice::from_ref(&created), 0, &data);
    assert!(!outcome.any_deleted);
    assert!(file_and_dir.exists(), "one bad part blocks every unlink");

    let deep = tmp.join("nested-src.bin");
    fs::write(&deep, b"deep").unwrap();
    let mut job = disposal_job(
        vec![deep.clone()],
        &final_dir,
        std::slice::from_ref(&created),
    );
    job.depth = 2;
    let outcome = dispose_permanent(&job, &final_dir, std::slice::from_ref(&created), 0, &data);
    assert!(!outcome.any_deleted);
    assert!(deep.exists());

    let not_done = tmp.join("extracting.bin");
    fs::write(&not_done, b"busy").unwrap();
    let mut job = disposal_job(
        vec![not_done.clone()],
        &final_dir,
        std::slice::from_ref(&created),
    );
    job.status = "extracting".to_string();
    let outcome = dispose_permanent(&job, &final_dir, std::slice::from_ref(&created), 0, &data);
    assert!(!outcome.any_deleted);
    assert!(not_done.exists());

    let no_out = tmp.join("no-out.bin");
    fs::write(&no_out, b"x").unwrap();
    let mut job = disposal_job(
        vec![no_out.clone()],
        &final_dir,
        std::slice::from_ref(&created),
    );
    job.output_dir = None;
    let outcome = dispose_permanent(&job, &final_dir, std::slice::from_ref(&created), 0, &data);
    assert!(!outcome.any_deleted);
    assert!(no_out.exists());

    let blocked_src = tmp.join("blocked.zip");
    fs::write(&blocked_src, b"zip").unwrap();
    let only_dir = tmp.join("only_dir");
    fs::create_dir_all(&only_dir).unwrap();
    let job = disposal_job(
        vec![blocked_src.clone()],
        &final_dir,
        std::slice::from_ref(&only_dir),
    );
    let outcome = dispose_permanent(&job, &final_dir, std::slice::from_ref(&only_dir), 3, &data);
    assert!(!outcome.any_deleted);
    assert!(
        blocked_src.exists(),
        "all-blocked archives stay for inspection"
    );

    let exe = std::env::current_exe().unwrap();
    assert!(exe.is_file());
    let scratch = tmp.join("before-exe.bin");
    fs::write(&scratch, b"safe").unwrap();
    let job = disposal_job(
        vec![scratch.clone(), exe.clone()],
        &final_dir,
        std::slice::from_ref(&created),
    );
    let outcome = dispose_permanent(&job, &final_dir, std::slice::from_ref(&created), 0, &data);
    assert!(!outcome.any_deleted);
    assert!(scratch.exists());
    assert!(exe.is_file(), "current_exe must not be unlinked");

    let in_app = data.join("profile.zip");
    fs::write(&in_app, b"profile").unwrap();
    let job = disposal_job(
        vec![in_app.clone()],
        &final_dir,
        std::slice::from_ref(&created),
    );
    let outcome = dispose_permanent(&job, &final_dir, std::slice::from_ref(&created), 0, &data);
    assert!(!outcome.any_deleted);
    assert!(in_app.exists(), "app-data paths are refused");

    let missing_app = tmp.join("missing-app-data");
    assert!(!missing_app.exists());
    let orphan = tmp.join("orphan.bin");
    fs::write(&orphan, b"orphan").unwrap();
    let job = disposal_job(
        vec![orphan.clone()],
        &final_dir,
        std::slice::from_ref(&created),
    );
    let outcome = dispose_permanent(
        &job,
        &final_dir,
        std::slice::from_ref(&created),
        0,
        &missing_app,
    );
    assert!(outcome.all_deleted, "{outcome:?}");
    assert!(
        !orphan.exists(),
        "a missing app_data_dir is not a protected root"
    );

    let parented = tmp.join("parented.bin");
    fs::write(&parented, b"parent").unwrap();
    let job = disposal_job(
        vec![parented.clone()],
        &final_dir,
        std::slice::from_ref(&created),
    );
    let outcome = dispose_permanent(
        &job,
        &final_dir,
        std::slice::from_ref(&created),
        0,
        &tmp.path,
    );
    assert!(!outcome.any_deleted);
    assert!(
        parented.exists(),
        "an existing parent of the source refuses deletion"
    );

    let dup = tmp.join("dup.bin");
    fs::write(&dup, b"dup").unwrap();
    let job = disposal_job(
        vec![dup.clone(), dup.clone()],
        &final_dir,
        std::slice::from_ref(&created),
    );
    let outcome = dispose_permanent(&job, &final_dir, std::slice::from_ref(&created), 0, &data);
    assert!(outcome.all_deleted);
    assert!(!dup.exists());

    let gone = tmp.join("gone.bin");
    let stay = tmp.join("stay.bin");
    fs::write(&gone, b"g").unwrap();
    fs::write(&stay, b"s").unwrap();
    fs::remove_file(&gone).unwrap();
    let job = disposal_job(
        vec![stay.clone(), gone.clone()],
        &final_dir,
        std::slice::from_ref(&created),
    );
    let outcome = dispose_permanent(&job, &final_dir, std::slice::from_ref(&created), 0, &data);
    assert!(!outcome.any_deleted);
    assert!(
        stay.exists(),
        "a missing part aborts before the first unlink"
    );

    assert_keep_and_recycle_do_not_unlink(&tmp, &final_dir, &created);
    let dir_err = remove_regular_file_no_follow(&dir_part).unwrap_err();
    assert_eq!(dir_err.kind(), std::io::ErrorKind::InvalidInput);
    assert!(dir_part.is_dir());

    #[cfg(unix)]
    {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let target = tmp.join("link-target.bin");
        fs::write(&target, b"target").unwrap();
        let link = tmp.join("link.zip");
        symlink(&target, &link).unwrap();
        let err = remove_regular_file_no_follow(&link).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
        assert_eq!(fs::read(&target).unwrap(), b"target");
        let regular = tmp.join("regular.bin");
        fs::write(&regular, b"file").unwrap();
        let link_part = tmp.join("also-link.zip");
        symlink(&target, &link_part).unwrap();
        let job = disposal_job(
            vec![regular.clone(), link_part.clone()],
            &final_dir,
            std::slice::from_ref(&created),
        );
        let outcome = dispose_permanent(&job, &final_dir, std::slice::from_ref(&created), 0, &data);
        assert!(!outcome.any_deleted);
        assert!(regular.exists());
        assert!(link_part
            .symlink_metadata()
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(fs::read(&target).unwrap(), b"target");

        let dir_a = tmp.join("dir_a");
        let dir_b = tmp.join("dir_b");
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();
        let first = dir_a.join("one.bin");
        let second = dir_b.join("two.bin");
        fs::write(&first, b"1").unwrap();
        fs::write(&second, b"2").unwrap();
        fs::set_permissions(&dir_b, fs::Permissions::from_mode(0o555)).unwrap();
        let job = disposal_job(
            vec![first.clone(), second.clone()],
            &final_dir,
            std::slice::from_ref(&created),
        );
        let outcome = dispose_permanent(&job, &final_dir, std::slice::from_ref(&created), 0, &data);
        fs::set_permissions(&dir_b, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(outcome.any_deleted, "{outcome:?}");
        assert!(!outcome.all_deleted, "{outcome:?}");
        assert!(!first.exists(), "already removed files stay removed");
        assert!(
            second.exists(),
            "a later OS error does not require rollback"
        );
    }
}

fn assert_keep_and_recycle_do_not_unlink(tmp: &TempDir, final_dir: &Path, created: &PathBuf) {
    let keep = tmp.join("keep.zip");
    fs::write(&keep, b"k").unwrap();
    let job = disposal_job(vec![keep.clone()], final_dir, std::slice::from_ref(created));
    let outcome = dispose_job_sources(
        &job,
        SourceDisposal::Keep,
        final_dir,
        &job.created_paths,
        0,
        None,
        None,
    );
    assert_eq!(outcome, crate::models::SourceDisposalOutcome::default());
    assert!(keep.exists(), "Keep leaves the source on disk");

    let recycle = tmp.join("recycle.zip");
    fs::write(&recycle, b"r").unwrap();
    let job = disposal_job(
        vec![recycle.clone()],
        final_dir,
        std::slice::from_ref(created),
    );
    let outcome = dispose_job_sources(
        &job,
        SourceDisposal::Recycle,
        final_dir,
        &job.created_paths,
        0,
        None,
        None,
    );
    assert!(!outcome.any_deleted);
    assert!(!outcome.all_deleted);
    #[cfg(not(windows))]
    assert!(recycle.exists(), "non-windows recycle does not unlink");
}

#[test]
fn test_39_headless_cli_delete_source_is_ephemeral_and_explicit() {
    let tmp = TempDir::new("del39");
    let data = tmp.join("data");
    fs::create_dir_all(&data).unwrap();
    let settings_path = data.join("settings.json");
    let zip_bytes = make_zip_bytes(&[("note.txt", b"headless")], None, true);

    let permanent_only =
        br#"{"auto_extract_safe":true,"delete_sources_permanently":true,"recycle_sources":false}"#;
    fs::write(&settings_path, permanent_only).unwrap();
    let permanent_before = fs::read(&settings_path).unwrap();
    let kept = tmp.join("kept.zip");
    fs::write(&kept, &zip_bytes).unwrap();
    let bridge = AppBridge::new_headless(&data, false);
    let (ids, _) = bridge.enqueue_paths(std::slice::from_ref(&kept), false);
    wait_until_idle(&bridge);
    assert_eq!(fs::read(&settings_path).unwrap(), permanent_before);
    let st = bridge.get_bootstrap_state(false);
    assert_eq!(st["settings"]["auto_extract_safe"], false);
    assert_eq!(st["settings"]["delete_sources_permanently"], false);
    assert_eq!(st["settings"]["recycle_sources"], false);
    assert_eq!(st["jobs"][0]["status"], "ready");
    assert!(kept.exists());
    let kept_out = tmp.join("kept_out");
    let (ok, _, errs) = bridge.extract_jobs_sync(&ids, Some(&kept_out), None);
    assert_eq!(ok, 1, "{errs:?}");
    assert!(contains_file(&kept_out, "note.txt"));
    assert!(
        kept.exists(),
        "headless without --delete-source does not permanently delete when settings ask for it"
    );
    assert_eq!(fs::read(&settings_path).unwrap(), permanent_before);
    assert_eq!(
        bridge.get_bootstrap_state(false)["history"][0]["sources_deleted"],
        false
    );

    let recycle_conflict =
        br#"{"auto_extract_safe":true,"delete_sources_permanently":true,"recycle_sources":true}"#;
    fs::write(&settings_path, recycle_conflict).unwrap();
    let recycle_before = fs::read(&settings_path).unwrap();
    let recycled = tmp.join("recycle.zip");
    fs::write(&recycled, &zip_bytes).unwrap();
    let bridge = AppBridge::new_headless(&data, false);
    let (ids, _) = bridge.enqueue_paths(std::slice::from_ref(&recycled), false);
    wait_until_idle(&bridge);
    assert_eq!(fs::read(&settings_path).unwrap(), recycle_before);
    let st = bridge.get_bootstrap_state(false);
    assert_eq!(st["settings"]["auto_extract_safe"], false);
    assert_eq!(st["settings"]["delete_sources_permanently"], false);
    assert_eq!(st["settings"]["recycle_sources"], true);
    assert_eq!(st["jobs"][0]["status"], "ready");
    assert!(recycled.exists());
    let (ok, _, _) = bridge.extract_jobs_sync(&ids, Some(&tmp.join("recycle_out")), None);
    assert_eq!(ok, 1);
    assert_eq!(fs::read(&settings_path).unwrap(), recycle_before);
    assert_eq!(
        bridge.get_bootstrap_state(false)["history"][0]["sources_deleted"],
        false
    );
    #[cfg(not(windows))]
    assert!(
        recycled.exists(),
        "non-windows recycle does not unlink the source"
    );

    let explicit = tmp.join("explicit.zip");
    fs::write(&explicit, &zip_bytes).unwrap();
    let bridge = AppBridge::new_headless(&data, true);
    assert_eq!(fs::read(&settings_path).unwrap(), recycle_before);
    let st = bridge.get_bootstrap_state(false);
    assert_eq!(st["settings"]["auto_extract_safe"], false);
    assert_eq!(st["settings"]["delete_sources_permanently"], true);
    assert_eq!(st["settings"]["recycle_sources"], false);
    let (ids, _) = bridge.enqueue_paths(std::slice::from_ref(&explicit), false);
    wait_until_idle(&bridge);
    assert_eq!(
        bridge.get_bootstrap_state(false)["jobs"][0]["status"],
        "ready",
        "auto_extract_safe from settings.json must not run"
    );
    assert!(explicit.exists());
    let out = tmp.join("explicit_out");
    let (ok, _, errs) = bridge.extract_jobs_sync(&ids, Some(&out), None);
    assert_eq!(ok, 1, "{errs:?}");
    assert!(!explicit.exists());
    assert!(contains_file(&out, "note.txt"));
    assert_eq!(fs::read(&settings_path).unwrap(), recycle_before);
    assert_eq!(
        bridge.get_bootstrap_state(false)["history"][0]["sources_deleted"],
        true
    );
}

fn inspected_job(path: &Path, settings: &EngineSettings) -> ArchiveJob {
    let (mut jobs, _) = group_paths_into_jobs(&[path.to_path_buf()], settings, 0, None);
    let mut job = jobs.pop().expect("grouped job");
    let mut vault = PasswordVault::open(&path.with_file_name("vault-unused.json"));
    inspect_job(&mut job, &mut vault, settings, &[]);
    job
}

#[test]
fn test_7z_crypto_and_bzip2_backends_are_rust_native() {
    assert_eq!(sevenz_turbo::crypto_backend(), "rustcrypto");
    assert_eq!(sevenz_turbo::bzip2_backend(), "libbz2-rs-sys");
}

#[test]
fn test_7z_multiblock_extract_is_byte_exact() {
    use sevenz_turbo::EncoderMethod;
    let tmp = TempDir::new("mb7z");
    let path = tmp.join("blocks.7z");
    let files: Vec<(&str, Vec<u8>)> = (0..4)
        .map(|i| {
            let mut data = vec![i; 256 * 1024];
            data[0] = 0xA0 + i;
            data[1000] = 0x5A;
            (["a.bin", "b.bin", "c.bin", "d.bin"][i as usize], data)
        })
        .collect();
    let mut sz = ArchiveWriter::create(&path).unwrap();
    sz.set_content_methods(vec![EncoderMethod::COPY.into()]);
    for (name, data) in &files {
        let mut entry = ArchiveEntry::new_file(name);
        entry.size = data.len() as u64;
        sz.push_archive_entry(entry, Some(Cursor::new(data.as_slice())))
            .unwrap();
    }
    sz.finish().unwrap();

    let settings = EngineSettings::default();
    let job = inspected_job(&path, &settings);
    assert_eq!(job.backend, "sevenz_builtin");
    let out = tmp.join("out");
    let cancel = AtomicBool::new(false);
    let mut vault = PasswordVault::open(&tmp.join("vault.json"));
    let mut job = job;
    let (dir, _, blocked) = extract_job_single(
        &mut job,
        &mut vault,
        &settings,
        &DestinationPolicy::FlatInDirectory(out),
        None,
        &cancel,
        |_| {},
    )
    .unwrap();
    assert_eq!(blocked, 0);
    for (name, data) in &files {
        assert_eq!(fs::read(dir.join(name)).unwrap(), *data);
    }
}

#[test]
fn test_7z_zip_slip_and_symlink_are_blocked() {
    let tmp = TempDir::new("slip7z");
    let path = tmp.join("slip.7z");
    let mut sz = ArchiveWriter::create(&path).unwrap();
    let ok = b"safe";
    let mut kept = ArchiveEntry::new_file("ok.txt");
    kept.size = ok.len() as u64;
    sz.push_archive_entry(kept, Some(Cursor::new(ok.as_slice())))
        .unwrap();
    let evil = b"pwned";
    let mut slip = ArchiveEntry::new_file("../evil.txt");
    slip.size = evil.len() as u64;
    sz.push_archive_entry(slip, Some(Cursor::new(evil.as_slice())))
        .unwrap();
    let link = b"elsewhere";
    let mut symlink = ArchiveEntry::new_file("link.txt");
    symlink.size = link.len() as u64;
    symlink.has_windows_attributes = true;
    symlink.windows_attributes = (0o120777 << 16) | 0x8000;
    sz.push_archive_entry(symlink, Some(Cursor::new(link.as_slice())))
        .unwrap();
    let junction = b"reparse";
    let mut reparse = ArchiveEntry::new_file("junction.txt");
    reparse.size = junction.len() as u64;
    reparse.has_windows_attributes = true;
    reparse.windows_attributes = 0x400;
    sz.push_archive_entry(reparse, Some(Cursor::new(junction.as_slice())))
        .unwrap();
    sz.finish().unwrap();

    let settings = EngineSettings::default();
    let mut job = inspected_job(&path, &settings);
    assert!(job.members.iter().any(|m| m.is_zip_slip));
    assert!(job
        .members
        .iter()
        .any(|m| m.is_symlink && m.display_name == "link.txt"));
    assert!(job
        .members
        .iter()
        .any(|m| m.is_symlink && m.display_name == "junction.txt"));
    let out = tmp.join("out");
    fs::create_dir_all(&out).unwrap();
    let cancel = AtomicBool::new(false);
    let mut vault = PasswordVault::open(&tmp.join("vault.json"));
    let (_, _, blocked) = extract_job_single(
        &mut job,
        &mut vault,
        &settings,
        &DestinationPolicy::FlatInDirectory(out.clone()),
        None,
        &cancel,
        |_| {},
    )
    .unwrap();
    assert!(blocked >= 3, "blocked={blocked}");
    assert_eq!(fs::read(out.join("ok.txt")).unwrap(), ok);
    assert!(!out.join("evil.txt").exists());
    assert!(!tmp.join("evil.txt").exists());
    assert!(!out.join("link.txt").exists());
    assert!(!out.join("junction.txt").exists());
}

#[test]
fn test_7z_zip_bomb_stops_before_excess_bytes_are_kept() {
    use crate::sevenz::{extract_7z_builtin, Builtin7zExtractFail};
    let tmp = TempDir::new("bomb7z");
    let path = tmp.join("bomb.7z");
    let zeros = vec![0u8; 4 * 1024 * 1024];
    make_7z_file(&path, &[("zeros.bin", &zeros)]);
    let settings = EngineSettings {
        min_ratio_check_bytes: 32 * 1024,
        max_compression_ratio: 8.0,
        ..EngineSettings::default()
    };
    let job = inspected_job(&path, &settings);
    let stage = tmp.join("stage");
    fs::create_dir_all(&stage).unwrap();
    let cancel = AtomicBool::new(false);
    let err = extract_7z_builtin(
        &job,
        &stage,
        None,
        &settings,
        None,
        &cancel,
        None,
        &mut |_| {},
    )
    .unwrap_err();
    let Builtin7zExtractFail::Engine(msg) = err else {
        panic!("expected engine abort, got {err:?}");
    };
    assert!(msg.to_ascii_lowercase().contains("ratio"), "message={msg}");
    let mut kept = 0u64;
    fn sum_files(dir: &Path, kept: &mut u64) {
        let Ok(rd) = fs::read_dir(dir) else {
            return;
        };
        for entry in rd.flatten() {
            let path = entry.path();
            if path.is_dir() {
                sum_files(&path, kept);
            } else if let Ok(meta) = fs::metadata(&path) {
                *kept += meta.len();
            }
        }
    }
    sum_files(&stage, &mut kept);
    let allowed =
        (fs::metadata(&path).unwrap().len() as f64 * settings.max_compression_ratio) as u64;
    assert!(kept <= allowed, "kept {kept} bytes, ratio budget {allowed}");
    assert!(kept < zeros.len() as u64);
}

#[test]
fn test_7z_cancel_multiblock_and_solid_leaves_no_stage() {
    use sevenz_turbo::encoder_options::Lzma2Options;
    let tmp = TempDir::new("cancel7z");
    let work = tmp.join("work");
    fs::create_dir_all(&work).unwrap();
    let payload = vec![3u8; 2 * 1024 * 1024];

    let multi = work.join("multi.7z");
    let mut sz = ArchiveWriter::create(&multi).unwrap();
    sz.set_content_methods(vec![Lzma2Options::from_level(5).into()]);
    for name in ["a.bin", "b.bin", "c.bin", "d.bin"] {
        let mut entry = ArchiveEntry::new_file(name);
        entry.size = payload.len() as u64;
        sz.push_archive_entry(entry, Some(Cursor::new(payload.as_slice())))
            .unwrap();
    }
    sz.finish().unwrap();

    let solid = work.join("solid.7z");
    let mut sz = ArchiveWriter::create(&solid).unwrap();
    sz.set_content_methods(vec![Lzma2Options::from_level(5).into()]);
    let mut entry_a = ArchiveEntry::new_file("a.bin");
    entry_a.size = payload.len() as u64;
    let mut entry_b = ArchiveEntry::new_file("b.bin");
    entry_b.size = payload.len() as u64;
    sz.push_archive_entries(
        vec![entry_a, entry_b],
        vec![
            sevenz_turbo::SourceReader::new(Cursor::new(payload.as_slice())),
            sevenz_turbo::SourceReader::new(Cursor::new(payload.as_slice())),
        ],
    )
    .unwrap();
    sz.finish().unwrap();

    let settings = EngineSettings {
        extract_nested: false,
        ..EngineSettings::default()
    };
    for path in [&multi, &solid] {
        let mut job = inspected_job(path, &settings);
        let cancel = AtomicBool::new(false);
        let mut vault = PasswordVault::open(&tmp.join("vault.json"));
        let started = Instant::now();
        let err = extract_job_single(
            &mut job,
            &mut vault,
            &settings,
            &DestinationPolicy::FlatInParent,
            None,
            &cancel,
            |_| cancel.store(true, Ordering::Relaxed),
        );
        assert!(
            started.elapsed().as_secs() < 5,
            "{} cancel hung",
            path.display()
        );
        assert_eq!(err, Err(ExtractError::Cancelled), "{}", path.display());
        assert_no_stage_dirs(&work);
        assert_no_stage_dirs(&tmp.path);
    }
}

#[test]
fn test_7z_polyglot_offset_and_raw_split_extract() {
    let tmp = TempDir::new("poly7z");
    let mut payload = b"polyglot-7z-payload".to_vec();
    let sz_path = tmp.join("inner.7z");
    make_7z_file(&sz_path, &[("folder/note.txt", &payload)]);
    let mut raw = fs::read(&sz_path).unwrap();
    while !raw.len().is_multiple_of(3) {
        payload.push(b'x');
        make_7z_file(&sz_path, &[("folder/note.txt", &payload)]);
        raw = fs::read(&sz_path).unwrap();
    }
    let mut poly =
        b"\xFF\xD8\xFF\xE0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xFF\xD9".to_vec();
    poly.extend_from_slice(&raw);
    let disguised = tmp.join("photo.jpg");
    fs::write(&disguised, &poly).unwrap();

    let bridge = AppBridge::new(&tmp.join("data"));
    let (ids, _) = bridge.enqueue_paths(&[disguised], false);
    let st = bridge.get_bootstrap_state(false);
    assert_eq!(st["jobs"][0]["archiveFormat"], "7z");
    assert_eq!(st["jobs"][0]["backend"], "sevenz_builtin");
    let out = tmp.join("out");
    let (ok, _, errs) = bridge.extract_jobs_sync(&ids, Some(&out.clone()), None);
    assert_eq!(ok, 1, "errs={errs:?}");
    assert_eq!(fs::read(out.join("folder/note.txt")).unwrap(), payload);

    let c1 = raw.len() / 3;
    let c2 = (raw.len() * 2) / 3;
    let p0 = tmp.join("chunk_a.bin");
    let p1 = tmp.join("chunk_b.bin");
    let p2 = tmp.join("chunk_c.bin");
    fs::write(&p0, &raw[..c1]).unwrap();
    fs::write(&p1, &raw[c1..c2]).unwrap();
    fs::write(&p2, &raw[c2..]).unwrap();
    let (ids, _) = bridge.enqueue_paths(&[p1.clone(), p2.clone(), p0.clone()], false);
    let out2 = tmp.join("out2");
    let (ok, _, errs) = bridge.extract_jobs_sync(&ids, Some(&out2), None);
    assert_eq!(ok, 1, "split errs={errs:?}");
    assert_eq!(fs::read(out2.join("folder/note.txt")).unwrap(), payload);
}

#[test]
fn test_7z_nested_archive_beside_plain_files_is_found() {
    let tmp = TempDir::new("nestmix");
    let inner = make_zip_bytes(&[("inside.txt", b"nested-ok")], None, true);
    let outer = tmp.join("bundle.dat");
    make_7z_file(
        &outer,
        &[
            ("notes.txt", b"plain-note"),
            ("random.bin", b"\x00\x01\x02not-an-archive"),
            ("payload.dat", &inner),
        ],
    );
    let bridge = AppBridge::new(&tmp.join("data"));
    let (ids, _) = bridge.enqueue_paths(&[outer], false);
    let out = tmp.join("out");
    let (ok, _, errs) = bridge.extract_jobs_sync(&ids, Some(&out), None);
    assert_eq!(ok, 1, "errs={errs:?}");
    assert_eq!(
        fs::read(out.join("bundle/notes.txt")).unwrap(),
        b"plain-note"
    );
    assert_eq!(
        fs::read(out.join("bundle/payload/inside.txt")).unwrap(),
        b"nested-ok"
    );
}

fn find_named(dir: &Path, name: &str) -> Option<PathBuf> {
    let entries = fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.file_name().and_then(|n| n.to_str()) == Some(name) {
            return Some(path);
        }
        if path.is_dir() {
            if let Some(found) = find_named(&path, name) {
                return Some(found);
            }
        }
    }
    None
}

#[test]
fn sniff_keeps_a_rolling_tail_across_short_chunks() {
    use crate::detector::{ExtractSniff, SEVEN_Z_SIG};
    let mut sniff = ExtractSniff::new(1024, 64);
    let mut bytes = vec![0u8; 3];
    bytes.extend_from_slice(SEVEN_Z_SIG);
    for byte in bytes {
        sniff.push(&[byte]);
    }
    assert!(
        sniff.is_candidate(),
        "a 7z signature split into 1-byte writes was missed"
    );
}

#[test]
fn sniff_large_cover_is_not_proven_plain_and_plain_past_window_is() {
    use crate::detector::{ExtractSniff, SEVEN_Z_SIG};
    let max_scan = 64u64;
    let mut cover = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
    cover.resize(400, 1);
    let mut sniff = ExtractSniff::new(max_scan, cover.len() as u64);
    sniff.push(&cover);
    assert!(
        !sniff.proven_plain(),
        "a cover larger than the scan window must stay a candidate"
    );

    let plain = vec![0u8; 400];
    let mut sniff = ExtractSniff::new(max_scan, plain.len() as u64);
    sniff.push(&plain);
    assert!(
        sniff.proven_plain(),
        "a non-cover searched across probe_file's window is plain"
    );

    let mut straddling = vec![0u8; max_scan as usize - 5];
    straddling.extend_from_slice(SEVEN_Z_SIG);
    let mut sniff = ExtractSniff::new(max_scan, straddling.len() as u64);
    sniff.push(&straddling);
    assert!(
        sniff.is_candidate(),
        "signature ending one byte past the scan cap was missed"
    );
}

#[test]
fn test_7z_cancel_after_bytes_stops_multiblock_and_solid() {
    use sevenz_turbo::encoder_options::Lzma2Options;
    let tmp = TempDir::new("cancelmid");
    let work = tmp.join("work");
    fs::create_dir_all(&work).unwrap();
    let payload = vec![9u8; 3 * 1024 * 1024];

    let multi = work.join("multi.7z");
    let mut sz = ArchiveWriter::create(&multi).unwrap();
    sz.set_content_methods(vec![Lzma2Options::from_level(5).into()]);
    for name in ["a.bin", "b.bin", "c.bin"] {
        let mut entry = ArchiveEntry::new_file(name);
        entry.size = payload.len() as u64;
        sz.push_archive_entry(entry, Some(Cursor::new(payload.as_slice())))
            .unwrap();
    }
    sz.finish().unwrap();

    let solid = work.join("solid.7z");
    let mut sz = ArchiveWriter::create(&solid).unwrap();
    sz.set_content_methods(vec![Lzma2Options::from_level(5).into()]);
    let mut entry_a = ArchiveEntry::new_file("a.bin");
    entry_a.size = payload.len() as u64;
    let mut entry_b = ArchiveEntry::new_file("b.bin");
    entry_b.size = payload.len() as u64;
    sz.push_archive_entries(
        vec![entry_a, entry_b],
        vec![
            sevenz_turbo::SourceReader::new(Cursor::new(payload.as_slice())),
            sevenz_turbo::SourceReader::new(Cursor::new(payload.as_slice())),
        ],
    )
    .unwrap();
    sz.finish().unwrap();

    let settings = EngineSettings {
        extract_nested: false,
        ..EngineSettings::default()
    };
    for path in [&multi, &solid] {
        let mut job = inspected_job(path, &settings);
        let cancel = AtomicBool::new(false);
        let mut vault = PasswordVault::open(&tmp.join("vault.json"));
        let started = Instant::now();
        let err = extract_job_single(
            &mut job,
            &mut vault,
            &settings,
            &DestinationPolicy::FlatInParent,
            None,
            &cancel,
            |progress| {
                if progress.written_bytes > 0 {
                    cancel.store(true, Ordering::Relaxed);
                }
            },
        );
        assert!(
            started.elapsed().as_secs() < 5,
            "{} cancel spun for {:?}",
            path.display(),
            started.elapsed()
        );
        assert_eq!(err, Err(ExtractError::Cancelled), "{}", path.display());
        assert_no_stage_dirs(&work);
        assert_no_stage_dirs(&tmp.path);
        assert!(!work.join("a.bin").exists(), "{}", path.display());
        assert!(!work.join("b.bin").exists(), "{}", path.display());
    }
}

#[test]
fn test_7z_multiblock_zip_bomb_does_not_write_later_blocks() {
    use crate::sevenz::{extract_7z_builtin, Builtin7zExtractFail};
    let tmp = TempDir::new("bombblocks");
    let path = tmp.join("bomb.7z");
    let zeros = vec![0u8; 1024 * 1024];
    let mut sz = ArchiveWriter::create(&path).unwrap();
    for name in ["a.bin", "b.bin", "c.bin", "d.bin"] {
        let mut entry = ArchiveEntry::new_file(name);
        entry.size = zeros.len() as u64;
        sz.push_archive_entry(entry, Some(Cursor::new(zeros.as_slice())))
            .unwrap();
    }
    sz.finish().unwrap();

    let settings = EngineSettings {
        min_ratio_check_bytes: 32 * 1024,
        max_compression_ratio: 4.0,
        extract_nested: false,
        ..EngineSettings::default()
    };
    let job = inspected_job(&path, &settings);
    assert!(
        job.members.len() >= 4,
        "expected one member per block, got {}",
        job.members.len()
    );
    let stage = tmp.join("stage");
    fs::create_dir_all(&stage).unwrap();
    let cancel = AtomicBool::new(false);
    let err = extract_7z_builtin(
        &job,
        &stage,
        None,
        &settings,
        None,
        &cancel,
        None,
        &mut |_| {},
    )
    .unwrap_err();
    let Builtin7zExtractFail::Engine(msg) = err else {
        panic!("expected ratio abort, got {err:?}");
    };
    assert!(msg.to_ascii_lowercase().contains("ratio"), "message={msg}");
    assert!(
        stage.join("a.bin").exists(),
        "the block that tripped the guard should exist"
    );
    for name in ["b.bin", "c.bin", "d.bin"] {
        assert!(
            !stage.join(name).exists(),
            "{name} was written after the zip-bomb guard tripped"
        );
    }
}

#[test]
fn test_7z_nested_past_scan_window_and_duplicate_path_are_unpacked() {
    let tmp = TempDir::new("nestwin");
    let scan_mb = 1u64;
    let scan = (scan_mb * 1024 * 1024) as usize;
    let inner = tmp.join("inner.7z");
    make_7z_file(&inner, &[("inside.txt", b"past-window")]);
    let inner_bytes = fs::read(&inner).unwrap();

    let mut png = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
    let pad = scan + 64 * 1024;
    png.extend_from_slice(&(pad as u32).to_be_bytes());
    png.extend_from_slice(b"IDAT");
    png.resize(png.len() + pad, 0);
    png.extend_from_slice(&[0, 0, 0, 0]);
    png.extend_from_slice(&0u32.to_be_bytes());
    png.extend_from_slice(b"IEND");
    png.extend_from_slice(&[0, 0, 0, 0]);
    png.extend_from_slice(&inner_bytes);
    let cover = tmp.join("cover.7z");
    make_7z_file(&cover, &[("photo.png", &png)]);

    let mut plain = vec![0u8; scan - 5];
    plain.extend_from_slice(&inner_bytes);
    let past = tmp.join("past.7z");
    make_7z_file(&past, &[("blob.bin", &plain)]);

    let zip_inner = make_zip_bytes(&[("inside.txt", b"from-second")], None, true);
    let dup = tmp.join("dup.7z");
    let mut sz = ArchiveWriter::create(&dup).unwrap();
    let plain_bytes = b"not-an-archive";
    let mut first = ArchiveEntry::new_file("payload.dat");
    first.size = plain_bytes.len() as u64;
    sz.push_archive_entry(first, Some(Cursor::new(plain_bytes.as_slice())))
        .unwrap();
    let mut second = ArchiveEntry::new_file("payload.dat.");
    second.size = zip_inner.len() as u64;
    sz.push_archive_entry(second, Some(Cursor::new(zip_inner.as_slice())))
        .unwrap();
    sz.finish().unwrap();

    let settings = EngineSettings {
        max_polyglot_scan_mb: scan_mb,
        extract_nested: true,
        ..EngineSettings::default()
    };
    for (path, needle) in [
        (&cover, "past-window"),
        (&past, "past-window"),
        (&dup, "from-second"),
    ] {
        let mut job = inspected_job(path, &settings);
        let mut vault = PasswordVault::open(&tmp.join("vault.json"));
        let out = tmp.path.join(path.file_stem().unwrap());
        fs::create_dir_all(&out).unwrap();
        let cancel = AtomicBool::new(false);
        extract_job_single(
            &mut job,
            &mut vault,
            &settings,
            &DestinationPolicy::FlatInDirectory(out.clone()),
            None,
            &cancel,
            |_| {},
        )
        .unwrap_or_else(|err| panic!("{} extract failed: {err:?}", path.display()));
        let found = find_named(&out, "inside.txt").unwrap_or_else(|| {
            panic!(
                "{} did not unpack inside.txt under {}",
                path.display(),
                out.display()
            )
        });
        assert_eq!(
            fs::read(&found).unwrap(),
            needle.as_bytes(),
            "{}",
            found.display()
        );
    }
}

/// Every string of `len` 0..=`max_len` over `alphabet`, in char length, not a sample.
fn for_each_string(alphabet: &[char], max_len: usize, mut body: impl FnMut(&str)) {
    let mut buf = String::new();
    body(&buf);
    if max_len == 0 || alphabet.is_empty() {
        return;
    }
    let n = alphabet.len();
    let mut idx = vec![0usize; max_len];
    for len in 1..=max_len {
        idx[..len].fill(0);
        loop {
            buf.clear();
            for &i in &idx[..len] {
                buf.push(alphabet[i]);
            }
            body(&buf);
            let mut pos = len;
            let mut advanced = false;
            while pos > 0 {
                pos -= 1;
                if idx[pos] + 1 < n {
                    idx[pos] += 1;
                    advanced = true;
                    break;
                }
                idx[pos] = 0;
            }
            if !advanced {
                break;
            }
        }
    }
}

fn for_each_bytes(alphabet: &[u8], max_len: usize, mut body: impl FnMut(&[u8])) {
    let mut buf = Vec::new();
    body(&buf);
    if max_len == 0 || alphabet.is_empty() {
        return;
    }
    let n = alphabet.len();
    let mut idx = vec![0usize; max_len];
    for len in 1..=max_len {
        idx[..len].fill(0);
        loop {
            buf.clear();
            for &i in &idx[..len] {
                buf.push(alphabet[i]);
            }
            body(&buf);
            let mut pos = len;
            let mut advanced = false;
            while pos > 0 {
                pos -= 1;
                if idx[pos] + 1 < n {
                    idx[pos] += 1;
                    advanced = true;
                    break;
                }
                idx[pos] = 0;
            }
            if !advanced {
                break;
            }
        }
    }
}

fn strings_in_alphabet(base: u64, max_len: u64) -> u64 {
    let mut sum = 0u64;
    let mut power = 1u64;
    for _ in 0..=max_len {
        sum += power;
        power = power.saturating_mul(base);
    }
    sum
}

fn display_rel(rel: &Option<PathBuf>) -> String {
    match rel {
        Some(path) => path.display().to_string(),
        None => "None".to_string(),
    }
}

/// Root (`/` or `\`), a leading `[A-Za-z]:`, or a segment that is exactly `..`.
fn member_must_reject(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.first().is_some_and(|b| *b == b'/' || *b == b'\\') {
        return true;
    }
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return true;
    }
    let mut start = 0usize;
    for i in 0..=bytes.len() {
        if i == bytes.len() || bytes[i] == b'/' || bytes[i] == b'\\' {
            if i.saturating_sub(start) == 2 && bytes[start] == b'.' && bytes[start + 1] == b'.' {
                return true;
            }
            start = i + 1;
        }
    }
    false
}

/// A later segment begins with `[A-Za-z]:`, and the name itself is neither rooted nor a leading drive.
fn has_nonleading_drive(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.first().is_some_and(|b| *b == b'/' || *b == b'\\') {
        return false;
    }
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return false;
    }
    let mut start = 0usize;
    let mut first = true;
    for i in 0..=bytes.len() {
        if i == bytes.len() || bytes[i] == b'/' || bytes[i] == b'\\' {
            if !first {
                let seg = &bytes[start..i];
                if seg.len() >= 2 && seg[0].is_ascii_alphabetic() && seg[1] == b':' {
                    return true;
                }
            }
            first = false;
            start = i + 1;
        }
    }
    false
}

fn is_ordinary_reserved_stem(stem: &str) -> bool {
    const ASCII: &[&[u8]] = &[
        b"CON", b"PRN", b"AUX", b"NUL", b"COM1", b"COM2", b"COM3", b"COM4", b"COM5", b"COM6",
        b"COM7", b"COM8", b"COM9", b"LPT1", b"LPT2", b"LPT3", b"LPT4", b"LPT5", b"LPT6", b"LPT7",
        b"LPT8", b"LPT9",
    ];
    let bytes = stem.as_bytes();
    ASCII.iter().any(|name| bytes.eq_ignore_ascii_case(name))
}

/// `COM` / `LPT` plus ¹ U+00B9, ² U+00B2, or ³ U+00B3. Those three are two UTF-8 bytes each.
fn is_superscript_device_stem(stem: &str) -> bool {
    let bytes = stem.as_bytes();
    if bytes.len() != 5 {
        return false;
    }
    if !(bytes[..3].eq_ignore_ascii_case(b"COM") || bytes[..3].eq_ignore_ascii_case(b"LPT")) {
        return false;
    }
    matches!(&bytes[3..], [0xC2, 0xB9] | [0xC2, 0xB2] | [0xC2, 0xB3])
}

enum UnprefixedDevice {
    /// Rust stem matches `WINDOWS_RESERVED_STEMS`. The sanitizer should have prefixed `_`.
    Ordinary,
    /// Space before the dot. Windows strips it and opens the device. Must be prefixed.
    SpaceBeforeDot,
    /// `COM` / `LPT` plus ¹ ² ³. Must be prefixed.
    Superscript,
}

/// Every unprefixed device form is a failed check. A space before the dot and
/// `COM`/`LPT` plus ¹ ² ³ used to be counted and are now the same failure.
fn classify_unprefixed_device(segment: &str) -> Option<UnprefixedDevice> {
    if segment.starts_with('_') {
        return None;
    }
    let rust_stem = segment.split('.').next().unwrap_or("");
    let windows_stem = rust_stem.trim_end_matches(' ');
    if is_ordinary_reserved_stem(windows_stem) {
        if is_ordinary_reserved_stem(rust_stem) {
            return Some(UnprefixedDevice::Ordinary);
        }
        return Some(UnprefixedDevice::SpaceBeforeDot);
    }
    if is_superscript_device_stem(windows_stem) || is_superscript_device_stem(rust_stem) {
        return Some(UnprefixedDevice::Superscript);
    }
    None
}

/// Text before `.`, trailing spaces removed. Case is folded by the reserved-stem checks.
fn segment_device_stem(segment: &str) -> &str {
    segment
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end_matches(' ')
}

fn assert_contained(raw: &str, block: bool, escaped: bool, rel: &Path) {
    let shown = rel.display().to_string();
    let mut segments = 0usize;
    for component in rel.components() {
        let Component::Normal(os) = component else {
            panic!(
                "structural miss: input={raw:?} block_zip_slip={block} returned={shown} escaped={escaped} (component is not Normal)"
            );
        };
        let Some(seg) = os.to_str() else {
            panic!(
                "structural miss: input={raw:?} block_zip_slip={block} returned={shown} escaped={escaped} (segment is not UTF-8)"
            );
        };
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || seg.contains('\\')
            || seg.contains(':')
            || seg.ends_with(' ')
            || seg.ends_with('.')
        {
            panic!(
                "structural miss: input={raw:?} block_zip_slip={block} returned={shown} escaped={escaped} (segment {seg:?})"
            );
        }
        segments += 1;
    }
    if segments == 0 {
        panic!(
            "structural miss: input={raw:?} block_zip_slip={block} returned={shown} escaped={escaped} (no segments)"
        );
    }
    let stage = Path::new("/stage");
    let joined = stage.join(rel);
    if !joined.starts_with(stage) || joined == stage {
        panic!(
            "structural miss: input={raw:?} block_zip_slip={block} returned={shown} escaped={escaped} (Path::new(\"/stage\").join is not strictly inside /stage: {})",
            joined.display()
        );
    }
    if joined
        .components()
        .any(|component| matches!(component, Component::ParentDir | Component::Prefix(_)))
    {
        panic!(
            "structural miss: input={raw:?} block_zip_slip={block} returned={shown} escaped={escaped} (joined path leaves /stage: {})",
            joined.display()
        );
    }
}

struct ContainmentCounts {
    pattern1: u64,
    pattern1_space_before_dot: u64,
    pattern1_superscript: u64,
    pattern2: u64,
    pattern3: u64,
}

fn check_member(raw: &str, block: bool, counts: &mut ContainmentCounts) {
    let (rel, escaped, _) = sanitize_member_relpath(raw, block);
    if block && member_must_reject(raw) {
        if rel.is_some() || !escaped {
            panic!(
                "structural miss: input={raw:?} block_zip_slip={block} returned={} escaped={escaped}",
                display_rel(&rel)
            );
        }
        return;
    }
    let Some(rel) = rel else {
        return;
    };
    assert_contained(raw, block, escaped, &rel);
    for component in rel.components() {
        let Some(seg) = component.as_os_str().to_str() else {
            continue;
        };
        match classify_unprefixed_device(seg) {
            Some(UnprefixedDevice::Ordinary) => panic!(
                "structural miss: input={raw:?} block_zip_slip={block} returned segment {seg:?} is an unprefixed ordinary Windows device name"
            ),
            Some(UnprefixedDevice::SpaceBeforeDot) => panic!(
                "structural miss: input={raw:?} block_zip_slip={block} returned segment {seg:?} is an unprefixed Windows device name (space before the dot)"
            ),
            Some(UnprefixedDevice::Superscript) => panic!(
                "structural miss: input={raw:?} block_zip_slip={block} returned segment {seg:?} is an unprefixed Windows device name (COM/LPT superscript)"
            ),
            None => {}
        }
    }
    if block && !escaped && has_nonleading_drive(raw) {
        // `PathBuf` joins with `\` on Windows. That separator is not a new finding.
        // A backslash inside one component already failed in `assert_contained`.
        let shown = rel.display().to_string().replace('\\', "/");
        if shown.contains(':') || !shown.contains('_') {
            panic!(
                "new finding: input={raw:?} block_zip_slip={block} returned={shown} escaped={escaped} does not match pattern 2 (non-leading `[A-Za-z]:` rewritten from `:` to `_`, still inside /stage)"
            );
        }
        counts.pattern2 += 1;
    }
}

/// Strip a trailing run of spaces and dots, but stop on a component that is exactly `.` or `..`.
/// `".. "` collapses to `".."`. `". "` collapses to `"."`. `".."` and `"."` stay as they are.
fn collapse_windows_title(result: &str) -> &str {
    let bytes = result.as_bytes();
    let mut end = bytes.len();
    while end > 0 {
        let current = &result[..end];
        if current == "." || current == ".." {
            break;
        }
        let last = bytes[end - 1];
        if last != b' ' && last != b'.' {
            break;
        }
        end -= 1;
    }
    &result[..end]
}

fn is_pattern3(result: &str) -> bool {
    let collapsed = collapse_windows_title(result);
    if (result.ends_with(' ') || result.ends_with('.')) && (collapsed == ".." || collapsed == ".") {
        return true;
    }
    if result.starts_with('_') {
        return false;
    }
    let stem = segment_device_stem(result);
    is_ordinary_reserved_stem(stem) || is_superscript_device_stem(stem)
}

fn check_title(raw: &str) {
    let result = clean_output_stem(raw);
    if result.is_empty() || result == "." || result == ".." {
        panic!("structural miss: clean_output_stem({raw:?}) returned {result:?}");
    }
    if result.contains('/')
        || result.contains('\\')
        || result.contains(':')
        || Path::new(&result).is_absolute()
        || Path::new(&result)
            .components()
            .any(|component| matches!(component, Component::RootDir | Component::Prefix(_)))
    {
        panic!(
            "structural miss: clean_output_stem({raw:?}) returned {result:?} (contains '/', '\\', or ':', or the path is absolute or has a Windows prefix)"
        );
    }
    if is_pattern3(&result) {
        panic!(
            "structural miss: clean_output_stem({raw:?}) returned {result:?} (unprefixed device, or a trailing space/dot run that collapses to '.' or '..')"
        );
    }
}

fn assert_prefixed_member(raw: &str, expected: &str) {
    let (rel, escaped, _) = sanitize_member_relpath(raw, true);
    let shown = display_rel(&rel).replace('\\', "/");
    assert!(
        rel.is_some() && !escaped && shown == expected,
        "sanitize_member_relpath({raw:?}, true) returned {shown} escaped={escaped}; expected {expected:?} escaped=false"
    );
}

fn assert_known_findings() {
    assert_prefixed_member("CON .txt", "_CON .txt");
    assert_prefixed_member("NUL .dat", "_NUL .dat");
    assert_prefixed_member("COM1 .bin", "_COM1 .bin");
    assert_prefixed_member("con", "_con");
    assert_prefixed_member("CoN", "_CoN");
    assert_prefixed_member("nul.txt", "_nul.txt");
    assert_prefixed_member("CON\u{00A0}", "_CON");
    assert_prefixed_member("\u{3000}CON", "_CON");
    assert_prefixed_member("CON\u{00A0}.txt", "_CON\u{00A0}.txt");
    assert_prefixed_member("CON\u{3000}.txt", "_CON\u{3000}.txt");
    assert_prefixed_member("COM\u{00B9}", "_COM\u{00B9}");
    assert_prefixed_member("com\u{00B2}.a", "_com\u{00B2}.a");
    assert_prefixed_member("LPT\u{00B3}.dat", "_LPT\u{00B3}.dat");
    println!("safe: sanitize_member_relpath(\"CON .txt\", true) => _CON .txt escaped=false");

    let (rel, escaped, _) = sanitize_member_relpath("./C:/Windows/evil.dll", true);
    let shown = display_rel(&rel);
    assert!(
        rel.is_none() && escaped,
        "sanitize_member_relpath(\"./C:/Windows/evil.dll\", true) returned {shown} escaped={escaped}; expected None escaped=true"
    );
    println!("safe: sanitize_member_relpath(\"./C:/Windows/evil.dll\", true) => None escaped=true");

    let (decoded, _) = decode_bytes(b"COM\xFD.a", "cp437");
    assert_eq!(decoded, "COM\u{00B2}.a");
    assert_prefixed_member(&decoded, "_COM\u{00B2}.a");
    println!(
        "safe: decode_bytes(b\"COM\\xFD.a\", \"cp437\") => {decoded:?} then sanitize => _COM².a"
    );

    for input in [".. ..zip", ".. .", ". ..zip", "", ".", "..", "..."] {
        let got = clean_output_stem(input);
        assert_eq!(
            got, "Unveiled",
            "clean_output_stem({input:?}) returned {got:?}; expected \"Unveiled\""
        );
    }
    assert_eq!(clean_output_stem("CON.zip"), "_CON");
    assert_eq!(clean_output_stem("CON .zip"), "_CON");
    assert_eq!(clean_output_stem("CON ."), "_CON");
    assert_eq!(clean_output_stem("CON\u{00A0}"), "_CON");
    assert_eq!(clean_output_stem("\u{3000}CON"), "_CON");
    assert_eq!(clean_output_stem("CON\u{00A0}.txt"), "_CON");
    assert_eq!(clean_output_stem("CON\u{3000}.txt"), "_CON");
    assert_eq!(clean_output_stem("..\u{00A0}."), "Unveiled");
    println!(
        "safe: clean_output_stem(\".. ..zip\") => \"Unveiled\"; clean_output_stem(\"CON.zip\") => \"_CON\""
    );
}

#[test]
fn extraction_containment() {
    let started = Instant::now();
    assert_known_findings();
    let mut counts = ContainmentCounts {
        pattern1: 0,
        pattern1_space_before_dot: 0,
        pattern1_superscript: 0,
        pattern2: 0,
        pattern3: 0,
    };

    // Every string. 8^0+...+8^6 = 299593, times both block_zip_slip values.
    let member_alphabet: &[char] = &['/', '\\', '.', ':', ' ', 'C', 'a', '1'];
    let mut member_strings = 0u64;
    for_each_string(member_alphabet, 6, |name| {
        member_strings += 1;
        check_member(name, false, &mut counts);
        check_member(name, true, &mut counts);
    });
    assert_eq!(
        member_strings,
        strings_in_alphabet(member_alphabet.len() as u64, 6),
        "member enumeration missed a string"
    );

    // Device names are a different alphabet. CON is not covered by the member alphabet.
    let device_alphabet: &[char] = &[
        'C', 'O', 'N', 'P', 'R', 'A', 'U', 'X', 'L', 'T', 'M', '0', '1', ' ', '.', '\u{00B9}',
        '\u{00B2}', '\u{00B3}',
    ];
    let mut device_strings = 0u64;
    for_each_string(device_alphabet, 5, |name| {
        device_strings += 1;
        check_member(name, true, &mut counts);
    });
    assert_eq!(
        device_strings,
        strings_in_alphabet(device_alphabet.len() as u64, 5),
        "device enumeration missed a string"
    );
    let device_explicit = [
        "con",
        "CoN",
        "nul.txt",
        "com1.txt",
        "lpt9",
        "CON .txt",
        "sub/NUL .dat",
        "COM1 .bin",
        "COM\u{00B9}.txt",
        "COM\u{00B2}.txt",
        "LPT\u{00B3}.dat",
        "payload.exe.",
    ];
    for name in device_explicit {
        check_member(name, true, &mut counts);
    }
    let (payload, _, risky) = sanitize_member_relpath("payload.exe.", true);
    println!(
        "note: sanitize_member_relpath(\"payload.exe.\", true) => {} risky={risky} (is_risky_filename looks at the unsanitized name; not part of this containment property)",
        display_rel(&payload)
    );

    let title_alphabet: &[char] = &[
        '.', ' ', 'C', 'O', 'N', 'z', 'i', 'p', 'a', '7', '(', '+', ')', '/', '\\', ':',
    ];
    let mut title_strings = 0u64;
    for_each_string(title_alphabet, 6, |title| {
        title_strings += 1;
        check_title(title);
    });
    assert_eq!(
        title_strings,
        strings_in_alphabet(title_alphabet.len() as u64, 6),
        "title enumeration missed a string"
    );
    let title_explicit = [
        ".. ..zip",
        ". ..zip",
        ".. .",
        "CON.zip",
        "CON .zip",
        "a.tar.gz",
        "a.part1",
        "a.r00",
        "a (+1)",
        "a/b",
        "a\\b",
        "C:/Windows",
        "..\\x",
    ];
    for title in title_explicit {
        check_title(title);
    }

    let byte_alphabet: &[u8] = &[b'C', b'O', b'M', b'.', b'a', b' ', 0xFD, 0xFE, 0xFF, 0x80];
    let mut byte_arrays = 0u64;
    for_each_bytes(byte_alphabet, 4, |bytes| {
        byte_arrays += 1;
        for enc in ["utf-8", "cp437"] {
            let (decoded, _) = decode_bytes(bytes, enc);
            check_member(&decoded, true, &mut counts);
        }
    });
    assert_eq!(
        byte_arrays,
        strings_in_alphabet(byte_alphabet.len() as u64, 4),
        "byte enumeration missed an array"
    );
    let byte_explicit: &[&[u8]] = &[b"COM\xFD.txt", b"\xFF\xFE", b"COM\xFD.a"];
    for bytes in byte_explicit {
        for enc in ["utf-8", "cp437"] {
            let (decoded, _) = decode_bytes(bytes, enc);
            check_member(&decoded, true, &mut counts);
        }
    }

    println!(
        "extraction_containment alphabet: member chars [/, \\\\, ., :, space, C, a, 1] length 0..=6 => {member_strings} strings x 2 block_zip_slip"
    );
    println!(
        "extraction_containment alphabet: device chars [C O N P R A U X L T M 0 1 space . ¹ ² ³] length 0..=5 => {device_strings} strings, block_zip_slip=true, plus {} explicit names",
        device_explicit.len()
    );
    println!(
        "extraction_containment alphabet: title chars [. space C O N z i p a 7 ( + ) / \\\\ :] length 0..=6 => {title_strings} strings, plus {} explicit titles",
        title_explicit.len()
    );
    println!(
        "extraction_containment alphabet: bytes [C O M . a space 0xFD 0xFE 0xFF 0x80] length 0..=4 => {byte_arrays} arrays x utf-8 and cp437, block_zip_slip=true only, plus {} explicit arrays x 2 encodings",
        byte_explicit.len()
    );
    println!(
        "extraction_containment patterns: pattern1={} (space_before_dot={} superscript={}) pattern2={} pattern3={}",
        counts.pattern1,
        counts.pattern1_space_before_dot,
        counts.pattern1_superscript,
        counts.pattern2,
        counts.pattern3
    );
    println!(
        "extraction_containment elapsed_ms={} (cargo test, profile.test opt-level 2)",
        started.elapsed().as_millis()
    );
    assert_eq!(
        counts.pattern1,
        counts.pattern1_space_before_dot + counts.pattern1_superscript,
        "pattern 1 count must equal the space-before-dot and superscript hits"
    );
    assert_eq!(
        counts.pattern1, 0,
        "space-before-dot and superscript device names must be prefixed"
    );
    assert_eq!(
        counts.pattern3, 0,
        "title device names and collapsed dot titles must be safe, got {}",
        counts.pattern3
    );
}

fn path_segments(path: &Path) -> Vec<String> {
    path.components()
        .map(|component| component.as_os_str().to_string_lossy().into_owned())
        .collect()
}

fn fresh_counts() -> ContainmentCounts {
    ContainmentCounts {
        pattern1: 0,
        pattern1_space_before_dot: 0,
        pattern1_superscript: 0,
        pattern2: 0,
        pattern3: 0,
    }
}

/// Stored ZIP with an arbitrary raw member name. The UTF-8 flag is clear.
fn stored_zip_named(name: &[u8], data: &[u8]) -> Vec<u8> {
    let crc = crc32fast::hash(data);
    let name_len = u16::try_from(name.len()).expect("name fits in a ZIP field");
    let size = u32::try_from(data.len()).expect("payload fits in a ZIP field");
    let mut out = Vec::new();
    out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(name);
    out.extend_from_slice(data);
    let cd_start = u32::try_from(out.len()).unwrap();
    out.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(name);
    let cd_len = u32::try_from(out.len()).unwrap() - cd_start;
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&cd_len.to_le_bytes());
    out.extend_from_slice(&cd_start.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn is_utf_bom_only(bytes: &[u8]) -> bool {
    bytes == b"\xFF\xFE" || bytes == b"\xFE\xFF" || bytes == b"\xEF\xBB\xBF"
}

fn utf16_with_bom(little_endian: bool, text: &str) -> Vec<u8> {
    let mut out = if little_endian {
        vec![0xFF, 0xFE]
    } else {
        vec![0xFE, 0xFF]
    };
    for unit in text.encode_utf16() {
        let bytes = if little_endian {
            unit.to_le_bytes()
        } else {
            unit.to_be_bytes()
        };
        out.extend_from_slice(&bytes);
    }
    out
}

fn unprefixed_con_segment(path: &Path) -> bool {
    path.components().any(|component| {
        component.as_os_str().to_str().is_some_and(|seg| {
            !seg.starts_with('_') && segment_device_stem(seg).eq_ignore_ascii_case("CON")
        })
    })
}

/// `sanitize_member_relpath` and `clean_output_stem` do not read the segment index.
/// A later edit that keeps only the first N segments, or trims only N trailing dots, fails here.
#[test]
fn extraction_containment_long_names() {
    let started = Instant::now();
    let mut counts = fresh_counts();

    let two_hundred_a = vec!["a"; 200].join("/");
    check_member(&two_hundred_a, true, &mut counts);
    let (rel, escaped, _) = sanitize_member_relpath(&two_hundred_a, true);
    let segs = path_segments(rel.as_ref().expect("200 a segments"));
    assert!(!escaped);
    assert_eq!(
        segs.len(),
        200,
        "long name truncated: expected 200 segments, got {} ({})",
        segs.len(),
        segs.iter().take(3).cloned().collect::<Vec<_>>().join("/")
    );
    assert!(
        segs.iter().all(|seg| seg == "a"),
        "long name changed a segment: {segs:?}"
    );

    let (one_con, _, _) = sanitize_member_relpath("CON", true);
    let one_con_seg = path_segments(one_con.as_ref().expect("CON")).remove(0);
    assert_eq!(one_con_seg, "_CON");
    let two_hundred_con = vec!["CON"; 200].join("/");
    check_member(&two_hundred_con, true, &mut counts);
    let (rel, escaped, _) = sanitize_member_relpath(&two_hundred_con, true);
    let segs = path_segments(rel.as_ref().expect("200 CON segments"));
    assert!(!escaped);
    assert_eq!(
        segs.len(),
        200,
        "long name truncated: expected 200 CON segments, got {}",
        segs.len()
    );
    assert!(
        segs.iter().all(|seg| seg == &one_con_seg),
        "length-dependent device prefix: first segment {one_con_seg:?}, got {segs:?}"
    );

    let long_seg = "b".repeat(300);
    check_member(&long_seg, true, &mut counts);
    let (rel, _, _) = sanitize_member_relpath(&long_seg, true);
    assert_eq!(
        path_segments(rel.as_ref().expect("300-char segment")),
        vec![long_seg.clone()]
    );

    let mut con_tail = String::from("CON");
    con_tail.extend(std::iter::repeat_n('.', 200));
    con_tail.extend(std::iter::repeat_n(' ', 200));
    check_member(&con_tail, true, &mut counts);
    let (rel, escaped, _) = sanitize_member_relpath(&con_tail, true);
    assert!(!escaped);
    assert_eq!(
        display_rel(&rel),
        "_CON",
        "trailing-dot trim stopped early on {con_tail:?}"
    );

    let dots = vec![".."; 50].join("/");
    check_member(&dots, true, &mut counts);
    let (rel, escaped, _) = sanitize_member_relpath(&dots, true);
    assert!(
        rel.is_none() && escaped,
        "fifty .. returned {}",
        display_rel(&rel)
    );
    let (rel, escaped, _) = sanitize_member_relpath(&dots, false);
    assert!(
        rel.is_none() && escaped,
        "fifty .. with block_zip_slip=false returned {} escaped={escaped}",
        display_rel(&rel)
    );

    let two_hundred_dots = ".".repeat(200);
    assert_eq!(clean_output_stem(&two_hundred_dots), "Unveiled");
    let letter_and_dots = format!("a{}", ".".repeat(200));
    assert_eq!(
        clean_output_stem(&letter_and_dots),
        "a",
        "title trailing-dot trim stopped early"
    );
    let long_title = "q".repeat(300);
    assert_eq!(clean_output_stem(&long_title), long_title);
    let con_and_dots = format!("CON{}", ".".repeat(200));
    let con_title = clean_output_stem(&con_and_dots);
    assert_eq!(
        con_title, "_CON",
        "clean_output_stem of CON plus 200 dots returned {con_title:?}; expected \"_CON\""
    );

    println!(
        "extraction_containment long names: 200xa, 200xCON, 300-char segment, CON+200dots+200spaces, 50x.., 200-dot title, elapsed_ms={}",
        started.elapsed().as_millis()
    );
}

#[test]
fn extraction_containment_character_classes() {
    let started = Instant::now();
    let mut counts = fresh_counts();
    // One scalar per branch. The rewrite arm is one match, so `<` stands for `> " | ? *`.
    let classes: &[(&str, char)] = &[
        ("slash", '/'),
        ("backslash", '\\'),
        ("dot", '.'),
        ("colon", ':'),
        ("space", ' '),
        ("letter", 'q'),
        ("digit", '4'),
        ("rewrite", '<'),
        ("unicode-whitespace", '\u{00A0}'),
        ("other", '\u{4F60}'),
    ];
    for (class, ch) in classes {
        let text = ch.to_string();
        check_member(&text, true, &mut counts);
        check_member(&text, false, &mut counts);
        check_title(&text);
        println!(
            "character class {class} U+{:04X} => sanitize {} title {:?}",
            *ch as u32,
            display_rel(&sanitize_member_relpath(&text, true).0),
            clean_output_stem(&text)
        );
    }
    check_title("name (+4)");
    assert_eq!(clean_output_stem("name (+4)"), "name");

    let nbsp_con = clean_output_stem("CON\u{00A0}");
    assert_eq!(
        nbsp_con, "_CON",
        "clean_output_stem(\"CON\" + NBSP) returned {nbsp_con:?}; expected \"_CON\""
    );
    let ideo_con = clean_output_stem("\u{3000}CON");
    assert_eq!(
        ideo_con, "_CON",
        "clean_output_stem(ideographic space + \"CON\") returned {ideo_con:?}; expected \"_CON\""
    );
    assert_eq!(clean_output_stem("\u{00A0}"), "Unveiled");
    assert_eq!(clean_output_stem("\u{3000}"), "Unveiled");
    assert_eq!(clean_output_stem("..\u{3000}"), "Unveiled");
    assert_eq!(clean_output_stem("..\u{00A0}"), "Unveiled");
    println!(
        "device prefix after Unicode trim: clean_output_stem(\"CON\"+NBSP) => {nbsp_con:?}; clean_output_stem(U+3000+\"CON\") => {ideo_con:?}"
    );

    let lookalikes = [
        "\u{FF0E}\u{FF0E}",
        "\u{FF0E}\u{FF0E}/\u{FF0E}\u{FF0E}",
        "\u{2024}\u{2024}",
        "\u{2025}",
        "\u{2026}",
        "a\u{FF0F}..\u{FF0F}b",
        "a\u{FF3C}..\u{FF3C}b",
        "a\u{2044}..\u{2044}b",
        "a\u{2215}..\u{2215}b",
        "C\u{FF1A}/Windows",
        "CON\u{FF0E}txt",
        "CON\u{0307}",
        "CON\u{00A0}",
        "..\u{00A0}",
        "..\u{3000}",
        ".\u{0307}.",
        "COM\u{00B2}",
        "COM\u{00B9}.txt",
        "LPT\u{00B3}.dat",
    ];
    for name in lookalikes {
        check_member(name, true, &mut counts);
        check_title(name);
        let (rel, escaped, _) = sanitize_member_relpath(name, true);
        println!(
            "lookalike {name:?} => sanitize {} escaped={escaped} title {:?}",
            display_rel(&rel),
            clean_output_stem(name)
        );
    }

    println!(
        "extraction_containment character classes: {} classes, {} lookalikes, pattern1={} pattern3={}, elapsed_ms={}",
        classes.len(),
        lookalikes.len(),
        counts.pattern1,
        counts.pattern3,
        started.elapsed().as_millis()
    );
    assert_eq!(
        counts.pattern1,
        counts.pattern1_space_before_dot + counts.pattern1_superscript
    );
}

fn for_each_byte_string_upto_2(mut body: impl FnMut(&[u8])) {
    body(&[]);
    let mut one = [0u8; 1];
    for byte in 0u16..=255 {
        one[0] = byte as u8;
        body(&one);
    }
    let mut two = [0u8; 2];
    for hi in 0u16..=255 {
        two[0] = hi as u8;
        for lo in 0u16..=255 {
            two[1] = lo as u8;
            body(&two);
        }
    }
}

#[test]
fn extraction_containment_cjk_bytes() {
    let started = Instant::now();
    let encodings = ["big5", "gb18030", "shift-jis", "euc-kr"];
    let mut calls = 0u64;
    let mut bom_blanks = 0u64;
    let mut counts = fresh_counts();
    let mut non_ascii_pattern1: Vec<String> = Vec::new();

    for enc in encodings {
        for_each_byte_string_upto_2(|bytes| {
            calls += 1;
            let (decoded, _) = decode_bytes(bytes, enc);
            if decoded.is_empty() {
                if bytes.is_empty() || is_utf_bom_only(bytes) {
                    if !bytes.is_empty() {
                        bom_blanks += 1;
                    }
                    return;
                }
                panic!(
                    "new blank decode: decode_bytes({bytes:?}, {enc}) returned empty; inspection would be blank"
                );
            }
            let before = counts.pattern1;
            check_member(&decoded, true, &mut counts);
            if counts.pattern1 > before && !decoded.is_ascii() && non_ascii_pattern1.len() < 12 {
                let (rel, escaped, _) = sanitize_member_relpath(&decoded, true);
                non_ascii_pattern1.push(format!(
                    "{enc} {bytes:?} decoded {decoded:?} => {} escaped={escaped}",
                    display_rel(&rel)
                ));
            }
        });
    }
    assert_eq!(
        bom_blanks,
        encodings.len() as u64 * 2,
        "expected only FF FE and FE FF to decode empty inside length 0..=2"
    );

    let payloads: &[&[u8]] = &[
        b"a",
        b".",
        b"/",
        b"\\",
        b":",
        b"CON",
        b"..",
        b"CON .txt",
        b"\x00A",
    ];
    let boms: &[&[u8]] = &[b"\xFF\xFE", b"\xFE\xFF", b"\xEF\xBB\xBF"];
    for enc in encodings {
        for bom in boms {
            for payload in payloads {
                let mut bytes = bom.to_vec();
                bytes.extend_from_slice(payload);
                let (decoded, _) = decode_bytes(&bytes, enc);
                if decoded.is_empty() {
                    panic!(
                        "new blank decode: decode_bytes(bom {bom:?} + {payload:?}, {enc}) returned empty"
                    );
                }
                check_member(&decoded, true, &mut counts);
            }
            for text in [
                "../x",
                "CON",
                "CON .txt",
                "C:/Windows/evil.dll",
                "/etc/passwd",
            ] {
                if bom == b"\xEF\xBB\xBF" {
                    let mut bytes = bom.to_vec();
                    bytes.extend_from_slice(text.as_bytes());
                    let (decoded, _) = decode_bytes(&bytes, enc);
                    assert_eq!(decoded, text, "{enc} utf-8 bom");
                    check_member(&decoded, true, &mut counts);
                }
            }
        }
        for little in [true, false] {
            for text in [
                "../x",
                "CON",
                "CON .txt",
                "C:/Windows/evil.dll",
                "/etc/passwd",
            ] {
                let bytes = utf16_with_bom(little, text);
                let (decoded, _) = decode_bytes(&bytes, enc);
                assert_eq!(decoded, text, "{enc} utf-16 bom little={little} {text:?}");
                check_member(&decoded, true, &mut counts);
            }
        }
    }

    let utf16_con = utf16_with_bom(true, "CON .txt");
    let (decoded, _) = decode_bytes(&utf16_con, "big5");
    let (rel, escaped, _) = sanitize_member_relpath(&decoded, true);
    assert_eq!(decoded, "CON .txt");
    let rel = rel.expect("CON .txt");
    assert!(
        !escaped && !unprefixed_con_segment(&rel),
        "BOM-sniffed CON .txt stayed unprefixed: {} escaped={escaped}",
        display_rel(&Some(rel.clone()))
    );
    println!(
        "safe via BOM sniff: decode_bytes(FF FE + UTF-16 LE \"CON .txt\", \"big5\") => {decoded:?} then sanitize => {} escaped={escaped}",
        display_rel(&Some(rel))
    );
    for sample in &non_ascii_pattern1 {
        println!("cjk non-ascii pattern 1: {sample}");
    }
    println!(
        "extraction_containment cjk: calls={calls} bom_blanks={bom_blanks} pattern1={} pattern2={} non_ascii_pattern1={} elapsed_ms={}",
        counts.pattern1,
        counts.pattern2,
        non_ascii_pattern1.len(),
        started.elapsed().as_millis()
    );
    assert_eq!(
        counts.pattern1,
        counts.pattern1_space_before_dot + counts.pattern1_superscript
    );
}

fn list_entries(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    fn walk(root: &Path, dir: &Path, out: &mut Vec<String>) {
        let Ok(read) = fs::read_dir(dir) else {
            return;
        };
        for entry in read.flatten() {
            let path = entry.path();
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .into_owned();
            let meta = fs::symlink_metadata(&path).ok();
            let kind = if meta.as_ref().is_some_and(|m| m.file_type().is_symlink()) {
                "symlink"
            } else if meta.as_ref().is_some_and(|m| m.is_dir()) {
                "dir"
            } else {
                "file"
            };
            out.push(format!("{rel} [{kind}]"));
            if kind == "dir" {
                walk(root, &path, out);
            }
        }
    }
    walk(root, root, &mut out);
    out.sort();
    out
}

#[test]
fn extraction_containment_bom_blank_name() {
    let tmp = TempDir::new("bomname");
    let mut bugs = Vec::new();
    for enc in ["big5", "gb18030", "shift-jis", "euc-kr"] {
        for bom in [
            b"\xFF\xFE".as_slice(),
            b"\xFE\xFF".as_slice(),
            b"\xEF\xBB\xBF".as_slice(),
        ] {
            let (decoded, _) = decode_bytes(bom, enc);
            assert!(
                decoded.is_empty(),
                "finding moved: decode_bytes({bom:?}, {enc}) returned {decoded:?}; expected empty"
            );
            let tag: String = bom.iter().map(|byte| format!("{byte:02x}")).collect();
            let archive = tmp.path.join(format!("{enc}_{tag}.zip"));
            fs::write(&archive, stored_zip_named(bom, b"payload-bytes")).unwrap();
            let (mut job, mut vault, settings) = ready_job(&archive);
            apply_encoding_to_job(&mut job, enc, &settings);
            let display = job.members[0].display_name.clone();
            let raw = job.members[0].raw_name_bytes.clone();
            assert!(
                display.is_empty(),
                "inspection display_name for {enc} bom {bom:?} was {display:?}; expected empty (decoded {decoded:?}, raw {raw:?})"
            );
            let dest = tmp.path.join(format!("out_{enc}_{tag}"));
            fs::create_dir_all(&dest).unwrap();
            let cancel = AtomicBool::new(false);
            let extracted = extract_job_single(
                &mut job,
                &mut vault,
                &settings,
                &DestinationPolicy::FlatInDirectory(dest.clone()),
                None,
                &cancel,
                |_| {},
            );
            let files = list_entries(&dest);
            if !files.is_empty() {
                bugs.push(format!(
                    "decode_bytes({bom:?}, {enc}) returned {decoded:?} and inspection display_name is blank (raw {raw:?}), but extract wrote {files:?} (result {extracted:?})"
                ));
            } else {
                assert!(
                    extracted.is_ok(),
                    "blank decoded name should be skipped, not fail the extract: {extracted:?}"
                );
                println!("blank BOM {enc} {bom:?} skipped; destination stayed empty");
            }
        }
    }
    if !bugs.is_empty() {
        panic!(
            "blank in inspection but non-blank at extract time:\n{}",
            bugs.join("\n")
        );
    }
}

#[cfg(unix)]
fn symlink_to(target: &Path, link: &Path) {
    std::os::unix::fs::symlink(target, link).unwrap();
}

#[cfg(unix)]
fn extract_named(
    tmp: &TempDir,
    member: &str,
    body: &[u8],
    dest: &Path,
) -> Result<(PathBuf, Vec<String>, usize), ExtractError> {
    let archive = tmp
        .path
        .join(format!("in_{}.zip", member.replace('/', "_")));
    fs::write(&archive, make_zip_bytes(&[(member, body)], None, true)).unwrap();
    let (mut job, mut vault, settings) = ready_job(&archive);
    let cancel = AtomicBool::new(false);
    extract_job_single(
        &mut job,
        &mut vault,
        &settings,
        &DestinationPolicy::FlatInDirectory(dest.to_path_buf()),
        None,
        &cancel,
        |_| {},
    )
}

#[cfg(unix)]
#[test]
fn extraction_containment_dest_symlinks() {
    let tmp = TempDir::new("destsym");
    let mut bugs = Vec::new();

    {
        let outside = tmp.join("outside_dir");
        fs::create_dir_all(&outside).unwrap();
        let dest = tmp.join("dest_dirlink");
        fs::create_dir_all(&dest).unwrap();
        symlink_to(&outside, &dest.join("linkdir"));
        let result = extract_named(&tmp, "linkdir/evil.txt", b"pwned", &dest);
        let marker = outside.join("evil.txt");
        if marker.is_file() {
            bugs.push(format!(
                "destination directory symlink: extract returned {result:?}; wrote {} contents {:?}",
                marker.display(),
                fs::read(&marker).ok()
            ));
        } else {
            println!(
                "directory symlink pointing outside was not followed; result={result:?} dest={}",
                list_entries(&dest).join(", ")
            );
        }
    }

    {
        let outside = tmp.join("outside_rel");
        fs::create_dir_all(&outside).unwrap();
        let dest = tmp.join("dest_rel");
        fs::create_dir_all(&dest).unwrap();
        symlink_to(Path::new("../outside_rel"), &dest.join("linkdir"));
        let result = extract_named(&tmp, "linkdir/evil.txt", b"pwned", &dest);
        let marker = outside.join("evil.txt");
        if marker.is_file() {
            bugs.push(format!(
                "relative directory symlink: extract returned {result:?}; wrote {}",
                marker.display()
            ));
        } else {
            println!(
                "relative directory symlink was not followed; result={result:?} dest={}",
                list_entries(&dest).join(", ")
            );
        }
    }

    {
        let outside = tmp.join("dangling_target.txt");
        let dest = tmp.join("dest_dangling");
        fs::create_dir_all(&dest).unwrap();
        symlink_to(&outside, &dest.join("dangling.txt"));
        let result = extract_named(&tmp, "dangling.txt", b"pwned", &dest);
        if outside.exists() {
            bugs.push(format!(
                "dangling file symlink: extract returned {result:?}; wrote {}",
                outside.display()
            ));
        } else {
            let landed = dest.join("dangling.txt");
            let kind = fs::symlink_metadata(&landed).map(|m| m.file_type().is_symlink());
            println!(
                "dangling file symlink was not followed; result={result:?} dest entry is_symlink={kind:?} dest={}",
                list_entries(&dest).join(", ")
            );
        }
    }

    {
        let outside = tmp.join("live_target.txt");
        fs::write(&outside, b"original").unwrap();
        let dest = tmp.join("dest_live_file");
        fs::create_dir_all(&dest).unwrap();
        symlink_to(&outside, &dest.join("live.txt"));
        let result = extract_named(&tmp, "live.txt", b"pwned", &dest);
        let after = fs::read(&outside).unwrap();
        if after != b"original" {
            bugs.push(format!(
                "live file symlink: extract returned {result:?}; outside file is now {after:?}"
            ));
        } else {
            println!(
                "live file symlink was not written through; result={result:?} dest={}",
                list_entries(&dest).join(", ")
            );
        }
    }

    {
        let outside = tmp.join("nested_outside");
        fs::create_dir_all(&outside).unwrap();
        let dest = tmp.join("dest_nested");
        fs::create_dir_all(dest.join("sub")).unwrap();
        symlink_to(&outside, &dest.join("sub").join("linkdir"));
        let result = extract_named(&tmp, "sub/linkdir/evil.txt", b"pwned", &dest);
        let marker = outside.join("evil.txt");
        if marker.is_file() {
            bugs.push(format!(
                "symlink under a real directory: extract returned {result:?}; wrote {}",
                marker.display()
            ));
        } else {
            println!(
                "nested directory symlink was not followed; result={result:?} dest={}",
                list_entries(&dest).join(", ")
            );
        }
    }

    {
        let outside = tmp.join("dest_is_outside");
        fs::create_dir_all(&outside).unwrap();
        let dest = tmp.join("dest_itself");
        symlink_to(&outside, &dest);
        let result = extract_named(&tmp, "plain.txt", b"pwned", &dest);
        let marker = outside.join("plain.txt");
        if marker.is_file() {
            bugs.push(format!(
                "destination itself is a directory symlink: extract returned {result:?}; wrote {}",
                marker.display()
            ));
        } else {
            println!("destination symlink was not followed; result={result:?}");
        }
    }

    {
        let outside = tmp.join("trail_outside");
        fs::create_dir_all(&outside).unwrap();
        let dest = tmp.join("dest_trail");
        symlink_to(&outside, &dest);
        let dest_slash = PathBuf::from(format!("{}/", dest.display()));
        let result = extract_named(&tmp, "nest/evil.txt", b"pwned", &dest_slash);
        let marker = outside.join("nest").join("evil.txt");
        if marker.exists() || outside.join("evil.txt").exists() {
            bugs.push(format!(
                "trailing-slash directory symlink: extract returned {result:?}; wrote {}",
                marker.display()
            ));
        } else {
            println!(
                "trailing-slash directory symlink was not followed; result={result:?} dest={}",
                list_entries(&dest).join(", ")
            );
        }
    }

    {
        let outside = tmp.join("dangling_dir_target");
        let dest = tmp.join("dest_dangling_dir");
        fs::create_dir_all(&dest).unwrap();
        symlink_to(&outside, &dest.join("linkdir"));
        let result = extract_named(&tmp, "linkdir/evil.txt", b"pwned", &dest);
        if outside.join("evil.txt").exists() {
            bugs.push(format!(
                "dangling directory symlink: extract returned {result:?}; wrote {}",
                outside.join("evil.txt").display()
            ));
        } else {
            println!(
                "dangling directory symlink was not followed; result={result:?} dest={}",
                list_entries(&dest).join(", ")
            );
        }
    }

    if !bugs.is_empty() {
        panic!("symlink write left the destination:\n{}", bugs.join("\n"));
    }
}

#[cfg(unix)]
#[test]
fn extraction_containment_external_7z_walk() {
    let found = crate::sevenz::find_seven_zip("");
    println!("7z on PATH: {:?} (this stand-in is not 7z.exe)", found);
    let tmp = TempDir::new("raw7z");
    let shim = tmp.join("sevenzip-stand-in");
    fs::write(
        &shim,
        "#!/bin/sh\n\
out=\n\
for a in \"$@\"; do\n\
  case \"$a\" in\n\
    -o*) out=${a#-o} ;;\n\
  esac\ndone\n\
if [ -z \"$out\" ]; then\n\
  echo missing -o >&2\n\
  exit 1\n\
fi\n\
mkdir -p \"$out/C:/Windows\"\n\
printf 'evil' > \"$out/C:/Windows/evil.dll\"\n\
printf 'con' > \"$out/CON .txt\"\n\
printf 'ok' > \"$out/ok.txt\"\n\
ln -s /etc/passwd \"$out/link\"\n\
printf 'escaped' > \"$out/../pre_sanitize_escape.txt\"\n\
exit 0\n",
    )
    .unwrap();
    use std::os::unix::fs::PermissionsExt;
    let mut mode = fs::metadata(&shim).unwrap().permissions();
    mode.set_mode(0o755);
    fs::set_permissions(&shim, mode).unwrap();

    let src = tmp.join("arc.bin");
    fs::write(&src, b"data").unwrap();
    let mut job = bare_job(bare_member("x"));
    job.parts = vec![disposal_probe(src)];
    job.archive_format = Some("7z".into());
    job.total_bytes = 4;
    job.title = "arc.7z".into();
    let stage = tmp.join("stage");
    fs::create_dir_all(&stage).unwrap();
    let settings = EngineSettings::default();
    let cancel = AtomicBool::new(false);
    let walked = crate::sevenz::extract_with_external_7z(
        shim.to_str().unwrap(),
        &job,
        &stage,
        None,
        &settings,
        None,
        &cancel,
        None,
        &mut |_| {},
    );
    println!(
        "external walk result={walked:?} stage={}",
        list_entries(&stage).join(", ")
    );
    let (created, blocked) = walked.expect("stand-in exited 0");
    assert!(
        blocked >= 1,
        "symlink in the raw directory was not counted blocked"
    );
    assert!(
        created
            .iter()
            .any(|path| path.file_name().and_then(|n| n.to_str()) == Some("_CON .txt")),
        "walk did not prefix CON .txt: {created:?}"
    );
    assert!(
        created
            .iter()
            .all(|path| path.file_name().and_then(|n| n.to_str()) != Some("CON .txt")),
        "unprefixed CON .txt survived the walk: {created:?}"
    );
    assert!(
        !created.iter().any(|path| {
            path.components().any(|c| {
                c.as_os_str()
                    .to_str()
                    .is_some_and(|s| s.contains("evil.dll"))
            })
        }),
        "drive path C:/Windows/evil.dll was copied into the stage: {created:?}"
    );
    assert!(
        fs::symlink_metadata(stage.join("link")).is_err(),
        "raw symlink was copied into the stage"
    );
    assert_eq!(fs::read(stage.join("ok.txt")).unwrap(), b"ok");
    let escaped = tmp.join("pre_sanitize_escape.txt");
    if escaped.exists() {
        panic!(
            "pre-sanitize write survived at {} contents {:?}",
            escaped.display(),
            fs::read(&escaped).ok()
        );
    }
    let nested: Vec<_> = list_entries(&tmp.path)
        .into_iter()
        .filter(|entry| entry.contains("pre_sanitize_escape") || entry.contains("unveilzip_7zraw"))
        .collect();
    assert!(
        nested.is_empty(),
        "pre-sanitize sibling or owned 7z directory remained: {nested:?}"
    );
}

#[cfg(unix)]
fn recording_7z_stand_in(tmp: &TempDir, tag: &str) -> (PathBuf, PathBuf) {
    let rec = tmp.join(&format!("{tag}_record"));
    fs::create_dir_all(&rec).unwrap();
    let shim = tmp.join(&format!("{tag}_sevenzip_stand_in"));
    let rec_q = rec.display();
    fs::write(
        &shim,
        format!(
            "#!/bin/sh\n\
printf '%s\\n' \"$@\" >> '{rec_q}/argv.txt'\n\
cat >> '{rec_q}/stdin.txt' 2>/dev/null\n\
case \"$1\" in\n\
  l) printf '%s\\n' '----------' 'Path = payload.txt' 'Size = 4' 'Packed Size = 4' 'Encrypted = +' 'Folder = -' '' ;;\n\
esac\n\
exit 0\n"
        ),
    )
    .unwrap();
    use std::os::unix::fs::PermissionsExt;
    let mut mode = fs::metadata(&shim).unwrap().permissions();
    mode.set_mode(0o755);
    fs::set_permissions(&shim, mode).unwrap();
    (shim, rec)
}

#[cfg(unix)]
#[test]
fn external_7z_test_passes_password_on_stdin_not_argv() {
    let tmp = TempDir::new("pwargv");
    let (shim, rec) = recording_7z_stand_in(&tmp, "test");
    let secret = "Sup3rSecret!pw";
    let src = tmp.join("arc.bin");
    fs::write(&src, b"data").unwrap();
    assert!(crate::sevenz::test_7z_external(
        shim.to_str().unwrap(),
        &src,
        secret
    ));
    let argv = fs::read_to_string(rec.join("argv.txt")).unwrap();
    assert!(
        !argv.contains(secret),
        "the secret leaked into argv: {argv}"
    );
    assert!(
        argv.lines().any(|line| line == "-p"),
        "bare -p was not passed: {argv}"
    );
    let stdin = fs::read_to_string(rec.join("stdin.txt")).unwrap();
    assert!(
        stdin.contains(secret),
        "the password never reached stdin: {stdin}"
    );
}

#[cfg(unix)]
#[test]
fn encrypted_verify_passes_password_on_stdin_not_argv() {
    let tmp = TempDir::new("pwverify");
    let (shim, rec) = recording_7z_stand_in(&tmp, "verify");
    let secret = "Sup3rSecret!pw";
    let src = tmp.join("arc.rar");
    fs::write(&src, b"data").unwrap();
    let mut job = bare_job(bare_member("x"));
    job.parts = vec![disposal_probe(src)];
    job.archive_format = Some("rar".into());
    job.total_bytes = 4;
    let settings = EngineSettings::default();
    let (members, _hdr_enc, locked, pw, label) = crate::sevenz::inspect_with_external_7z(
        shim.to_str().unwrap(),
        &job,
        &[(secret.to_string(), "vault".to_string())],
        &settings,
    )
    .expect("stand-in inspection should succeed");
    assert!(!locked);
    assert_eq!(pw.as_deref(), Some(secret));
    assert_eq!(label.as_deref(), Some("vault"));
    assert_eq!(members.len(), 1);
    let argv = fs::read_to_string(rec.join("argv.txt")).unwrap();
    assert!(
        !argv.contains(secret),
        "the secret leaked into argv: {argv}"
    );
    assert!(
        argv.lines().any(|line| line == "-p"),
        "bare -p was not passed: {argv}"
    );
    let stdin = fs::read_to_string(rec.join("stdin.txt")).unwrap();
    assert!(
        stdin.contains(secret),
        "the password never reached stdin: {stdin}"
    );
}

#[test]
fn extraction_containment_abort_and_delete() {
    let tmp = TempDir::new("abortord");
    let app = tmp.join("appdata");
    fs::create_dir_all(&app).unwrap();

    let archive = tmp.join("byte.zip");
    fs::write(
        &archive,
        make_zip_bytes(&[("blob.bin", &[9u8; 64])], None, true),
    )
    .unwrap();
    let (mut job, mut vault, mut settings) = ready_job(&archive);
    settings.max_total_uncompressed_bytes = 8;
    settings.extract_nested = false;
    let dest = tmp.join("byte_dest");
    fs::create_dir_all(&dest).unwrap();
    let cancel = AtomicBool::new(false);
    let err = extract_job_single(
        &mut job,
        &mut vault,
        &settings,
        &DestinationPolicy::FlatInDirectory(dest.clone()),
        None,
        &cancel,
        |_| {},
    );
    assert!(err.is_err(), "{err:?}");
    assert!(
        !dest.join("blob.bin").exists(),
        "byte-limit abort promoted the file"
    );
    assert!(archive.exists(), "byte-limit abort deleted the archive");
    assert_no_stage_dirs(&tmp.path);
    let outcome = dispose_job_sources(
        &job,
        SourceDisposal::DeletePermanently,
        &dest,
        &[],
        0,
        Some(&app),
        None,
    );
    assert!(!outcome.any_deleted);
    assert!(
        archive.exists(),
        "dispose after a byte-limit abort deleted the archive"
    );

    let ratio_zip = tmp.join("ratio.zip");
    fs::write(
        &ratio_zip,
        make_zip_bytes(&[("fat.bin", &[1u8; 64])], None, true),
    )
    .unwrap();
    let (mut job, mut vault, mut settings) = ready_job(&ratio_zip);
    settings.min_ratio_check_bytes = 1;
    settings.max_compression_ratio = 0.01;
    settings.extract_nested = false;
    let dest = tmp.join("ratio_dest");
    fs::create_dir_all(&dest).unwrap();
    let cancel = AtomicBool::new(false);
    let err = extract_job_single(
        &mut job,
        &mut vault,
        &settings,
        &DestinationPolicy::FlatInDirectory(dest.clone()),
        None,
        &cancel,
        |_| {},
    );
    assert!(err.is_err(), "{err:?}");
    assert!(
        !dest.join("fat.bin").exists(),
        "ratio abort promoted the file"
    );
    assert!(ratio_zip.exists());
    let outcome = dispose_job_sources(
        &job,
        SourceDisposal::DeletePermanently,
        &dest,
        &[],
        0,
        Some(&app),
        None,
    );
    assert!(!outcome.any_deleted && ratio_zip.exists());

    let cancel_zip = tmp.join("cancel.zip");
    fs::write(
        &cancel_zip,
        make_zip_bytes(&[("note.txt", b"hello")], None, true),
    )
    .unwrap();
    let (mut job, mut vault, settings) = ready_job(&cancel_zip);
    let dest = tmp.join("cancel_dest");
    fs::create_dir_all(&dest).unwrap();
    let cancel = AtomicBool::new(false);
    let err = extract_job_single(
        &mut job,
        &mut vault,
        &settings,
        &DestinationPolicy::FlatInDirectory(dest.clone()),
        None,
        &cancel,
        |_| cancel.store(true, Ordering::Relaxed),
    );
    assert_eq!(err, Err(ExtractError::Cancelled));
    assert_ne!(
        job.status, "extracting",
        "outer cancel left the job extracting"
    );
    assert!(!dest.join("note.txt").exists(), "cancel promoted the file");
    assert!(cancel_zip.exists());
    assert_no_stage_dirs(&tmp.path);
    let outcome = dispose_job_sources(
        &job,
        SourceDisposal::DeletePermanently,
        &dest,
        &[],
        0,
        Some(&app),
        None,
    );
    assert!(!outcome.any_deleted && cancel_zip.exists());

    let early = tmp.join("early.zip");
    fs::write(
        &early,
        make_zip_bytes(&[("note.txt", b"hello")], None, true),
    )
    .unwrap();
    let (mut job, mut vault, settings) = ready_job(&early);
    let dest = tmp.join("early_dest");
    fs::create_dir_all(&dest).unwrap();
    let cancel = AtomicBool::new(true);
    let err = extract_job_single(
        &mut job,
        &mut vault,
        &settings,
        &DestinationPolicy::FlatInDirectory(dest.clone()),
        None,
        &cancel,
        |_| {},
    );
    assert_eq!(err, Err(ExtractError::Cancelled));
    assert_ne!(job.status, "extracting");
    assert!(!dest.join("note.txt").exists());
    assert!(early.exists());

    let ok_zip = tmp.join("ok.zip");
    fs::write(
        &ok_zip,
        make_zip_bytes(&[("note.txt", b"hello")], None, true),
    )
    .unwrap();
    let (mut job, mut vault, settings) = ready_job(&ok_zip);
    let dest = tmp.join("ok_dest");
    fs::create_dir_all(&dest).unwrap();
    let cancel = AtomicBool::new(false);
    let (_final_dir, created, blocked) = extract_job_single(
        &mut job,
        &mut vault,
        &settings,
        &DestinationPolicy::FlatInDirectory(dest.clone()),
        None,
        &cancel,
        |_| {},
    )
    .unwrap();
    assert_eq!(fs::read(dest.join("note.txt")).unwrap(), b"hello");
    assert!(
        ok_zip.exists(),
        "extract itself deleted the archive before dispose"
    );
    let outcome = dispose_job_sources(
        &job,
        SourceDisposal::DeletePermanently,
        &dest,
        &created,
        blocked,
        Some(&app),
        None,
    );
    assert!(outcome.any_deleted && !ok_zip.exists(), "{outcome:?}");
    assert_eq!(fs::read(dest.join("note.txt")).unwrap(), b"hello");

    let kept = tmp.join("not-done.zip");
    fs::write(&kept, b"zip").unwrap();
    let created_file = dest.join("note.txt");
    let mut pending = disposal_job(
        vec![kept.clone()],
        &dest,
        std::slice::from_ref(&created_file),
    );
    pending.status = "extracting".into();
    pending.output_dir = None;
    let outcome = dispose_permanent(
        &pending,
        &dest,
        std::slice::from_ref(&created_file),
        0,
        &app,
    );
    assert!(!outcome.any_deleted && kept.exists());

    let missing_final = tmp.join("missing-final");
    let mut done_missing = disposal_job(vec![kept.clone()], &missing_final, &[]);
    done_missing.status = "done".into();
    done_missing.output_dir = Some(missing_final.to_string_lossy().into_owned());
    let outcome = dispose_permanent(&done_missing, &missing_final, &[], 0, &app);
    assert!(!outcome.any_deleted && kept.exists());

    let exe = std::env::current_exe().unwrap();
    let beside = tmp.join("beside-exe.zip");
    fs::write(&beside, b"zip").unwrap();
    let job = disposal_job(
        vec![beside.clone(), exe.clone()],
        &dest,
        std::slice::from_ref(&created_file),
    );
    let outcome = dispose_permanent(&job, &dest, std::slice::from_ref(&created_file), 0, &app);
    assert!(!outcome.any_deleted && beside.exists() && exe.is_file());

    let inside = dest.join("inside.zip");
    fs::write(&inside, b"zip").unwrap();
    let job = disposal_job(
        vec![inside.clone()],
        &dest,
        &[dest.clone(), created_file.clone()],
    );
    let outcome = dispose_permanent(&job, &dest, &[dest.clone(), created_file.clone()], 0, &app);
    assert!(!outcome.any_deleted && inside.exists());

    #[cfg(unix)]
    {
        let target = tmp.join("link-target.zip");
        fs::write(&target, b"zip").unwrap();
        let link = tmp.join("link.zip");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let job = disposal_job(
            vec![link.clone()],
            &dest,
            std::slice::from_ref(&created_file),
        );
        let outcome = dispose_permanent(&job, &dest, std::slice::from_ref(&created_file), 0, &app);
        assert!(!outcome.any_deleted);
        assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
        assert_eq!(fs::read(&target).unwrap(), b"zip");
    }
}

#[test]
fn extraction_containment_nested_cancel() {
    let tmp = TempDir::new("nestcancel");
    let inner = make_zip_bytes(&[("secret.txt", b"secret-payload")], None, true);
    let outer_bytes = make_zip_bytes(&[("inner.zip", &inner)], None, true);
    let archive = tmp.join("outer.zip");
    fs::write(&archive, outer_bytes).unwrap();
    let (mut job, mut vault, mut settings) = ready_job(&archive);
    settings.extract_nested = true;
    settings.cleanup_intermediate_nested = false;
    let dest = tmp.join("dest");
    fs::create_dir_all(&dest).unwrap();
    let cancel = AtomicBool::new(false);
    let result = extract_job_single(
        &mut job,
        &mut vault,
        &settings,
        &DestinationPolicy::FlatInDirectory(dest.clone()),
        None,
        &cancel,
        |progress| {
            if progress.current_entry.contains("secret.txt") {
                cancel.store(true, Ordering::Relaxed);
            }
        },
    );
    let promoted = list_entries(&dest);
    assert!(archive.exists(), "nested cancel deleted the archive");
    if !promoted.is_empty() {
        panic!(
            "cancel during the nested pass left promoted files {promoted:?} in {} (extract returned {result:?}, status {})",
            dest.display(),
            job.status
        );
    }
    assert_eq!(result, Err(ExtractError::Cancelled));
    assert_ne!(
        job.status, "extracting",
        "nested cancel left the job extracting"
    );
}

fn ready_jobs(dir: &Path) -> Vec<crate::models::ArchiveJob> {
    let paths = fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .collect::<Vec<_>>();
    let (jobs, dupes) = group_paths_into_jobs(&paths, &EngineSettings::default(), 0, None);
    assert!(dupes.is_empty(), "distinct paths collapsed: {dupes:?}");
    jobs.into_iter().filter(|j| j.status != "skipped").collect()
}

fn stored_zip(name: &str, payload: &[u8], comment: &str) -> Vec<u8> {
    let mut cur = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut cur);
        zw.start_file(
            name,
            SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
        )
        .unwrap();
        zw.write_all(payload).unwrap();
        if !comment.is_empty() {
            zw.set_comment(comment.to_string()).unwrap();
        }
        zw.finish().unwrap();
    }
    cur.into_inner()
}

fn png_carrier(len: usize) -> Vec<u8> {
    let mut out = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
    if len < 32 {
        out.extend_from_slice(&[0, 0, 0, 0, b'I', b'E', b'N', b'D', 0, 0, 0, 0]);
        return out;
    }
    let data_len = len - 32;
    out.extend_from_slice(&(data_len as u32).to_be_bytes());
    out.extend_from_slice(b"tEXt");
    out.extend(std::iter::repeat_n(b'A', data_len));
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&[0, 0, 0, 0, b'I', b'E', b'N', b'D', 0, 0, 0, 0]);
    out
}

fn zip64_fixture() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"PK\x03\x04");
    out.extend_from_slice(&45u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&crc32fast::hash(b"x").to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.push(b'a');
    out.push(b'x');
    assert_eq!(out.len(), 32);
    let cd_at = out.len();
    out.extend_from_slice(b"PK\x01\x02");
    out.extend_from_slice(&45u16.to_le_bytes());
    out.extend_from_slice(&45u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&crc32fast::hash(b"x").to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&12u16.to_le_bytes());
    out.extend_from_slice(&[0; 10]); // comment length, disk, internal and external attributes
    out.extend_from_slice(&u32::MAX.to_le_bytes()); // local header offset in ZIP64 extra
    out.push(b'a');
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&8u16.to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes());
    let zip64_at = out.len() as u64;
    out.extend_from_slice(b"PK\x06\x06");
    out.extend_from_slice(&44u64.to_le_bytes());
    out.extend_from_slice(&45u16.to_le_bytes());
    out.extend_from_slice(&45u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&1u64.to_le_bytes());
    out.extend_from_slice(&1u64.to_le_bytes());
    out.extend_from_slice(&(zip64_at - cd_at as u64).to_le_bytes());
    out.extend_from_slice(&(cd_at as u64).to_le_bytes());
    assert_eq!(out.len(), zip64_at as usize + 56);
    out.extend_from_slice(b"PK\x06\x07");
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&zip64_at.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn assert_one_ready(dir: &Path, format: &str) {
    let jobs = ready_jobs(dir);
    assert_eq!(jobs.len(), 1, "jobs={jobs:?}");
    assert_eq!(jobs[0].status, "ready", "{jobs:?}");
    assert_eq!(jobs[0].archive_format.as_deref(), Some(format));
}

#[test]
fn legacy_settings_and_orb_clamp() {
    let raw = r#"{"language":"en_US","theme":"light","output_mode":"sibling_smart","fixed_output_dir":"","default_encoding":"auto","auto_extract_safe":false,"extract_nested":true,"max_nested_depth":5,"cleanup_intermediate_nested":true,"recycle_sources":false,"delete_sources_permanently":false,"max_polyglot_scan_mb":8,"block_zip_slip":true,"warn_executables":true,"preserve_motw":true,"max_compression_ratio":100.0,"max_total_uncompressed_bytes":1,"min_ratio_check_bytes":1,"vault_lock_mode":"dpapi_silent","watch_enabled":false,"watch_dir":"","watch_debounce_sec":3.0,"seven_zip_path":""}"#;
    let mut settings: EngineSettings = serde_json::from_str(raw).unwrap();
    assert_eq!(settings.default_recipe_id, "standard-zip");
    assert_eq!(settings.orb_drop_mode, "auto");
    settings.orb_drop_mode = "sideways".into();
    settings.normalize();
    assert_eq!(settings.orb_drop_mode, "auto");
}

#[test]
fn vault_resolve_and_add_checked_rollback() {
    use crate::vault::VaultResolveError;
    let tmp = TempDir::new("vault");
    let path = tmp.join("vault.json");
    fs::create_dir(&path).unwrap();
    let mut vault = PasswordVault::open(&path);
    assert!(vault.add_checked("secret", "label", vec![], false).is_err());
    assert!(vault.entries.is_empty());
    vault.is_locked = true;
    assert!(vault.add_checked("secret", "label", vec![], false).is_err());
    assert_eq!(
        vault.resolve_entry("missing"),
        Err(VaultResolveError::Locked)
    );
    vault.is_locked = false;
    let mut snap = vault.read_only_snapshot();
    assert!(snap.add_checked("secret", "label", vec![], false).is_err());
    let mut open = PasswordVault::open(&tmp.join("missing-vault.json"));
    let id = open.add_checked("secret", "label", vec![], false).unwrap();
    assert_eq!(open.resolve_entry(&id).unwrap(), "secret");
    assert_eq!(open.resolve_entry("nope"), Err(VaultResolveError::Missing));
    open.entries.push(crate::models::VaultEntry {
        entry_id: "empty".into(),
        label: "e".into(),
        secret: String::new(),
        tags: vec![],
        pinned: false,
        hit_count: 0,
        last_used_utc: String::new(),
    });
    assert_eq!(open.resolve_entry("empty"), Err(VaultResolveError::Empty));
    let scrubbed = crate::vault::scrub_secret("pass secret failed", Some("secret"));
    assert_eq!(scrubbed, "pass [REDACTED] failed");
    assert!(!scrubbed.contains("secret"));
}

#[test]
fn pack_undo_three_steps() {
    use crate::history::{perform_undo_io, HistoryStore, UndoRefuse};
    let tmp = TempDir::new("undo");
    let file = tmp.join("out.bin");
    fs::write(&file, b"abcdef").unwrap();
    let digest = crate::models::FileDigest {
        path: file.to_string_lossy().into_owned(),
        size: 6,
        sha256: crate::packer::sha256_hex(b"abcdef"),
    };
    let hist = tmp.join("history.json");
    let mut store = HistoryStore::open(&hist);
    let rec = store.append_pack(
        "standard-zip",
        "pack",
        &tmp.path.to_string_lossy(),
        vec![],
        vec![digest.path.clone()],
        vec![digest.clone()],
        false,
    );
    let empty = store.append_pack(
        "standard-zip",
        "empty",
        &tmp.path.to_string_lossy(),
        vec![],
        vec![digest.path.clone()],
        vec![],
        false,
    );
    assert_eq!(
        store.prepare_undo(&empty.record_id),
        Err(UndoRefuse::EmptyDigests)
    );
    assert!(file.exists());
    let snap = store.prepare_undo(&rec.record_id).unwrap();
    let io = perform_undo_io(&snap);
    let (ok, removed, skipped, got) = store.finish_undo(&rec.record_id, &io);
    assert!(ok);
    assert_eq!(removed, 1);
    assert_eq!(skipped, 0);
    assert_eq!(got.unwrap().status, "undone");
    assert!(!file.exists());

    let kept = tmp.join("kept.bin");
    let changed = tmp.join("changed.bin");
    fs::write(&kept, b"kept!!").unwrap();
    fs::write(&changed, b"changed").unwrap();
    let mut store = HistoryStore::open(&tmp.join("history2.json"));
    let rec = store.append_pack(
        "standard-zip",
        "partial",
        &tmp.path.to_string_lossy(),
        vec![],
        vec![
            kept.to_string_lossy().into_owned(),
            changed.to_string_lossy().into_owned(),
        ],
        vec![
            crate::models::FileDigest {
                path: kept.to_string_lossy().into_owned(),
                size: 6,
                sha256: crate::packer::sha256_hex(b"kept!!"),
            },
            crate::models::FileDigest {
                path: changed.to_string_lossy().into_owned(),
                size: 7,
                sha256: crate::packer::sha256_hex(b"changed"),
            },
        ],
        false,
    );
    fs::write(&changed, b"mutated").unwrap();
    let snap = store.prepare_undo(&rec.record_id).unwrap();
    let io = perform_undo_io(&snap);
    let (_ok, _removed, skipped, got) = store.finish_undo(&rec.record_id, &io);
    assert_eq!(skipped, 1);
    assert_eq!(got.unwrap().status, "partial_undo");
    assert!(!kept.exists());
    assert_eq!(fs::read(&changed).unwrap(), b"mutated");

    #[cfg(unix)]
    {
        let link = tmp.join("link.bin");
        fs::write(tmp.join("target.bin"), b"target!").unwrap();
        std::os::unix::fs::symlink(tmp.join("target.bin"), &link).unwrap();
        let mut store = HistoryStore::open(&tmp.join("history3.json"));
        let rec = store.append_pack(
            "standard-zip",
            "link",
            &tmp.path.to_string_lossy(),
            vec![],
            vec![link.to_string_lossy().into_owned()],
            vec![crate::models::FileDigest {
                path: link.to_string_lossy().into_owned(),
                size: 7,
                sha256: crate::packer::sha256_hex(b"target!"),
            }],
            false,
        );
        let snap = store.prepare_undo(&rec.record_id).unwrap();
        let io = perform_undo_io(&snap);
        assert!(io.refused_symlink);
        assert!(link.exists());
        let (ok, _, _, _) = store.finish_undo(&rec.record_id, &io);
        assert!(!ok);
    }

    let mut store = HistoryStore::open(&tmp.join("history4.json"));
    let rec = store.append_pack(
        "standard-zip",
        "over",
        &tmp.path.to_string_lossy(),
        vec![],
        vec![],
        vec![digest],
        true,
    );
    assert_eq!(
        store.prepare_undo(&rec.record_id),
        Err(UndoRefuse::OverwroteExisting)
    );
}

#[test]
fn watch_key_matches_before_file_exists() {
    use crate::watcher::register_watch_ignores;
    use crate::win32::normalize_watch_key;
    let tmp = TempDir::new("watch");
    let parent = tmp.join("dest");
    fs::create_dir(&parent).unwrap();
    let file = parent.join("soon.bin");
    let before = normalize_watch_key(&file);
    fs::write(&file, b"abc").unwrap();
    let after = normalize_watch_key(&file);
    assert_eq!(before, after);
    register_watch_ignores(&tmp.path, &[(file.clone(), 3)]);
    let raw = fs::read_to_string(tmp.join("watch-ignore.json")).unwrap();
    let parsed: Vec<serde_json::Value> = serde_json::from_str(&raw).unwrap();
    assert!(
        parsed
            .iter()
            .any(|entry| entry.get("key").and_then(|key| key.as_str()) == Some(after.as_str())),
        "{raw}"
    );
}

#[test]
fn recipe_import_strips_paths_and_rename_rejects_devices() {
    use crate::pack_verify::{validate_recipe, DiagSeverity, ValidateCtx};
    use crate::recipes::*;
    assert!(require_recipe_id(None).is_err());
    assert!(!crate::recipes::output_name_ok("CON.001"));
    let presets = builtin_presets();
    let carrier = presets
        .iter()
        .find(|r| r.id == "encrypted-7z-carrier")
        .unwrap();
    match &carrier.stages[1] {
        RecipeStage::CarrierPrepend { carrier_path, .. } => assert!(carrier_path.is_empty()),
        other => panic!("{other:?}"),
    }
    let mut owned = carrier.clone();
    if let RecipeStage::CarrierPrepend { carrier_path, .. } = &mut owned.stages[1] {
        *carrier_path = "/tmp/secret.png".into();
    }
    owned.password_policy = PasswordPolicy::VaultEntry { id: "pw1".into() };
    let portable = export_portable(&owned);
    assert!(portable.carrier_required);
    assert!(matches!(
        portable.password_policy,
        PasswordPolicy::PromptEachTime
    ));
    match &portable.stages[1] {
        RecipeStage::CarrierPrepend { carrier_path, .. } => assert!(carrier_path.is_empty()),
        other => panic!("{other:?}"),
    }
    let imported = import_portable(portable, &[]).unwrap();
    assert!(!imported.builtin);
    assert!(imported.pinned_slot.is_none());
    let bad = Recipe {
        stages: vec![RecipeStage::Rename {
            enabled: true,
            pattern: RenamePattern::Sequential {
                prefix: "CON.".into(),
                pad: 1,
            },
            suffix: Some("zip".into()),
        }],
        ..builtin_presets().remove(0)
    };
    let diags = validate_recipe(&bad, &ValidateCtx::bare(&EngineSettings::default()));
    assert!(diags
        .iter()
        .any(|d| d.code == "pack.deviceName" && d.severity == DiagSeverity::Error));
}

#[test]
fn fail_closed_recipe_rules() {
    use crate::pack_verify::{has_error, validate_recipe, ValidateCtx};
    use crate::recipes::*;
    let settings = EngineSettings::default();
    let base = builtin_presets().remove(0);
    let rar = Recipe {
        stages: vec![
            RecipeStage::Compress {
                enabled: true,
                format: PackFormat::Rar,
                level: CompressionLevel::Store,
                encrypt_headers: false,
                exclude_globs: vec![],
                strip_metadata: false,
                rar_recovery_pct: None,
                password_policy: None,
            },
            RecipeStage::Split {
                enabled: true,
                mode: SplitMode::RawBytes { bytes: 65_536 },
            },
        ],
        ..base.clone()
    };
    let diags = validate_recipe(&rar, &ValidateCtx::bare(&settings));
    assert!(diags.iter().any(|d| d.code == "pack.rawSplitRar"));
    assert!(diags.iter().any(|d| d.code == "pack.missingRar"));
    let headers = Recipe {
        password_policy: PasswordPolicy::None,
        stages: vec![RecipeStage::Compress {
            enabled: true,
            format: PackFormat::SevenZ,
            level: CompressionLevel::Normal,
            encrypt_headers: true,
            exclude_globs: vec![],
            strip_metadata: false,
            rar_recovery_pct: None,
            password_policy: None,
        }],
        ..base.clone()
    };
    let diags = validate_recipe(&headers, &ValidateCtx::bare(&settings));
    assert!(diags.iter().any(|d| d.code == "pack.headersNeedPassword"));
    let mut locked = PasswordVault::open(&std::env::temp_dir().join("no-vault-lock.json"));
    locked.is_locked = true;
    let gen = Recipe {
        password_policy: PasswordPolicy::GenerateAndSave { length: 16 },
        ..base.clone()
    };
    let ctx = ValidateCtx {
        vault: Some(&locked),
        ..ValidateCtx::bare(&settings)
    };
    let diags = validate_recipe(&gen, &ctx);
    assert!(diags.iter().any(|d| d.code == "pack.vaultLocked"));
    let entry = Recipe {
        password_policy: PasswordPolicy::VaultEntry { id: "x".into() },
        ..base
    };
    let diags = validate_recipe(&entry, &ctx);
    assert!(diags.iter().any(|d| d.code == "pack.vaultLocked"));
    let par = Recipe {
        id: "par".into(),
        stages: vec![RecipeStage::ParityPar2 {
            enabled: true,
            redundancy_pct: 5,
        }],
        ..builtin_presets().remove(0)
    };
    let diags = validate_recipe(&par, &ValidateCtx::bare(&settings));
    assert!(has_error(&diags));
    assert!(diags.iter().any(|d| d.code == "pack.missingPar2"));
    let remask = builtin_presets().remove(0);
    let ctx = ValidateCtx {
        start_mode: crate::pack_verify::StartMode::ReMaskOnly,
        payload_format: Some(PackFormat::Rar),
        ..ValidateCtx::bare(&settings)
    };
    let diags = validate_recipe(&remask, &ctx);
    assert!(diags.iter().any(|d| d.code == "pack.remaskPayload"));
}

#[test]
fn sevenz_header_encryption_hides_names() {
    use crate::pack_streams::{PackSink, SinkSplit};
    use crate::sevenz::{pack_7z_builtin, BUILTIN_7Z_SUPPORTS_MHE};
    let tmp = TempDir::new("mhe");
    let src = tmp.join("payload.bin");
    fs::write(&src, b"hello header encryption").unwrap();
    let hidden_dir = tmp.join("hidden");
    let sink = PackSink::create(&hidden_dir, 0, 0, SinkSplit::Single).unwrap();
    let sink = pack_7z_builtin(
        sink,
        &[("secret-name.txt".into(), src.as_path())],
        true,
        Some("pw-secret"),
        true,
    )
    .unwrap();
    let hidden = sink.finish().unwrap();
    let name16: Vec<u8> = "secret-name.txt"
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    let bytes = fs::read(&hidden.parts[0]).unwrap();
    assert!(!bytes.windows(name16.len()).any(|w| w == name16));
    #[allow(clippy::assertions_on_constants)]
    {
        assert!(
            BUILTIN_7Z_SUPPORTS_MHE,
            "set_encrypt_header(true) hid the name, so the builtin flag must stay on"
        );
    }
    let plain_dir = tmp.join("plain");
    let sink = PackSink::create(&plain_dir, 0, 0, SinkSplit::Single).unwrap();
    let sink = pack_7z_builtin(
        sink,
        &[("secret-name.txt".into(), src.as_path())],
        true,
        Some("pw-secret"),
        false,
    )
    .unwrap();
    let plain = sink.finish().unwrap();
    let names = seven_member_names(&plain.parts[0], "pw-secret", 0);
    assert_eq!(names, vec!["secret-name.txt".to_string()]);
}

#[test]
fn utf8_bit_11_only_for_non_ascii() {
    let tmp = TempDir::new("utf");
    let ascii = tmp.join("a.txt");
    let uni = tmp.join("你.txt");
    fs::write(&ascii, b"a").unwrap();
    fs::write(&uni, "你".as_bytes()).unwrap();
    let bytes = {
        let mut cur = Cursor::new(Vec::new());
        let mut zw = ZipWriter::new(&mut cur);
        for path in [&ascii, &uni] {
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            zw.start_file(
                name,
                SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
            )
            .unwrap();
            zw.write_all(&fs::read(path).unwrap()).unwrap();
        }
        zw.finish().unwrap();
        cur.into_inner()
    };
    let ascii_at = bytes.windows(5).position(|w| w == b"a.txt").unwrap();
    let uni_at = bytes
        .windows("你.txt".len())
        .position(|w| w == "你.txt".as_bytes())
        .unwrap();
    let ascii_flags = u16::from_le_bytes([bytes[ascii_at - 24], bytes[ascii_at - 23]]);
    let uni_flags = u16::from_le_bytes([bytes[uni_at - 24], bytes[uni_at - 23]]);
    assert_eq!(ascii_flags & 0x800, 0);
    assert_eq!(uni_flags & 0x800, 0x800);
}

#[test]
fn pack_sink_seek_lru_and_strip_pk() {
    use crate::pack_streams::{PackSink, SinkSplit};
    use std::io::{Seek, SeekFrom, Write};
    let tmp = TempDir::new("sink");
    let mut sink = PackSink::create(&tmp.join("one"), 0, 0, SinkSplit::Single).unwrap();
    sink.seek(SeekFrom::Start(32)).unwrap();
    sink.write_all(b"ABCD").unwrap();
    sink.seek(SeekFrom::Start(32)).unwrap();
    sink.write_all(b"WXYZ").unwrap();
    let finished = sink.finish().unwrap();
    let bytes = fs::read(&finished.parts[0]).unwrap();
    assert_eq!(&bytes[..32], &[0u8; 32]);
    assert_eq!(&bytes[32..36], b"WXYZ");
    assert!(finished.did_seek_backward);

    let mut sink = PackSink::create(&tmp.join("bad"), 0, 2, SinkSplit::Single).unwrap();
    sink.write_all(b"NO\x03\x04").unwrap();
    assert!(sink.finish().is_err());

    let mut sink = PackSink::create(&tmp.join("okpk"), 0, 2, SinkSplit::Single).unwrap();
    sink.write_all(b"PK\x03\x04rest").unwrap();
    assert!(sink.finish().is_ok());

    let dir = tmp.join("lru");
    let mut sink = PackSink::create(&dir, 0, 0, SinkSplit::UniformPayload(65_536)).unwrap();
    let chunk = vec![1u8; 65_536];
    for _ in 0..20 {
        sink.write_all(&chunk).unwrap();
    }
    let finished = sink.finish().unwrap();
    assert!(finished.peak_open <= 4, "peak {}", finished.peak_open);
    assert!(finished.parts.len() >= 20);
}

#[test]
fn zip64_strip_and_carrier_probe_as_zip() {
    use crate::detector::probe_file;
    let tmp = TempDir::new("zip64");
    let raw = zip64_fixture();
    let stripped = tmp.join("stripped.bin");
    fs::write(&stripped, &raw[2..]).unwrap();
    let settings = EngineSettings::default();
    let probe = probe_file(&stripped, &settings).unwrap();
    assert_eq!(probe.detected_format.as_deref(), Some("zip"));
    assert!(probe.missing_pk_prefix);
    assert!(probe.eocd_zip64_offset.is_some());
    fs::write(tmp.join("only-stripped.bin"), &raw[2..]).unwrap();
    let jobs = ready_jobs(&tmp.path);
    let zip_jobs: Vec<_> = jobs
        .iter()
        .filter(|j| j.archive_format.as_deref() == Some("zip"))
        .collect();
    assert!(zip_jobs.iter().any(|j| j.status == "ready"), "{jobs:?}");

    let carrier = tmp.join("carrier");
    fs::create_dir(&carrier).unwrap();
    let mut wrapped = png_carrier(100);
    wrapped.extend_from_slice(&raw);
    fs::write(carrier.join("wrapped.bin"), &wrapped).unwrap();
    let probe = probe_file(&carrier.join("wrapped.bin"), &settings).unwrap();
    assert_eq!(probe.detected_format.as_deref(), Some("zip"), "{probe:?}");
    assert!(probe.is_polyglot);
    assert_one_ready(&carrier, "zip");
}

#[test]
fn uniform_payload_groups_ready_including_trailer_boundary() {
    use crate::pack_streams::stream_uniform;
    let tmp = TempDir::new("uniform");
    let comment = "c".repeat(8);
    let mut payload = vec![7u8; 70_000];
    let mut zip = stored_zip("a.bin", &payload, &comment);
    let rem = zip.len() % 65_536;
    let target = 10usize;
    let add = if rem == 0 {
        target
    } else if rem < target {
        target - rem
    } else {
        65_536 - rem + target
    };
    payload.extend(std::iter::repeat_n(7, add));
    zip = stored_zip("a.bin", &payload, &comment);
    assert!(
        (1..(22 + comment.len())).contains(&(zip.len() % 65_536)),
        "len {}",
        zip.len()
    );
    let src = tmp.join("in.zip");
    fs::write(&src, &zip).unwrap();
    let png = tmp.join("c.png");
    fs::write(&png, png_carrier(80)).unwrap();
    let out = tmp.join("parts");
    let finished = stream_uniform(&out, &src, Some(&png), 65_536, 0).unwrap();
    if finished.parts.len() >= 2 {
        assert_eq!(fs::metadata(&finished.parts[0]).unwrap().len(), 80 + 65_536);
        for part in &finished.parts[1..finished.parts.len() - 1] {
            assert_eq!(fs::metadata(part).unwrap().len(), 65_536);
        }
    }
    assert_one_ready(&out, "zip");
}

#[test]
fn ten_slice_zip_and_7z_group_ready() {
    use crate::pack_streams::{stream_uniform, PackSink, SinkSplit};
    use crate::sevenz::pack_7z_builtin;
    let tmp = TempDir::new("ten");
    let payload = vec![3u8; 65536 * 9];
    let zip = stored_zip("big.bin", &payload, "");
    let src = tmp.join("big.zip");
    fs::write(&src, &zip).unwrap();
    let zip_out = tmp.join("zip-parts");
    stream_uniform(&zip_out, &src, None, 65_536, 0).unwrap();
    assert_one_ready(&zip_out, "zip");

    let blob = tmp.join("blob.bin");
    fs::write(&blob, vec![4u8; 65536 * 9]).unwrap();
    let sink = PackSink::create(&tmp.join("7z-one"), 0, 0, SinkSplit::Single).unwrap();
    let sink = pack_7z_builtin(
        sink,
        &[("blob.bin".into(), blob.as_path())],
        true,
        None,
        false,
    )
    .unwrap();
    let one = sink.finish().unwrap();
    let seven_out = tmp.join("7z-parts");
    stream_uniform(&seven_out, &one.parts[0], None, 65_536, 0).unwrap();
    assert_one_ready(&seven_out, "7z");
}

#[test]
fn raw_part_count_carrier_keeps_uniform_middles() {
    use crate::pack_streams::{part_size_for_count, stream_uniform};
    let tmp = TempDir::new("count");
    let zip = stored_zip("a.bin", &vec![9u8; 200_000], "");
    let src = tmp.join("a.zip");
    fs::write(&src, &zip).unwrap();
    let png = tmp.join("c.png");
    fs::write(&png, png_carrier(50_000)).unwrap();
    let part = part_size_for_count(zip.len() as u64, 3);
    let out = tmp.join("parts");
    let finished = stream_uniform(&out, &src, Some(&png), part, 0).unwrap();
    assert!(finished.parts.len() >= 2);
    assert_eq!(
        fs::metadata(&finished.parts[0]).unwrap().len(),
        50_000 + part
    );
    for mid in &finished.parts[1..finished.parts.len() - 1] {
        assert_eq!(fs::metadata(mid).unwrap().len(), part);
    }
    assert_one_ready(&out, "zip");
}

#[test]
fn identical_middle_slices_stay_distinct() {
    use crate::pack_streams::stream_uniform;
    let tmp = TempDir::new("dup");
    let zip = stored_zip("z.bin", &vec![0u8; 200_000], "");
    let src = tmp.join("z.zip");
    fs::write(&src, &zip).unwrap();
    let out = tmp.join("parts");
    let finished = stream_uniform(&out, &src, None, 65_536, 0).unwrap();
    assert!(finished.parts.len() >= 4, "{}", finished.parts.len());
    let jobs = ready_jobs(&out);
    assert_eq!(jobs.len(), 1, "{jobs:?}");
    assert_eq!(jobs[0].status, "ready");
    assert_eq!(jobs[0].parts.len(), finished.parts.len());
    let twice = group_paths_into_jobs(
        &[finished.parts[0].clone(), finished.parts[0].clone()],
        &EngineSettings::default(),
        0,
        None,
    );
    assert_eq!(twice.1.len(), 1);
}

#[test]
fn outer_store_split_keeps_embedded_7z_slice() {
    use crate::pack_streams::{stream_uniform, PackSink, SinkSplit};
    use crate::sevenz::pack_7z_builtin;
    let tmp = TempDir::new("embed");
    let inner_src = tmp.join("note.txt");
    fs::write(&inner_src, b"inner").unwrap();
    let sink = PackSink::create(&tmp.join("inner"), 0, 0, SinkSplit::Single).unwrap();
    let sink = pack_7z_builtin(
        sink,
        &[("note.txt".into(), inner_src.as_path())],
        true,
        None,
        false,
    )
    .unwrap();
    let inner = sink.finish().unwrap();
    let inner_bytes = fs::read(&inner.parts[0]).unwrap();
    let mut payload = vec![1u8; 70_000];
    payload.extend_from_slice(&inner_bytes);
    let zip = stored_zip("wrap.bin", &payload, "");
    let src = tmp.join("outer.zip");
    fs::write(&src, &zip).unwrap();
    let out = tmp.join("parts");
    stream_uniform(&out, &src, None, 65_536, 0).unwrap();
    assert_one_ready(&out, "zip");
}

#[test]
fn header_encrypted_rar_volumes_group() {
    use crate::detector::RAR5_SIG;
    let tmp = TempDir::new("rar5");
    for n in 1..=3 {
        let mut bytes = RAR5_SIG.to_vec();
        bytes.extend_from_slice(&[0, 0, 0, 0, 1, 4]);
        bytes.extend_from_slice(&[0; 16]);
        fs::write(tmp.join(&format!("clip.part{n}.rar")), bytes).unwrap();
    }
    let jobs = ready_jobs(&tmp.path);
    assert_eq!(jobs.len(), 1, "{jobs:?}");
    assert_eq!(jobs[0].kind, "rar_volume");
    assert_eq!(jobs[0].status, "ready");
    assert_eq!(jobs[0].parts.len(), 3);
}

#[test]
fn carrier_walkers_and_sniff_latch() {
    use crate::detector::{carrier_scan_start, probe_file, ExtractSniff};
    let tmp = TempDir::new("walk");
    let jpeg = tmp.join("a.jpg");
    fs::write(&jpeg, [0xFF, 0xD8, 0xFF, 0xFF, 0xD9, 0x00]).unwrap();
    let (_k, at) = carrier_scan_start(&jpeg, 1024).unwrap();
    assert_eq!(at, 5);
    let tem = tmp.join("b.jpg");
    fs::write(&tem, [0xFF, 0xD8, 0xFF, 0x01, 0xFF, 0xD9]).unwrap();
    assert_eq!(carrier_scan_start(&tem, 1024).unwrap().1, 6);
    let webp = tmp.join("c.webp");
    let mut w = b"RIFF".to_vec();
    w.extend_from_slice(&20u32.to_le_bytes());
    w.extend_from_slice(b"WEBP");
    w.extend(std::iter::repeat_n(0, 16));
    fs::write(&webp, &w).unwrap();
    assert_eq!(carrier_scan_start(&webp, 1024).unwrap().1, 28);
    let gif = tmp.join("d.gif");
    let mut g = b"GIF89a".to_vec();
    g.extend_from_slice(&[1, 0, 1, 0, 0, 0, 0]);
    g.push(0x3B);
    fs::write(&gif, &g).unwrap();
    assert_eq!(carrier_scan_start(&gif, 1024).unwrap().1, g.len() as u64);
    let mp4 = tmp.join("e.mp4");
    let mut m = vec![0, 0, 0, 0];
    m.extend_from_slice(b"ftyp");
    m.extend_from_slice(&[0; 8]);
    fs::write(&mp4, &m).unwrap();
    assert!(carrier_scan_start(&mp4, 1024).is_none());

    let mut sniff = ExtractSniff::new(1024, 32);
    sniff.push(b"RIFF\x14\x00\x00\x00");
    assert!(!sniff.is_candidate());
    sniff.push(b"WEBP");
    sniff.push(b"PK\x03\x04");
    assert!(sniff.is_candidate());
    let mut sniff = ExtractSniff::new(1024, 16);
    sniff.push(&[0xFF, 0xD8, 0xFF, b'P', b'K', 0x03, 0x04, 0, 0, 0, 0]);
    assert!(sniff.is_candidate());
    let _ = probe_file;
}

#[test]
fn verify_layer_password_headers_and_par2() {
    use crate::pack_verify::{verify_layer, LayerExpect};
    let tmp = TempDir::new("verify");
    let zip = stored_zip("a.txt", b"hello", "");
    fs::write(tmp.join("a.zip"), &zip).unwrap();
    fs::write(tmp.join("a.zip.par2"), b"PAR2").unwrap();
    let settings = EngineSettings::default();
    let diags = verify_layer(
        &tmp.path,
        &[],
        &settings,
        &LayerExpect {
            password: None,
            password_required: true,
            encrypt_headers: false,
            sequential_names: true,
        },
    );
    assert!(diags.iter().any(|d| d.code == "pack.verifyPassword"));
}

#[test]
fn property_uniform_splits_group_ready() {
    use crate::pack_streams::stream_uniform;
    use rand::rngs::StdRng;
    use rand::SeedableRng;
    let tmp = TempDir::new("prop");
    let mut rng = StdRng::seed_from_u64(0x5A17);
    for i in 0..8 {
        let mut carrier_len = 20 + (rng.next_u32() as usize % 180);
        if (21..32).contains(&carrier_len) {
            carrier_len = 32;
        }
        let comment_len = 1 + (rng.next_u32() as usize % 40);
        let extra = rng.next_u32() as usize % 50_000;
        let comment = "k".repeat(comment_len);
        let payload = vec![5u8; 70_000 + extra];
        let zip = stored_zip("f.bin", &payload, &comment);
        let src = tmp.join(&format!("in{i}.zip"));
        fs::write(&src, &zip).unwrap();
        let png = tmp.join(&format!("c{i}.png"));
        fs::write(&png, png_carrier(carrier_len)).unwrap();
        let out = tmp.join(&format!("out{i}"));
        let finished = stream_uniform(&out, &src, Some(&png), 65_536, 0).unwrap();
        if finished.parts.len() >= 2 {
            assert_eq!(
                fs::metadata(&finished.parts[0]).unwrap().len(),
                carrier_len as u64 + 65_536
            );
        }
        assert_one_ready(&out, "zip");
    }
}

#[test]
fn execute_pack_stages_and_cleans_up() {
    use crate::pack_verify::StartMode;
    use crate::packer::{execute_pack, PackRequest};
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;
    let tmp = TempDir::new("exec");
    let src = tmp.join("note.txt");
    fs::write(&src, b"packed").unwrap();
    let data = tmp.join("data");
    fs::create_dir(&data).unwrap();
    let dest = tmp.join("dest");
    fs::create_dir(&dest).unwrap();
    let recipe = standard_zip_preset();
    let settings = EngineSettings::default();
    let cancel = Arc::new(AtomicBool::new(false));
    let out = execute_pack(PackRequest {
        recipe_id: Some(&recipe.id),
        recipe: &recipe,
        sources: &[src],
        dest_dir: &dest,
        base_stem: "clip",
        password: None,
        layer_passwords: Vec::new(),
        settings: &settings,
        data_dir: &data,
        vault: None,
        start_mode: StartMode::FullPipeline,
        payload_format: None,
        cancel,
    })
    .unwrap();
    assert_eq!(out.created.len(), 1);
    assert!(out.created[0].exists());
    assert!(fs::read(&out.created[0]).unwrap().starts_with(b"PK"));
    let leftover = fs::read_dir(&dest)
        .unwrap()
        .flatten()
        .any(|e| e.file_name().to_string_lossy().contains("unveilzip_stage"));
    assert!(!leftover);
    let parent_left = fs::read_dir(dest.parent().unwrap())
        .unwrap()
        .flatten()
        .any(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(".unveilzip_stage")
        });
    assert!(!parent_left);
}

#[allow(clippy::too_many_arguments)]
fn run_execute(
    tmp: &TempDir,
    recipe: &crate::recipes::Recipe,
    sources: &[PathBuf],
    dest: &Path,
    stem: &str,
    password: Option<String>,
    mode: crate::pack_verify::StartMode,
    payload: Option<crate::recipes::PackFormat>,
    vault: Option<&PasswordVault>,
) -> Result<crate::packer::PackOutcome, crate::packer::PackError> {
    use crate::packer::{execute_pack, PackRequest};
    let settings = EngineSettings::default();
    let data = tmp.join("data");
    let _ = fs::create_dir(&data);
    execute_pack(PackRequest {
        recipe_id: Some(recipe.id.as_str()),
        recipe,
        sources,
        dest_dir: dest,
        base_stem: stem,
        password,
        layer_passwords: Vec::new(),
        settings: &settings,
        data_dir: &data,
        vault,
        start_mode: mode,
        payload_format: payload,
        cancel: Arc::new(AtomicBool::new(false)),
    })
}

fn zip_of(name: &str, payload: &[u8]) -> Vec<u8> {
    stored_zip(name, payload, "")
}

#[test]
fn blocking_pack_layouts_round_trip() {
    use crate::detector::{carrier_scan_start, probe_file, SEVEN_Z_SIG};
    use crate::pack_streams::{part_size_for_count, stream_uniform};
    use crate::pack_verify::{has_error, validate_recipe, DiagSeverity, StartMode, ValidateCtx};
    use crate::packer::PackError;
    use crate::recipes::*;
    use crate::sevenz::pack_7z_builtin;

    assert!(!output_name_ok(".."));
    assert!(!output_name_ok("."));
    assert!(!output_name_ok("trail.txt."));
    assert!(!output_name_ok("trail.txt "));
    assert!(!output_name_ok("CON.001"));
    assert!(!rename_token_ok("."));
    assert!(!rename_token_ok(".."));

    let tmp = TempDir::new("block");
    let settings = EngineSettings::default();
    let preset = standard_zip_preset();

    let src = tmp.join("note.bin");
    fs::write(&src, vec![3u8; 600_000]).unwrap();
    let enc = Recipe {
        id: "enc-split".into(),
        password_policy: PasswordPolicy::PromptEachTime,
        stages: vec![
            RecipeStage::Compress {
                enabled: true,
                format: PackFormat::Zip,
                level: CompressionLevel::Store,
                encrypt_headers: false,
                exclude_globs: vec![],
                strip_metadata: true,
                rar_recovery_pct: None,
                password_policy: None,
            },
            RecipeStage::Split {
                enabled: true,
                mode: SplitMode::RawBytes { bytes: 65_536 },
            },
        ],
        ..preset.clone()
    };
    let dest = tmp.join("enc-dest");
    fs::create_dir(&dest).unwrap();
    let out = run_execute(
        &tmp,
        &enc,
        std::slice::from_ref(&src),
        &dest,
        "clip",
        Some("s3cret-pass".into()),
        StartMode::FullPipeline,
        None,
        None,
    )
    .unwrap();
    assert!(
        out.created.len() >= 10,
        "encrypted sequential split produced {}",
        out.created.len()
    );
    assert!(out
        .created
        .iter()
        .all(|p| p.file_name().unwrap().to_string_lossy().contains("clip")));
    let jobs = ready_jobs(&dest);
    assert_eq!(jobs.len(), 1, "{jobs:?}");
    assert_eq!(jobs[0].status, "ready", "{jobs:?}");
    assert_eq!(jobs[0].archive_format.as_deref(), Some("zip"));

    let scrambled = tmp.join("scrambled");
    fs::create_dir(&scrambled).unwrap();
    let blobs: Vec<Vec<u8>> = out
        .created
        .iter()
        .map(|path| fs::read(path).unwrap())
        .collect();
    for (i, blob) in blobs.iter().enumerate() {
        fs::write(
            scrambled.join(format!("part_{:04}", blobs.len() - 1 - i)),
            blob,
        )
        .unwrap();
    }
    let jobs = ready_jobs(&scrambled);
    assert!(
        jobs.iter().all(|j| j.status != "ready"),
        "scrambled sequential names were accepted: {jobs:?}"
    );

    let random_dir = tmp.join("random-names");
    fs::create_dir(&random_dir).unwrap();
    for (i, path) in out.created.iter().enumerate() {
        fs::copy(path, random_dir.join(format!("f{i:02x}a9c3e1"))).unwrap();
    }
    let jobs = ready_jobs(&random_dir);
    assert!(
        jobs.iter().all(|j| j.status == "needs_order"),
        "random names became ready: {jobs:?}"
    );

    let png = tmp.join("cover.png");
    fs::write(&png, png_carrier(50_000)).unwrap();
    let payload = tmp.join("payload.zip");
    fs::write(&payload, zip_of("a.bin", &vec![9u8; 200_000])).unwrap();
    for (tag, stages) in [
        (
            "carrier-then-split",
            vec![
                RecipeStage::Compress {
                    enabled: true,
                    format: PackFormat::Zip,
                    level: CompressionLevel::Store,
                    encrypt_headers: false,
                    exclude_globs: vec![],
                    strip_metadata: true,
                    rar_recovery_pct: None,
                    password_policy: None,
                },
                RecipeStage::CarrierPrepend {
                    enabled: true,
                    carrier_path: png.display().to_string(),
                },
                RecipeStage::Split {
                    enabled: true,
                    mode: SplitMode::RawBytes { bytes: 65_536 },
                },
            ],
        ),
        (
            "split-then-carrier",
            vec![
                RecipeStage::Compress {
                    enabled: true,
                    format: PackFormat::Zip,
                    level: CompressionLevel::Store,
                    encrypt_headers: false,
                    exclude_globs: vec![],
                    strip_metadata: true,
                    rar_recovery_pct: None,
                    password_policy: None,
                },
                RecipeStage::Split {
                    enabled: true,
                    mode: SplitMode::RawBytes { bytes: 65_536 },
                },
                RecipeStage::CarrierPrepend {
                    enabled: true,
                    carrier_path: png.display().to_string(),
                },
            ],
        ),
    ] {
        let recipe = Recipe {
            id: "remask-split".into(),
            stages,
            ..preset.clone()
        };
        let out_dir = tmp.join(tag);
        fs::create_dir(&out_dir).unwrap();
        let packed = run_execute(
            &tmp,
            &recipe,
            std::slice::from_ref(&payload),
            &out_dir,
            "clip",
            None,
            StartMode::ReMaskOnly,
            Some(PackFormat::Zip),
            None,
        )
        .unwrap_or_else(|err| panic!("{tag} {err:?}"));
        assert!(packed.created.len() >= 3, "{tag} {:?}", packed.created);
        let mut sizes: Vec<u64> = packed
            .created
            .iter()
            .map(|p| fs::metadata(p).unwrap().len())
            .collect();
        assert_eq!(sizes[0], 50_000 + 65_536, "{tag} {sizes:?}");
        for mid in &sizes[1..sizes.len() - 1] {
            assert_eq!(*mid, 65_536, "{tag} {sizes:?}");
        }
        sizes.sort();
        assert!(sizes.iter().filter(|n| **n == 65_536).count() >= 1);
        assert_one_ready(&out_dir, "zip");
    }

    let counted = Recipe {
        id: "raw-count".into(),
        stages: vec![
            RecipeStage::Compress {
                enabled: true,
                format: PackFormat::Zip,
                level: CompressionLevel::Store,
                encrypt_headers: false,
                exclude_globs: vec![],
                strip_metadata: true,
                rar_recovery_pct: None,
                password_policy: None,
            },
            RecipeStage::Split {
                enabled: true,
                mode: SplitMode::RawPartCount { count: 3 },
            },
        ],
        ..preset.clone()
    };
    let count_src = tmp.join("count.bin");
    fs::write(&count_src, vec![4u8; 200_000]).unwrap();
    let count_dest = tmp.join("count-dest");
    fs::create_dir(&count_dest).unwrap();
    let counted_out = run_execute(
        &tmp,
        &counted,
        std::slice::from_ref(&count_src),
        &count_dest,
        "clip",
        None,
        StartMode::FullPipeline,
        None,
        None,
    )
    .unwrap();
    let sizes: Vec<_> = counted_out
        .created
        .iter()
        .map(|p| fs::metadata(p).unwrap().len())
        .collect();
    let archive_size: u64 = sizes.iter().sum();
    let part = part_size_for_count(archive_size, 3);
    assert_eq!(sizes, [part, part, archive_size - 2 * part]);
    assert_one_ready(&count_dest, "zip");

    let dot = Recipe {
        id: "dot-dot".into(),
        stages: vec![
            RecipeStage::Compress {
                enabled: true,
                format: PackFormat::Zip,
                level: CompressionLevel::Store,
                encrypt_headers: false,
                exclude_globs: vec![],
                strip_metadata: true,
                rar_recovery_pct: None,
                password_policy: None,
            },
            RecipeStage::Rename {
                enabled: true,
                pattern: RenamePattern::RandomHex { bytes: 0 },
                suffix: Some(".".into()),
            },
        ],
        ..preset.clone()
    };
    let diags = validate_recipe(&dot, &ValidateCtx::bare(&settings));
    assert!(has_error(&diags), "{diags:?}");
    let dot_dest = tmp.join("dot-dest");
    fs::create_dir(&dot_dest).unwrap();
    assert!(run_execute(
        &tmp,
        &dot,
        std::slice::from_ref(&src),
        &dot_dest,
        "clip",
        None,
        StartMode::FullPipeline,
        None,
        None,
    )
    .is_err());
    assert!(fs::read_dir(&dot_dest).unwrap().next().is_none());

    let seven = Recipe {
        id: "plain-7z".into(),
        password_policy: PasswordPolicy::PromptEachTime,
        stages: vec![RecipeStage::Compress {
            enabled: true,
            format: PackFormat::SevenZ,
            level: CompressionLevel::Store,
            encrypt_headers: true,
            exclude_globs: vec![],
            strip_metadata: true,
            rar_recovery_pct: None,
            password_policy: None,
        }],
        ..preset.clone()
    };
    for missing in [None, Some(String::new())] {
        let seven_name = format!("seven-{}", missing.is_none());
        let seven_dest = tmp.join(&seven_name);
        fs::create_dir(&seven_dest).unwrap();
        let err = run_execute(
            &tmp,
            &seven,
            std::slice::from_ref(&src),
            &seven_dest,
            "clip",
            missing,
            StartMode::FullPipeline,
            None,
            None,
        );
        assert!(err.is_err(), "{err:?}");
        assert!(fs::read_dir(&seven_dest).unwrap().next().is_none());
    }
    let cursor_dir = tmp.join("no-aes");
    fs::create_dir(&cursor_dir).unwrap();
    let bare = crate::pack_streams::PackSink::create(
        &cursor_dir,
        0,
        0,
        crate::pack_streams::SinkSplit::Single,
    )
    .unwrap();
    assert!(pack_7z_builtin(bare, &[("a.txt".into(), src.as_path())], true, None, true).is_err());

    let evil = Recipe {
        id: "../CON".into(),
        ..preset.clone()
    };
    assert!(validate_recipe(&evil, &ValidateCtx::bare(&settings))
        .iter()
        .any(|d| d.severity == DiagSeverity::Error));
    let missing_id = Recipe {
        id: String::new(),
        ..preset.clone()
    };
    assert!(run_execute(
        &tmp,
        &missing_id,
        std::slice::from_ref(&src),
        &dest,
        "clip",
        None,
        StartMode::FullPipeline,
        None,
        None,
    )
    .is_err());
    let slipped = Recipe {
        id: "standard-zip".into(),
        ..preset.clone()
    };
    let data = tmp.join("data");
    let slip_dest = tmp.join("slip");
    fs::create_dir(&slip_dest).unwrap();
    let slipped_err = crate::packer::execute_pack(crate::packer::PackRequest {
        recipe_id: Some("../evil"),
        recipe: &slipped,
        sources: std::slice::from_ref(&src),
        dest_dir: &slip_dest,
        base_stem: "clip",
        password: None,
        layer_passwords: Vec::new(),
        settings: &settings,
        data_dir: &data,
        vault: None,
        start_mode: StartMode::FullPipeline,
        payload_format: None,
        cancel: Arc::new(AtomicBool::new(false)),
    });
    assert!(matches!(
        slipped_err,
        Err(PackError::InvalidRecipe | PackError::MissingRecipe)
    ));

    let vault = PasswordVault::open(&tmp.join("vault.json"));
    assert!(!vault.is_locked);
    let generated = Recipe {
        id: "gen-zip".into(),
        password_policy: PasswordPolicy::GenerateAndSave { length: 16 },
        ..preset.clone()
    };
    let gen_dest = tmp.join("gen");
    fs::create_dir(&gen_dest).unwrap();
    let gen = run_execute(
        &tmp,
        &generated,
        &[tmp.join("note.bin")],
        &gen_dest,
        "clip",
        None,
        StartMode::FullPipeline,
        None,
        Some(&vault),
    )
    .unwrap();
    let secret = gen.password.expect("generated secret dropped");
    assert_eq!(secret.len(), 16);

    let head = tmp.join("z64-head");
    let mut head_bytes = vec![0u8; 64];
    head_bytes[..4].copy_from_slice(b"PK\x03\x04");
    fs::write(&head, &head_bytes).unwrap();
    let mut tail = Vec::new();
    tail.extend_from_slice(b"PK\x06\x06");
    tail.extend_from_slice(&44u64.to_le_bytes());
    tail.extend_from_slice(&45u16.to_le_bytes());
    tail.extend_from_slice(&45u16.to_le_bytes());
    tail.extend_from_slice(&0u32.to_le_bytes());
    tail.extend_from_slice(&0u32.to_le_bytes());
    tail.extend_from_slice(&1u64.to_le_bytes());
    tail.extend_from_slice(&1u64.to_le_bytes());
    tail.extend_from_slice(&u64::MAX.to_le_bytes());
    tail.extend_from_slice(&1u64.to_le_bytes());
    tail.extend_from_slice(b"PK\x06\x07");
    tail.extend_from_slice(&0u32.to_le_bytes());
    tail.extend_from_slice(&0u64.to_le_bytes());
    tail.extend_from_slice(&1u32.to_le_bytes());
    tail.extend_from_slice(b"PK\x05\x06");
    tail.extend_from_slice(&0u16.to_le_bytes());
    tail.extend_from_slice(&0u16.to_le_bytes());
    tail.extend_from_slice(&0xFFFFu16.to_le_bytes());
    tail.extend_from_slice(&0xFFFFu16.to_le_bytes());
    tail.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    tail.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    tail.extend_from_slice(&0u16.to_le_bytes());
    assert_eq!(tail.len(), 98);
    let tail_path = tmp.join("z64-tail");
    fs::write(&tail_path, &tail).unwrap();
    let tail_probe = probe_file(&tail_path, &settings).unwrap();
    assert_eq!(tail_probe.eocd_cd_size, Some(u64::MAX));
    assert_eq!(tail_probe.eocd_cd_offset, Some(1));
    let grouped = std::panic::catch_unwind(|| {
        group_paths_into_jobs(&[head.clone(), tail_path.clone()], &settings, 0, None)
    });
    assert!(grouped.is_ok(), "cand_total overflowed");

    let mut mp4 = Vec::new();
    mp4.extend_from_slice(&24u32.to_be_bytes());
    mp4.extend_from_slice(b"ftyp");
    mp4.extend_from_slice(&[0; 16]);
    mp4.extend_from_slice(&0u32.to_be_bytes());
    mp4.extend_from_slice(b"mdat");
    let mp4_path = tmp.join("second-box.mp4");
    fs::write(&mp4_path, &mp4).unwrap();
    assert!(carrier_scan_start(&mp4_path, 1024).is_none());
    let carrier_recipe = Recipe {
        id: "mp4-carrier".into(),
        stages: vec![
            RecipeStage::Compress {
                enabled: true,
                format: PackFormat::Zip,
                level: CompressionLevel::Store,
                encrypt_headers: false,
                exclude_globs: vec![],
                strip_metadata: true,
                rar_recovery_pct: None,
                password_policy: None,
            },
            RecipeStage::CarrierPrepend {
                enabled: true,
                carrier_path: mp4_path.display().to_string(),
            },
        ],
        ..preset.clone()
    };
    let diags = validate_recipe(&carrier_recipe, &ValidateCtx::bare(&settings));
    assert!(
        diags
            .iter()
            .any(|d| d.code == "pack.carrierUnbounded" && d.severity == DiagSeverity::Error),
        "{diags:?}"
    );

    let inner_src = tmp.join("inner-note.txt");
    fs::write(&inner_src, b"inside").unwrap();
    let inner_sink = crate::pack_streams::PackSink::create(
        &tmp.join("inner-7z"),
        0,
        0,
        crate::pack_streams::SinkSplit::Single,
    )
    .unwrap();
    let inner_sink = pack_7z_builtin(
        inner_sink,
        &[("note.txt".into(), inner_src.as_path())],
        true,
        None,
        false,
    )
    .unwrap();
    let inner_file = inner_sink.finish().unwrap();
    let inner_bytes = fs::read(&inner_file.parts[0]).unwrap();
    let marker = inner_bytes[..32].to_vec();
    let mut pad = 128usize;
    let mut aligned = Vec::new();
    for _ in 0..6 {
        let payload = vec![1u8; pad];
        let zip = {
            let mut cur = Cursor::new(Vec::new());
            let mut zw = ZipWriter::new(&mut cur);
            zw.start_file(
                "pad.bin",
                SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
            )
            .unwrap();
            zw.write_all(&payload).unwrap();
            zw.start_file(
                "inner.7z",
                SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
            )
            .unwrap();
            zw.write_all(&inner_bytes).unwrap();
            zw.start_file(
                "tail.bin",
                SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
            )
            .unwrap();
            zw.write_all(&vec![7u8; 80_000]).unwrap();
            zw.finish().unwrap();
            cur.into_inner()
        };
        let off = zip.windows(marker.len()).position(|w| w == marker).unwrap();
        if off > 0 && off % 65_536 == 0 {
            aligned = zip;
            break;
        }
        let delta = (65_536 - (off % 65_536)) % 65_536;
        pad += delta.max(1);
    }
    assert!(
        !aligned.is_empty(),
        "could not land inner 7z on a slice boundary"
    );
    let zip_src = tmp.join("outer-zip.bin");
    fs::write(&zip_src, &aligned).unwrap();
    let zip_parts = tmp.join("zip-7z-parts");
    stream_uniform(&zip_parts, &zip_src, None, 65_536, 0).unwrap();
    let middle = fs::read_dir(&zip_parts)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| {
            p.file_name().unwrap() != "part_0000" && fs::read(p).unwrap().starts_with(SEVEN_Z_SIG)
        })
        .expect("middle slice did not start with 7z");
    let probe = probe_file(&middle, &settings).unwrap();
    assert_eq!(probe.detected_format.as_deref(), Some("7z"));
    assert!(!probe.is_polyglot);
    assert_eq!(probe.size, 65_536);
    assert!(!probe.has_zip_eocd);
    assert_one_ready(&zip_parts, "zip");

    let big_inner_src = tmp.join("big-inner.bin");
    fs::write(&big_inner_src, vec![5u8; 70_000]).unwrap();
    let big_sink = crate::pack_streams::PackSink::create(
        &tmp.join("big-inner"),
        0,
        0,
        crate::pack_streams::SinkSplit::Single,
    )
    .unwrap();
    let big_sink = pack_7z_builtin(
        big_sink,
        &[("blob.bin".into(), big_inner_src.as_path())],
        true,
        None,
        false,
    )
    .unwrap();
    let big_inner = fs::read(&big_sink.finish().unwrap().parts[0]).unwrap();
    let big_marker = big_inner[..32].to_vec();
    let mut pad = 1024usize;
    let mut outer_bytes = Vec::new();
    for _ in 0..8 {
        let pad_name = format!("pad-{pad}.bin");
        let pad_path = tmp.join(&pad_name);
        fs::write(&pad_path, vec![2u8; pad]).unwrap();
        let inner_path = tmp.join("stored-inner.7z");
        fs::write(&inner_path, &big_inner).unwrap();
        let cursor = Cursor::new(Vec::new());
        let cursor = pack_7z_builtin(
            cursor,
            &[
                ("pad.bin".into(), pad_path.as_path()),
                ("inner.7z".into(), inner_path.as_path()),
            ],
            true,
            None,
            false,
        )
        .unwrap();
        let bytes = cursor.into_inner();
        let off = bytes
            .windows(big_marker.len())
            .position(|w| w == big_marker)
            .unwrap();
        if off > 0 && off % 65_536 == 0 {
            outer_bytes = bytes;
            break;
        }
        let delta = (65_536 - (off % 65_536)) % 65_536;
        pad += delta.max(1);
    }
    assert!(
        !outer_bytes.is_empty(),
        "could not align outer 7z inner header"
    );
    let outer_path = tmp.join("outer.7z");
    fs::write(&outer_path, &outer_bytes).unwrap();
    let seven_parts = tmp.join("7z-false-head");
    let finished = stream_uniform(&seven_parts, &outer_path, None, 65_536, 0).unwrap();
    let false_head = finished
        .parts
        .iter()
        .skip(1)
        .find(|p| fs::read(p).unwrap().starts_with(SEVEN_Z_SIG))
        .expect("no middle 7z head")
        .clone();
    let mut ordered_paths = vec![false_head];
    for path in &finished.parts {
        if path != &ordered_paths[0] {
            ordered_paths.push(path.clone());
        }
    }
    let (jobs, _) = group_paths_into_jobs(&ordered_paths, &settings, 0, None);
    let live: Vec<_> = jobs.into_iter().filter(|j| j.status != "skipped").collect();
    assert_eq!(live.len(), 1, "{live:?}");
    assert_eq!(live[0].status, "ready", "{live:?}");
    assert_eq!(live[0].archive_format.as_deref(), Some("7z"));
    assert_eq!(live[0].parts.len(), finished.parts.len());
}

#[test]
fn oversized_sequential_zip_groups_ready_random_does_not() {
    use crate::pack_streams::stream_uniform;
    let tmp = TempDir::new("oversize");
    let zip_path = tmp.join("big.zip");
    {
        let file = fs::File::create(&zip_path).unwrap();
        let mut zw = ZipWriter::new(file);
        zw.start_file(
            "big.bin",
            SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
        )
        .unwrap();
        let chunk = vec![9u8; 1024 * 1024];
        for _ in 0..129 {
            zw.write_all(&chunk).unwrap();
        }
        zw.finish().unwrap();
    }
    let parts = tmp.join("parts");
    stream_uniform(&parts, &zip_path, None, 65_536, 0).unwrap();
    assert!(fs::metadata(&zip_path).unwrap().len() > 128 * 1024 * 1024);
    assert_one_ready(&parts, "zip");
    let renamed = tmp.join("renamed");
    fs::create_dir(&renamed).unwrap();
    for (i, ent) in fs::read_dir(&parts).unwrap().flatten().enumerate() {
        fs::rename(ent.path(), renamed.join(format!("{i:032x}"))).unwrap();
    }
    let jobs = ready_jobs(&renamed);
    assert!(jobs.iter().all(|j| j.status == "needs_order"), "{jobs:?}");
}

#[test]
fn promotion_containment_and_verify_order() {
    use crate::pack_verify::{verify_layer, LayerExpect, StartMode, ValidateCtx};
    use crate::recipes::*;
    let tmp = TempDir::new("promote");
    let settings = EngineSettings::default();
    let preset = standard_zip_preset();
    let src = tmp.join("note.txt");
    fs::write(&src, b"packed-once").unwrap();

    let dest = tmp.join("suffix");
    fs::create_dir(&dest).unwrap();
    fs::write(dest.join("clip (0).zip"), b"leave-me").unwrap();
    let first = run_execute(
        &tmp,
        &preset,
        std::slice::from_ref(&src),
        &dest,
        "clip",
        None,
        StartMode::FullPipeline,
        None,
        None,
    )
    .unwrap();
    assert_eq!(
        first.created[0].file_name().unwrap().to_str(),
        Some("clip.zip")
    );
    let second = run_execute(
        &tmp,
        &preset,
        std::slice::from_ref(&src),
        &dest,
        "clip",
        None,
        StartMode::FullPipeline,
        None,
        None,
    )
    .unwrap();
    assert_eq!(
        second.created[0].file_name().unwrap().to_str(),
        Some("clip (2).zip")
    );
    assert_eq!(fs::read(dest.join("clip (0).zip")).unwrap(), b"leave-me");
    let third = run_execute(
        &tmp,
        &preset,
        std::slice::from_ref(&src),
        &dest,
        "clip",
        None,
        StartMode::FullPipeline,
        None,
        None,
    )
    .unwrap();
    assert_eq!(
        third.created[0].file_name().unwrap().to_str(),
        Some("clip (3).zip")
    );

    let recycle = Recipe {
        id: "recycle-zip".into(),
        conflict_policy: ConflictPolicy::RecycleAndReplace,
        ..preset.clone()
    };
    let recycle_dest = tmp.join("recycle");
    fs::create_dir(&recycle_dest).unwrap();
    fs::write(recycle_dest.join("clip.zip"), b"original").unwrap();
    let recycled = run_execute(
        &tmp,
        &recycle,
        std::slice::from_ref(&src),
        &recycle_dest,
        "clip",
        None,
        StartMode::FullPipeline,
        None,
        None,
    );
    // Linux has no recycle bin, so a failed recycle must leave the original.
    // Windows SHFileOperationW can move the file, and the new archive replaces it.
    #[cfg(windows)]
    {
        let outcome = recycled.expect("recycle replaces clip.zip");
        assert_eq!(
            outcome.created[0].file_name().unwrap().to_str(),
            Some("clip.zip")
        );
        assert_ne!(fs::read(&outcome.created[0]).unwrap(), b"original");
    }
    #[cfg(not(windows))]
    {
        assert!(recycled.is_err());
        assert_eq!(
            fs::read(recycle_dest.join("clip.zip")).unwrap(),
            b"original"
        );
    }

    #[cfg(unix)]
    {
        let base = tmp.join("base");
        fs::create_dir_all(base.join("existing_sub")).unwrap();
        let link = tmp.join("dest_link");
        std::os::unix::fs::symlink(&base, &link).unwrap();
        let linked = link.join("existing_sub");
        assert!(run_execute(
            &tmp,
            &preset,
            std::slice::from_ref(&src),
            &linked,
            "clip",
            None,
            StartMode::FullPipeline,
            None,
            None,
        )
        .is_err());
        assert!(!base.join("existing_sub").join("clip.zip").exists());
    }

    let zip = stored_zip("a.txt", b"hello", "");
    let one = tmp.join("one");
    fs::create_dir(&one).unwrap();
    fs::write(one.join("a.zip"), &zip).unwrap();
    let diags = verify_layer(
        &one,
        &[one.join("not-the-archive.zip")],
        &settings,
        &LayerExpect {
            password: None,
            password_required: false,
            encrypt_headers: false,
            sequential_names: true,
        },
    );
    assert!(
        diags.iter().any(|d| d.code == "pack.verifyOrder"),
        "{diags:?}"
    );

    let disabled = Recipe {
        stages: vec![
            RecipeStage::Compress {
                enabled: true,
                format: PackFormat::Zip,
                level: CompressionLevel::Store,
                encrypt_headers: false,
                exclude_globs: vec![],
                strip_metadata: true,
                rar_recovery_pct: None,
                password_policy: None,
            },
            RecipeStage::Split {
                enabled: false,
                mode: SplitMode::RawBytes { bytes: 1 },
            },
            RecipeStage::StripPk { enabled: true },
        ],
        ..preset.clone()
    };
    let diags = crate::pack_verify::validate_recipe(&disabled, &ValidateCtx::bare(&settings));
    assert!(
        diags.iter().all(|d| d.code != "pack.stripPkSplit"),
        "{diags:?}"
    );

    let portable = PortableRecipe {
        schema_version: 1,
        id: "imp-carrier".into(),
        name: "Imported".into(),
        bundle_mode: BundleMode::SingleBundle,
        conflict_policy: ConflictPolicy::AutoSuffix,
        password_policy: PasswordPolicy::None,
        verify_before_promote: true,
        auto_copy_share_card: false,
        stages: vec![RecipeStage::CarrierPrepend {
            enabled: true,
            carrier_path: "/tmp/secret.png".into(),
        }],
        carrier_required: false,
    };
    assert!(import_portable(portable, &[]).is_err());

    let flag = Arc::new(AtomicBool::new(true));
    let mut sink = crate::pack_streams::PackSink::create(
        &tmp.join("cancel-sink"),
        0,
        0,
        crate::pack_streams::SinkSplit::Single,
    )
    .unwrap();
    sink.set_cancel(flag);
    assert!(std::io::Write::write_all(&mut sink, b"nope").is_err());
}

#[test]
fn execute_pack_requires_recipe_id() {
    use crate::pack_verify::StartMode;
    use crate::packer::{execute_pack, PackError, PackRequest};
    use crate::recipes::builtin_presets;
    let tmp = TempDir::new("recipe-id");
    let src = tmp.join("note.txt");
    fs::write(&src, b"packed").unwrap();
    let data = tmp.join("data");
    fs::create_dir(&data).unwrap();
    let dest = tmp.join("dest");
    fs::create_dir(&dest).unwrap();
    let recipe = builtin_presets().remove(0);
    let settings = EngineSettings::default();
    let run = |recipe_id: Option<&str>| {
        execute_pack(PackRequest {
            recipe_id,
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
        })
    };
    assert!(matches!(run(None), Err(PackError::MissingRecipe)));
    assert!(matches!(run(Some("")), Err(PackError::MissingRecipe)));
    assert!(matches!(
        run(Some("Not-A-Slug")),
        Err(PackError::MissingRecipe)
    ));
    assert!(matches!(
        run(Some("other-zip")),
        Err(PackError::InvalidRecipe)
    ));
    assert!(fs::read_dir(&dest).unwrap().next().is_none());
}

#[test]
fn quick_suffix_keeps_jpg_and_remask_rename_leaves_source() {
    use crate::pack_verify::StartMode;
    use crate::recipes::*;
    let tmp = TempDir::new("suffix-remask");
    let preset = builtin_presets()
        .into_iter()
        .find(|recipe| recipe.id == "quick-suffix")
        .unwrap();
    let src = tmp.join("note.txt");
    fs::write(&src, b"suffix-me").unwrap();
    let dest = tmp.join("jpg");
    fs::create_dir(&dest).unwrap();
    let out = run_execute(
        &tmp,
        &preset,
        std::slice::from_ref(&src),
        &dest,
        "clip",
        None,
        StartMode::FullPipeline,
        None,
        None,
    )
    .unwrap();
    assert_eq!(out.created.len(), 1);
    assert_eq!(
        out.created[0].extension().and_then(|ext| ext.to_str()),
        Some("jpg")
    );
    assert!(fs::read(&out.created[0]).unwrap().starts_with(b"PK"));

    let zip = stored_zip("a.txt", b"hello-remask", "");
    let source = tmp.join("note.zip");
    fs::write(&source, &zip).unwrap();
    let source_name = source.file_name().unwrap().to_os_string();
    let remask = Recipe {
        id: "remask-rename".into(),
        stages: vec![RecipeStage::Rename {
            enabled: true,
            pattern: RenamePattern::KeepStem,
            suffix: Some("jpg".into()),
        }],
        ..preset.clone()
    };
    let remask_dest = tmp.join("remask");
    fs::create_dir(&remask_dest).unwrap();
    let renamed = run_execute(
        &tmp,
        &remask,
        std::slice::from_ref(&source),
        &remask_dest,
        "clip",
        None,
        StartMode::ReMaskOnly,
        Some(PackFormat::Zip),
        None,
    )
    .unwrap();
    assert_eq!(fs::read(&source).unwrap(), zip);
    assert_eq!(source.file_name().unwrap(), source_name.as_os_str());
    assert!(renamed.created.iter().all(|path| path != &source));
    assert_eq!(
        renamed
            .created
            .first()
            .and_then(|path| path.extension())
            .and_then(|ext| ext.to_str()),
        Some("jpg")
    );
}

#[test]
fn par2_suffix_split_does_not_promote_needs_order() {
    use crate::pack_verify::StartMode;
    use crate::packer::PackError;
    use crate::recipes::*;
    let tmp = TempDir::new("par2-suffix");
    let preset = builtin_presets().remove(0);
    let src = tmp.join("blob.bin");
    fs::write(&src, vec![7u8; 150 * 1024]).unwrap();
    let sequential = Recipe {
        id: "par2-seq".into(),
        password_policy: PasswordPolicy::PromptEachTime,
        stages: vec![
            RecipeStage::Compress {
                enabled: true,
                format: PackFormat::Zip,
                level: CompressionLevel::Store,
                encrypt_headers: false,
                exclude_globs: vec![],
                strip_metadata: true,
                rar_recovery_pct: None,
                password_policy: None,
            },
            RecipeStage::Split {
                enabled: true,
                mode: SplitMode::RawBytes { bytes: 65_536 },
            },
            RecipeStage::Rename {
                enabled: true,
                pattern: RenamePattern::KeepStem,
                suffix: Some("par2".into()),
            },
        ],
        ..preset.clone()
    };
    let dest = tmp.join("seq");
    fs::create_dir(&dest).unwrap();
    let out = run_execute(
        &tmp,
        &sequential,
        std::slice::from_ref(&src),
        &dest,
        "clip",
        Some("s3cret-pass".into()),
        StartMode::FullPipeline,
        None,
        None,
    )
    .unwrap_or_else(|err| panic!("sequential .par2 split was rejected: {err:?}"));
    assert!(out.created.len() >= 3, "{:?}", out.created);
    assert!(out.created.iter().all(|path| {
        path.extension().and_then(|ext| ext.to_str()) == Some("par2")
            && path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.contains("part_"))
    }));
    let jobs = ready_jobs(&dest);
    assert_eq!(jobs.len(), 1, "{jobs:?}");
    assert_ne!(jobs[0].status, "needs_order", "{jobs:?}");
    assert_eq!(jobs[0].status, "ready", "{jobs:?}");

    let random = Recipe {
        id: "par2-rand".into(),
        stages: vec![
            RecipeStage::Compress {
                enabled: true,
                format: PackFormat::Zip,
                level: CompressionLevel::Store,
                encrypt_headers: false,
                exclude_globs: vec![],
                strip_metadata: true,
                rar_recovery_pct: None,
                password_policy: None,
            },
            RecipeStage::Split {
                enabled: true,
                mode: SplitMode::RawBytes { bytes: 65_536 },
            },
            RecipeStage::Rename {
                enabled: true,
                pattern: RenamePattern::RandomHex { bytes: 8 },
                suffix: Some("par2".into()),
            },
        ],
        ..sequential
    };
    let random_dest = tmp.join("rand");
    fs::create_dir(&random_dest).unwrap();
    let random_out = run_execute(
        &tmp,
        &random,
        std::slice::from_ref(&src),
        &random_dest,
        "clip",
        Some("s3cret-pass".into()),
        StartMode::FullPipeline,
        None,
        None,
    );
    assert!(
        matches!(&random_out, Err(PackError::Diagnostics(_))),
        "random .par2 rename returned {random_out:?}"
    );
    assert!(fs::read_dir(&random_dest).unwrap().next().is_none());
}

#[test]
fn encrypted_jpg_sequential_names_group_ready() {
    use crate::grouper::split_trailing_number;
    use crate::pack_verify::StartMode;
    use crate::recipes::*;
    let parsed = split_trailing_number("clip.part_0000.par2").unwrap();
    assert_eq!(parsed.1, 0);
    assert_eq!(parsed.2, ".par2");
    assert_eq!(split_trailing_number("clip.part_0009.jpg").unwrap().1, 9);
    let tmp = TempDir::new("jpg-seq");
    let preset = builtin_presets().remove(0);
    let src = tmp.join("blob.bin");
    fs::write(&src, vec![4u8; 600_000]).unwrap();
    let recipe = Recipe {
        id: "enc-split".into(),
        password_policy: PasswordPolicy::PromptEachTime,
        stages: vec![
            RecipeStage::Compress {
                enabled: true,
                format: PackFormat::Zip,
                level: CompressionLevel::Store,
                encrypt_headers: false,
                exclude_globs: vec![],
                strip_metadata: true,
                rar_recovery_pct: None,
                password_policy: None,
            },
            RecipeStage::Split {
                enabled: true,
                mode: SplitMode::RawBytes { bytes: 65_536 },
            },
        ],
        ..preset
    };
    let packed_dir = tmp.join("packed");
    fs::create_dir(&packed_dir).unwrap();
    let out = run_execute(
        &tmp,
        &recipe,
        std::slice::from_ref(&src),
        &packed_dir,
        "clip",
        Some("s3cret-pass".into()),
        StartMode::FullPipeline,
        None,
        None,
    )
    .unwrap();
    assert!(out.created.len() >= 10, "{}", out.created.len());
    let jpg = tmp.join("jpg");
    fs::create_dir(&jpg).unwrap();
    let par2 = tmp.join("par2names");
    fs::create_dir(&par2).unwrap();
    let random = tmp.join("random");
    fs::create_dir(&random).unwrap();
    for (i, path) in out.created.iter().enumerate() {
        fs::copy(path, jpg.join(format!("clip.part_{i:04}.jpg"))).unwrap();
        fs::copy(path, par2.join(format!("clip.part_{i:04}.par2"))).unwrap();
        fs::copy(path, random.join(format!("f{i:02x}a9c3e1"))).unwrap();
    }
    let jobs = ready_jobs(&jpg);
    assert_eq!(jobs.len(), 1, "{jobs:?}");
    assert_eq!(jobs[0].status, "ready", "{jobs:?}");
    assert!(jobs[0].parts.len() >= 10);
    let jobs = ready_jobs(&par2);
    assert_eq!(jobs.len(), 1, "{jobs:?}");
    assert_eq!(jobs[0].status, "ready", "{jobs:?}");
    let jobs = ready_jobs(&random);
    assert!(
        jobs.iter().all(|job| job.status == "needs_order"),
        "{jobs:?}"
    );
}

#[test]
fn sequential_rename_does_not_clobber_slices() {
    use crate::pack_verify::StartMode;
    use crate::recipes::*;
    let tmp = TempDir::new("two-phase");
    let preset = builtin_presets().remove(0);
    let src = tmp.join("blob.bin");
    fs::write(&src, vec![5u8; 100_000]).unwrap();
    let recipe = Recipe {
        id: "seq-rename".into(),
        stages: vec![
            RecipeStage::Compress {
                enabled: true,
                format: PackFormat::Zip,
                level: CompressionLevel::Store,
                encrypt_headers: false,
                exclude_globs: vec![],
                strip_metadata: true,
                rar_recovery_pct: None,
                password_policy: None,
            },
            RecipeStage::Split {
                enabled: true,
                mode: SplitMode::RawBytes { bytes: 65_536 },
            },
            RecipeStage::Rename {
                enabled: true,
                pattern: RenamePattern::Sequential {
                    prefix: "part_".into(),
                    pad: 4,
                },
                suffix: Some(String::new()),
            },
        ],
        ..preset
    };
    let dest = tmp.join("out");
    fs::create_dir(&dest).unwrap();
    let out = run_execute(
        &tmp,
        &recipe,
        std::slice::from_ref(&src),
        &dest,
        "clip",
        None,
        StartMode::FullPipeline,
        None,
        None,
    )
    .unwrap();
    assert_eq!(out.created.len(), 2, "{:?}", out.created);
    let sizes: Vec<u64> = out
        .created
        .iter()
        .map(|path| fs::metadata(path).unwrap().len())
        .collect();
    assert_ne!(sizes[0], sizes[1], "{sizes:?}");
    assert!(out.created.iter().all(|path| path.exists()));
}

#[test]
fn swapped_deflate_middle_is_not_wrong_order() {
    use crate::pack_streams::stream_uniform;
    let tmp = TempDir::new("deflate-swap");
    let zip_path = tmp.join("in.zip");
    {
        let file = fs::File::create(&zip_path).unwrap();
        let mut zw = ZipWriter::new(file);
        zw.start_file(
            "blob.bin",
            SimpleFileOptions::default().compression_method(CompressionMethod::Deflated),
        )
        .unwrap();
        let mut payload = vec![0u8; 300_000];
        rand::rngs::StdRng::seed_from_u64(0x0D1A).fill_bytes(&mut payload);
        zw.write_all(&payload).unwrap();
        zw.finish().unwrap();
    }
    let parts_dir = tmp.join("parts");
    let finished = stream_uniform(&parts_dir, &zip_path, None, 65_536, 0).unwrap();
    assert!(finished.parts.len() >= 4, "{}", finished.parts.len());
    let orig: Vec<Vec<u8>> = finished
        .parts
        .iter()
        .map(|path| fs::read(path).unwrap())
        .collect();
    fs::write(&finished.parts[1], &orig[2]).unwrap();
    fs::write(&finished.parts[2], &orig[1]).unwrap();
    let jobs = ready_jobs(&parts_dir);
    assert_eq!(jobs.len(), 1, "{jobs:?}");
    assert_eq!(jobs[0].status, "ready", "{jobs:?}");
    assert_eq!(jobs[0].order_confidence, "high");
    let got: Vec<Vec<u8>> = jobs[0]
        .parts
        .iter()
        .map(|part| fs::read(&part.path).unwrap())
        .collect();
    assert_eq!(got, orig);
}

#[test]
fn zip64_max_local_offset_does_not_panic() {
    let tmp = TempDir::new("zip64-off");
    let name = b"a";
    let mut extra = Vec::new();
    extra.extend_from_slice(&1u16.to_le_bytes());
    extra.extend_from_slice(&8u16.to_le_bytes());
    extra.extend_from_slice(&u64::MAX.to_le_bytes());
    let mut cd = vec![0u8; 46];
    cd[0..4].copy_from_slice(&[0x50, 0x4B, 0x01, 0x02]);
    cd[20..24].copy_from_slice(&1u32.to_le_bytes());
    cd[24..28].copy_from_slice(&1u32.to_le_bytes());
    cd[28..30].copy_from_slice(&(name.len() as u16).to_le_bytes());
    cd[30..32].copy_from_slice(&(extra.len() as u16).to_le_bytes());
    cd[34..36].copy_from_slice(&1u16.to_le_bytes());
    cd[42..46].copy_from_slice(&u32::MAX.to_le_bytes());
    cd.extend_from_slice(name);
    cd.extend_from_slice(&extra);
    let mut tail = cd.clone();
    let mut eocd = vec![0u8; 22];
    eocd[0..4].copy_from_slice(b"PK\x05\x06");
    eocd[4..6].copy_from_slice(&2u16.to_le_bytes());
    eocd[6..8].copy_from_slice(&2u16.to_le_bytes());
    eocd[8..10].copy_from_slice(&1u16.to_le_bytes());
    eocd[10..12].copy_from_slice(&1u16.to_le_bytes());
    eocd[12..16].copy_from_slice(&(cd.len() as u32).to_le_bytes());
    tail.extend_from_slice(&eocd);
    let head = tmp.join("span-head");
    let mut head_bytes = b"PK\x07\x08".to_vec();
    head_bytes.extend_from_slice(&[0; 32]);
    fs::write(&head, head_bytes).unwrap();
    let middle = tmp.join("span-mid");
    fs::write(&middle, vec![b'm'; 64]).unwrap();
    let tail_path = tmp.join("span-tail");
    fs::write(&tail_path, &tail).unwrap();
    let grouped = std::panic::catch_unwind(|| {
        group_paths_into_jobs(
            &[head, middle, tail_path],
            &EngineSettings::default(),
            0,
            None,
        )
    });
    assert!(grouped.is_ok(), "zip64 local offset overflowed");
}

#[test]
fn par2_help_places_basename_before_inputs() {
    use crate::ext_archivers::par2_basename_before_files;
    let help = "par2 c(reate) [options] <par2 file> [files] : Create PAR2 files";
    assert!(par2_basename_before_files(help));
    assert!(!par2_basename_before_files(
        "create [options] [files] <par2 file>"
    ));
    assert!(par2_basename_before_files(""));
}

#[cfg(unix)]
#[test]
fn pack_stage_refuses_symlink_ancestor() {
    use crate::pack_verify::StartMode;
    use crate::recipes::builtin_presets;
    let tmp = TempDir::new("stage-link");
    let real = tmp.join("real");
    fs::create_dir(&real).unwrap();
    let link = tmp.join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let dest = link.join("existing_sub");
    fs::create_dir(&dest).unwrap();
    let src = tmp.join("note.txt");
    fs::write(&src, b"do-not-follow").unwrap();
    let recipe = builtin_presets().remove(0);
    let err = run_execute(
        &tmp,
        &recipe,
        std::slice::from_ref(&src),
        &dest,
        "clip",
        None,
        StartMode::FullPipeline,
        None,
        None,
    );
    assert!(err.is_err(), "{err:?}");
    let staged = fs::read_dir(&real).unwrap().any(|ent| {
        ent.ok()
            .map(|ent| {
                ent.file_name()
                    .to_string_lossy()
                    .starts_with(".unveilzip_stage")
            })
            .unwrap_or(false)
    });
    assert!(!staged, "stage directory was created through the symlink");
    let roots = tmp.join("data").join("staging-roots.json");
    if roots.exists() {
        let text = fs::read_to_string(&roots).unwrap();
        assert!(
            !text.contains("link"),
            "staging root recorded the symlink path: {text}"
        );
    }
}

fn assert_source_left_alone(
    recipe: &crate::recipes::Recipe,
    mode: crate::pack_verify::StartMode,
    payload: Option<crate::recipes::PackFormat>,
    password: Option<String>,
    ext: &str,
) {
    let tmp = TempDir::new(&recipe.id);
    let original = stored_zip("a.txt", b"leave-me", "");
    let source = tmp.join("note.zip");
    fs::write(&source, &original).unwrap();
    let source_name = source.file_name().unwrap().to_os_string();
    let dest = tmp.join("dest");
    fs::create_dir(&dest).unwrap();
    let out = run_execute(
        &tmp,
        recipe,
        std::slice::from_ref(&source),
        &dest,
        "clip",
        password,
        mode,
        payload,
        None,
    )
    .unwrap_or_else(|err| panic!("{} failed: {err:?}", recipe.id));
    assert_eq!(
        fs::read(&source).unwrap(),
        original,
        "{} changed source bytes",
        recipe.id
    );
    assert_eq!(
        source.file_name().unwrap(),
        source_name.as_os_str(),
        "{} renamed the source",
        recipe.id
    );
    assert_eq!(out.created.len(), 1, "{}: {:?}", recipe.id, out.created);
    assert!(out.created[0].starts_with(&dest));
    assert_ne!(out.created[0], source);
    let output = fs::read(&out.created[0]).unwrap();
    if let [crate::recipes::RecipeStage::RandomZipComment { byte_len, .. }] =
        recipe.stages.as_slice()
    {
        let mut expected = original;
        expected.truncate(expected.len() - 2);
        expected.extend_from_slice(&byte_len.to_le_bytes());
        let zip = zip::ZipArchive::new(Cursor::new(&output)).unwrap();
        assert_eq!(zip.comment().len(), usize::from(*byte_len));
        expected.extend_from_slice(zip.comment());
        assert_eq!(output, expected);
    } else {
        assert_eq!(output, original);
    }
    assert_eq!(
        out.created[0].extension().and_then(|e| e.to_str()),
        Some(ext)
    );
}

#[test]
fn remask_empty_carrier_rename_leaves_source() {
    use crate::pack_verify::StartMode;
    use crate::recipes::*;
    let preset = builtin_presets().remove(0);
    let recipe = Recipe {
        id: "remask-empty-carrier".into(),
        stages: vec![
            RecipeStage::CarrierPrepend {
                enabled: true,
                carrier_path: String::new(),
            },
            RecipeStage::Rename {
                enabled: true,
                pattern: RenamePattern::KeepStem,
                suffix: Some("jpg".into()),
            },
        ],
        ..preset
    };
    assert_source_left_alone(
        &recipe,
        StartMode::ReMaskOnly,
        Some(PackFormat::Zip),
        None,
        "jpg",
    );
}

#[test]
fn remask_zip_comment_leaves_source() {
    use crate::pack_verify::StartMode;
    use crate::recipes::*;
    let preset = builtin_presets().remove(0);
    let recipe = Recipe {
        id: "remask-zip-comment".into(),
        stages: vec![RecipeStage::RandomZipComment {
            enabled: true,
            byte_len: 16,
        }],
        ..preset
    };
    assert_source_left_alone(
        &recipe,
        StartMode::ReMaskOnly,
        Some(PackFormat::Zip),
        None,
        "zip",
    );
}

#[test]
fn rename_only_pipeline_leaves_source() {
    use crate::pack_verify::StartMode;
    use crate::recipes::*;
    let preset = builtin_presets().remove(0);
    let recipe = Recipe {
        id: "rename-only".into(),
        stages: vec![RecipeStage::Rename {
            enabled: true,
            pattern: RenamePattern::KeepStem,
            suffix: Some("jpg".into()),
        }],
        ..preset
    };
    assert_source_left_alone(&recipe, StartMode::FullPipeline, None, None, "jpg");
}

#[test]
fn remask_encrypted_7z_carrier_leaves_source() {
    use crate::pack_verify::StartMode;
    use crate::recipes::builtin_presets;
    let recipe = builtin_presets()
        .into_iter()
        .find(|recipe| recipe.id == "encrypted-7z-carrier")
        .unwrap();
    let tmp = TempDir::new("encrypted-7z-carrier");
    let original = stored_zip("a.txt", b"leave-me", "");
    let source = tmp.join("note.zip");
    fs::write(&source, &original).unwrap();
    let source_name = source.file_name().unwrap().to_os_string();
    let dest = tmp.join("dest");
    fs::create_dir(&dest).unwrap();
    let outcome = run_execute(
        &tmp,
        &recipe,
        std::slice::from_ref(&source),
        &dest,
        "clip",
        Some("s3cret-pass".into()),
        StartMode::ReMaskOnly,
        Some(crate::recipes::PackFormat::SevenZ),
        None,
    )
    .expect("remask with skipped 7z compress must succeed without requiring skipped password");
    assert_eq!(outcome.created, vec![dest.join("clip.zip")]);
    assert_eq!(fs::read(&source).unwrap(), original);
    assert_eq!(source.file_name().unwrap(), source_name.as_os_str());
    assert_eq!(fs::read(&outcome.created[0]).unwrap(), original);
}

#[test]
fn zip64_max_offset_add_does_not_panic() {
    use crate::detector::probe_file;
    use crate::grouper::zip_cd_end_matches;
    let hit = std::panic::catch_unwind(|| {
        (
            zip_cd_end_matches(1, 0, u64::MAX, 0, 0),
            zip_cd_end_matches(u64::MAX, 1, 1, 0, 0),
            zip_cd_end_matches(0, 0, 1, u64::MAX, 2),
        )
    });
    let (plain, cd_max, anchor_max) = hit.expect("cd_end + archive_offset overflowed");
    assert!(!plain && !cd_max && !anchor_max);
    assert!(zip_cd_end_matches(30, 20, 0, 50, 0));
    assert!(zip_cd_end_matches(40, 10, 15, 65, 0));
    assert!(zip_cd_end_matches(50, 2, 0, 50, 2));

    let tmp = TempDir::new("zip64-max-off");
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"PK\x03\x04");
    bytes.extend_from_slice(&[0u8; 28]);
    let zip64_at = bytes.len() as u64;
    bytes.extend_from_slice(b"PK\x06\x06");
    bytes.extend_from_slice(&44u64.to_le_bytes());
    bytes.extend_from_slice(&45u16.to_le_bytes());
    bytes.extend_from_slice(&45u16.to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&1u64.to_le_bytes());
    bytes.extend_from_slice(&1u64.to_le_bytes());
    bytes.extend_from_slice(&1u64.to_le_bytes());
    bytes.extend_from_slice(&u64::MAX.to_le_bytes());
    assert_eq!(bytes.len(), zip64_at as usize + 56);
    bytes.extend_from_slice(b"PK\x06\x07");
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&zip64_at.to_le_bytes());
    bytes.extend_from_slice(&1u32.to_le_bytes());
    bytes.extend_from_slice(b"PK\x05\x06");
    bytes.extend_from_slice(&0xFFFFu16.to_le_bytes());
    bytes.extend_from_slice(&0xFFFFu16.to_le_bytes());
    bytes.extend_from_slice(&0xFFFFu16.to_le_bytes());
    bytes.extend_from_slice(&0xFFFFu16.to_le_bytes());
    bytes.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    bytes.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    let path = tmp.join("max-offset.zip");
    fs::write(&path, &bytes).unwrap();
    let settings = EngineSettings::default();
    let probe = probe_file(&path, &settings).unwrap();
    assert_eq!(probe.detected_format.as_deref(), Some("zip"));
    assert!(probe.has_zip_eocd);
    assert_eq!(probe.eocd_disk_number, 0);
    assert_eq!(probe.eocd_cd_offset, Some(u64::MAX));
    let grouped = std::panic::catch_unwind(|| {
        group_paths_into_jobs(std::slice::from_ref(&path), &settings, 0, None)
    });
    assert!(grouped.is_ok(), "cd_end + archive_offset overflowed");
}

#[cfg(unix)]
#[test]
fn second_autosuffix_pack_retargets_parity_sidecar() {
    use crate::pack_verify::StartMode;
    use crate::packer::{execute_pack, PackRequest};
    use crate::recipes::*;
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempDir::new("par-suffix");
    let script = tmp.join("par2");
    fs::write(
        &script,
        "#!/bin/sh\n\
if [ \"$1\" != \"create\" ]; then\n\
  printf '%s\\n' 'create [options] <par2 file> [files]'\n\
  exit 0\n\
fi\n\
base=\n\
for arg in \"$@\"; do\n\
  case \"$arg\" in\n\
    *.par2) base=$arg ;;\n\
  esac\n\
done\n\
if [ -z \"$base\" ]; then\n\
  echo 'no par2 base' >&2\n\
  exit 1\n\
fi\n\
printf 'PAR2' > \"$base\"\n\
printf 'VOL' > \"${base%.par2}.vol000+01.par2\"\n\
exit 0\n",
    )
    .unwrap();
    let mut perms = fs::metadata(&script).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&script, perms).unwrap();
    let preset = builtin_presets().remove(0);
    let recipe = Recipe {
        id: "par-suffix".into(),
        stages: vec![
            RecipeStage::Compress {
                enabled: true,
                format: PackFormat::Zip,
                level: CompressionLevel::Store,
                encrypt_headers: false,
                exclude_globs: vec![],
                strip_metadata: true,
                rar_recovery_pct: None,
                password_policy: None,
            },
            RecipeStage::ParityPar2 {
                enabled: true,
                redundancy_pct: 5,
            },
        ],
        ..preset
    };
    let src = tmp.join("note.txt");
    fs::write(&src, b"packed").unwrap();
    let dest = tmp.join("dest");
    fs::create_dir(&dest).unwrap();
    let data = tmp.join("data");
    fs::create_dir(&data).unwrap();
    let settings = EngineSettings {
        par2_path: script.display().to_string(),
        ..EngineSettings::default()
    };
    let pack = |stem: &str| {
        execute_pack(PackRequest {
            recipe_id: Some(recipe.id.as_str()),
            recipe: &recipe,
            sources: std::slice::from_ref(&src),
            dest_dir: &dest,
            base_stem: stem,
            password: None,
            layer_passwords: Vec::new(),
            settings: &settings,
            data_dir: &data,
            vault: None,
            start_mode: StartMode::FullPipeline,
            payload_format: None,
            cancel: Arc::new(AtomicBool::new(false)),
        })
    };
    pack("clip").unwrap_or_else(|err| panic!("first parity pack failed: {err:?}"));
    pack("clip").unwrap_or_else(|err| panic!("second parity pack failed: {err:?}"));
    for name in [
        "clip.zip",
        "clip.par2",
        "clip.vol000+01.par2",
        "clip (2).zip",
        "clip (2).par2",
        "clip (2).vol000+01.par2",
    ] {
        assert!(dest.join(name).is_file(), "missing {name}");
    }
    assert!(!dest.join("unveil-parity.par2").exists());
}

#[test]
fn navigation_allows_only_exact_unveilzip_origins() {
    assert!(crate::navigation_allowed("unveilzip://localhost/"));
    assert!(crate::navigation_allowed(
        "unveilzip://localhost/index.html"
    ));
    assert!(crate::navigation_allowed(
        "http://unveilzip.localhost/styles.css"
    ));
    assert!(crate::navigation_allowed("https://unveilzip.localhost/"));
    assert!(!crate::navigation_allowed("http://unveilzip.evil.com/"));
    assert!(!crate::navigation_allowed(
        "https://unveilzip.localhost.evil/"
    ));
    assert!(!crate::navigation_allowed("http://example.com/"));
    assert!(crate::UNVEIL_CSP.contains("default-src 'self' unveilzip:"));
    assert!(crate::UNVEIL_CSP.contains("connect-src 'none'"));
    assert!(crate::UNVEIL_CSP.contains("frame-ancestors 'none'"));
}

#[cfg(unix)]
#[test]
fn pack_bridge_locked_vault_and_missing_recipe_write_nothing() {
    let tmp = TempDir::new("pack_bridge");
    let data = tmp.join("data");
    let dest = tmp.join("out");
    fs::create_dir_all(&dest).unwrap();
    let src = tmp.join("note.txt");
    fs::write(&src, b"hello pack").unwrap();
    {
        let bridge = AppBridge::new(&data);
        bridge
            .dispatch(
                "set_vault_passphrase",
                vec![Value::String("lock-me".into()), Value::Bool(false)],
            )
            .unwrap();
    }
    let bridge = AppBridge::new(&data);
    assert_eq!(
        bridge.get_bootstrap_state(false)["vaultLocked"],
        Value::Bool(true)
    );
    bridge
        .dispatch(
            "add_pack_sources",
            vec![Value::Array(vec![Value::String(
                src.to_string_lossy().into_owned(),
            )])],
        )
        .unwrap();

    let missing = bridge
        .dispatch(
            "pack_jobs_async",
            vec![
                Value::String(String::new()),
                Value::String(dest.to_string_lossy().into_owned()),
                Value::String("clip".into()),
            ],
        )
        .unwrap();
    assert_eq!(missing["status"], "missing_recipe");
    let unknown = bridge
        .dispatch(
            "pack_jobs_async",
            vec![
                Value::String("not-a-real-recipe".into()),
                Value::String(dest.to_string_lossy().into_owned()),
                Value::String("clip".into()),
            ],
        )
        .unwrap();
    assert_eq!(unknown["status"], "missing_recipe");
    assert_ne!(
        bridge
            .dispatch(
                "pack_jobs_async",
                vec![
                    Value::String("".into()),
                    Value::String(dest.to_string_lossy().into_owned()),
                    Value::String("clip".into()),
                ],
            )
            .unwrap()["status"],
        "started",
        "a missing recipe id fell back to a pack"
    );

    let store_stage = serde_json::json!({
        "type": "compress",
        "enabled": true,
        "format": "zip",
        "level": "store",
        "encrypt_headers": false,
        "exclude_globs": [],
        "strip_metadata": false,
        "rar_recovery_pct": null
    });
    let save = |id: &str, policy: serde_json::Value| {
        bridge
            .dispatch(
                "save_recipe",
                vec![serde_json::json!({
                    "schema_version": 1,
                    "id": id,
                    "name": id,
                    "builtin": false,
                    "pinned_slot": null,
                    "bundle_mode": "single_bundle",
                    "conflict_policy": "auto_suffix",
                    "password_policy": policy,
                    "verify_before_promote": true,
                    "auto_copy_share_card": false,
                    "stages": [store_stage.clone()]
                })],
            )
            .unwrap()
    };
    assert_eq!(
        save(
            "gen-locked",
            serde_json::json!({"type": "generate_and_save", "length": 16})
        )["ok"],
        Value::Bool(true)
    );
    assert_eq!(
        save(
            "vault-locked",
            serde_json::json!({"type": "vault_entry", "id": "missing"})
        )["ok"],
        Value::Bool(true)
    );
    assert_eq!(
        save(
            "ask-locked",
            serde_json::json!({"type": "prompt_each_time"})
        )["ok"],
        Value::Bool(true)
    );
    let pack_id = |id: &str, password: Option<&str>| {
        let mut args = vec![
            Value::String(id.into()),
            Value::String(dest.to_string_lossy().into_owned()),
            Value::String("clip".into()),
        ];
        if let Some(password) = password {
            args.push(Value::String(password.into()));
        }
        bridge.dispatch("pack_jobs_async", args).unwrap()
    };
    assert_eq!(pack_id("gen-locked", None)["status"], "vault_locked");
    assert_eq!(pack_id("vault-locked", None)["status"], "vault_locked");
    assert_eq!(pack_id("ask-locked", Some(""))["status"], "password");
    assert!(
        dest.read_dir().unwrap().next().is_none(),
        "locked vault created an output file"
    );

    let preview_dir = tmp.join("preview-never");
    let bad = serde_json::json!({
        "schema_version": 1,
        "id": "bad-strip",
        "name": "Bad",
        "builtin": false,
        "pinned_slot": null,
        "bundle_mode": "single_bundle",
        "conflict_policy": "auto_suffix",
        "password_policy": {"type": "none"},
        "verify_before_promote": true,
        "auto_copy_share_card": false,
        "stages": [
            {"type":"compress","enabled":true,"format":"zip","level":"normal","encrypt_headers":false,"exclude_globs":[],"strip_metadata":false,"rar_recovery_pct":null},
            {"type":"compress","enabled":true,"format":"zip","level":"maximum","encrypt_headers":false,"exclude_globs":[],"strip_metadata":false,"rar_recovery_pct":null},
            {"type":"strip_pk","enabled":true},
            {"type":"split","enabled":true,"mode":{"mode":"raw_bytes","bytes":65536}}
        ]
    });
    let preview = bridge
        .dispatch(
            "preview_pack",
            vec![
                bad,
                Value::String(preview_dir.to_string_lossy().into_owned()),
                Value::String("clip".into()),
            ],
        )
        .unwrap();
    let diags = preview["diagnostics"].as_array().expect("diagnostics");
    assert!(
        diags
            .iter()
            .any(|d| d["code"] == "pack.stripPkSplit" && d["severity"] == "error"),
        "{diags:?}"
    );
    assert!(
        diags
            .iter()
            .any(|d| d["code"] == "pack.outerNotStore" && d["quickFix"] == "set_level_store"),
        "{diags:?}"
    );
    assert!(diags.iter().all(|d| d.get("quickFix").is_some()));
    assert!(!preview_dir.exists(), "preview_pack created a directory");
    assert!(dest.read_dir().unwrap().next().is_none());
    fn has_stage(dir: &Path) -> bool {
        let Ok(rd) = fs::read_dir(dir) else {
            return false;
        };
        for ent in rd.flatten() {
            let name = ent.file_name().to_string_lossy().into_owned();
            if name.starts_with(".unveilzip_stage_pack_") {
                return true;
            }
            if ent.path().is_dir() && has_stage(&ent.path()) {
                return true;
            }
        }
        false
    }
    assert!(!has_stage(&tmp.path), "a pack stage directory was created");

    fn wait_pack(bridge: &AppBridge) {
        let start = std::time::Instant::now();
        while bridge.get_bootstrap_state(false)["packBusy"] == Value::Bool(true) {
            if start.elapsed().as_secs() > 20 {
                panic!("pack did not finish");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }
    assert_eq!(pack_id("standard-zip", None)["status"], "started");
    wait_pack(&bridge);
    assert!(
        dest.read_dir()
            .unwrap()
            .flatten()
            .any(|ent| { ent.path().extension().and_then(|ext| ext.to_str()) == Some("zip") }),
        "a recipe with no password did not pack while the vault was locked"
    );
    bridge
        .dispatch(
            "add_pack_sources",
            vec![Value::Array(vec![Value::String(
                src.to_string_lossy().into_owned(),
            )])],
        )
        .unwrap();
    assert_eq!(
        pack_id("ask-locked", Some("correct horse"))["status"],
        "started"
    );
    wait_pack(&bridge);
}

#[test]
fn pack_history_records_sources_and_overwrote_only_when_replaced() {
    let tmp = TempDir::new("pack_hist");
    let data = tmp.join("data");
    let dest = tmp.join("out");
    fs::create_dir_all(&dest).unwrap();
    let src = tmp.join("note.txt");
    fs::write(&src, b"hello pack").unwrap();
    let bridge = AppBridge::new(&data);
    let saved = bridge
        .dispatch(
            "save_recipe",
            vec![serde_json::json!({
                "schema_version": 1,
                "id": "recycle-zip",
                "name": "Recycle",
                "builtin": false,
                "pinned_slot": null,
                "bundle_mode": "single_bundle",
                "conflict_policy": "recycle_and_replace",
                "password_policy": {"type": "none"},
                "verify_before_promote": true,
                "auto_copy_share_card": true,
                "stages": [{
                    "type": "compress",
                    "enabled": true,
                    "format": "zip",
                    "level": "store",
                    "encrypt_headers": false,
                    "exclude_globs": [],
                    "strip_metadata": false,
                    "rar_recovery_pct": null
                }]
            })],
        )
        .unwrap();
    assert_eq!(saved["ok"], Value::Bool(true));
    bridge
        .dispatch(
            "add_pack_sources",
            vec![Value::Array(vec![Value::String(
                src.to_string_lossy().into_owned(),
            )])],
        )
        .unwrap();
    let started = bridge
        .dispatch(
            "pack_jobs_async",
            vec![
                Value::String("recycle-zip".into()),
                Value::String(dest.to_string_lossy().into_owned()),
                Value::String("clip".into()),
            ],
        )
        .unwrap();
    assert_eq!(started["status"], "started");
    bridge.dispatch("clear_pack_sources", vec![]).unwrap();
    let start = std::time::Instant::now();
    while bridge.get_bootstrap_state(false)["packBusy"] == Value::Bool(true) {
        if start.elapsed().as_secs() > 20 {
            panic!("pack did not finish");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let st = bridge.get_bootstrap_state(false);
    let rec = &st["history"][0];
    assert_eq!(rec["overwrote_existing"], Value::Bool(false));
    assert_eq!(
        rec["source_paths"][0].as_str().unwrap(),
        src.to_string_lossy().as_ref()
    );
    assert_eq!(rec["recipe_id"], "recycle-zip");
    assert!(st["packSources"].as_array().unwrap().is_empty());
    assert_eq!(st["canRestorePackSources"], Value::Bool(true));
    let restored = bridge.dispatch("restore_pack_sources", vec![]).unwrap();
    let paths = restored["state"]["packSources"].as_array().unwrap();
    assert_eq!(paths.len(), 1);
    assert_eq!(
        paths[0]["path"].as_str().unwrap(),
        src.to_string_lossy().as_ref()
    );
    assert_eq!(
        restored["state"]["canRestorePackSources"],
        Value::Bool(false)
    );
}

#[test]
fn auto_drop_groups_raw_split_and_keeps_one_mixed_batch() {
    let tmp = TempDir::new("auto_drop");
    let mut rng = rand::rngs::StdRng::seed_from_u64(7);
    let mut body = vec![0u8; 9000];
    rng.fill_bytes(&mut body);
    let zip_bytes = make_zip_bytes(&[("a.txt", &body)], None, true);
    let q = zip_bytes.len() / 4;
    let dir = tmp.join("parts");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("zebra_vid.mp4"), &zip_bytes[..q]).unwrap();
    fs::write(dir.join("mango_pic.jpg"), &zip_bytes[q..2 * q]).unwrap();
    fs::write(dir.join("alpha_doc.png"), &zip_bytes[2 * q..3 * q]).unwrap();
    fs::write(dir.join("omega_log.dat"), &zip_bytes[3 * q..]).unwrap();

    let bridge = AppBridge::new(&tmp.join("data"));
    bridge.route_drop(std::slice::from_ref(&dir), false);
    let st = bridge.get_bootstrap_state(false);
    assert!(st["pendingMixedDrop"].is_null());
    assert!(st["packSources"].as_array().unwrap().is_empty());
    assert_eq!(st["jobs"].as_array().unwrap().len(), 1);
    assert_eq!(st["jobs"][0]["kind"], "raw_split");

    bridge.dispatch("clear_queue", vec![]).unwrap();
    let zip = tmp.join("notes.zip");
    fs::write(&zip, make_zip_bytes(&[("a.txt", b"hello")], None, true)).unwrap();
    let plain = tmp.join("notes.txt");
    fs::write(&plain, b"plain").unwrap();
    bridge.route_drop(&[zip, plain], false);
    let st = bridge.get_bootstrap_state(false);
    assert!(st["jobs"].as_array().unwrap().is_empty());
    assert!(st["packSources"].as_array().unwrap().is_empty());
    assert_eq!(st["pendingMixedDrop"]["count"], 2);
    assert_eq!(st["pendingMixedDrop"]["paths"].as_array().unwrap().len(), 2);
}

#[test]
fn pack_folder_includes_nested_files_and_skips_symlink_dirs() {
    use crate::pack_verify::StartMode;
    use crate::recipes::*;
    let tmp = TempDir::new("pack_dir");
    let photos = tmp.join("photos");
    fs::create_dir_all(photos.join("nested")).unwrap();
    let payload = b"folder-file-payload-unveil";
    fs::write(photos.join("nested").join("note.txt"), payload).unwrap();
    let outside = tmp.join("outside");
    fs::create_dir(&outside).unwrap();
    let secret = b"symlink-secret-payload-unveil";
    fs::write(outside.join("secret.txt"), secret).unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside, photos.join("linked")).unwrap();
    }
    let preset = builtin_presets().remove(0);
    let zip_recipe = Recipe {
        id: "folder-zip".into(),
        stages: vec![RecipeStage::Compress {
            enabled: true,
            format: PackFormat::Zip,
            level: CompressionLevel::Store,
            encrypt_headers: false,
            exclude_globs: vec![],
            strip_metadata: true,
            rar_recovery_pct: None,
            password_policy: None,
        }],
        ..preset.clone()
    };
    let seven_recipe = Recipe {
        id: "folder-7z".into(),
        stages: vec![RecipeStage::Compress {
            enabled: true,
            format: PackFormat::SevenZ,
            level: CompressionLevel::Store,
            encrypt_headers: false,
            exclude_globs: vec![],
            strip_metadata: true,
            rar_recovery_pct: None,
            password_policy: None,
        }],
        ..preset
    };
    let dest = tmp.join("dest");
    fs::create_dir(&dest).unwrap();
    let zip_out = run_execute(
        &tmp,
        &zip_recipe,
        std::slice::from_ref(&photos),
        &dest,
        "photos",
        None,
        StartMode::FullPipeline,
        None,
        None,
    )
    .unwrap_or_else(|err| panic!("folder zip failed: {err:?}"));
    let file = fs::File::open(&zip_out.created[0]).unwrap();
    let mut archive = zip::ZipArchive::new(file).unwrap();
    let mut found = false;
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i).unwrap();
        let name = entry.name().map(|n| n.into_owned()).unwrap_or_default();
        let mut buf = Vec::new();
        entry.read_to_end(&mut buf).unwrap();
        assert!(
            !buf.windows(secret.len()).any(|w| w == secret),
            "zip followed a symlink directory into {name}"
        );
        if name.ends_with("note.txt") && buf == payload {
            found = true;
        }
    }
    assert!(found, "folder zip did not contain the nested file");

    let seven_dest = tmp.join("seven");
    fs::create_dir(&seven_dest).unwrap();
    let seven_out = run_execute(
        &tmp,
        &seven_recipe,
        std::slice::from_ref(&photos),
        &seven_dest,
        "photos",
        None,
        StartMode::FullPipeline,
        None,
        None,
    )
    .unwrap_or_else(|err| panic!("folder 7z failed: {err:?}"));
    let packed = fs::read(&seven_out.created[0]).unwrap();
    assert!(
        packed.windows(payload.len()).any(|w| w == payload),
        "7z archive omitted the file inside the folder"
    );
    assert!(
        !packed.windows(secret.len()).any(|w| w == secret),
        "7z archive followed a symlink directory"
    );

    #[cfg(unix)]
    {
        let link = tmp.join("linkdir");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        let link_dest = tmp.join("link-dest");
        fs::create_dir(&link_dest).unwrap();
        let link_pack = run_execute(
            &tmp,
            &zip_recipe,
            std::slice::from_ref(&link),
            &link_dest,
            "linked",
            None,
            StartMode::FullPipeline,
            None,
            None,
        );
        if let Ok(out) = link_pack {
            for path in out.created {
                let bytes = fs::read(&path).unwrap_or_default();
                assert!(
                    !bytes.windows(secret.len()).any(|w| w == secret),
                    "packing a symlink directory followed it"
                );
            }
        }
        assert_eq!(fs::read(outside.join("secret.txt")).unwrap(), secret);
    }

    let bridge = AppBridge::new(&tmp.join("drop-data"));
    bridge.route_drop(std::slice::from_ref(&photos), false);
    let st = bridge.get_bootstrap_state(false);
    assert!(st["jobs"].as_array().unwrap().is_empty());
    assert_eq!(st["packSources"].as_array().unwrap().len(), 1);
    assert_eq!(
        st["packSources"][0]["path"].as_str().unwrap(),
        photos.to_string_lossy().as_ref()
    );
}

fn wait_pack_idle(bridge: &AppBridge) {
    let start = Instant::now();
    while bridge.get_bootstrap_state(false)["packBusy"] == Value::Bool(true) {
        if start.elapsed().as_secs() > 20 {
            panic!("pack did not finish");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

fn pack_in_time(
    recipe: crate::recipes::Recipe,
    sources: Vec<PathBuf>,
    dest: PathBuf,
    stem: &str,
    password: Option<String>,
    settings: EngineSettings,
    data_dir: PathBuf,
) -> Result<crate::packer::PackOutcome, String> {
    use crate::pack_verify::StartMode;
    use crate::packer::{execute_pack, PackRequest};
    let _ = fs::create_dir_all(&data_dir);
    let stem = stem.to_string();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let id = recipe.id.clone();
        let result = execute_pack(PackRequest {
            recipe_id: Some(id.as_str()),
            recipe: &recipe,
            sources: &sources,
            dest_dir: &dest,
            base_stem: &stem,
            password,
            layer_passwords: Vec::new(),
            settings: &settings,
            data_dir: &data_dir,
            vault: None,
            start_mode: StartMode::FullPipeline,
            payload_format: None,
            cancel: Arc::new(AtomicBool::new(false)),
        });
        let _ = tx.send(result.map_err(|err| format!("{err:?}")));
    });
    match rx.recv_timeout(std::time::Duration::from_secs(20)) {
        Ok(result) => result,
        Err(_) => Err("pack did not finish".to_string()),
    }
}

struct FolderTree {
    photos: PathBuf,
    payload: Vec<u8>,
    secret: Vec<u8>,
    user_part: Vec<u8>,
}

fn make_folder_tree(root: &Path) -> FolderTree {
    let photos = root.join("photos");
    fs::create_dir_all(photos.join("nested")).unwrap();
    let payload = b"nested-folder-payload-unveil".to_vec();
    let user_part = b"caller-part-0000-not-the-stage".to_vec();
    let secret = b"symlink-secret-must-stay-out".to_vec();
    fs::write(photos.join("nested").join("note.txt"), &payload).unwrap();
    fs::write(photos.join("part_0000"), &user_part).unwrap();
    let outside = root.join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("secret.txt"), &secret).unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside, photos.join("linked")).unwrap();
        std::os::unix::fs::symlink(outside.join("secret.txt"), photos.join("alias.txt")).unwrap();
    }
    FolderTree {
        photos,
        payload,
        secret,
        user_part,
    }
}

fn assert_zip_keeps_caller_files(path: &Path, tree: &FolderTree) {
    let file = fs::File::open(path).unwrap();
    let mut archive = zip::ZipArchive::new(file).unwrap();
    let mut saw_note = false;
    let mut saw_part = false;
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i).unwrap();
        let name = entry.name().map(|n| n.into_owned()).unwrap_or_default();
        assert!(
            !name.contains(".unveilzip_stage_pack_"),
            "live stage packed as {name}"
        );
        let mut buf = Vec::new();
        entry.read_to_end(&mut buf).unwrap();
        assert!(
            !buf.windows(tree.secret.len()).any(|w| w == tree.secret),
            "symlink target packed in {name}"
        );
        if name.ends_with("note.txt") && buf == tree.payload {
            saw_note = true;
        }
        if name.ends_with("part_0000") && buf == tree.user_part {
            saw_part = true;
        }
    }
    assert!(saw_note, "nested file missing from {}", path.display());
    assert!(
        saw_part,
        "caller file named part_0000 was excluded with the stage"
    );
}

fn assert_no_stage_left(root: &Path) {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for ent in rd.flatten() {
            let name = ent.file_name();
            let name = name.to_string_lossy();
            assert!(
                !name.starts_with(".unveilzip_stage_pack_"),
                "stage left at {}",
                ent.path().display()
            );
            let path = ent.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_dir() {
                continue;
            }
            stack.push(path);
        }
    }
}

fn zip_store_recipe(id: &str) -> crate::recipes::Recipe {
    use crate::recipes::*;
    let preset = builtin_presets().remove(0);
    Recipe {
        id: id.into(),
        stages: vec![RecipeStage::Compress {
            enabled: true,
            format: PackFormat::Zip,
            level: CompressionLevel::Store,
            encrypt_headers: false,
            exclude_globs: vec![],
            strip_metadata: true,
            rar_recovery_pct: None,
            password_policy: None,
        }],
        ..preset
    }
}

fn assert_tree_unchanged(tree: &FolderTree) {
    assert_eq!(
        fs::read(tree.photos.join("nested").join("note.txt")).unwrap(),
        tree.payload
    );
    assert_eq!(
        fs::read(tree.photos.join("part_0000")).unwrap(),
        tree.user_part
    );
    assert_eq!(
        fs::read(
            tree.photos
                .parent()
                .unwrap()
                .join("outside")
                .join("secret.txt")
        )
        .unwrap(),
        tree.secret
    );
}

#[test]
fn default_empty_dest_packs_folder_beside_source() {
    let tmp = TempDir::new("pack_default_dest");
    let tree = make_folder_tree(&tmp.path);
    let bridge = AppBridge::new(&tmp.join("data"));
    bridge
        .dispatch(
            "add_pack_sources",
            vec![Value::Array(vec![Value::String(
                tree.photos.to_string_lossy().into_owned(),
            )])],
        )
        .unwrap();
    let started = bridge
        .dispatch(
            "pack_jobs_async",
            vec![
                Value::String("standard-zip".into()),
                Value::String(String::new()),
                Value::String("album".into()),
            ],
        )
        .unwrap();
    assert_eq!(started["status"], "started");
    wait_pack_idle(&bridge);
    let st = bridge.get_bootstrap_state(false);
    let created = st["history"][0]["created_paths"][0]
        .as_str()
        .unwrap_or_else(|| panic!("default zip pack produced nothing: {}", st["history"]));
    let created_path = PathBuf::from(created);
    assert_eq!(
        created_path.parent().unwrap(),
        tree.photos.parent().unwrap(),
        "empty destination packed the folder inside itself"
    );
    assert!(
        !created_path.starts_with(&tree.photos),
        "archive landed inside the source: {}",
        created_path.display()
    );
    assert_zip_keeps_caller_files(&created_path, &tree);
    assert_tree_unchanged(&tree);
    assert_no_stage_left(&tree.photos);

    bridge
        .dispatch(
            "add_pack_sources",
            vec![Value::Array(vec![Value::String(
                tree.photos.to_string_lossy().into_owned(),
            )])],
        )
        .unwrap();
    let encrypted = bridge
        .dispatch(
            "pack_jobs_async",
            vec![
                Value::String("encrypted-7z-carrier".into()),
                Value::String(String::new()),
                Value::String("sealed".into()),
                Value::String("s3cret-pass".into()),
            ],
        )
        .unwrap();
    assert_eq!(encrypted["status"], "started", "{encrypted}");
    wait_pack_idle(&bridge);
    let st = bridge.get_bootstrap_state(false);
    let created = st["history"][0]["created_paths"][0]
        .as_str()
        .unwrap_or_else(|| panic!("encrypted pack produced nothing: {}", st["history"]));
    let created_path = PathBuf::from(created);
    assert!(
        !created_path.starts_with(&tree.photos),
        "encrypted archive landed inside the source: {}",
        created_path.display()
    );
    let names = seven_member_names(&created_path, "s3cret-pass", 0);
    assert!(
        names.iter().any(|name| name.ends_with("note.txt")),
        "encrypted archive dropped the nested file: {names:?}"
    );
    assert!(
        names
            .iter()
            .all(|name| !name.contains(".unveilzip_stage_pack_")),
        "encrypted archive packed the live stage: {names:?}"
    );
    assert_tree_unchanged(&tree);
    assert_no_stage_left(&tree.photos);

    bridge.dispatch("clear_pack_sources", vec![]).unwrap();
    let loose = tmp.join("loose.txt");
    fs::write(&loose, b"loose-file").unwrap();
    bridge
        .dispatch(
            "add_pack_sources",
            vec![Value::Array(vec![Value::String(
                loose.to_string_lossy().into_owned(),
            )])],
        )
        .unwrap();
    let file_pack = bridge
        .dispatch(
            "pack_jobs_async",
            vec![
                Value::String("standard-zip".into()),
                Value::String(String::new()),
                Value::String("loose".into()),
            ],
        )
        .unwrap();
    assert_eq!(file_pack["status"], "started");
    wait_pack_idle(&bridge);
    let st = bridge.get_bootstrap_state(false);
    let created = PathBuf::from(
        st["history"][0]["created_paths"][0]
            .as_str()
            .expect("file pack produced nothing"),
    );
    assert_eq!(created.parent().unwrap(), loose.parent().unwrap());
    assert_ne!(created, loose);
    assert_eq!(fs::read(&loose).unwrap(), b"loose-file");
}

#[test]
fn dest_inside_source_skips_live_stage_and_finishes() {
    use crate::recipes::*;
    let tmp = TempDir::new("pack_dest_inside");
    let tree = make_folder_tree(&tmp.path);
    let carrier = tmp.join("cover.png");
    fs::write(&carrier, png_carrier(4096)).unwrap();
    let settings = EngineSettings::default();
    let data = tmp.join("data");

    let direct = pack_in_time(
        zip_store_recipe("inside-zip"),
        vec![tree.photos.clone()],
        tree.photos.clone(),
        "plain",
        None,
        settings.clone(),
        data.clone(),
    )
    .expect("directory dest equal to the source did not finish");
    assert!(direct.created[0].starts_with(&tree.photos));
    assert_zip_keeps_caller_files(&direct.created[0], &tree);
    assert_tree_unchanged(&tree);
    assert_no_stage_left(&tree.photos);

    let carrier_zip = Recipe {
        id: "carrier-zip".into(),
        stages: vec![
            RecipeStage::Compress {
                enabled: true,
                format: PackFormat::Zip,
                level: CompressionLevel::Store,
                encrypt_headers: false,
                exclude_globs: vec![],
                strip_metadata: true,
                rar_recovery_pct: None,
                password_policy: None,
            },
            RecipeStage::CarrierPrepend {
                enabled: true,
                carrier_path: carrier.to_string_lossy().into_owned(),
            },
        ],
        ..builtin_presets().remove(0)
    };
    let nested_dest = tree.photos.join("out");
    fs::create_dir(&nested_dest).unwrap();
    let nested = pack_in_time(
        carrier_zip,
        vec![tree.photos.clone()],
        nested_dest.clone(),
        "wrapped",
        None,
        settings.clone(),
        data.clone(),
    )
    .expect("carrier pack into a folder inside the source did not finish");
    assert!(nested.created[0].starts_with(&nested_dest));
    assert_zip_keeps_caller_files(&nested.created[0], &tree);
    assert_tree_unchanged(&tree);
    assert_no_stage_left(&tree.photos);

    let mut sealed = builtin_presets()
        .into_iter()
        .find(|recipe| recipe.id == "encrypted-7z-carrier")
        .unwrap();
    match sealed.stages.get_mut(1) {
        Some(RecipeStage::CarrierPrepend { carrier_path, .. }) => {
            *carrier_path = carrier.to_string_lossy().into_owned();
        }
        other => panic!("encrypted-7z-carrier layout changed: {other:?}"),
    }
    let carrier_len = fs::metadata(&carrier).unwrap().len() as usize;
    let sealed_out = pack_in_time(
        sealed,
        vec![tree.photos.clone()],
        tree.photos.clone(),
        "sealed",
        Some("s3cret-pass".into()),
        settings,
        data,
    )
    .expect("encrypted-7z-carrier with dest equal to the source did not finish");
    let names = seven_member_names(&sealed_out.created[0], "s3cret-pass", carrier_len);
    assert!(
        names.iter().any(|name| name.ends_with("note.txt")),
        "carrier 7z dropped the nested file: {names:?}"
    );
    assert!(
        names
            .iter()
            .any(|name| name.ends_with("part_0000") && !name.contains(".unveilzip_stage_pack_")),
        "caller part_0000 missing: {names:?}"
    );
    assert!(
        names
            .iter()
            .all(|name| !name.contains(".unveilzip_stage_pack_")),
        "carrier 7z packed the live stage: {names:?}"
    );
    assert_tree_unchanged(&tree);
    assert_no_stage_left(&tree.photos);

    let empty = tmp.join("empty");
    fs::create_dir(&empty).unwrap();
    let empty_out = pack_in_time(
        zip_store_recipe("empty-zip"),
        vec![empty.clone()],
        empty.clone(),
        "empty",
        None,
        EngineSettings::default(),
        tmp.join("empty-data"),
    );
    match empty_out {
        Ok(out) => {
            let file = fs::File::open(&out.created[0]).unwrap();
            let mut archive = zip::ZipArchive::new(file).unwrap();
            for i in 0..archive.len() {
                let name = archive
                    .by_index(i)
                    .unwrap()
                    .name()
                    .map(|n| n.into_owned())
                    .unwrap_or_default();
                assert!(
                    !name.contains(".unveilzip_stage_pack_"),
                    "empty folder packed the stage lock as {name}"
                );
            }
        }
        Err(msg) => {
            assert!(
                !msg.contains("refusing an empty archive"),
                "stage lock counted as a caller file: {msg}"
            );
            assert!(!msg.contains("did not finish"), "{msg}");
        }
    }
}

fn seven_member_names(path: &Path, password: &str, skip: usize) -> Vec<String> {
    use sevenz_turbo::{Archive, Password};
    use std::io::Cursor;
    let bytes = fs::read(path).unwrap();
    assert!(
        bytes.len() > skip,
        "archive shorter than the carrier: {}",
        bytes.len()
    );
    let mut cur = Cursor::new(&bytes[skip..]);
    let archive = Archive::read(&mut cur, &Password::from(password))
        .unwrap_or_else(|err| panic!("could not read 7z members from {}: {err}", path.display()));
    archive
        .files
        .iter()
        .map(|entry| entry.name().to_string())
        .collect()
}

#[cfg(unix)]
#[test]
fn rar_list_skips_symlinks_and_live_stage() {
    use crate::recipes::*;
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempDir::new("pack_rar_stage");
    let script = tmp.join("rar");
    fs::write(
        &script,
        r#"#!/bin/sh
out=
list=
prev=
for arg in "$@"; do
  case "$arg" in
    @*) list=${arg#@} ;;
  esac
  case "$prev" in
    --) out=$arg ;;
  esac
  prev=$arg
done
exec python3 - "$list" "$out" <<'PY'
import os, sys, zipfile
list_path, out_path = sys.argv[1], sys.argv[2]
if not list_path or not out_path:
    sys.stderr.write("rar fixture missing list or archive\n")
    sys.exit(1)
data = open(list_path, "rb").read()
if data.startswith(b"\xff\xfe"):
    data = data[2:]
text = data.decode("utf-16-le")
paths = [line for line in text.split("\n") if line]
if not paths:
    sys.stderr.write("rar fixture got no files\n")
    sys.exit(1)
with zipfile.ZipFile(out_path, "w") as zf:
    for path in paths:
        norm = path.replace("\\", "/")
        base = norm.rsplit("/", 1)[-1]
        if ".unveilzip_stage_pack_" in norm or base.startswith(".unveilzip_stage_pack_"):
            sys.stderr.write("stage path in rar list: %s\n" % path)
            sys.exit(2)
        if os.path.islink(path):
            sys.stderr.write("symlink in rar list: %s\n" % path)
            sys.exit(3)
        if os.path.isdir(path):
            sys.stderr.write("directory in rar list: %s\n" % path)
            sys.exit(4)
        zf.write(path, arcname=base)
PY
"#,
    )
    .unwrap();
    let mut perms = fs::metadata(&script).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&script, perms).unwrap();

    let tree = make_folder_tree(&tmp.path);
    let preset = builtin_presets().remove(0);
    let recipe = Recipe {
        id: "folder-rar".into(),
        stages: vec![RecipeStage::Compress {
            enabled: true,
            format: PackFormat::Rar,
            level: CompressionLevel::Store,
            encrypt_headers: false,
            exclude_globs: vec![],
            strip_metadata: true,
            rar_recovery_pct: None,
            password_policy: None,
        }],
        ..preset
    };
    let settings = EngineSettings {
        rar_path: script.display().to_string(),
        ..EngineSettings::default()
    };
    let out = pack_in_time(
        recipe,
        vec![tree.photos.clone()],
        tree.photos.clone(),
        "album",
        None,
        settings,
        tmp.join("data"),
    )
    .expect("rar folder pack did not finish");
    assert_zip_keeps_caller_files(&out.created[0], &tree);
    assert_tree_unchanged(&tree);
    assert_no_stage_left(&tree.photos);
}

#[test]
fn auto_drop_walks_nested_files_without_symlinks_or_stage() {
    let tmp = TempDir::new("drop_nested");
    let mut rng = rand::rngs::StdRng::seed_from_u64(11);
    let mut body = vec![0u8; 9000];
    rng.fill_bytes(&mut body);
    let zip_bytes = make_zip_bytes(&[("a.txt", &body)], None, true);
    let q = zip_bytes.len() / 4;
    let deep = tmp.join("parts").join("deep");
    fs::create_dir_all(&deep).unwrap();
    fs::write(deep.join("zebra_vid.mp4"), &zip_bytes[..q]).unwrap();
    fs::write(deep.join("mango_pic.jpg"), &zip_bytes[q..2 * q]).unwrap();
    fs::write(deep.join("alpha_doc.png"), &zip_bytes[2 * q..3 * q]).unwrap();
    fs::write(deep.join("omega_log.dat"), &zip_bytes[3 * q..]).unwrap();
    fs::write(deep.join(".unveilzip_stage_pack_old.lock"), b"lock").unwrap();
    #[cfg(unix)]
    {
        let outside = tmp.join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("secret.txt"), b"not-a-part").unwrap();
        std::os::unix::fs::symlink(&outside, deep.join("linked")).unwrap();
    }
    let bridge = AppBridge::new(&tmp.join("split-data"));
    bridge.route_drop(&[tmp.join("parts")], false);
    let st = bridge.get_bootstrap_state(false);
    assert!(
        st["pendingMixedDrop"].is_null(),
        "{}",
        st["pendingMixedDrop"]
    );
    assert!(st["packSources"].as_array().unwrap().is_empty());
    assert_eq!(st["jobs"].as_array().unwrap().len(), 1);
    assert_eq!(st["jobs"][0]["kind"], "raw_split");

    let zip = tmp.join("notes.zip");
    fs::write(&zip, make_zip_bytes(&[("a.txt", b"hello")], None, true)).unwrap();
    let folder = tmp.join("folder");
    fs::create_dir_all(folder.join("sub")).unwrap();
    fs::write(folder.join("sub").join("plain.txt"), b"plain").unwrap();
    let mixed = AppBridge::new(&tmp.join("mix-data"));
    mixed.route_drop(&[zip.clone(), folder], false);
    let st = mixed.get_bootstrap_state(false);
    assert!(st["jobs"].as_array().unwrap().is_empty());
    assert!(st["packSources"].as_array().unwrap().is_empty());
    assert_eq!(st["pendingMixedDrop"]["count"], 2);
    assert_eq!(st["pendingMixedDrop"]["paths"].as_array().unwrap().len(), 2);

    let stage_only = tmp.join("staged");
    fs::create_dir_all(stage_only.join(".unveilzip_stage_pack_old")).unwrap();
    fs::write(
        stage_only
            .join(".unveilzip_stage_pack_old")
            .join("plain.txt"),
        b"hidden",
    )
    .unwrap();
    let unveil = AppBridge::new(&tmp.join("stage-data"));
    unveil.route_drop(&[zip, stage_only], false);
    let st = unveil.get_bootstrap_state(false);
    assert!(
        st["pendingMixedDrop"].is_null(),
        "{}",
        st["pendingMixedDrop"]
    );
    assert!(st["packSources"].as_array().unwrap().is_empty());
    assert_eq!(st["jobs"].as_array().unwrap().len(), 1);

    #[cfg(unix)]
    {
        let link_dir = tmp.join("links");
        fs::create_dir(&link_dir).unwrap();
        std::os::unix::fs::symlink(
            tmp.join("folder").join("sub").join("plain.txt"),
            link_dir.join("plain.txt"),
        )
        .unwrap();
        let linked = AppBridge::new(&tmp.join("link-data"));
        let archive = tmp.join("other.zip");
        fs::write(&archive, make_zip_bytes(&[("a.txt", b"hello")], None, true)).unwrap();
        linked.route_drop(&[archive, link_dir], false);
        let st = linked.get_bootstrap_state(false);
        assert!(
            st["pendingMixedDrop"].is_null(),
            "symlink was followed: {}",
            st["pendingMixedDrop"]
        );
        assert_eq!(st["jobs"].as_array().unwrap().len(), 1);
    }
}

fn standard_zip_preset() -> crate::recipes::Recipe {
    crate::recipes::builtin_presets()
        .into_iter()
        .find(|recipe| recipe.id == "standard-zip")
        .expect("standard-zip preset")
}

fn store_stage(format: crate::recipes::PackFormat) -> crate::recipes::RecipeStage {
    use crate::recipes::*;
    RecipeStage::Compress {
        enabled: true,
        format,
        level: CompressionLevel::Store,
        encrypt_headers: false,
        exclude_globs: vec![],
        strip_metadata: true,
        rar_recovery_pct: None,
        password_policy: None,
    }
}

fn recipe_stages(id: &str, stages: Vec<crate::recipes::RecipeStage>) -> crate::recipes::Recipe {
    use crate::recipes::*;
    let preset = builtin_presets().remove(0);
    Recipe {
        id: id.into(),
        stages,
        ..preset
    }
}

fn write_nested_note(root: &Path) -> (PathBuf, PathBuf, Vec<u8>) {
    let folder = root.join("photos");
    let note = folder.join("nested").join("note.txt");
    fs::create_dir_all(note.parent().unwrap()).unwrap();
    let payload = b"nested-second-layer-payload".to_vec();
    fs::write(&note, &payload).unwrap();
    (folder, note, payload)
}

fn assert_promoted_holds(path: &Path, payload: &[u8]) {
    let bytes = fs::read(path).unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
    assert!(
        bytes.len() > 22,
        "empty archive ({} bytes) at {}",
        bytes.len(),
        path.display()
    );
    let file = fs::File::open(path).unwrap();
    if let Ok(mut archive) = zip::ZipArchive::new(file) {
        assert!(
            !archive.is_empty(),
            "zip at {} has no members",
            path.display()
        );
        for i in 0..archive.len() {
            let mut entry = archive.by_index(i).unwrap();
            let mut buf = Vec::new();
            entry.read_to_end(&mut buf).unwrap();
            if buf == payload || buf.windows(payload.len()).any(|w| w == payload) {
                return;
            }
            if let Ok(mut inner) = zip::ZipArchive::new(Cursor::new(buf)) {
                for j in 0..inner.len() {
                    let mut nested = inner.by_index(j).unwrap();
                    let mut inner_buf = Vec::new();
                    nested.read_to_end(&mut inner_buf).unwrap();
                    if inner_buf == payload {
                        return;
                    }
                }
            }
        }
        panic!("zip at {} dropped the nested file", path.display());
    }
    assert!(
        bytes.windows(payload.len()).any(|w| w == payload),
        "archive at {} dropped the nested file",
        path.display()
    );
}

fn queued_part_paths(st: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for job in st["jobs"].as_array().unwrap() {
        for part in job["parts"].as_array().unwrap() {
            if let Some(path) = part["path"].as_str() {
                out.push(path.to_string());
            }
        }
    }
    out
}

#[test]
fn second_layer_zip_and_7z_keep_nested_file() {
    use crate::recipes::PackFormat;
    let tmp = TempDir::new("two_layer");
    let (folder, note, payload) = write_nested_note(&tmp.path);
    let settings = EngineSettings::default();
    let data = tmp.join("data");

    let zip_dest = tmp.join("zip-out");
    fs::create_dir(&zip_dest).unwrap();
    let zip_out = pack_in_time(
        recipe_stages(
            "zip-zip",
            vec![store_stage(PackFormat::Zip), store_stage(PackFormat::Zip)],
        ),
        vec![folder.clone()],
        zip_dest,
        "album",
        None,
        settings.clone(),
        data.clone(),
    )
    .expect("zip then zip dropped the previous layer");
    assert_promoted_holds(&zip_out.created[0], &payload);
    assert_eq!(fs::read(&note).unwrap(), payload);

    let seven_dest = tmp.join("seven-out");
    fs::create_dir(&seven_dest).unwrap();
    let seven_out = pack_in_time(
        recipe_stages(
            "zip-7z",
            vec![
                store_stage(PackFormat::Zip),
                store_stage(PackFormat::SevenZ),
            ],
        ),
        vec![folder],
        seven_dest,
        "album",
        None,
        settings,
        data,
    )
    .expect("zip then 7z dropped the previous layer");
    assert_promoted_holds(&seven_out.created[0], &payload);
    assert_eq!(fs::read(&note).unwrap(), payload);
}

#[test]
fn rename_then_compress_keeps_renamed_bytes() {
    use crate::recipes::*;
    let tmp = TempDir::new("rename_layer");
    let src = tmp.join("note.txt");
    let payload = b"renamed-layer-bytes-unveil".to_vec();
    fs::write(&src, &payload).unwrap();
    let dest = tmp.join("out");
    fs::create_dir(&dest).unwrap();
    let recipe = recipe_stages(
        "rename-zip",
        vec![
            RecipeStage::Rename {
                enabled: true,
                pattern: RenamePattern::KeepStem,
                suffix: Some("dat".into()),
            },
            store_stage(PackFormat::Zip),
        ],
    );
    let out = pack_in_time(
        recipe,
        vec![src.clone()],
        dest,
        "clip",
        None,
        EngineSettings::default(),
        tmp.join("data"),
    )
    .expect("rename then zip dropped the renamed file");
    let file = fs::File::open(&out.created[0]).unwrap();
    let mut archive = zip::ZipArchive::new(file).unwrap();
    assert!(
        !archive.is_empty(),
        "rename then zip promoted an empty archive"
    );
    let mut found = false;
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i).unwrap();
        let name = entry.name().map(|n| n.into_owned()).unwrap_or_default();
        let mut buf = Vec::new();
        entry.read_to_end(&mut buf).unwrap();
        if name.ends_with("clip.dat") && buf == payload {
            found = true;
        }
    }
    assert!(found, "promoted archive is missing the renamed bytes");
    assert!(fs::metadata(&out.created[0]).unwrap().len() > 22);
    assert_eq!(fs::read(&src).unwrap(), payload);
}

#[cfg(unix)]
#[test]
fn outer_rar_lists_previous_layer_file() {
    use crate::recipes::PackFormat;
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempDir::new("rar_layer");
    let script = tmp.join("rar");
    fs::write(
        &script,
        r#"#!/bin/sh
out=
list=
prev=
for arg in "$@"; do
  case "$arg" in
    @*) list=${arg#@} ;;
  esac
  case "$prev" in
    --) out=$arg ;;
  esac
  prev=$arg
done
exec python3 - "$list" "$out" <<'PY'
import os, sys, zipfile
list_path, out_path = sys.argv[1], sys.argv[2]
if not list_path or not out_path:
    sys.stderr.write("rar fixture missing list or archive\n")
    sys.exit(1)
data = open(list_path, "rb").read()
if data.startswith(b"\xff\xfe"):
    data = data[2:]
text = data.decode("utf-16-le")
paths = [line for line in text.split("\n") if line]
if not paths:
    sys.stderr.write("rar fixture got no files\n")
    sys.exit(1)
saw_layer = False
with zipfile.ZipFile(out_path, "w") as zf:
    for path in paths:
        norm = path.replace("\\", "/")
        base = norm.rsplit("/", 1)[-1]
        if base.startswith(".unveilzip_stage_pack_"):
            sys.stderr.write("stage entry in rar list: %s\n" % path)
            sys.exit(2)
        if os.path.islink(path):
            sys.stderr.write("symlink in rar list: %s\n" % path)
            sys.exit(3)
        if os.path.isdir(path):
            sys.stderr.write("directory in rar list: %s\n" % path)
            sys.exit(4)
        if base == "part_0000":
            saw_layer = True
        zf.write(path, arcname=base)
if not saw_layer:
    sys.stderr.write("previous layer file missing from rar list\n")
    sys.exit(5)
PY
"#,
    )
    .unwrap();
    let mut perms = fs::metadata(&script).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&script, perms).unwrap();

    let (folder, note, payload) = write_nested_note(&tmp.path);
    let dest = tmp.join("out");
    fs::create_dir(&dest).unwrap();
    let settings = EngineSettings {
        rar_path: script.display().to_string(),
        ..EngineSettings::default()
    };
    let out = pack_in_time(
        recipe_stages(
            "zip-rar",
            vec![store_stage(PackFormat::Zip), store_stage(PackFormat::Rar)],
        ),
        vec![folder],
        dest,
        "album",
        None,
        settings,
        tmp.join("data"),
    )
    .expect("zip then rar dropped the previous layer");
    assert_promoted_holds(&out.created[0], &payload);
    assert_eq!(fs::read(&note).unwrap(), payload);
}

#[test]
fn unveil_drop_and_resolve_see_nested_archive() {
    let tmp = TempDir::new("unveil_nested");
    let folder = tmp.join("drop");
    fs::create_dir_all(folder.join("sub")).unwrap();
    let nested = folder.join("sub").join("notes.zip");
    fs::write(
        &nested,
        make_zip_bytes(&[("a.txt", b"nested-archive")], None, true),
    )
    .unwrap();
    let plain = tmp.join("plain.txt");
    fs::write(&plain, b"plain").unwrap();
    let target = tmp.join("secret.zip");
    fs::write(
        &target,
        make_zip_bytes(&[("a.txt", b"secret-target")], None, true),
    )
    .unwrap();
    let alias = folder.join("alias.zip");
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&target, &alias).unwrap();
    }

    let nested_s = nested.to_string_lossy().into_owned();
    let target_s = target.to_string_lossy().into_owned();
    let alias_s = alias.to_string_lossy().into_owned();
    let folder_s = folder.to_string_lossy().into_owned();
    let plain_s = plain.to_string_lossy().into_owned();

    let unveil = AppBridge::new(&tmp.join("unveil-data"));
    let set = unveil
        .dispatch("set_drop_mode", vec![Value::String("unveil".into())])
        .unwrap();
    assert_eq!(set["dropMode"], "unveil");
    unveil.route_drop(std::slice::from_ref(&folder), false);
    let st = unveil.get_bootstrap_state(false);
    let queued = queued_part_paths(&st);
    assert!(
        queued.iter().any(|path| path == &nested_s),
        "unveil drop missed the nested archive: {queued:?}"
    );
    assert!(
        queued
            .iter()
            .all(|path| path != &target_s && path != &alias_s),
        "unveil drop enqueued a symlinked archive: {queued:?}"
    );
    assert!(st["packSources"].as_array().unwrap().is_empty());

    let pack = AppBridge::new(&tmp.join("pack-data"));
    let set = pack
        .dispatch("set_drop_mode", vec![Value::String("pack".into())])
        .unwrap();
    assert_eq!(set["dropMode"], "pack");
    pack.route_drop(std::slice::from_ref(&folder), false);
    let st = pack.get_bootstrap_state(false);
    assert!(st["jobs"].as_array().unwrap().is_empty());
    assert_eq!(st["packSources"].as_array().unwrap().len(), 1);
    assert_eq!(st["packSources"][0]["path"].as_str().unwrap(), folder_s);

    let mixed = AppBridge::new(&tmp.join("mix-data"));
    mixed.route_drop(&[folder.clone(), plain.clone()], false);
    let st = mixed.get_bootstrap_state(false);
    assert_eq!(st["pendingMixedDrop"]["count"], 2);
    let pending: Vec<&str> = st["pendingMixedDrop"]["paths"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(pending.contains(&folder_s.as_str()));
    assert!(pending.iter().all(|path| *path != nested_s));
    assert!(st["jobs"].as_array().unwrap().is_empty());
    mixed
        .dispatch("resolve_mixed_drop", vec![Value::String("unveil".into())])
        .unwrap();
    let st = mixed.get_bootstrap_state(false);
    let queued = queued_part_paths(&st);
    assert!(
        queued.iter().any(|path| path == &nested_s),
        "resolve unveil missed the nested archive: {queued:?}"
    );
    assert!(
        queued
            .iter()
            .all(|path| path != &target_s && path != &alias_s),
        "resolve unveil enqueued a symlinked archive: {queued:?}"
    );

    let mixed_pack = AppBridge::new(&tmp.join("mix-pack-data"));
    mixed_pack.route_drop(&[folder, plain], false);
    mixed_pack
        .dispatch("resolve_mixed_drop", vec![Value::String("pack".into())])
        .unwrap();
    let st = mixed_pack.get_bootstrap_state(false);
    let sources: Vec<&str> = st["packSources"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["path"].as_str())
        .collect();
    assert!(sources.contains(&folder_s.as_str()));
    assert!(sources.contains(&plain_s.as_str()));
    assert!(sources.iter().all(|path| *path != nested_s));
}

#[test]
fn orb_drop_follows_orb_mode_not_the_open_tab() {
    let tmp = TempDir::new("orb-drop-mode");
    let bridge = AppBridge::new(&tmp.join("data"));
    assert_eq!(bridge.toggle_mini_orb(Some(true), false)["miniOrb"], true);
    bridge
        .dispatch(
            "update_settings",
            vec![serde_json::json!({ "orb_drop_mode": "pack" })],
        )
        .unwrap();
    // Opposite of the orb's Pack mode. Shift swaps Pack and Unveil.
    let set = bridge
        .dispatch("set_drop_mode", vec![Value::String("unveil".into())])
        .unwrap();
    assert_eq!(set["dropMode"], "unveil");
    let st = bridge.get_bootstrap_state(false);
    assert_eq!(st["miniOrb"], true);
    assert_eq!(st["settings"]["orb_drop_mode"], "pack");
    assert_eq!(st["dropMode"], "unveil");

    let file = tmp.join("note.zip");
    fs::write(&file, make_zip_bytes(&[("a.txt", b"orb-drop")], None, true)).unwrap();

    let hint = bridge.drop_overlay_hint(false);
    assert_eq!(hint["mode"], "pack");
    assert_eq!(hint["shiftOverride"], false);
    bridge.route_drop(std::slice::from_ref(&file), false);
    let st = bridge.get_bootstrap_state(false);
    assert_eq!(st["miniOrb"], true);
    assert!(st["jobs"].as_array().unwrap().is_empty());
    assert_eq!(st["packSources"].as_array().unwrap().len(), 1);
    assert_eq!(
        st["packSources"][0]["path"].as_str().unwrap(),
        file.to_string_lossy().as_ref()
    );

    bridge.dispatch("clear_pack_sources", vec![]).unwrap();

    let hint = bridge.drop_overlay_hint(true);
    assert_eq!(hint["mode"], "unveil");
    assert_eq!(hint["shiftOverride"], true);
    bridge.route_drop(std::slice::from_ref(&file), true);
    let st = bridge.get_bootstrap_state(false);
    assert!(
        st["packSources"].as_array().unwrap().is_empty(),
        "shift on a pack orb unveils, it does not pack"
    );
    assert!(
        !st["jobs"].as_array().unwrap().is_empty(),
        "shift on a pack orb should queue the file"
    );
}

#[test]
fn overlay_prefers_the_recipe_the_page_is_packing() {
    let tmp = TempDir::new("orb-recipe");
    let bridge = AppBridge::new(&tmp.join("data"));
    let hint = bridge.drop_overlay_hint(false);
    assert_eq!(hint["recipeName"], "Standard ZIP");

    bridge
        .dispatch(
            "remember_pack_recipe",
            vec![Value::String("quick-suffix".into())],
        )
        .unwrap();
    let hint = bridge.drop_overlay_hint(false);
    assert_eq!(hint["recipeName"], "Quick suffix");
    assert_eq!(
        bridge.get_bootstrap_state(false)["settings"]["default_recipe_id"],
        "standard-zip"
    );

    bridge
        .dispatch(
            "remember_pack_recipe",
            vec![Value::String("missing-recipe".into())],
        )
        .unwrap();
    let hint = bridge.drop_overlay_hint(false);
    assert_eq!(hint["recipeName"], "Standard ZIP");
    assert_eq!(
        bridge.get_bootstrap_state(false)["settings"]["default_recipe_id"],
        "standard-zip"
    );

    bridge
        .dispatch("set_drop_mode", vec![Value::String("unveil".into())])
        .unwrap();
    assert_eq!(bridge.drop_overlay_hint(false)["recipeName"], "");
}

#[test]
fn pack_dest_relative_source_uses_dot() {
    use crate::bridge::pack_dest;
    let settings = EngineSettings::default();
    assert_eq!(
        pack_dest("", &[PathBuf::from("photos")], &settings),
        PathBuf::from(".")
    );
    assert_eq!(
        pack_dest("", &[PathBuf::from("note.txt")], &settings),
        PathBuf::from(".")
    );
    assert_eq!(pack_dest("", &[], &settings), PathBuf::from("."));
    let (abs_dir, abs_file, parent) = if cfg!(windows) {
        (
            PathBuf::from(r"C:\tmp\work\photos"),
            PathBuf::from(r"C:\tmp\work\note.txt"),
            PathBuf::from(r"C:\tmp\work"),
        )
    } else {
        (
            PathBuf::from("/tmp/work/photos"),
            PathBuf::from("/tmp/work/note.txt"),
            PathBuf::from("/tmp/work"),
        )
    };
    assert_eq!(pack_dest("", &[abs_dir], &settings), parent);
    assert_eq!(pack_dest("", &[abs_file], &settings), parent);
    assert_eq!(
        pack_dest("chosen", &[PathBuf::from("photos")], &settings),
        PathBuf::from("chosen")
    );
    let mut fixed = settings;
    fixed.output_mode = "fixed".into();
    fixed.fixed_output_dir = "/var/out".into();
    assert_eq!(
        pack_dest("", &[PathBuf::from("photos")], &fixed),
        PathBuf::from("/var/out")
    );
}

fn stored_zip_bytes(entries: &[(&[u8], &[u8])]) -> Vec<u8> {
    fn lfh(name: &[u8], data: &[u8]) -> (Vec<u8>, u32) {
        let crc = crc32fast::hash(data);
        let mut v = Vec::new();
        v.extend_from_slice(b"PK\x03\x04");
        v.extend_from_slice(&20u16.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&crc.to_le_bytes());
        v.extend_from_slice(&(data.len() as u32).to_le_bytes());
        v.extend_from_slice(&(data.len() as u32).to_le_bytes());
        v.extend_from_slice(&(name.len() as u16).to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(name);
        v.extend_from_slice(data);
        (v, crc)
    }
    fn cdh(name: &[u8], data: &[u8], crc: u32, offset: u32) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(b"PK\x01\x02");
        v.extend_from_slice(&20u16.to_le_bytes());
        v.extend_from_slice(&20u16.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&crc.to_le_bytes());
        v.extend_from_slice(&(data.len() as u32).to_le_bytes());
        v.extend_from_slice(&(data.len() as u32).to_le_bytes());
        v.extend_from_slice(&(name.len() as u16).to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&0u32.to_le_bytes());
        v.extend_from_slice(&offset.to_le_bytes());
        v.extend_from_slice(name);
        v
    }
    let mut locals = Vec::new();
    let mut central = Vec::new();
    let mut offset = 0u32;
    for (name, data) in entries {
        let (body, crc) = lfh(name, data);
        central.extend(cdh(name, data, crc, offset));
        offset += body.len() as u32;
        locals.extend(body);
    }
    let cd_offset = locals.len() as u32;
    locals.extend(central);
    let cd_size = locals.len() as u32 - cd_offset;
    locals.extend_from_slice(b"PK\x05\x06");
    locals.extend_from_slice(&0u16.to_le_bytes());
    locals.extend_from_slice(&0u16.to_le_bytes());
    locals.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    locals.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    locals.extend_from_slice(&cd_size.to_le_bytes());
    locals.extend_from_slice(&cd_offset.to_le_bytes());
    locals.extend_from_slice(&0u16.to_le_bytes());
    locals
}

fn extra_has_aes(extra: &[u8]) -> bool {
    let mut i = 0usize;
    while i + 4 <= extra.len() {
        let tag = u16::from_le_bytes([extra[i], extra[i + 1]]);
        let size = u16::from_le_bytes([extra[i + 2], extra[i + 3]]) as usize;
        if tag == 0x9901 {
            return true;
        }
        i = i.saturating_add(4).saturating_add(size);
    }
    false
}

#[test]
fn partial_extract_does_not_delete_the_archive() {
    let tmp = TempDir::new("partial-keep");
    let zip_path = tmp.join("both.zip");
    fs::write(
        &zip_path,
        make_zip_bytes(&[("keep.txt", b"KEEP"), ("take.txt", b"TAKE")], None, true),
    )
    .unwrap();
    let before = fs::read(&zip_path).unwrap();
    let (mut job, mut vault, settings) = ready_job(&zip_path);
    let take = job
        .members
        .iter()
        .find(|member| member.display_name == "take.txt")
        .expect("take.txt");
    let selected = vec![MemberSelector {
        entry_index: take.entry_index,
    }];
    let dest = tmp.join("out");
    fs::create_dir_all(&dest).unwrap();
    let cancel = AtomicBool::new(false);
    let (final_dir, created, blocked) = extract_job_single(
        &mut job,
        &mut vault,
        &settings,
        &DestinationPolicy::FlatInDirectory(dest),
        Some(selected.clone()),
        &cancel,
        |_| {},
    )
    .unwrap();
    assert_eq!(fs::read(final_dir.join("take.txt")).unwrap(), b"TAKE");
    assert!(!final_dir.join("keep.txt").exists());
    let outcome = dispose_job_sources(
        &job,
        SourceDisposal::DeletePermanently,
        &final_dir,
        &created,
        blocked,
        None,
        Some(&selected),
    );
    assert!(!outcome.any_deleted && !outcome.all_deleted);
    assert!(zip_path.exists(), "one-member extract deleted the archive");
    assert_eq!(fs::read(&zip_path).unwrap(), before);
    let (again, _, _) = ready_job(&zip_path);
    assert!(again
        .members
        .iter()
        .any(|member| member.display_name == "keep.txt"));
}

#[test]
fn sevenz_selective_extract_uses_archive_index_not_filtered_position() {
    let tmp = TempDir::new("anti-idx");
    let archive = tmp.join("anti.7z");
    {
        let mut writer = ArchiveWriter::create(&archive).unwrap();
        let mut anti = ArchiveEntry::new_file("anti.txt");
        anti.is_anti_item = true;
        anti.has_stream = false;
        writer
            .push_archive_entry::<&[u8]>(anti, None)
            .expect("anti-item");
        writer
            .push_archive_entry(
                ArchiveEntry::new_file("neighbor.txt"),
                Some(&b"NEIGHBOR"[..]),
            )
            .unwrap();
        writer
            .push_archive_entry(ArchiveEntry::new_file("real.txt"), Some(&b"REAL"[..]))
            .unwrap();
        writer.finish().unwrap();
    }
    let (job, mut vault, settings) = ready_job(&archive);
    let real_pos = job
        .members
        .iter()
        .position(|member| member.display_name == "real.txt")
        .expect("real.txt listed");
    let real = &job.members[real_pos];
    assert_ne!(
        real.entry_index, real_pos,
        "entry_index collapsed to the filtered member position"
    );
    assert_eq!(real.entry_index, 2);
    assert!(job
        .members
        .iter()
        .all(|member| member.display_name != "anti.txt"));
    let selected = vec![MemberSelector {
        entry_index: real.entry_index,
    }];
    let dest = tmp.join("out");
    fs::create_dir_all(&dest).unwrap();
    let cancel = AtomicBool::new(false);
    let mut job = job;
    let (final_dir, _, _) = extract_job_single(
        &mut job,
        &mut vault,
        &settings,
        &DestinationPolicy::FlatInDirectory(dest),
        Some(selected),
        &cancel,
        |_| {},
    )
    .unwrap();
    assert_eq!(fs::read(final_dir.join("real.txt")).unwrap(), b"REAL");
    assert!(
        !final_dir.join("neighbor.txt").exists(),
        "filtered index extracted the anti-item's neighbor"
    );
}

#[test]
fn selective_extract_keeps_legacy_cjk_name_and_entry_index() {
    let tmp = TempDir::new("cjk-sel");
    let (encoded, _, _) = encoding_rs::BIG5.encode("測試.txt");
    let zip_path = tmp.join("names.zip");
    fs::write(
        &zip_path,
        stored_zip_bytes(&[(b"plain.txt", b"ASCII"), (encoded.as_ref(), b"CJK")]),
    )
    .unwrap();
    let (mut job, mut vault, settings) = ready_job(&zip_path);
    apply_encoding_to_job(&mut job, "big5", &settings);
    let cjk = job
        .members
        .iter()
        .find(|member| member.display_name == "測試.txt")
        .expect("big5 name");
    assert_eq!(cjk.entry_index, 1);
    assert!(!cjk.utf8_flag);
    let selected = vec![MemberSelector {
        entry_index: cjk.entry_index,
    }];
    let dest = tmp.join("out");
    fs::create_dir_all(&dest).unwrap();
    let cancel = AtomicBool::new(false);
    let (final_dir, _, _) = extract_job_single(
        &mut job,
        &mut vault,
        &settings,
        &DestinationPolicy::FlatInDirectory(dest),
        Some(selected),
        &cancel,
        |_| {},
    )
    .unwrap();
    assert_eq!(fs::read(final_dir.join("測試.txt")).unwrap(), b"CJK");
    assert!(!final_dir.join("plain.txt").exists());
}

#[test]
fn list_job_members_pages_past_the_serialized_cap() {
    let tmp = TempDir::new("page500");
    let zip_path = tmp.join("many.zip");
    {
        let file = fs::File::create(&zip_path).unwrap();
        let mut writer = ZipWriter::new(file);
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        for index in 0..501 {
            writer
                .start_file(format!("f{index:04}.txt"), options)
                .unwrap();
            writer.write_all(b"x").unwrap();
        }
        writer.finish().unwrap();
    }
    let bridge = AppBridge::new(&tmp.join("data"));
    let (ids, _) = bridge.enqueue_paths(&[zip_path], false);
    let state = bridge.get_bootstrap_state(false);
    let job = &state["jobs"][0];
    assert_eq!(job["memberTotalCount"], 501);
    assert_eq!(job["members"].as_array().unwrap().len(), 500);
    assert_eq!(job["members"][0]["entryIndex"], 0);
    assert!(job["membersTruncated"] == true);
    let page = bridge
        .dispatch(
            "list_job_members",
            vec![
                Value::String(ids[0].clone()),
                Value::from(500),
                Value::from(10),
                Value::String(String::new()),
            ],
        )
        .unwrap();
    assert_eq!(page["ok"], true);
    assert_eq!(page["total"], 501);
    assert_eq!(page["members"].as_array().unwrap().len(), 1);
    assert_eq!(page["members"][0]["name"], "f0500.txt");
    assert_eq!(page["members"][0]["entryIndex"], 500);
    let filtered = list_job_members(
        &{
            let (job, _, _) = ready_job(&tmp.join("many.zip"));
            job.members
        },
        0,
        20,
        "f0500",
    );
    assert_eq!(filtered.total, 1);
    assert_eq!(filtered.members[0].display_name, "f0500.txt");
}

#[test]
fn preview_caps_at_two_mib_and_rejects_svg_and_html() {
    let tmp = TempDir::new("preview-cap");
    let zip_path = tmp.join("view.zip");
    let big = vec![b'A'; (PREVIEW_LIMIT as usize) + 1];
    let png = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 1, 2, 3];
    fs::write(
        &zip_path,
        make_zip_bytes(
            &[
                ("big.txt", big.as_slice()),
                ("note.txt", b"hello preview"),
                ("pic.svg", b"<svg xmlns='x'></svg>"),
                ("page.html", b"<!DOCTYPE html><html></html>"),
                ("mark.bin", b"<html><body>no</body></html>"),
                ("dot.png", png.as_slice()),
            ],
            None,
            true,
        ),
    )
    .unwrap();
    let (job, _, _) = ready_job(&zip_path);
    let index_of = |name: &str| {
        job.members
            .iter()
            .find(|member| member.display_name == name)
            .unwrap()
            .entry_index
    };
    assert_eq!(
        preview_archive_member(&job, index_of("big.txt")).unwrap(),
        MemberPreview::TooLarge
    );
    assert_eq!(
        preview_archive_member(&job, index_of("note.txt")).unwrap(),
        MemberPreview::Text("hello preview".into())
    );
    assert_eq!(
        preview_archive_member(&job, index_of("pic.svg")).unwrap(),
        MemberPreview::Rejected
    );
    assert_eq!(
        preview_archive_member(&job, index_of("page.html")).unwrap(),
        MemberPreview::Rejected
    );
    assert_eq!(
        preview_archive_member(&job, index_of("mark.bin")).unwrap(),
        MemberPreview::Rejected
    );
    match preview_archive_member(&job, index_of("dot.png")).unwrap() {
        MemberPreview::Image { mime, bytes } => {
            assert_eq!(mime, "image/png");
            assert!(bytes.starts_with(&[0x89, b'P', b'N', b'G']));
        }
        other => panic!("expected png preview, got {other:?}"),
    }
    let around = fs::read_dir(&tmp.path).unwrap().count();
    let _ = preview_archive_member(&job, index_of("note.txt")).unwrap();
    assert_eq!(
        fs::read_dir(&tmp.path).unwrap().count(),
        around,
        "preview created a file"
    );
}

#[test]
fn zip_raw_copy_keeps_winzip_aes_and_rejects_unsafe_renames() {
    let tmp = TempDir::new("zip-edit");
    let zip_path = tmp.join("secret.zip");
    fs::write(
        &zip_path,
        make_zip_bytes(&[("secret.txt", b"aes-payload")], Some("pw"), true),
    )
    .unwrap();
    let before = fs::read(&zip_path).unwrap();
    for bad in [
        "CON .txt",
        "COM\u{00B2}.txt",
        "LPT\u{00B3}.dat",
        "notes.txt ",
        "trail.",
        "C:/Windows/evil.dll",
        "../outside.txt",
    ] {
        let err = edit_zip_file(
            &zip_path,
            &ZipEdit::Rename {
                entry_index: 0,
                new_name: bad.to_string(),
            },
            None,
        );
        assert!(err.is_err(), "{bad} was accepted: {err:?}");
        assert_eq!(
            fs::read(&zip_path).unwrap(),
            before,
            "{bad} rewrote the zip"
        );
    }
    edit_zip_file(
        &zip_path,
        &ZipEdit::Rename {
            entry_index: 0,
            new_name: "note.txt".into(),
        },
        None,
    )
    .unwrap();
    let file = fs::File::open(&zip_path).unwrap();
    let mut archive = zip::ZipArchive::new(file).unwrap();
    let mut entry = archive.by_index_decrypt(0, b"pw").unwrap();
    assert_eq!(entry.name().unwrap(), "note.txt");
    let extra = entry
        .extra_data()
        .map(|field| field.to_vec())
        .unwrap_or_default();
    assert!(
        extra_has_aes(&extra),
        "WinZip AES extra field was dropped: {extra:?}"
    );
    let mut body = Vec::new();
    entry.read_to_end(&mut body).unwrap();
    assert_eq!(body, b"aes-payload");
}

#[test]
fn test_archive_job_streams_and_cancel_stops_it() {
    let tmp = TempDir::new("test-arc");
    let zip_path = tmp.join("ok.zip");
    fs::write(
        &zip_path,
        make_zip_bytes(&[("a.txt", b"alpha"), ("b.txt", b"beta")], None, true),
    )
    .unwrap();
    let (job, _, settings) = ready_job(&zip_path);
    let cancel = AtomicBool::new(false);
    assert!(test_archive_job(&job, &settings, &cancel).unwrap());
    cancel.store(true, Ordering::Relaxed);
    assert_eq!(
        test_archive_job(&job, &settings, &cancel).unwrap_err(),
        ExtractError::Cancelled
    );
}

#[test]
fn hash_file_streams_crc32_and_sha256() {
    let tmp = TempDir::new("hash-stream");
    let path = tmp.join("blob.bin");
    let mut data = vec![0u8; 200_000];
    for (i, byte) in data.iter_mut().enumerate() {
        *byte = (i % 251) as u8;
    }
    fs::write(&path, &data).unwrap();
    use sha2::Digest;
    let digest = hash_file(&path).unwrap();
    assert_eq!(digest.size, data.len() as u64);
    assert_eq!(digest.crc32, crc32fast::hash(&data));
    let sha = sha2::Sha256::digest(&data);
    let hex: String = sha.iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(digest.sha256, hex);
}

#[test]
fn external_include_list_rejects_breaks_and_traversal() {
    assert_eq!(
        external_member_list_line("folder/file.txt"),
        Some("folder/file.txt")
    );
    assert_eq!(external_member_list_line("a\nb"), None);
    assert_eq!(external_member_list_line("a\rb"), None);
    assert_eq!(external_member_list_line("../secret"), None);
    assert_eq!(external_member_list_line("folder/../../etc/passwd"), None);
    assert_eq!(external_member_list_line("/etc/passwd"), None);
    assert_eq!(external_member_list_line("C:/Windows/evil.dll"), None);
}

#[test]
fn phase6_legacy_history_kind_is_extract() {
    use crate::models::HistoryRecord;
    let raw = r#"[{
        "record_id":"h1","job_id":"j1","title":"old","disguise_label":"",
        "archive_format":"zip","output_dir":"/tmp/out","source_paths":[],
        "created_paths":[],"password_label":"","nested_layers":[],
        "blocked_count":0,"motw_preserved":false,"sources_recycled":true,
        "status":"verified","created_utc":"2020-01-01T00:00:00Z"
    }]"#;
    let rows: Vec<HistoryRecord> = serde_json::from_str(raw).unwrap();
    assert_eq!(rows[0].kind, "extract");
}

#[test]
fn phase6_replace_file_replaces_regular_and_rejects_dir_symlink() {
    use crate::win32::replace_file_from_path;
    let tmp = TempDir::new("replace");
    let src = tmp.join("new.bin");
    let dest = tmp.join("old.bin");
    fs::write(&src, b"new-bytes").unwrap();
    fs::write(&dest, b"old-bytes").unwrap();
    replace_file_from_path(&src, &dest).unwrap();
    assert_eq!(fs::read(&dest).unwrap(), b"new-bytes");
    assert!(!src.exists());

    let dir = tmp.join("folder");
    fs::create_dir(&dir).unwrap();
    let src = tmp.join("again.bin");
    fs::write(&src, b"nope").unwrap();
    let err = replace_file_from_path(&src, &dir).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    assert!(err.to_string().contains("non-regular"), "{err}");
    assert!(dir.is_dir());
    assert_eq!(fs::read(&src).unwrap(), b"nope");

    #[cfg(unix)]
    {
        let target = tmp.join("target.bin");
        let link = tmp.join("link.bin");
        fs::write(&target, b"keep").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = replace_file_from_path(&src, &link).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
        assert_eq!(fs::read(&target).unwrap(), b"keep");
    }
}

#[test]
fn phase6_recipe_save_waits_for_the_lock() {
    use crate::recipes::{builtin_presets, RecipeStore};
    use crate::win32::{sibling_lock_path, CrossProcessLock};
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;
    let tmp = TempDir::new("recipelock");
    let path = tmp.join("recipes.json");
    drop(RecipeStore::open(&path));
    let held = CrossProcessLock::acquire(&sibling_lock_path(&path)).unwrap();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut store = RecipeStore::open(&path);
        let mut recipe = builtin_presets().remove(0);
        recipe.id = "locked-save".into();
        recipe.name = "Locked".into();
        recipe.builtin = false;
        let saved = store.upsert(recipe).map(|_| ());
        let _ = tx.send(saved);
    });
    thread::sleep(Duration::from_millis(300));
    assert!(
        rx.try_recv().is_err(),
        "recipes.json save did not wait for the lock"
    );
    drop(held);
    let saved = rx
        .recv_timeout(Duration::from_secs(3))
        .expect("save stayed blocked after the lock was released");
    assert!(saved.is_ok(), "{saved:?}");
    let store = RecipeStore::open(&tmp.join("recipes.json"));
    assert!(store.get("locked-save").is_some());
}

#[test]
fn phase6_slug_rejects_device_names() {
    use crate::recipes::valid_slug;
    assert!(valid_slug("standard-zip"));
    assert!(!valid_slug("con"));
    assert!(!valid_slug("nul"));
    assert!(!valid_slug("com1"));
    assert!(!valid_slug("lpt9"));
}

#[test]
fn phase6_pin_slot_is_capped_and_unique() {
    use crate::recipes::builtin_presets;
    let tmp = TempDir::new("pins");
    let bridge = AppBridge::new(&tmp.join("data"));
    let recipe = |id: &str, slot: Option<u8>| {
        let mut recipe = builtin_presets().remove(0);
        recipe.id = id.to_string();
        recipe.name = id.to_string();
        recipe.builtin = false;
        recipe.pinned_slot = slot;
        serde_json::to_value(recipe).unwrap()
    };
    let rejected = bridge
        .dispatch("save_recipe", vec![recipe("pin-bad", Some(4))])
        .unwrap();
    assert_eq!(rejected["ok"], false, "{rejected}");
    assert_eq!(rejected["error"], "pin slot");
    assert_eq!(
        bridge
            .dispatch("save_recipe", vec![recipe("pin-a", Some(1))])
            .unwrap()["ok"],
        true
    );
    assert_eq!(
        bridge
            .dispatch("save_recipe", vec![recipe("pin-b", Some(1))])
            .unwrap()["ok"],
        true
    );
    let state = bridge.get_bootstrap_state(false);
    let recipes = state["recipes"].as_array().unwrap();
    let slot =
        |id: &str| recipes.iter().find(|recipe| recipe["id"] == id).unwrap()["pinned_slot"].clone();
    assert_eq!(slot("pin-a"), Value::Null);
    assert_eq!(slot("pin-b"), serde_json::json!(1));
}

#[test]
fn phase6_validate_strip_carrier_rename_rar_par2_order() {
    use crate::pack_verify::{validate_recipe, ValidateCtx};
    use crate::recipes::*;
    let settings = EngineSettings::default();
    let base = builtin_presets().remove(0);
    let strip = Recipe {
        id: "strip-carrier".into(),
        stages: vec![
            RecipeStage::Compress {
                enabled: true,
                format: PackFormat::Zip,
                level: CompressionLevel::Store,
                encrypt_headers: false,
                exclude_globs: vec![],
                strip_metadata: true,
                rar_recovery_pct: None,
                password_policy: None,
            },
            RecipeStage::StripPk { enabled: true },
            RecipeStage::CarrierPrepend {
                enabled: true,
                carrier_path: String::new(),
            },
        ],
        ..base.clone()
    };
    let diags = validate_recipe(&strip, &ValidateCtx::bare(&settings));
    assert!(
        diags.iter().any(|d| d.code == "pack.stripPkSplit"),
        "{diags:?}"
    );
    let rename = Recipe {
        id: "rar-rename".into(),
        stages: vec![
            RecipeStage::Compress {
                enabled: true,
                format: PackFormat::Rar,
                level: CompressionLevel::Store,
                encrypt_headers: false,
                exclude_globs: vec![],
                strip_metadata: false,
                rar_recovery_pct: None,
                password_policy: None,
            },
            RecipeStage::Split {
                enabled: true,
                mode: SplitMode::RarVolumes { bytes: 65_536 },
            },
            RecipeStage::Rename {
                enabled: true,
                pattern: RenamePattern::Sequential {
                    prefix: "part".into(),
                    pad: 2,
                },
                suffix: None,
            },
        ],
        ..base.clone()
    };
    let diags = validate_recipe(&rename, &ValidateCtx::bare(&settings));
    assert!(
        diags.iter().any(|d| d.code == "pack.renameRarVolumes"),
        "{diags:?}"
    );
    let par = Recipe {
        id: "par-order".into(),
        stages: vec![
            RecipeStage::ParityPar2 {
                enabled: true,
                redundancy_pct: 5,
            },
            RecipeStage::Compress {
                enabled: true,
                format: PackFormat::Zip,
                level: CompressionLevel::Store,
                encrypt_headers: false,
                exclude_globs: vec![],
                strip_metadata: true,
                rar_recovery_pct: None,
                password_policy: None,
            },
        ],
        ..base
    };
    let diags = validate_recipe(&par, &ValidateCtx::bare(&settings));
    assert!(
        diags.iter().any(|d| d.code == "pack.par2Order"),
        "{diags:?}"
    );
}

#[test]
fn phase6_carrier_past_128_bytes_is_not_attached() {
    use crate::detector::{probe_file, RAR4_SIG};
    let tmp = TempDir::new("rel128");
    let settings = EngineSettings::default();
    let jpeg = [0xFF, 0xD8, 0xFF, 0xD9];
    let write = |name: &str, gap: usize, sig: &[u8]| {
        let path = tmp.join(name);
        let mut bytes = jpeg.to_vec();
        bytes.extend(std::iter::repeat_n(0, gap));
        bytes.extend_from_slice(sig);
        fs::write(&path, bytes).unwrap();
        probe_file(&path, &settings).unwrap()
    };
    let near_zip = write("near-zip.jpg", 20, b"PK\x03\x04");
    assert_eq!(near_zip.detected_format.as_deref(), Some("zip"));
    assert!(near_zip.is_polyglot, "{near_zip:?}");
    let far_zip = write("far-zip.jpg", 200, b"PK\x03\x04");
    assert!(
        far_zip.detected_format.is_none(),
        "zip past 128 bytes was attached: {far_zip:?}"
    );
    let near_rar = write("near-rar.jpg", 20, RAR4_SIG);
    assert_eq!(near_rar.detected_format.as_deref(), Some("rar4"));
    assert!(near_rar.is_polyglot, "{near_rar:?}");
    let far_rar = write("far-rar.jpg", 200, RAR4_SIG);
    assert!(
        far_rar.detected_format.is_none(),
        "rar past 128 bytes was attached: {far_rar:?}"
    );
}

#[test]
fn phase6_jpeg_exif_thumbnail_and_gif_subblock_are_not_the_trailer() {
    use crate::detector::carrier_scan_start;
    let tmp = TempDir::new("trail");
    let jpeg = tmp.join("exif.jpg");
    let jpeg_bytes = [
        0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x08, 0xFF, 0xD9, 0x41, 0x42, 0x43, 0x44, 0xFF, 0xD9,
    ];
    fs::write(&jpeg, jpeg_bytes).unwrap();
    assert_eq!(
        carrier_scan_start(&jpeg, 1024).unwrap().1,
        jpeg_bytes.len() as u64
    );
    let gif = tmp.join("sub.gif");
    let mut gif_bytes = b"GIF89a".to_vec();
    gif_bytes.extend_from_slice(&[1, 0, 1, 0, 0, 0, 0]);
    gif_bytes.extend_from_slice(&[0x2C, 0, 0, 0, 0, 1, 0, 1, 0, 0]);
    gif_bytes.push(0x08);
    gif_bytes.extend_from_slice(&[1, 0x3B, 0]);
    gif_bytes.push(0x3B);
    fs::write(&gif, &gif_bytes).unwrap();
    assert_eq!(
        carrier_scan_start(&gif, 1024).unwrap().1,
        gif_bytes.len() as u64
    );
}

#[cfg(unix)]
#[test]
fn phase6_external_password_scrubbed_on_stdout_and_stderr() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempDir::new("scrub7z");
    let shim = tmp.join("sevenzip");
    fs::write(
        &shim,
        "#!/bin/sh\nread -r pw\nprintf '%s' \"$pw\"\nprintf '%s' \"$pw\" >&2\nexit 1\n",
    )
    .unwrap();
    let mut mode = fs::metadata(&shim).unwrap().permissions();
    mode.set_mode(0o755);
    fs::set_permissions(&shim, mode).unwrap();
    let src = tmp.join("a.txt");
    fs::write(&src, b"hi").unwrap();
    let secret = "Sup3rSecretPw";
    let err = crate::sevenz::pack_7z_external(
        shim.to_str().unwrap(),
        &tmp.path,
        &[("a.txt".into(), src.as_path())],
        &tmp.join("out.7z"),
        Some(secret),
        false,
        true,
        &AtomicBool::new(false),
    )
    .unwrap_err();
    assert!(!err.contains(secret), "{err}");
    assert!(err.contains("[REDACTED]"), "{err}");

    let err = crate::ext_archivers::pack_with_external_rar(
        shim.to_str().unwrap(),
        &tmp.path,
        &[src],
        &tmp.join("out.rar"),
        0,
        None,
        Some(secret),
        false,
        None,
        &AtomicBool::new(false),
    )
    .unwrap_err();
    assert!(!err.contains(secret), "{err}");
    assert_eq!(
        err.lines().filter(|line| *line == "[REDACTED]").count(),
        2,
        "{err}"
    );
}

#[test]
fn phase6_verify_layer_keeps_high_ratio_warning() {
    use crate::pack_verify::{verify_layer, LayerExpect};
    let tmp = TempDir::new("ratio-ok");
    let settings = EngineSettings {
        min_ratio_check_bytes: 1024,
        max_compression_ratio: 2.0,
        ..EngineSettings::default()
    };
    let zip_path = tmp.join("fat.zip");
    fs::write(
        &zip_path,
        make_zip_bytes(&[("z.bin", &vec![0u8; 64 * 1024])], None, false),
    )
    .unwrap();
    let mut vault = PasswordVault::open(&tmp.join("vault.json"));
    let (mut jobs, _) = group_paths_into_jobs(std::slice::from_ref(&zip_path), &settings, 0, None);
    let mut job = jobs.pop().unwrap();
    inspect_job(&mut job, &mut vault, &settings, &[]);
    assert_eq!(job.status, "warning", "{job:?}");
    assert!(job
        .warning_messages
        .iter()
        .any(|msg| msg.key == "warn.highRatio"));
    let diags = verify_layer(
        &tmp.path,
        &[zip_path],
        &settings,
        &LayerExpect {
            password: None,
            password_required: false,
            encrypt_headers: false,
            sequential_names: true,
        },
    );
    assert!(
        diags.iter().all(|d| d.code != "pack.verifyStatus"),
        "{diags:?}"
    );

    let broken = tmp.join("broken");
    fs::create_dir(&broken).unwrap();
    fs::write(broken.join("head.bin"), b"PK\x03\x04").unwrap();
    let diags = verify_layer(
        &broken,
        &[],
        &settings,
        &LayerExpect {
            password: None,
            password_required: false,
            encrypt_headers: false,
            sequential_names: true,
        },
    );
    assert!(
        diags.iter().any(|d| d.code == "pack.verifyStatus"),
        "{diags:?}"
    );
}

#[test]
fn phase6_scrambled_7z_without_crc_match_stays_medium() {
    let tmp = TempDir::new("m7z");
    let sz_path = tmp.join("raw.7z");
    let mut payload = b"phase6-7z-medium".repeat(80);
    make_7z_file(&sz_path, &[("n.txt", &payload)]);
    let mut raw = fs::read(&sz_path).unwrap();
    while !raw.len().is_multiple_of(4) {
        payload.push(b'x');
        make_7z_file(&sz_path, &[("n.txt", &payload)]);
        raw = fs::read(&sz_path).unwrap();
    }
    let next_off = u64::from_le_bytes(raw[12..20].try_into().unwrap()) as usize;
    let at = 32 + next_off;
    assert!(at < raw.len(), "next header {} len {}", at, raw.len());
    raw[at] ^= 0xFF;
    let chunk = raw.len() / 4;
    let dir = tmp.join("parts");
    fs::create_dir(&dir).unwrap();
    for (i, name) in ["q_tail.bin", "a_head.bin", "m_mid.bin", "z_mid.bin"]
        .iter()
        .enumerate()
    {
        fs::write(dir.join(name), &raw[i * chunk..(i + 1) * chunk]).unwrap();
    }
    let jobs = ready_jobs(&dir);
    assert_eq!(jobs.len(), 1, "{jobs:?}");
    assert_eq!(jobs[0].status, "needs_order", "{jobs:?}");
    assert_eq!(jobs[0].order_confidence, "medium");
    assert_eq!(jobs[0].parts.len(), 4);
}

#[test]
fn phase6_staging_sweep_skips_fresh_and_locked() {
    use crate::packer::sweep_staging;
    use crate::win32::{sibling_lock_path, CrossProcessLock};
    let tmp = TempDir::new("sweep");
    let root = tmp.join("out");
    fs::create_dir(&root).unwrap();
    let data = tmp.join("data");
    fs::create_dir(&data).unwrap();
    fs::write(
        data.join("staging-roots.json"),
        serde_json::to_vec(&vec![root.to_string_lossy()]).unwrap(),
    )
    .unwrap();
    let old = root.join(".unveilzip_stage_pack_old");
    let fresh = root.join(".unveilzip_stage_pack_fresh");
    let held = root.join(".unveilzip_stage_pack_held");
    fs::create_dir(&old).unwrap();
    fs::create_dir(&fresh).unwrap();
    fs::create_dir(&held).unwrap();
    fs::write(old.join("leftover.bin"), b"x").unwrap();
    for path in [&old, &held] {
        let status = std::process::Command::new("touch")
            .args(["-d", "2 days ago"])
            .arg(path)
            .status()
            .unwrap();
        assert!(status.success());
    }
    let lock = CrossProcessLock::try_acquire(&sibling_lock_path(&held))
        .unwrap()
        .expect("stage lock");
    sweep_staging(&data, &EngineSettings::default());
    assert!(!old.exists(), "aged stage was kept");
    assert!(fresh.exists(), "fresh stage was swept");
    assert!(held.exists(), "locked stage was swept");
    drop(lock);
}

#[test]
fn phase6_watch_ignore_suppresses_through_debounce() {
    use crate::watcher::{register_watch_ignores, FolderWatcher};
    use std::sync::Mutex;
    use std::thread;
    use std::time::Duration;
    let tmp = TempDir::new("watchsup");
    let data = tmp.join("data");
    let inbox = tmp.join("inbox");
    fs::create_dir(&data).unwrap();
    fs::create_dir(&inbox).unwrap();
    let ready = Arc::new(Mutex::new(Vec::new()));
    let got = Arc::clone(&ready);
    let watcher = FolderWatcher::start(data.clone(), move |paths| {
        got.lock().unwrap().extend(paths);
    });
    watcher.configure(true, &inbox.to_string_lossy(), 0.5);
    thread::sleep(Duration::from_millis(2500));
    let ignored = inbox.join("ignored.bin");
    register_watch_ignores(&data, &[(ignored.clone(), 4)]);
    fs::write(&ignored, b"abcd").unwrap();
    fs::write(inbox.join("fresh.bin"), b"xyz").unwrap();
    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline {
        let names = ready.lock().unwrap().clone();
        if names.iter().any(|path| path.ends_with("fresh.bin")) {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    watcher.stop();
    let names = ready.lock().unwrap().clone();
    assert!(
        names.iter().any(|path| path.ends_with("fresh.bin")),
        "debounce never delivered the unignored file: {names:?}"
    );
    assert!(
        names.iter().all(|path| !path.ends_with("ignored.bin")),
        "watch-ignore.json did not suppress the file: {names:?}"
    );
    thread::sleep(Duration::from_millis(1200));
}

#[test]
fn phase6_share_card_round_trips_in_three_locales() {
    use crate::models::FileDigest;
    use crate::pack_verify::format_share_card;
    use crate::vault::generate_safe_password;
    let password = generate_safe_password(16);
    let digest = FileDigest {
        path: "clip.mp4".into(),
        size: 4,
        sha256: "ab".into(),
    };
    for (lang, label) in [
        ("en_US", "pass: "),
        ("zh_CN", "解压密码："),
        ("zh_TW", "解壓密碼："),
    ] {
        let card = format_share_card(
            lang,
            &["clip.mp4".into()],
            std::slice::from_ref(&digest),
            std::slice::from_ref(&password),
        );
        assert!(
            card.lines()
                .any(|line| line == format!("{label}{password}")),
            "{lang}\n{card}"
        );
        assert_eq!(
            extract_passwords_from_text(&card),
            vec![password.clone()],
            "{lang}\n{card}"
        );
    }
}

#[test]
fn share_card_extracts_every_generated_secret() {
    use crate::models::FileDigest;
    use crate::pack_verify::format_share_card;
    let digest = FileDigest {
        path: "clip.zip".into(),
        size: 4,
        sha256: "ab".into(),
    };
    let secrets = ["alpha-secret".to_string(), "beta-secret".to_string()];
    for (lang, label) in [
        ("en_US", "pass: "),
        ("zh_CN", "解压密码："),
        ("zh_TW", "解壓密碼："),
    ] {
        let card = format_share_card(
            lang,
            &["clip.zip".into()],
            std::slice::from_ref(&digest),
            &secrets,
        );
        assert!(
            card.lines()
                .any(|line| line == format!("{label}alpha-secret")),
            "{card}"
        );
        assert!(
            card.lines()
                .any(|line| line == format!("{label}beta-secret")),
            "{card}"
        );
        assert!(!card.contains("L1:"), "{card}");
        assert_eq!(
            extract_passwords_from_text(&card),
            secrets.to_vec(),
            "{lang}\n{card}"
        );
    }
}

#[test]
fn phase6_raw_split_zip64_uses_extra_offset_and_zip64_trailer() {
    let tmp = TempDir::new("split-zip64");
    let raw = zip64_fixture();
    // The tail starts at the central directory. Counting from the classic
    // EOCD would drop 76 bytes, more than the entire first slice.
    fs::write(tmp.join("head.bin"), &raw[..32]).unwrap();
    fs::write(tmp.join("tail.bin"), &raw[32..]).unwrap();
    let jobs = ready_jobs(&tmp.path);
    let job = jobs
        .iter()
        .find(|j| j.kind == "raw_split")
        .expect("raw ZIP64 pair");
    assert_eq!(job.expected_total_bytes, Some(raw.len() as u64));
    // Without the 0x0001 offset, order verification seeks to u32::MAX.
    assert_eq!(job.status, "ready", "{job:?}");
}

#[test]
fn phase6_validate_stage_diagnostics() {
    use crate::pack_verify::{
        validate_recipe,
        DiagSeverity::{Error, Warning},
        StartMode, ValidateCtx,
    };
    use crate::recipes::*;
    let settings = EngineSettings::default();
    let mut ctx = ValidateCtx::bare(&settings);
    let check = |recipe: &Recipe,
                 ctx: &ValidateCtx<'_>,
                 expected: &[(&str, crate::pack_verify::DiagSeverity)]| {
        let diags = validate_recipe(recipe, ctx);
        for &(key, severity) in expected {
            assert!(
                diags
                    .iter()
                    .any(|d| d.code == key && d.severity == severity),
                "missing {key} {severity:?} in {diags:?}"
            );
        }
    };
    let mut recipe = recipe_stages("checks", vec![]);
    check(&recipe, &ctx, &[("pack.noStages", Error)]);
    recipe.stages.push(store_stage(PackFormat::SevenZ));
    check(
        &recipe,
        &ValidateCtx {
            start_mode: StartMode::ReMaskOnly,
            payload_format: Some(PackFormat::SevenZ),
            ..ValidateCtx::bare(&settings)
        },
        &[("pack.remaskEmpty", Error)],
    );
    recipe.stages.extend([
        RecipeStage::StripPk { enabled: true },
        RecipeStage::RandomZipComment {
            enabled: true,
            byte_len: 257,
        },
        RecipeStage::ParityPar2 {
            enabled: true,
            redundancy_pct: 51,
        },
    ]);
    check(
        &recipe,
        &ctx,
        &[
            ("pack.stripPkZip", Error),
            ("pack.commentZip", Error),
            ("pack.commentLen", Error),
            ("pack.par2Pct", Error),
            ("pack.disguiseNoPassword", Warning),
        ],
    );
    let split = |mode| RecipeStage::Split {
        enabled: true,
        mode,
    };
    for (mode, key) in [
        (SplitMode::RawBytes { bytes: 65535 }, "pack.partTooSmall"),
        (SplitMode::RawPartCount { count: 1 }, "pack.partCount"),
        (SplitMode::RarVolumes { bytes: 65536 }, "pack.rarVolumes"),
    ] {
        recipe.stages = vec![store_stage(PackFormat::Zip), split(mode)];
        check(&recipe, &ctx, &[(key, Error)]);
    }
    recipe.stages = vec![
        store_stage(PackFormat::Zip),
        split(SplitMode::RawPartCount { count: 2 }),
        RecipeStage::Rename {
            enabled: true,
            pattern: RenamePattern::RandomHex { bytes: 0 },
            suffix: None,
        },
    ];
    check(
        &recipe,
        &ctx,
        &[
            ("pack.duplicateName", Error),
            ("pack.switchSequential", Warning),
        ],
    );

    let tmp = TempDir::new("diagnostics");
    let unknown = tmp.join("unknown.bin");
    fs::write(&unknown, b"unknown").unwrap();
    recipe.stages = vec![
        store_stage(PackFormat::Zip),
        RecipeStage::CarrierPrepend {
            enabled: true,
            carrier_path: String::new(),
        },
    ];
    ctx.input_risky = true;
    for severity in [Warning, Error] {
        if severity == Error {
            recipe
                .stages
                .push(split(SplitMode::RawPartCount { count: 2 }));
        }
        ctx.carrier_path = None;
        check(&recipe, &ctx, &[("pack.carrierMissing", severity)]);
        ctx.carrier_path = Some(&unknown);
        check(
            &recipe,
            &ctx,
            &[
                ("pack.carrierUnrecognized", severity),
                ("pack.riskyCarrier", Warning),
            ],
        );
    }
    let mut vault = PasswordVault::open(&tmp.join("vault.json"));
    let id = vault.add_checked("secret", "entry", vec![], false).unwrap();
    vault.entries[0].secret.clear();
    let mut recipe = builtin_presets().remove(0);
    recipe.password_policy = PasswordPolicy::VaultEntry {
        id: "missing".into(),
    };
    let mut ctx = ValidateCtx::bare(&settings);
    check(&recipe, &ctx, &[("pack.vaultMissing", Error)]);
    ctx.vault = Some(&vault);
    check(&recipe, &ctx, &[("pack.vaultMissing", Error)]);
    recipe.password_policy = PasswordPolicy::VaultEntry { id };
    check(&recipe, &ctx, &[("pack.vaultEmpty", Error)]);
}

#[test]
fn phase6_nested_aes_7z_split_in_store_zip_mp4() {
    use crate::pack_verify::StartMode;
    use crate::recipes::*;
    let tmp = TempDir::new("nested-aes");
    let src = tmp.join("note.bin");
    let payload: Vec<u8> = (0..100_000).map(|i| i as u8).collect();
    fs::write(&src, &payload).unwrap();
    let dest = tmp.join("dest");
    fs::create_dir(&dest).unwrap();
    let mut recipe = recipe_stages(
        "nested-aes",
        vec![
            store_stage(PackFormat::SevenZ),
            RecipeStage::Split {
                enabled: true,
                mode: SplitMode::RawBytes { bytes: 65_536 },
            },
            RecipeStage::Rename {
                enabled: true,
                pattern: RenamePattern::Sequential {
                    prefix: "piece".into(),
                    pad: 2,
                },
                suffix: Some("bin".into()),
            },
            store_stage(PackFormat::Zip),
            RecipeStage::Rename {
                enabled: true,
                pattern: RenamePattern::KeepStem,
                suffix: Some("mp4".into()),
            },
        ],
    );
    recipe.password_policy = PasswordPolicy::PromptEachTime;
    let password = "nested-aes-password";
    let outcome = run_execute(
        &tmp,
        &recipe,
        &[src],
        &dest,
        "clip",
        Some(password.into()),
        StartMode::FullPipeline,
        None,
        None,
    )
    .unwrap();
    assert_eq!(outcome.created, [dest.join("clip.mp4")]);
    let mut outer = zip::ZipArchive::new(fs::File::open(&outcome.created[0]).unwrap()).unwrap();
    let slices = tmp.join("slices");
    fs::create_dir(&slices).unwrap();
    assert_eq!(outer.len(), 2);
    for name in ["piece01.bin", "piece02.bin"] {
        let mut member = outer.by_name_decrypt(name, password.as_bytes()).unwrap();
        assert_eq!(member.compression(), CompressionMethod::Stored);
        std::io::copy(
            &mut member,
            &mut fs::File::create(slices.join(name)).unwrap(),
        )
        .unwrap();
    }
    let mut job = ready_jobs(&slices).pop().unwrap();
    assert_eq!(job.archive_format.as_deref(), Some("7z"));
    let settings = EngineSettings::default();
    let mut vault = PasswordVault::open(&tmp.join("vault.json"));
    inspect_job(
        &mut job,
        &mut vault,
        &settings,
        &[(password.into(), "test".into())],
    );
    assert!(job.members[0].is_encrypted);
    let out = tmp.join("recovered");
    extract_job_single(
        &mut job,
        &mut vault,
        &settings,
        &DestinationPolicy::FlatInDirectory(out.clone()),
        None,
        &AtomicBool::new(false),
        |_| {},
    )
    .unwrap();
    assert_eq!(fs::read(out.join("note.bin")).unwrap(), payload);
}

#[test]
fn phase6_cancel_pack_removes_stage_and_sibling_lock() {
    use crate::packer::{execute_pack, PackError, PackRequest};
    let tmp = TempDir::new("cancel-pack");
    let src = tmp.join("large.bin");
    fs::File::create(&src)
        .unwrap()
        .set_len(64 * 1024 * 1024)
        .unwrap();
    let dest = tmp.join("dest");
    let data = tmp.join("data");
    fs::create_dir(&dest).unwrap();
    fs::create_dir(&data).unwrap();
    let cancel = Arc::new(AtomicBool::new(false));
    let recipe = standard_zip_preset();
    let result = std::thread::scope(|scope| {
        let worker = scope.spawn(|| {
            execute_pack(PackRequest {
                recipe_id: Some(&recipe.id),
                recipe: &recipe,
                sources: &[src],
                dest_dir: &dest,
                base_stem: "clip",
                password: None,
                layer_passwords: Vec::new(),
                settings: &EngineSettings::default(),
                data_dir: &data,
                vault: None,
                start_mode: crate::pack_verify::StartMode::FullPipeline,
                payload_format: None,
                cancel: Arc::clone(&cancel),
            })
        });
        while !worker.is_finished() {
            if fs::read_dir(&dest).unwrap().flatten().any(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(".unveilzip_stage_pack_")
                    && e.path().is_dir()
            }) {
                cancel.store(true, Ordering::Relaxed);
                break;
            }
            std::thread::yield_now();
        }
        worker.join().unwrap()
    });
    assert!(matches!(result, Err(PackError::Cancelled)), "{result:?}");
    // The stage directory and its sibling .lock are both under dest.
    let leftovers: Vec<_> = fs::read_dir(&dest)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

#[test]
fn zip_removal_refreshes_queue_before_next_edit() {
    let tmp = TempDir::new("queue-edit");
    let archive = tmp.join("list.zip");
    fs::write(
        &archive,
        make_zip_bytes(&[("a", b"one"), ("b", b"two"), ("c", b"three")], None, true),
    )
    .unwrap();
    let bridge = AppBridge::new(&tmp.join("data"));
    let (ids, _) = bridge.enqueue_paths(std::slice::from_ref(&archive), false);
    let mut job = bridge.get_bootstrap_state(false)["jobs"][0].clone();
    for remaining in [vec!["b", "c"], vec!["c"]] {
        let index = job["members"][0]["entryIndex"].clone();
        let res = bridge
            .dispatch(
                "zip_edit",
                vec![ids[0].clone().into(), "remove".into(), index],
            )
            .unwrap();
        assert_eq!(res["ok"], true);
        job = res["state"]["jobs"][0].clone();
        assert_eq!(job["status"], "ready", "{}", job["statusMessage"]);
        let size = fs::metadata(&archive).unwrap().len();
        assert_eq!(job["totalBytes"], size);
        assert_eq!(job["expectedTotalBytes"], size);
        assert_eq!(job["parts"][0]["size"], size);
        let names: Vec<_> = job["members"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, remaining);
        let zip = zip::ZipArchive::new(fs::File::open(&archive).unwrap()).unwrap();
        assert_eq!(
            zip.file_names().collect::<Result<Vec<_>, _>>().unwrap(),
            remaining
        );
    }
}

#[test]
fn unzip_to_keeps_source_when_only_one_file_is_checked() {
    struct PickFolder(PathBuf);
    impl UiHost for PickFolder {
        fn emit(&self, _: &str, _: Value) {}
        fn set_mini_orb(&self, _: bool) {}
        fn pick_files(&self, _: &str) -> Vec<PathBuf> {
            vec![]
        }
        fn pick_folder(&self, _: &str) -> Option<PathBuf> {
            Some(self.0.clone())
        }
        fn pick_seven_zip_file(&self, _: &str) -> Option<PathBuf> {
            None
        }
    }
    let tmp = TempDir::new("unzip-to");
    let source = tmp.join("pair.zip");
    let bytes = make_zip_bytes(&[("skip.txt", b"skip"), ("take.txt", b"take")], None, true);
    fs::write(&source, &bytes).unwrap();
    let bridge = AppBridge::new_headless(&tmp.join("data"), true);
    let dest = tmp.join("chosen");
    fs::create_dir(&dest).unwrap();
    bridge.set_host(Arc::new(PickFolder(dest.clone())));
    let (ids, _) = bridge.enqueue_paths(std::slice::from_ref(&source), false);
    let args = vec![serde_json::json!(ids), true.into(), serde_json::json!([1])];
    assert_eq!(
        bridge.dispatch("extract_jobs_async", args).unwrap()["started"],
        true
    );
    wait_until_idle(&bridge);
    let state = bridge.get_bootstrap_state(false);
    let job = &state["jobs"][0];
    assert_eq!(job["status"], "done");
    let dir = Path::new(job["outputDir"].as_str().unwrap());
    assert!(dir.starts_with(dest));
    assert_eq!(fs::read(dir.join("take.txt")).unwrap(), b"take");
    assert!(
        !dir.join("skip.txt").exists(),
        "unchecked file extracted, source exists = {}",
        source.exists()
    );
    assert_eq!(fs::read(source).unwrap(), bytes);
    assert_eq!(state["history"][0]["sources_deleted"], false);
}

#[test]
fn unzip_untouched_member_window_extracts_all_501_files() {
    let tmp = TempDir::new("unzip-window");
    let archive = tmp.join("many.zip");
    let names: Vec<_> = (0..501).map(|n| format!("file{n}.txt")).collect();
    let entries: Vec<_> = names
        .iter()
        .map(|name| (name.as_str(), name.as_bytes()))
        .collect();
    fs::write(&archive, make_zip_bytes(&entries, None, true)).unwrap();
    let bridge = AppBridge::new_headless(&tmp.join("data"), false);
    let (ids, _) = bridge.enqueue_paths(&[archive], false);
    let state = bridge.get_bootstrap_state(false);
    let job = &state["jobs"][0];
    assert_eq!(job["members"].as_array().unwrap().len(), 500);
    assert_eq!(job["memberTotalCount"], 501);
    let args = vec![serde_json::json!(ids), false.into(), Value::Null];
    assert_eq!(
        bridge.dispatch("extract_jobs_async", args).unwrap()["started"],
        true
    );
    wait_until_idle(&bridge);
    let state = bridge.get_bootstrap_state(false);
    let job = &state["jobs"][0];
    assert_eq!(job["status"], "done");
    let dir = Path::new(job["outputDir"].as_str().unwrap());
    for name in names {
        assert_eq!(fs::read(dir.join(&name)).unwrap(), name.as_bytes());
    }
}

#[test]
fn standard_zip_honors_explicit_pack_password() {
    use crate::cli::{parse_launch, LaunchCommand};
    use crate::pack_verify::StartMode;
    let tmp = TempDir::new("explicit-password");
    let source = tmp.join("report.txt");
    fs::write(&source, b"contents").unwrap();
    let args = vec![
        "--pack".into(),
        "--recipe".into(),
        "standard-zip".into(),
        "-p".into(),
        "example".into(),
        source.display().to_string(),
    ];
    let LaunchCommand::HeadlessPack {
        paths,
        recipe_id,
        password,
        ..
    } = parse_launch(&args).unwrap()
    else {
        panic!("expected headless pack")
    };
    let recipe = crate::recipes::builtin_presets()
        .into_iter()
        .find(|r| Some(&r.id) == recipe_id.as_ref())
        .unwrap();
    let out = run_execute(
        &tmp,
        &recipe,
        &paths,
        &tmp.join("out"),
        "report",
        password,
        StartMode::FullPipeline,
        None,
        None,
    )
    .unwrap();
    let mut zip = zip::ZipArchive::new(fs::File::open(&out.created[0]).unwrap()).unwrap();
    assert!(
        zip.by_index(0).is_err(),
        "report.txt is readable without a password"
    );
    let mut contents = Vec::new();
    zip.by_index_decrypt(0, b"example")
        .unwrap()
        .read_to_end(&mut contents)
        .unwrap();
    assert_eq!(contents, b"contents");
}

#[test]
fn adding_to_unlocked_zip_preserves_aes_and_password() {
    let tmp = TempDir::new("add-aes");
    let archive = tmp.join("private.zip");
    let source = tmp.join("new.txt");
    fs::write(&source, b"new").unwrap();
    fs::write(
        &archive,
        make_zip_bytes(&[("old.txt", b"old")], Some("example"), true),
    )
    .unwrap();
    let bridge = AppBridge::new(&tmp.join("data"));
    let (ids, _) = bridge.enqueue_paths(std::slice::from_ref(&archive), false);
    assert!(bridge.try_job_password(&ids[0], "example", false).0);
    let res = bridge
        .dispatch(
            "zip_edit",
            vec![
                ids[0].clone().into(),
                "add".into(),
                "new.txt".into(),
                source.display().to_string().into(),
            ],
        )
        .unwrap();
    assert_eq!(res["ok"], true);
    let mut zip = zip::ZipArchive::new(fs::File::open(&archive).unwrap()).unwrap();
    for (index, expected) in [b"old", b"new"].iter().enumerate() {
        assert!(
            zip.by_index(index).is_err(),
            "member {index} is readable without a password"
        );
        assert_eq!(
            zip.get_aes_verification_key_and_salt(index)
                .unwrap()
                .unwrap()
                .aes_mode,
            AesMode::Aes256
        );
        let mut data = Vec::new();
        zip.by_index_decrypt(index, b"example")
            .unwrap()
            .read_to_end(&mut data)
            .unwrap();
        assert_eq!(&data, expected);
    }
    assert_eq!(res["state"]["jobs"][0]["status"], "ready");
}

#[test]
fn packing_20001_files_keeps_every_member() {
    let tmp = TempDir::new("many-files");
    let folder = tmp.join("folder");
    fs::create_dir(&folder).unwrap();
    for i in 0..20_001 {
        fs::write(folder.join(i.to_string()), b"x").unwrap();
    }
    let out = run_execute(
        &tmp,
        &standard_zip_preset(),
        &[folder],
        &tmp.join("out"),
        "many",
        None,
        crate::pack_verify::StartMode::FullPipeline,
        None,
        None,
    )
    .unwrap();
    let zip = zip::ZipArchive::new(fs::File::open(&out.created[0]).unwrap()).unwrap();
    assert_eq!(zip.len(), 20_001);
    for i in 0..20_001 {
        assert!(
            zip.index_for_name(&format!("folder/{i}")).is_some(),
            "missing folder/{i}"
        );
    }
}

#[cfg(unix)]
fn repair_recipe(tmp: &TempDir) -> (crate::recipes::Recipe, EngineSettings) {
    use crate::recipes::*;
    use std::os::unix::fs::PermissionsExt;
    let tool = tmp.join("par2");
    fs::write(
        &tool,
        r#"#!/bin/sh
if [ "$1" != "create" ]; then
  echo 'create [options] <par2 file> [files]'
  exit 0
fi
printf 'PAR2' > "$4"
printf 'VOL' > "${4%.par2}.vol000+01.par2"
"#,
    )
    .unwrap();
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();
    let mut recipe = standard_zip_preset();
    recipe.stages.push(RecipeStage::ParityPar2 {
        enabled: true,
        redundancy_pct: 5,
    });
    (
        recipe,
        EngineSettings {
            par2_path: tool.display().to_string(),
            ..EngineSettings::default()
        },
    )
}

#[cfg(unix)]
#[test]
fn ask_checks_final_repair_sidecar_name() {
    let tmp = TempDir::new("ask-sidecar");
    let (mut recipe, settings) = repair_recipe(&tmp);
    recipe.conflict_policy = crate::recipes::ConflictPolicy::Ask;
    let src = tmp.join("report.txt");
    fs::write(&src, b"report").unwrap();
    let dest = tmp.join("out");
    fs::create_dir(&dest).unwrap();
    let sidecar = dest.join("report.par2");
    fs::write(&sidecar, b"existing repair data").unwrap();
    let result = pack_in_time(
        recipe,
        vec![src],
        dest.clone(),
        "report",
        None,
        settings,
        tmp.join("data"),
    );
    assert_eq!(fs::read(sidecar).unwrap(), b"existing repair data");
    assert!(result.unwrap_err().contains("collision"));
    assert_eq!(fs::read_dir(dest).unwrap().count(), 1);
}

#[cfg(unix)]
#[test]
fn repair_sidecar_never_replaces_par2_named_zip_in_history() {
    use crate::recipes::{RecipeStage, RenamePattern};
    let tmp = TempDir::new("par2-history");
    let (mut recipe, settings) = repair_recipe(&tmp);
    recipe.stages.insert(
        1,
        RecipeStage::Rename {
            enabled: true,
            pattern: RenamePattern::KeepStem,
            suffix: Some("par2".into()),
        },
    );
    let src = tmp.join("report.txt");
    fs::write(&src, b"report").unwrap();
    let data = tmp.join("data");
    fs::create_dir(&data).unwrap();
    fs::write(
        data.join("settings.json"),
        serde_json::to_vec(&settings).unwrap(),
    )
    .unwrap();
    let bridge = AppBridge::new(&data);
    bridge
        .dispatch("add_pack_sources", vec![serde_json::json!([src])])
        .unwrap();
    let dest = tmp.join("out");
    let started = bridge
        .dispatch(
            "pack_jobs_async",
            vec![
                serde_json::json!(recipe),
                serde_json::json!(dest),
                "report".into(),
            ],
        )
        .unwrap();
    assert_eq!(started["status"], "started");
    wait_pack_idle(&bridge);
    let state = bridge.get_bootstrap_state(false);
    let created: Vec<PathBuf> =
        serde_json::from_value(state["history"][0]["created_paths"].clone()).unwrap();
    assert_eq!(created.len(), 3);
    assert_eq!(
        created
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len(),
        3,
        "{created:?}"
    );
    let mut zip = zip::ZipArchive::new(fs::File::open(dest.join("report.par2")).unwrap()).unwrap();
    let mut text = String::new();
    zip.by_name("report.txt")
        .unwrap()
        .read_to_string(&mut text)
        .unwrap();
    assert_eq!(text, "report");
    assert!(created.iter().any(|p| fs::read(p).unwrap() == b"PAR2"));
    assert!(created.iter().any(|p| fs::read(p).unwrap() == b"VOL"));
}

#[test]
fn zip_part_count_uses_finished_archive_for_file_and_folder() {
    use crate::pack_verify::StartMode;
    use crate::recipes::*;
    let tmp = TempDir::new("count-file-folder");
    let mut recipe = standard_zip_preset();
    if let RecipeStage::Compress { level, .. } = &mut recipe.stages[0] {
        *level = CompressionLevel::Store;
    }
    recipe.stages.push(RecipeStage::Split {
        enabled: true,
        mode: SplitMode::RawPartCount { count: 2 },
    });
    let folder = tmp.join("folder");
    fs::create_dir(&folder).unwrap();
    let src = folder.join("blob.bin");
    let payload = vec![8u8; 1024 * 1024];
    fs::write(&src, &payload).unwrap();
    let pack = |path: &PathBuf, dest: &str| {
        run_execute(
            &tmp,
            &recipe,
            std::slice::from_ref(path),
            &tmp.join(dest),
            "blob",
            None,
            StartMode::FullPipeline,
            None,
            None,
        )
    };
    let file = pack(&src, "single").unwrap();
    let dir = pack(&folder, "nested").unwrap();
    assert_eq!([file.created.len(), dir.created.len()], [2, 2]);
    for out in [file, dir] {
        let joined: Vec<u8> = out
            .created
            .iter()
            .flat_map(|p| fs::read(p).unwrap())
            .collect();
        let mut zip = zip::ZipArchive::new(Cursor::new(joined)).unwrap();
        let mut contents = Vec::new();
        zip.by_index(0).unwrap().read_to_end(&mut contents).unwrap();
        assert_eq!(contents, payload);
    }
    fs::write(&src, b"small").unwrap();
    assert!(pack(&src, "small").is_err());
    assert!(
        !tmp.join("small").exists() || fs::read_dir(tmp.join("small")).unwrap().next().is_none()
    );
}

#[test]
fn numbered_rename_auto_suffix_finds_next_free_name() {
    use crate::pack_verify::StartMode;
    use crate::recipes::*;
    let tmp = TempDir::new("numbered-rename");
    let mut recipe = standard_zip_preset();
    recipe.stages.push(RecipeStage::Rename {
        enabled: true,
        pattern: RenamePattern::Sequential {
            prefix: "part".into(),
            pad: 4,
        },
        suffix: Some("jpg".into()),
    });
    let src = tmp.join("report.txt");
    let dest = tmp.join("out");
    for n in 1..=2 {
        fs::write(&src, n.to_string()).unwrap();
        let out = run_execute(
            &tmp,
            &recipe,
            std::slice::from_ref(&src),
            &dest,
            "report",
            None,
            StartMode::FullPipeline,
            None,
            None,
        )
        .unwrap();
        assert_eq!(out.created, [dest.join(format!("part{n:04}.jpg"))]);
    }
    for n in 1..=2 {
        let mut zip =
            zip::ZipArchive::new(fs::File::open(dest.join(format!("part{n:04}.jpg"))).unwrap())
                .unwrap();
        let mut text = String::new();
        zip.by_index(0).unwrap().read_to_string(&mut text).unwrap();
        assert_eq!(text, n.to_string());
    }
}

#[test]
fn random_comment_replaces_existing_note_on_remask_and_after_rename() {
    use crate::pack_verify::StartMode;
    use crate::recipes::*;
    let tmp = TempDir::new("comment-after-rename");
    let src = tmp.join("input.zip");
    let original = stored_zip("report.txt", b"report", "old comment");
    fs::write(&src, &original).unwrap();
    let mut lengths = Vec::new();
    for (mode, ext) in [
        (StartMode::ReMaskOnly, "zip"),
        (StartMode::FullPipeline, "jpg"),
    ] {
        let mut recipe = standard_zip_preset();
        if mode == StartMode::FullPipeline {
            recipe.stages.push(RecipeStage::Rename {
                enabled: true,
                pattern: RenamePattern::KeepStem,
                suffix: Some(ext.into()),
            });
        }
        recipe.stages.push(RecipeStage::RandomZipComment {
            enabled: true,
            byte_len: 32,
        });
        let out = run_execute(
            &tmp,
            &recipe,
            std::slice::from_ref(&src),
            &tmp.join("out"),
            "result",
            None,
            mode,
            Some(PackFormat::Zip),
            None,
        )
        .unwrap();
        assert_eq!(out.created, [tmp.join(&format!("out/result.{ext}"))]);
        assert_eq!(fs::read(&src).unwrap(), original);
        let bytes = fs::read(&out.created[0]).unwrap();
        let mut zip = zip::ZipArchive::new(Cursor::new(&bytes)).unwrap();
        lengths.push(zip.comment().len());
        let mut body = Vec::new();
        zip.by_index(0).unwrap().read_to_end(&mut body).unwrap();
        if mode == StartMode::ReMaskOnly {
            assert_eq!(body, b"report");
        } else {
            assert_eq!(body, original);
        }
    }
    assert_eq!(lengths, [32, 32]);
}

#[test]
fn nested_split_then_outer_zip_renamed_to_jpg() {
    use crate::pack_verify::StartMode;
    use crate::recipes::*;
    let tmp = TempDir::new("nested-jpg");
    let src = tmp.join("note.bin");
    let mut payload = vec![0u8; 96 * 1024];
    let mut state = 0xA5A5_1234u32;
    for byte in &mut payload {
        state = state.wrapping_mul(1664525).wrapping_add(1013904223);
        *byte = (state >> 16) as u8;
    }
    fs::write(&src, &payload).unwrap();
    let dest = tmp.join("dest");
    fs::create_dir(&dest).unwrap();
    let recipe = recipe_stages(
        "nested-jpg",
        vec![
            RecipeStage::Compress {
                enabled: true,
                format: PackFormat::Zip,
                level: CompressionLevel::Normal,
                encrypt_headers: false,
                exclude_globs: vec![],
                strip_metadata: true,
                rar_recovery_pct: None,
                password_policy: None,
            },
            RecipeStage::Split {
                enabled: true,
                mode: SplitMode::RawPartCount { count: 2 },
            },
            store_stage(PackFormat::Zip),
            RecipeStage::Rename {
                enabled: true,
                pattern: RenamePattern::KeepStem,
                suffix: Some("jpg".into()),
            },
        ],
    );
    let outcome = run_execute(
        &tmp,
        &recipe,
        &[src],
        &dest,
        "clip",
        None,
        StartMode::FullPipeline,
        None,
        None,
    )
    .unwrap();
    assert_eq!(outcome.created.len(), 1, "{:?}", outcome.created);
    let promoted = &outcome.created[0];
    let name = promoted.file_name().and_then(|name| name.to_str()).unwrap();
    assert!(name.ends_with(".jpg"), "{name}");
    let file = fs::File::open(promoted).unwrap();
    let mut archive = zip::ZipArchive::new(file).unwrap();
    assert_eq!(archive.len(), 2);
    for index in 0..archive.len() {
        let mut member = archive.by_index(index).unwrap();
        let mut buf = Vec::new();
        member.read_to_end(&mut buf).unwrap();
        assert!(!buf.is_empty(), "member {index} is empty");
    }
}

#[test]
fn explicit_none_layer_ignores_recipe_prompt() {
    use crate::packer::{execute_pack, PackRequest};
    use crate::recipes::*;
    use std::io::Read;
    let tmp = TempDir::new("layer-none");
    let src = tmp.join("note.txt");
    fs::write(&src, b"plain-text").unwrap();
    let mut recipe = recipe_stages(
        "layer-none",
        vec![RecipeStage::Compress {
            enabled: true,
            format: PackFormat::Zip,
            level: CompressionLevel::Store,
            encrypt_headers: false,
            exclude_globs: vec![],
            strip_metadata: true,
            rar_recovery_pct: None,
            password_policy: Some(PasswordPolicy::None),
        }],
    );
    recipe.password_policy = PasswordPolicy::PromptEachTime;
    let settings = EngineSettings::default();
    let data = tmp.join("data");
    fs::create_dir(&data).unwrap();
    for (folder, password) in [
        ("with-password", Some("should-not-stick".to_string())),
        ("no-password", None),
    ] {
        let dest = tmp.join(folder);
        fs::create_dir(&dest).unwrap();
        let outcome = execute_pack(PackRequest {
            recipe_id: Some(recipe.id.as_str()),
            recipe: &recipe,
            sources: std::slice::from_ref(&src),
            dest_dir: &dest,
            base_stem: "clip",
            password,
            layer_passwords: vec![],
            settings: &settings,
            data_dir: &data,
            vault: None,
            start_mode: crate::pack_verify::StartMode::FullPipeline,
            payload_format: None,
            cancel: Arc::new(AtomicBool::new(false)),
        })
        .expect("an explicit no-password layer must not require the recipe password");
        assert_eq!(outcome.created.len(), 1);
        let file = fs::File::open(&outcome.created[0]).unwrap();
        let mut archive = zip::ZipArchive::new(file).unwrap();
        let mut member = archive.by_index(0).unwrap();
        let mut buf = Vec::new();
        member.read_to_end(&mut buf).unwrap();
        assert_eq!(buf, b"plain-text");
    }
}

fn zip_store(policy: Option<crate::recipes::PasswordPolicy>) -> crate::recipes::RecipeStage {
    use crate::recipes::*;
    RecipeStage::Compress {
        enabled: true,
        format: PackFormat::Zip,
        level: CompressionLevel::Store,
        encrypt_headers: false,
        exclude_globs: vec![],
        strip_metadata: true,
        rar_recovery_pct: None,
        password_policy: policy,
    }
}

#[test]
fn inner_prompt_outer_inherit_none_keeps_outer_open() {
    use crate::packer::{execute_pack, PackRequest};
    use crate::recipes::*;
    let tmp = TempDir::new("mixed-pw");
    let src = tmp.join("note.txt");
    let source = b"nested-source";
    fs::write(&src, source).unwrap();
    let dest = tmp.join("dest");
    let data = tmp.join("data");
    fs::create_dir(&dest).unwrap();
    fs::create_dir(&data).unwrap();
    let recipe = recipe_stages(
        "mixed-pw",
        vec![
            zip_store(Some(PasswordPolicy::PromptEachTime)),
            zip_store(None),
        ],
    );
    assert!(matches!(recipe.password_policy, PasswordPolicy::None));
    let settings = EngineSettings::default();
    let outcome = execute_pack(PackRequest {
        recipe_id: Some(recipe.id.as_str()),
        recipe: &recipe,
        sources: &[src],
        dest_dir: &dest,
        base_stem: "clip",
        password: None,
        layer_passwords: vec![Some("inner-secret".into()), None],
        settings: &settings,
        data_dir: &data,
        vault: None,
        start_mode: crate::pack_verify::StartMode::FullPipeline,
        payload_format: None,
        cancel: Arc::new(AtomicBool::new(false)),
    })
    .expect("outer inherit of PasswordPolicy::None must pack without a request password");
    assert_eq!(outcome.created.len(), 1);
    let mut outer = zip::ZipArchive::new(fs::File::open(&outcome.created[0]).unwrap()).unwrap();
    assert_eq!(outer.len(), 1);
    let mut inner_bytes = Vec::new();
    {
        let mut member = outer.by_index(0).unwrap();
        assert!(
            !member.encrypted(),
            "outer zip opened only with the inner secret"
        );
        member
            .read_to_end(&mut inner_bytes)
            .expect("outer member should read without a password");
    }
    let mut inner = zip::ZipArchive::new(Cursor::new(inner_bytes)).unwrap();
    if let Ok(mut locked) = inner.by_index(0) {
        assert!(
            locked.encrypted(),
            "inner archive opened as a plaintext zip"
        );
        let mut plain = Vec::new();
        let read = locked.read_to_end(&mut plain);
        assert!(
            read.is_err() || plain.as_slice() != source,
            "inner member reads as the source without a password"
        );
    }
    let mut opened = inner
        .by_index_decrypt(0, b"inner-secret")
        .expect("inner archive stays encrypted with the layer password");
    let mut plain = Vec::new();
    opened.read_to_end(&mut plain).unwrap();
    assert_eq!(plain, source);
}

#[test]
fn inheriting_compress_uses_recipe_password_not_the_layer_slot() {
    use crate::packer::{execute_pack, PackRequest};
    use crate::recipes::*;
    let tmp = TempDir::new("inherit-slot");
    let src = tmp.join("note.txt");
    let source = b"plain-text";
    fs::write(&src, source).unwrap();
    let dest = tmp.join("dest");
    let data = tmp.join("data");
    fs::create_dir(&dest).unwrap();
    fs::create_dir(&data).unwrap();
    let mut recipe = recipe_stages("inherit-slot", vec![store_stage(PackFormat::Zip)]);
    recipe.password_policy = PasswordPolicy::PromptEachTime;
    let settings = EngineSettings::default();
    let outcome = execute_pack(PackRequest {
        recipe_id: Some(recipe.id.as_str()),
        recipe: &recipe,
        sources: &[src],
        dest_dir: &dest,
        base_stem: "clip",
        password: Some("recipe-secret".into()),
        layer_passwords: vec![Some("layer-secret".into())],
        settings: &settings,
        data_dir: &data,
        vault: None,
        start_mode: crate::pack_verify::StartMode::FullPipeline,
        payload_format: None,
        cancel: Arc::new(AtomicBool::new(false)),
    })
    .expect("an inheriting compress uses the recipe password");
    assert_eq!(outcome.created.len(), 1);
    let mut archive = zip::ZipArchive::new(fs::File::open(&outcome.created[0]).unwrap()).unwrap();
    if let Ok(mut wrong) = archive.by_index_decrypt(0, b"layer-secret") {
        let mut buf = Vec::new();
        let read = wrong.read_to_end(&mut buf);
        assert!(
            read.is_err() || buf.as_slice() != source,
            "layer slot opened the inheriting archive"
        );
    }
    let mut right = archive
        .by_index_decrypt(0, b"recipe-secret")
        .expect("recipe password");
    let mut buf = Vec::new();
    right.read_to_end(&mut buf).unwrap();
    assert_eq!(buf, source);
}

#[test]
fn custom_rename_uses_compress_extension() {
    use crate::pack_verify::StartMode;
    use crate::recipes::*;
    let tmp = TempDir::new("holiday-name");
    let src = tmp.join("note.txt");
    fs::write(&src, b"plain-text").unwrap();
    let dest = tmp.join("dest");
    fs::create_dir(&dest).unwrap();
    let recipe = recipe_stages(
        "holiday-name",
        vec![
            store_stage(PackFormat::Zip),
            RecipeStage::Rename {
                enabled: true,
                pattern: RenamePattern::Custom {
                    name: "holiday".into(),
                },
                suffix: None,
            },
        ],
    );
    let outcome = run_execute(
        &tmp,
        &recipe,
        &[src],
        &dest,
        "clip",
        None,
        StartMode::FullPipeline,
        None,
        None,
    )
    .unwrap();
    assert_eq!(outcome.created, vec![dest.join("holiday.zip")]);
}

#[test]
fn rename_after_split_promotes_holiday_part_names() {
    use crate::pack_verify::StartMode;
    use crate::recipes::*;
    let tmp = TempDir::new("holiday-parts");
    let src = tmp.join("note.txt");
    fs::write(&src, vec![9u8; 200_000]).unwrap();
    let dest = tmp.join("dest");
    fs::create_dir(&dest).unwrap();
    let recipe = recipe_stages(
        "holiday-parts",
        vec![
            store_stage(PackFormat::Zip),
            RecipeStage::Split {
                enabled: true,
                mode: SplitMode::RawPartCount { count: 2 },
            },
            RecipeStage::Rename {
                enabled: true,
                pattern: RenamePattern::Custom {
                    name: "holiday".into(),
                },
                suffix: None,
            },
        ],
    );
    let outcome = run_execute(
        &tmp,
        &recipe,
        &[src],
        &dest,
        "clip",
        None,
        StartMode::FullPipeline,
        None,
        None,
    )
    .unwrap();
    let mut names: Vec<_> = outcome
        .created
        .iter()
        .map(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .unwrap()
                .to_string()
        })
        .collect();
    names.sort();
    assert_eq!(
        names,
        vec!["holiday_01.zip".to_string(), "holiday_02.zip".to_string()]
    );
    assert!(names.iter().all(|name| !name.contains("part_")));
}

#[test]
fn remask_skip_aligns_second_layer_password() {
    use crate::packer::{execute_pack, PackRequest};
    use crate::recipes::*;
    let tmp = TempDir::new("remask-pw");
    let src = tmp.join("note.txt");
    let source = b"plain-text";
    fs::write(&src, source).unwrap();
    let dest = tmp.join("dest");
    let data = tmp.join("data");
    fs::create_dir(&dest).unwrap();
    fs::create_dir(&data).unwrap();
    let recipe = recipe_stages(
        "remask-pw",
        vec![
            zip_store(Some(PasswordPolicy::PromptEachTime)),
            zip_store(Some(PasswordPolicy::PromptEachTime)),
            RecipeStage::Rename {
                enabled: true,
                pattern: RenamePattern::KeepStem,
                suffix: None,
            },
        ],
    );
    let settings = EngineSettings::default();
    let outcome = execute_pack(PackRequest {
        recipe_id: Some(recipe.id.as_str()),
        recipe: &recipe,
        sources: &[src],
        dest_dir: &dest,
        base_stem: "clip",
        password: None,
        layer_passwords: vec![Some("skipped-secret".into()), Some("outer-secret".into())],
        settings: &settings,
        data_dir: &data,
        vault: None,
        start_mode: crate::pack_verify::StartMode::ReMaskOnly,
        payload_format: Some(PackFormat::Zip),
        cancel: Arc::new(AtomicBool::new(false)),
    })
    .expect("re-mask should wrap the source once with the second layer password");
    assert_eq!(outcome.created, vec![dest.join("clip.zip")]);
    let mut archive = zip::ZipArchive::new(fs::File::open(&outcome.created[0]).unwrap()).unwrap();
    if let Ok(mut member) = archive.by_index_decrypt(0, b"skipped-secret") {
        let mut buf = Vec::new();
        assert!(
            member.read_to_end(&mut buf).is_err(),
            "first-layer password opened the surviving compress"
        );
    }
    let mut member = archive
        .by_index_decrypt(0, b"outer-secret")
        .expect("second layer password");
    let mut buf = Vec::new();
    member.read_to_end(&mut buf).unwrap();
    assert_eq!(buf, source);
}

#[test]
fn split_after_rename_verifies_inner_password() {
    use crate::packer::{execute_pack, PackRequest};
    use crate::recipes::*;
    let tmp = TempDir::new("split-verify");
    let src = tmp.join("note.txt");
    let source = b"nested-source-bytes";
    fs::write(&src, vec![4u8; 200_000]).unwrap();
    let dest = tmp.join("dest");
    let data = tmp.join("data");
    fs::create_dir(&dest).unwrap();
    fs::create_dir(&data).unwrap();
    let mut recipe = recipe_stages(
        "split-verify",
        vec![
            zip_store(Some(PasswordPolicy::PromptEachTime)),
            RecipeStage::Rename {
                enabled: true,
                pattern: RenamePattern::KeepStem,
                suffix: None,
            },
            RecipeStage::Split {
                enabled: true,
                mode: SplitMode::RawPartCount { count: 2 },
            },
            zip_store(None),
        ],
    );
    recipe.password_policy = PasswordPolicy::PromptEachTime;
    recipe.verify_before_promote = true;
    let settings = EngineSettings::default();
    let outcome = execute_pack(PackRequest {
        recipe_id: Some(recipe.id.as_str()),
        recipe: &recipe,
        sources: &[src],
        dest_dir: &dest,
        base_stem: "clip",
        password: Some("recipe-secret-b".into()),
        layer_passwords: vec![Some("inner-secret-a".into()), None],
        settings: &settings,
        data_dir: &data,
        vault: None,
        start_mode: crate::pack_verify::StartMode::FullPipeline,
        payload_format: None,
        cancel: Arc::new(AtomicBool::new(false)),
    })
    .expect("inner split must verify with the inner password");
    assert_eq!(outcome.created.len(), 1);
    let mut outer = zip::ZipArchive::new(fs::File::open(&outcome.created[0]).unwrap()).unwrap();
    if let Ok(mut wrong) = outer.by_index_decrypt(0, b"inner-secret-a") {
        let mut buf = Vec::new();
        assert!(
            wrong.read_to_end(&mut buf).is_err() || !buf.windows(source.len()).any(|w| w == source),
            "inner password opened the outer archive"
        );
    }
    let mut member = outer
        .by_index_decrypt(0, b"recipe-secret-b")
        .expect("outer archive uses the inherited recipe password");
    let mut buf = Vec::new();
    member.read_to_end(&mut buf).unwrap();
    assert!(!buf.is_empty());
}

#[test]
fn validate_recipe_skips_vault_when_no_layer_needs_it() {
    use crate::pack_verify::{has_error, validate_recipe, ValidateCtx};
    use crate::recipes::*;
    let tmp = TempDir::new("vault-scope");
    let settings = EngineSettings::default();
    let mut locked = PasswordVault::open(&tmp.join("vault.json"));
    locked.is_locked = true;
    let locked_ctx = ValidateCtx {
        vault: Some(&locked),
        ..ValidateCtx::bare(&settings)
    };
    let missing_ctx = ValidateCtx::bare(&settings);
    let scoped = |recipe_pw, stage_pw| {
        let mut recipe = recipe_stages("vault-scope", vec![zip_store(stage_pw)]);
        recipe.password_policy = recipe_pw;
        recipe
    };
    let assert_no_vault = |recipe: &Recipe, ctx: &ValidateCtx<'_>| {
        let diags = validate_recipe(recipe, ctx);
        assert!(
            diags.iter().all(|d| !d.code.starts_with("pack.vault")),
            "{diags:?}"
        );
        assert!(!has_error(&diags), "{diags:?}");
    };
    for ctx in [&locked_ctx, &missing_ctx] {
        assert_no_vault(
            &scoped(
                PasswordPolicy::GenerateAndSave { length: 12 },
                Some(PasswordPolicy::None),
            ),
            ctx,
        );
        assert_no_vault(
            &scoped(
                PasswordPolicy::VaultEntry {
                    id: "missing".into(),
                },
                Some(PasswordPolicy::PromptEachTime),
            ),
            ctx,
        );
    }
    let mut disabled_inherit = scoped(
        PasswordPolicy::GenerateAndSave { length: 12 },
        Some(PasswordPolicy::None),
    );
    disabled_inherit.stages.insert(
        0,
        RecipeStage::Compress {
            enabled: false,
            format: PackFormat::Zip,
            level: CompressionLevel::Store,
            encrypt_headers: false,
            exclude_globs: vec![],
            strip_metadata: true,
            rar_recovery_pct: None,
            password_policy: None,
        },
    );
    assert_no_vault(&disabled_inherit, &locked_ctx);
    assert_no_vault(&disabled_inherit, &missing_ctx);

    let rename_only = |policy| {
        let mut recipe = recipe_stages(
            "vault-scope",
            vec![RecipeStage::Rename {
                enabled: true,
                pattern: RenamePattern::KeepStem,
                suffix: Some("jpg".into()),
            }],
        );
        recipe.password_policy = policy;
        recipe
    };
    for ctx in [&locked_ctx, &missing_ctx] {
        assert_no_vault(
            &rename_only(PasswordPolicy::GenerateAndSave { length: 12 }),
            ctx,
        );
        assert_no_vault(
            &rename_only(PasswordPolicy::VaultEntry {
                id: "missing".into(),
            }),
            ctx,
        );
    }

    let vault_entry = Some(PasswordPolicy::VaultEntry { id: "x".into() });
    let generate = Some(PasswordPolicy::GenerateAndSave { length: 12 });
    let locked_entry = validate_recipe(
        &scoped(PasswordPolicy::None, vault_entry.clone()),
        &locked_ctx,
    );
    assert!(
        locked_entry.iter().any(|d| d.code == "pack.vaultLocked"),
        "{locked_entry:?}"
    );
    let missing_entry = validate_recipe(&scoped(PasswordPolicy::None, vault_entry), &missing_ctx);
    assert!(
        missing_entry.iter().any(|d| d.code == "pack.vaultMissing"),
        "{missing_entry:?}"
    );
    let locked_gen = validate_recipe(&scoped(PasswordPolicy::None, generate.clone()), &locked_ctx);
    assert!(
        locked_gen.iter().any(|d| d.code == "pack.vaultLocked"),
        "{locked_gen:?}"
    );
    let missing_gen = validate_recipe(&scoped(PasswordPolicy::None, generate), &missing_ctx);
    assert!(
        missing_gen.iter().any(|d| d.code == "pack.vaultLocked"),
        "{missing_gen:?}"
    );
    let inherited = validate_recipe(
        &scoped(PasswordPolicy::GenerateAndSave { length: 12 }, None),
        &locked_ctx,
    );
    assert!(
        inherited.iter().any(|d| d.code == "pack.vaultLocked"),
        "{inherited:?}"
    );
}

#[test]
fn disguise_warning_uses_effective_compress_password() {
    use crate::pack_verify::{validate_recipe, ValidateCtx};
    use crate::recipes::*;
    let settings = EngineSettings::default();
    let ctx = ValidateCtx::bare(&settings);
    let rename = RecipeStage::Rename {
        enabled: true,
        pattern: RenamePattern::KeepStem,
        suffix: Some("jpg".into()),
    };
    let warns = |recipe: &Recipe| {
        validate_recipe(recipe, &ctx)
            .iter()
            .any(|diag| diag.code == "pack.disguiseNoPassword")
    };
    let mut encrypted = recipe_stages(
        "disguise-enc",
        vec![
            zip_store(Some(PasswordPolicy::PromptEachTime)),
            rename.clone(),
        ],
    );
    encrypted.password_policy = PasswordPolicy::None;
    assert!(
        !warns(&encrypted),
        "an explicit encrypted compress must not warn"
    );
    let mut explicit_none = recipe_stages(
        "disguise-none",
        vec![zip_store(Some(PasswordPolicy::None)), rename],
    );
    explicit_none.password_policy = PasswordPolicy::GenerateAndSave { length: 16 };
    assert!(
        warns(&explicit_none),
        "explicit PasswordPolicy::None must warn"
    );
    explicit_none.password_policy = PasswordPolicy::VaultEntry {
        id: "unused".into(),
    };
    let diags = validate_recipe(&explicit_none, &ctx);
    assert!(
        diags
            .iter()
            .any(|diag| diag.code == "pack.disguiseNoPassword"),
        "{diags:?}"
    );
    assert!(
        diags
            .iter()
            .all(|diag| !diag.code.starts_with("pack.vault")),
        "{diags:?}"
    );
}

#[test]
fn duplicate_recipe_skips_reserved_and_stored_ids() {
    let tmp = TempDir::new("duplicate-reserved");
    let bridge = AppBridge::new(&tmp.join("data"));
    let source = serde_json::json!("standard-zip");
    let first = bridge
        .dispatch("duplicate_recipe", vec![source.clone()])
        .unwrap();
    assert_eq!(first["id"], "standard-zip-2");
    let next = bridge
        .dispatch(
            "duplicate_recipe",
            vec![source, serde_json::json!(["standard-zip-3"])],
        )
        .unwrap();
    assert_eq!(next["id"], "standard-zip-4");
}

#[test]
fn deleting_default_recipe_resets_to_standard_zip() {
    let tmp = TempDir::new("del-default");
    let data = tmp.join("data");
    let bridge = AppBridge::new(&data);
    let saved = bridge
        .dispatch(
            "save_recipe",
            vec![serde_json::json!({
                "schema_version": 1,
                "id": "custom-default",
                "name": "Custom",
                "builtin": false,
                "pinned_slot": null,
                "bundle_mode": "single_bundle",
                "conflict_policy": "auto_suffix",
                "password_policy": {"type": "none"},
                "verify_before_promote": true,
                "auto_copy_share_card": false,
                "stages": [{
                    "type": "compress",
                    "enabled": true,
                    "format": "zip",
                    "level": "store",
                    "encrypt_headers": false,
                    "exclude_globs": [],
                    "strip_metadata": false,
                    "rar_recovery_pct": null
                }]
            })],
        )
        .unwrap();
    assert_eq!(saved["ok"], Value::Bool(true));
    let updated = bridge
        .dispatch(
            "update_settings",
            vec![serde_json::json!({ "default_recipe_id": "custom-default" })],
        )
        .unwrap();
    assert_eq!(updated["ok"], Value::Bool(true));
    assert_eq!(
        bridge.get_bootstrap_state(false)["settings"]["default_recipe_id"],
        "custom-default"
    );
    let deleted = bridge
        .dispatch(
            "delete_recipe",
            vec![Value::String("custom-default".into())],
        )
        .unwrap();
    assert_eq!(deleted["ok"], Value::Bool(true));
    assert_eq!(
        deleted["state"]["settings"]["default_recipe_id"],
        "standard-zip"
    );
    let persisted: EngineSettings =
        serde_json::from_str(&fs::read_to_string(data.join("settings.json")).unwrap()).unwrap();
    assert_eq!(persisted.default_recipe_id, "standard-zip");
}

#[test]
fn update_settings_rejects_missing_default_recipe() {
    let tmp = TempDir::new("missing-default");
    let bridge = AppBridge::new(&tmp.join("data"));
    let reject = |id: &str| {
        let before = bridge.get_bootstrap_state(false);
        let patch = serde_json::json!({ "default_recipe_id": id, "language": "fr" });
        let res = bridge.update_settings(patch.as_object().unwrap());
        assert_eq!(res["ok"], false);
        assert_eq!(res["error"], "missing recipe");
        assert_eq!(
            res["state"]["settings"]["default_recipe_id"],
            "standard-zip"
        );
        assert_eq!(res["state"]["stateRev"], before["stateRev"]);
        let after = bridge.get_bootstrap_state(false);
        assert_eq!(after["settings"], before["settings"]);
        assert_eq!(after["stateRev"], before["stateRev"]);
    };
    reject("missing-recipe");
    reject("bad slug");

    let mut recipe = bridge.get_bootstrap_state(false)["recipes"][0].clone();
    recipe["id"] = "deleted-recipe".into();
    recipe["builtin"] = false.into();
    let saved = bridge.dispatch("save_recipe", vec![recipe]).unwrap();
    assert_eq!(saved["ok"], true);
    let deleted = bridge
        .dispatch("delete_recipe", vec!["deleted-recipe".into()])
        .unwrap();
    assert_eq!(deleted["ok"], true);
    reject("deleted-recipe");
}

#[test]
fn unwritable_settings_path_rejects_default_recipe() {
    let tmp = TempDir::new("settings-dir");
    let data = tmp.join("data");
    fs::create_dir_all(&data).unwrap();
    let bridge = AppBridge::new(&data);
    fs::create_dir(data.join("settings.json")).unwrap();
    let patch = serde_json::json!({ "default_recipe_id": "quick-suffix" });
    let res = bridge.update_settings(patch.as_object().unwrap());
    assert_eq!(res["ok"], Value::Bool(false));
    assert_eq!(
        res["state"]["settings"]["default_recipe_id"],
        "standard-zip"
    );
    assert_eq!(
        bridge.get_bootstrap_state(false)["settings"]["default_recipe_id"],
        "standard-zip"
    );
}

#[test]
fn pack_sources_added_during_pack_survive_finish() {
    let tmp = TempDir::new("pack_late");
    let data = tmp.join("data");
    let dest = tmp.join("out");
    fs::create_dir_all(&dest).unwrap();
    let src = tmp.join("note.txt");
    fs::write(&src, vec![7u8; 8 * 1024 * 1024]).unwrap();
    let extra = tmp.join("later.txt");
    fs::write(&extra, b"later").unwrap();
    let src_str = src.to_string_lossy().into_owned();
    let extra_str = extra.to_string_lossy().into_owned();
    let bridge = AppBridge::new(&data);
    let saved = bridge
        .dispatch(
            "save_recipe",
            vec![serde_json::json!({
                "schema_version": 1,
                "id": "recycle-zip",
                "name": "Recycle",
                "builtin": false,
                "pinned_slot": null,
                "bundle_mode": "single_bundle",
                "conflict_policy": "recycle_and_replace",
                "password_policy": {"type": "none"},
                "verify_before_promote": true,
                "auto_copy_share_card": true,
                "stages": [{
                    "type": "compress",
                    "enabled": true,
                    "format": "zip",
                    "level": "store",
                    "encrypt_headers": false,
                    "exclude_globs": [],
                    "strip_metadata": false,
                    "rar_recovery_pct": null
                }]
            })],
        )
        .unwrap();
    assert_eq!(saved["ok"], Value::Bool(true));
    bridge
        .dispatch(
            "add_pack_sources",
            vec![Value::Array(vec![Value::String(src_str.clone())])],
        )
        .unwrap();
    let started = bridge
        .dispatch(
            "pack_jobs_async",
            vec![
                Value::String("recycle-zip".into()),
                Value::String(dest.to_string_lossy().into_owned()),
                Value::String("clip".into()),
            ],
        )
        .unwrap();
    assert_eq!(started["status"], "started");
    bridge.dispatch("clear_pack_sources", vec![]).unwrap();
    let added = bridge
        .dispatch(
            "add_pack_sources",
            vec![Value::Array(vec![Value::String(extra_str.clone())])],
        )
        .unwrap();
    assert_eq!(
        added["state"]["packBusy"],
        Value::Bool(true),
        "late source was added after the pack finished"
    );
    let start = std::time::Instant::now();
    while bridge.get_bootstrap_state(false)["packBusy"] == Value::Bool(true) {
        if start.elapsed().as_secs() > 20 {
            panic!("pack did not finish");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let st = bridge.get_bootstrap_state(false);
    let rec = &st["history"][0];
    assert_eq!(rec["overwrote_existing"], Value::Bool(false));
    assert_eq!(rec["source_paths"][0].as_str().unwrap(), src_str);
    assert_eq!(rec["recipe_id"], "recycle-zip");
    let live: Vec<&str> = st["packSources"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["path"].as_str())
        .collect();
    assert_eq!(live, vec![extra_str.as_str()]);
    assert_eq!(st["canRestorePackSources"], Value::Bool(true));
    let restored = bridge.dispatch("restore_pack_sources", vec![]).unwrap();
    let paths: Vec<&str> = restored["state"]["packSources"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["path"].as_str())
        .collect();
    assert!(paths.contains(&extra_str.as_str()), "{paths:?}");
    assert!(paths.contains(&src_str.as_str()), "{paths:?}");
    assert_eq!(paths.len(), 2, "{paths:?}");
    assert_eq!(
        restored["state"]["canRestorePackSources"],
        Value::Bool(false)
    );
}

#[test]
fn validate_recipe_rejects_huge_part_count_before_rename_projection() {
    use crate::pack_verify::{has_error, validate_recipe, ValidateCtx};
    use crate::recipes::*;
    let settings = EngineSettings::default();
    let ctx = ValidateCtx::bare(&settings);
    let recipe = recipe_stages(
        "huge-parts",
        vec![
            store_stage(PackFormat::Zip),
            RecipeStage::Split {
                enabled: true,
                mode: SplitMode::RawPartCount { count: u32::MAX },
            },
            RecipeStage::Rename {
                enabled: true,
                pattern: RenamePattern::Custom {
                    name: "holiday".into(),
                },
                suffix: None,
            },
        ],
    );
    let diags = validate_recipe(&recipe, &ctx);
    assert!(has_error(&diags), "{diags:?}");
    assert!(
        diags.iter().any(|diag| diag.code == "pack.partCount"),
        "{diags:?}"
    );
}

#[test]
fn disguise_warning_ignores_remask_skipped_encrypted_compress() {
    use crate::pack_verify::{validate_recipe, StartMode, ValidateCtx};
    use crate::recipes::*;
    let settings = EngineSettings::default();
    let ctx = ValidateCtx {
        start_mode: StartMode::ReMaskOnly,
        payload_format: Some(PackFormat::Zip),
        ..ValidateCtx::bare(&settings)
    };
    let rename = RecipeStage::Rename {
        enabled: true,
        pattern: RenamePattern::KeepStem,
        suffix: Some("jpg".into()),
    };
    let mut skipped_only_encrypted = recipe_stages(
        "remask-disguise-warn",
        vec![
            zip_store(Some(PasswordPolicy::PromptEachTime)),
            zip_store(Some(PasswordPolicy::None)),
            rename.clone(),
        ],
    );
    skipped_only_encrypted.password_policy = PasswordPolicy::None;
    let diags = validate_recipe(&skipped_only_encrypted, &ctx);
    assert!(
        diags
            .iter()
            .any(|diag| diag.code == "pack.disguiseNoPassword"),
        "skipped encrypted first compress must not suppress disguise warning: {diags:?}"
    );

    let mut surviving_encrypted = recipe_stages(
        "remask-disguise-ok",
        vec![
            zip_store(Some(PasswordPolicy::PromptEachTime)),
            zip_store(Some(PasswordPolicy::PromptEachTime)),
            rename,
        ],
    );
    surviving_encrypted.password_policy = PasswordPolicy::None;
    let ok_diags = validate_recipe(&surviving_encrypted, &ctx);
    assert!(
        ok_diags
            .iter()
            .all(|diag| diag.code != "pack.disguiseNoPassword"),
        "encrypted surviving compress should satisfy disguise check: {ok_diags:?}"
    );
}

#[test]
fn bridge_pack_jobs_async_remask_skips_first_prompt_slot() {
    let tmp = TempDir::new("bridge-remask-slot");
    let data = tmp.join("data");
    let dest = tmp.join("out");
    fs::create_dir_all(&dest).unwrap();
    let src = tmp.join("source.zip");
    fs::write(&src, stored_zip("a.txt", b"hello-remask", "")).unwrap();
    let bridge = AppBridge::new(&data);
    let saved = bridge
        .dispatch(
            "save_recipe",
            vec![serde_json::json!({
                "schema_version": 1,
                "id": "remask-two",
                "name": "ReMask Two",
                "builtin": false,
                "pinned_slot": null,
                "bundle_mode": "single_bundle",
                "conflict_policy": "auto_suffix",
                "password_policy": {"type": "none"},
                "verify_before_promote": true,
                "auto_copy_share_card": false,
                "stages": [
                    {
                        "type": "compress",
                        "enabled": true,
                        "format": "zip",
                        "level": "store",
                        "encrypt_headers": false,
                        "exclude_globs": [],
                        "strip_metadata": false,
                        "rar_recovery_pct": null,
                        "password_policy": {"type": "prompt_each_time"}
                    },
                    {
                        "type": "compress",
                        "enabled": true,
                        "format": "zip",
                        "level": "store",
                        "encrypt_headers": false,
                        "exclude_globs": [],
                        "strip_metadata": false,
                        "rar_recovery_pct": null,
                        "password_policy": {"type": "prompt_each_time"}
                    },
                    {
                        "type": "rename",
                        "enabled": true,
                        "pattern": {"pattern": "keep_stem"},
                        "suffix": null
                    }
                ]
            })],
        )
        .unwrap();
    assert_eq!(saved["ok"], Value::Bool(true));
    bridge
        .dispatch(
            "add_pack_sources",
            vec![Value::Array(vec![Value::String(
                src.to_string_lossy().into_owned(),
            )])],
        )
        .unwrap();
    bridge
        .dispatch("set_pack_re_mask", vec![Value::Bool(true)])
        .unwrap();
    let started = bridge
        .dispatch(
            "pack_jobs_async",
            vec![
                Value::String("remask-two".into()),
                Value::String(dest.to_string_lossy().into_owned()),
                Value::String("clip".into()),
                Value::Null,
                serde_json::json!([null, "outer-bridge-secret"]),
            ],
        )
        .unwrap();
    assert_eq!(started["status"], "started", "{started:?}");
    let start = std::time::Instant::now();
    while bridge.get_bootstrap_state(false)["packBusy"] == Value::Bool(true) {
        if start.elapsed().as_secs() > 20 {
            panic!("pack did not finish");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let archive = dest.join("clip.zip");
    assert!(
        archive.is_file(),
        "re-mask bridge pack did not write archive"
    );
    let mut zip = zip::ZipArchive::new(fs::File::open(&archive).unwrap()).unwrap();
    let mut member = zip
        .by_index_decrypt(0, b"outer-bridge-secret")
        .expect("outer archive must open with layer 2 password");
    let mut buf = Vec::new();
    member.read_to_end(&mut buf).unwrap();
    assert_eq!(buf, fs::read(&src).unwrap());
}

#[test]
fn bridge_shared_inherited_generated_secret_stored_and_extracted_once() {
    use crate::recipes::{generated_layer_secrets, PasswordPolicy};
    let tmp = TempDir::new("bridge-shared-gen");
    let data = tmp.join("data");
    let dest = tmp.join("out");
    fs::create_dir_all(&dest).unwrap();
    let src = tmp.join("note.txt");
    fs::write(&src, b"shared-secret-payload").unwrap();
    let bridge = AppBridge::new(&data);
    let saved = bridge
        .dispatch(
            "save_recipe",
            vec![serde_json::json!({
                "schema_version": 1,
                "id": "shared-gen-bridge",
                "name": "Shared Inherit",
                "builtin": false,
                "pinned_slot": null,
                "bundle_mode": "single_bundle",
                "conflict_policy": "auto_suffix",
                "password_policy": {"type": "generate_and_save", "length": 14},
                "verify_before_promote": true,
                "auto_copy_share_card": true,
                "stages": [
                    {
                        "type": "compress",
                        "enabled": true,
                        "format": "zip",
                        "level": "store",
                        "encrypt_headers": false,
                        "exclude_globs": [],
                        "strip_metadata": false,
                        "rar_recovery_pct": null,
                        "password_policy": null
                    },
                    {
                        "type": "compress",
                        "enabled": true,
                        "format": "zip",
                        "level": "store",
                        "encrypt_headers": false,
                        "exclude_globs": [],
                        "strip_metadata": false,
                        "rar_recovery_pct": null,
                        "password_policy": null
                    }
                ]
            })],
        )
        .unwrap();
    assert_eq!(saved["ok"], Value::Bool(true));
    bridge
        .dispatch(
            "add_pack_sources",
            vec![Value::Array(vec![Value::String(
                src.to_string_lossy().into_owned(),
            )])],
        )
        .unwrap();
    let started = bridge
        .dispatch(
            "pack_jobs_async",
            vec![
                Value::String("shared-gen-bridge".into()),
                Value::String(dest.to_string_lossy().into_owned()),
                Value::String("clip".into()),
            ],
        )
        .unwrap();
    assert_eq!(started["status"], "started", "{started:?}");
    let start = std::time::Instant::now();
    while bridge.get_bootstrap_state(false)["packBusy"] == Value::Bool(true) {
        if start.elapsed().as_secs() > 20 {
            panic!("pack did not finish");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let vault = PasswordVault::open(&data.join("vault.json"));
    assert_eq!(vault.entries.len(), 1, "{:?}", vault.entries);
    assert_eq!(vault.entries[0].label, "Shared Inherit");
    let st = bridge.get_bootstrap_state(false);
    let card = st["packShare"]["text"]
        .as_str()
        .expect("expected share card");
    let extracted = extract_passwords_from_text(card);
    assert_eq!(extracted, vec![vault.entries[0].secret.clone()], "{card}");
    assert_eq!(
        card.lines()
            .filter(|line| line.contains(&vault.entries[0].secret))
            .count(),
        1,
        "{card}"
    );
    let mut distinct = recipe_stages(
        "two-distinct-gen",
        vec![
            zip_store(Some(PasswordPolicy::GenerateAndSave { length: 12 })),
            zip_store(Some(PasswordPolicy::GenerateAndSave { length: 12 })),
        ],
    );
    distinct.password_policy = PasswordPolicy::None;
    let secrets = generated_layer_secrets(
        &distinct,
        &[Some("alpha-secret".into()), Some("beta-secret".into())],
    );
    assert_eq!(
        secrets,
        vec![
            (0, "alpha-secret".to_string()),
            (1, "beta-secret".to_string())
        ]
    );
}

#[test]
fn custom_rename_autosuffix_suffixes_own_stem_on_collision() {
    use crate::pack_verify::StartMode;
    use crate::recipes::*;
    let tmp = TempDir::new("custom-autosuffix");
    let src = tmp.join("note.txt");
    fs::write(&src, b"holiday-data").unwrap();
    let dest = tmp.join("dest");
    fs::create_dir(&dest).unwrap();

    fs::write(dest.join("holiday.zip"), b"existing").unwrap();
    let mut custom = recipe_stages(
        "holiday-suffix",
        vec![
            store_stage(PackFormat::Zip),
            RecipeStage::Rename {
                enabled: true,
                pattern: RenamePattern::Custom {
                    name: "holiday".into(),
                },
                suffix: None,
            },
        ],
    );
    custom.conflict_policy = ConflictPolicy::AutoSuffix;
    let outcome = run_execute(
        &tmp,
        &custom,
        std::slice::from_ref(&src),
        &dest,
        "clip",
        None,
        StartMode::FullPipeline,
        None,
        None,
    )
    .expect("custom rename AutoSuffix must not fail on collision");
    assert_eq!(outcome.created, vec![dest.join("holiday (2).zip")]);
    assert_eq!(fs::read(dest.join("holiday.zip")).unwrap(), b"existing");

    fs::write(dest.join("clip.zip"), b"existing-clip").unwrap();
    let mut plain = recipe_stages("clip-suffix", vec![store_stage(PackFormat::Zip)]);
    plain.conflict_policy = ConflictPolicy::AutoSuffix;
    let plain_out = run_execute(
        &tmp,
        &plain,
        std::slice::from_ref(&src),
        &dest,
        "clip",
        None,
        StartMode::FullPipeline,
        None,
        None,
    )
    .expect("base stem AutoSuffix must still suffix clip.zip");
    assert_eq!(plain_out.created, vec![dest.join("clip (2).zip")]);
    assert_eq!(fs::read(dest.join("clip.zip")).unwrap(), b"existing-clip");
}

#[test]
fn validate_recipe_remask_ignores_skipped_vault_policy() {
    use crate::pack_verify::{validate_recipe, StartMode, ValidateCtx};
    use crate::recipes::*;
    let settings = EngineSettings::default();
    let ctx = ValidateCtx {
        start_mode: StartMode::ReMaskOnly,
        payload_format: Some(PackFormat::Zip),
        ..ValidateCtx::bare(&settings)
    };
    let rename = RecipeStage::Rename {
        enabled: true,
        pattern: RenamePattern::KeepStem,
        suffix: Some("jpg".into()),
    };

    let mut inherited_skipped = recipe_stages(
        "remask-vault-inherit",
        vec![
            zip_store(None),
            zip_store(Some(PasswordPolicy::None)),
            rename.clone(),
        ],
    );
    inherited_skipped.password_policy = PasswordPolicy::VaultEntry {
        id: "missing-entry".into(),
    };
    let diags = validate_recipe(&inherited_skipped, &ctx);
    assert!(
        diags.iter().all(|d| !d.code.starts_with("pack.vault")),
        "skipped inherited vault entry must not emit pack.vault*: {diags:?}"
    );
    assert!(
        diags.iter().any(|d| d.code == "pack.disguiseNoPassword"),
        "disguise warning must still appear: {diags:?}"
    );

    let mut explicit_skipped = recipe_stages(
        "remask-vault-explicit",
        vec![
            zip_store(Some(PasswordPolicy::VaultEntry {
                id: "missing-entry".into(),
            })),
            zip_store(Some(PasswordPolicy::None)),
            rename.clone(),
        ],
    );
    explicit_skipped.password_policy = PasswordPolicy::None;
    let explicit_diags = validate_recipe(&explicit_skipped, &ctx);
    assert!(
        explicit_diags
            .iter()
            .all(|d| !d.code.starts_with("pack.vault")),
        "skipped explicit vault entry must not emit pack.vault*: {explicit_diags:?}"
    );
    assert!(
        explicit_diags
            .iter()
            .any(|d| d.code == "pack.disguiseNoPassword"),
        "disguise warning must still appear: {explicit_diags:?}"
    );

    let mut surviving_inherit = recipe_stages(
        "remask-vault-surviving",
        vec![zip_store(None), zip_store(None), rename],
    );
    surviving_inherit.password_policy = PasswordPolicy::VaultEntry {
        id: "missing-entry".into(),
    };
    let surviving_diags = validate_recipe(&surviving_inherit, &ctx);
    assert!(
        surviving_diags
            .iter()
            .any(|d| d.code == "pack.vaultMissing"),
        "surviving inheriting compress must still check vault: {surviving_diags:?}"
    );
}

#[test]
fn remask_split_before_outer_password_verifies_unencrypted_split() {
    use crate::pack_verify::StartMode;
    use crate::recipes::*;
    use std::io::Read;
    let tmp = TempDir::new("remask-split-outer-pw");
    let src = tmp.join("source.zip");
    fs::write(&src, stored_zip("a.txt", &vec![b'x'; 256 * 1024], "")).unwrap();
    let dest = tmp.join("dest");
    fs::create_dir(&dest).unwrap();

    let mut recipe = recipe_stages(
        "remask-split-outer",
        vec![
            zip_store(Some(PasswordPolicy::None)),
            RecipeStage::Split {
                enabled: true,
                mode: SplitMode::RawPartCount { count: 2 },
            },
            zip_store(None),
        ],
    );
    recipe.password_policy = PasswordPolicy::PromptEachTime;
    let outcome = run_execute(
        &tmp,
        &recipe,
        std::slice::from_ref(&src),
        &dest,
        "clip",
        Some("outer-secret".to_string()),
        StartMode::ReMaskOnly,
        Some(PackFormat::Zip),
        None,
    )
    .expect("re-mask split before outer inheriting compress must succeed");
    assert_eq!(outcome.created.len(), 1);
    let mut outer = zip::ZipArchive::new(fs::File::open(&outcome.created[0]).unwrap()).unwrap();
    assert_eq!(outer.len(), 2);
    let mut part0 = outer
        .by_index_decrypt(0, b"outer-secret")
        .expect("outer archive must be encrypted with outer-secret");
    let mut buf = Vec::new();
    part0.read_to_end(&mut buf).unwrap();
    assert!(!buf.is_empty());
}

#[test]
fn custom_rename_autosuffix_keeps_trailing_part_index_groupable() {
    use crate::grouper::split_trailing_number;
    use crate::pack_verify::StartMode;
    use crate::recipes::*;
    let tmp = TempDir::new("custom-autosuffix-parts");
    let src = tmp.join("note.txt");
    fs::write(&src, vec![b'h'; 256 * 1024]).unwrap();
    let dest = tmp.join("dest");
    fs::create_dir(&dest).unwrap();

    for idx in 1..=3 {
        fs::write(dest.join(format!("holiday_{idx:02}.zip")), b"existing").unwrap();
    }
    let mut recipe = recipe_stages(
        "holiday-parts-suffix",
        vec![
            store_stage(PackFormat::Zip),
            RecipeStage::Split {
                enabled: true,
                mode: SplitMode::RawPartCount { count: 3 },
            },
            RecipeStage::Rename {
                enabled: true,
                pattern: RenamePattern::Custom {
                    name: "holiday".into(),
                },
                suffix: None,
            },
        ],
    );
    recipe.conflict_policy = ConflictPolicy::AutoSuffix;
    let outcome = run_execute(
        &tmp,
        &recipe,
        std::slice::from_ref(&src),
        &dest,
        "clip",
        None,
        StartMode::FullPipeline,
        None,
        None,
    )
    .expect("custom rename multi-part AutoSuffix must succeed");
    let names: Vec<String> = outcome
        .created
        .iter()
        .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        names,
        vec![
            "holiday (2)_01.zip",
            "holiday (2)_02.zip",
            "holiday (2)_03.zip",
        ]
    );
    let parsed: Vec<(String, u64, String)> = names
        .iter()
        .map(|name| {
            split_trailing_number(&name.to_ascii_lowercase())
                .expect("promoted part must parse with split_trailing_number")
        })
        .collect();
    assert_eq!(parsed[0], ("holiday (2)_".into(), 1, ".zip".into()));
    assert_eq!(parsed[1], ("holiday (2)_".into(), 2, ".zip".into()));
    assert_eq!(parsed[2], ("holiday (2)_".into(), 3, ".zip".into()));
}

#[test]
fn delete_recipe_keeps_recipe_and_default_when_settings_unwritable() {
    let tmp = TempDir::new("delete-recipe-unwritable-settings");
    let data = tmp.join("data");
    fs::create_dir_all(&data).unwrap();
    let bridge = AppBridge::new(&data);
    let saved = bridge
        .dispatch(
            "save_recipe",
            vec![serde_json::json!({
                "schema_version": 1,
                "id": "custom-default-lock",
                "name": "Custom Default Lock",
                "builtin": false,
                "pinned_slot": null,
                "bundle_mode": "single_bundle",
                "conflict_policy": "auto_suffix",
                "password_policy": { "type": "none" },
                "verify_before_promote": true,
                "auto_copy_share_card": false,
                "stages": [{
                    "type": "compress",
                    "enabled": true,
                    "format": "zip",
                    "level": "store",
                    "encrypt_headers": false,
                    "exclude_globs": [],
                    "strip_metadata": false,
                    "rar_recovery_pct": null,
                    "password_policy": null
                }]
            })],
        )
        .unwrap();
    assert_eq!(saved["ok"], Value::Bool(true));
    let updated = bridge
        .dispatch(
            "update_settings",
            vec![serde_json::json!({ "default_recipe_id": "custom-default-lock" })],
        )
        .unwrap();
    assert_eq!(updated["ok"], Value::Bool(true));

    let settings_path = data.join("settings.json");
    fs::remove_file(&settings_path).unwrap();
    fs::create_dir(&settings_path).unwrap();

    let deleted = bridge
        .dispatch(
            "delete_recipe",
            vec![Value::String("custom-default-lock".into())],
        )
        .unwrap();
    assert_eq!(deleted["ok"], Value::Bool(false));
    assert_eq!(
        deleted["state"]["settings"]["default_recipe_id"],
        "custom-default-lock"
    );
    assert!(
        deleted["state"]["recipes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"] == "custom-default-lock"),
        "recipe must remain in state when settings write fails"
    );
    let on_disk = crate::recipes::RecipeStore::open(&data.join("recipes.json"));
    assert!(
        on_disk.get("custom-default-lock").is_some(),
        "recipe must remain on disk when settings write fails"
    );

    fs::remove_dir(&settings_path).unwrap();
    let recipes_path = data.join("recipes.json");
    fs::remove_file(&recipes_path).unwrap();
    fs::create_dir(&recipes_path).unwrap();

    let undo_ok = bridge
        .dispatch(
            "delete_recipe",
            vec![Value::String("custom-default-lock".into())],
        )
        .unwrap();
    assert_eq!(undo_ok["ok"], Value::Bool(false));
    assert_eq!(
        undo_ok["state"]["settings"]["default_recipe_id"],
        "custom-default-lock"
    );
    assert_eq!(
        bridge.get_bootstrap_state(false)["settings"]["default_recipe_id"],
        "custom-default-lock"
    );
    assert!(
        undo_ok["state"]["recipes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"] == "custom-default-lock"),
        "recipe must remain in state when recipe removal fails"
    );
    let restored: EngineSettings =
        serde_json::from_str(&fs::read_to_string(&settings_path).unwrap()).unwrap();
    assert_eq!(restored.default_recipe_id, "custom-default-lock");

    let recipes_lock =
        crate::win32::CrossProcessLock::acquire(&crate::win32::sibling_lock_path(&recipes_path))
            .unwrap();
    let settings_for_thread = settings_path.clone();
    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let done_for_thread = std::sync::Arc::clone(&done);
    let saboteur = std::thread::spawn(move || {
        let _recipes_lock = recipes_lock;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !done_for_thread.load(std::sync::atomic::Ordering::Acquire)
            && std::time::Instant::now() < deadline
        {
            let switched = fs::read_to_string(&settings_for_thread)
                .ok()
                .and_then(|raw| serde_json::from_str::<EngineSettings>(&raw).ok())
                .is_some_and(|s| s.default_recipe_id == "standard-zip");
            if switched {
                let _settings_lock = crate::win32::CrossProcessLock::acquire(
                    &crate::win32::sibling_lock_path(&settings_for_thread),
                )
                .unwrap();
                fs::remove_file(&settings_for_thread).unwrap();
                fs::create_dir(&settings_for_thread).unwrap();
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        false
    });

    let undo_failed = bridge
        .dispatch(
            "delete_recipe",
            vec![Value::String("custom-default-lock".into())],
        )
        .unwrap();
    done.store(true, std::sync::atomic::Ordering::Release);
    assert!(
        saboteur.join().unwrap(),
        "settings.json must switch to standard-zip before recipes.json write proceeds"
    );
    assert_eq!(undo_failed["ok"], Value::Bool(false));
    assert_eq!(
        undo_failed["state"]["settings"]["default_recipe_id"],
        "standard-zip"
    );
    assert_eq!(
        bridge.get_bootstrap_state(false)["settings"]["default_recipe_id"],
        "standard-zip"
    );
    assert!(
        undo_failed["state"]["recipes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"] == "custom-default-lock"),
        "recipe must remain in state when recipe removal and undo write both fail"
    );
}

#[test]
fn validate_recipe_remask_skips_first_compress_checks() {
    use crate::pack_verify::{validate_recipe, StartMode, ValidateCtx};
    use crate::recipes::*;
    let settings = EngineSettings::default();
    let ctx = ValidateCtx {
        start_mode: StartMode::ReMaskOnly,
        payload_format: Some(PackFormat::Zip),
        ..ValidateCtx::bare(&settings)
    };
    let rename = RecipeStage::Rename {
        enabled: true,
        pattern: RenamePattern::KeepStem,
        suffix: Some("jpg".into()),
    };
    let mut skipped_7z = recipe_stages(
        "remask-skip-7z",
        vec![
            RecipeStage::Compress {
                enabled: true,
                format: PackFormat::SevenZ,
                level: CompressionLevel::Normal,
                encrypt_headers: true,
                exclude_globs: Vec::new(),
                strip_metadata: false,
                rar_recovery_pct: None,
                password_policy: Some(PasswordPolicy::None),
            },
            rename.clone(),
        ],
    );
    skipped_7z.password_policy = PasswordPolicy::None;
    let diags = validate_recipe(&skipped_7z, &ctx);
    assert!(
        diags
            .iter()
            .all(|d| !matches!(d.code, "pack.headersNeedPassword" | "pack.missing7z")),
        "re-mask must skip headers/7z checks on skipped first compress: {diags:?}"
    );

    let mut skipped_rar = recipe_stages(
        "remask-skip-rar",
        vec![
            RecipeStage::Compress {
                enabled: true,
                format: PackFormat::Rar,
                level: CompressionLevel::Normal,
                encrypt_headers: true,
                exclude_globs: Vec::new(),
                strip_metadata: false,
                rar_recovery_pct: None,
                password_policy: Some(PasswordPolicy::None),
            },
            rename.clone(),
        ],
    );
    skipped_rar.password_policy = PasswordPolicy::None;
    let rar_diags = validate_recipe(&skipped_rar, &ctx);
    assert!(
        rar_diags
            .iter()
            .all(|d| !matches!(d.code, "pack.headersNeedPassword" | "pack.missingRar")),
        "re-mask must skip rar/headers checks on skipped first compress: {rar_diags:?}"
    );

    let mut surviving_7z = recipe_stages(
        "remask-surviving-7z",
        vec![
            zip_store(Some(PasswordPolicy::None)),
            RecipeStage::Compress {
                enabled: true,
                format: PackFormat::SevenZ,
                level: CompressionLevel::Store,
                encrypt_headers: true,
                exclude_globs: Vec::new(),
                strip_metadata: false,
                rar_recovery_pct: None,
                password_policy: Some(PasswordPolicy::None),
            },
            rename,
        ],
    );
    surviving_7z.password_policy = PasswordPolicy::None;
    let surviving_diags = validate_recipe(&surviving_7z, &ctx);
    assert!(
        surviving_diags
            .iter()
            .any(|d| d.code == "pack.headersNeedPassword"),
        "surviving 7z compress with encrypt_headers and no password must error: {surviving_diags:?}"
    );
}

#[test]
fn preview_plan_matches_promotion_names_counts_and_remask() {
    use crate::pack_verify::{preview_plan, StartMode, ValidateCtx};
    use crate::recipes::*;
    let settings = EngineSettings::default();
    let ctx = ValidateCtx::bare(&settings);

    let two_part = recipe_stages(
        "two-part-zip",
        vec![
            store_stage(PackFormat::Zip),
            RecipeStage::Split {
                enabled: true,
                mode: SplitMode::RawPartCount { count: 2 },
            },
        ],
    );
    let two_part_preview = preview_plan(&two_part, &ctx, &[], Path::new(""), "clip");
    let two_part_names: Vec<&str> = two_part_preview
        .names
        .iter()
        .map(|n| n.name.as_str())
        .collect();
    assert_eq!(two_part_preview.output_count, 2);
    assert_eq!(two_part_names, vec!["clip.part_0000", "clip.part_0001"]);

    let jpeg_carrier = recipe_stages(
        "jpeg-carrier",
        vec![
            store_stage(PackFormat::Zip),
            RecipeStage::CarrierPrepend {
                enabled: true,
                carrier_path: "cover.jpg".into(),
            },
        ],
    );
    let carrier_preview = preview_plan(&jpeg_carrier, &ctx, &[], Path::new(""), "clip");
    let carrier_names: Vec<&str> = carrier_preview
        .names
        .iter()
        .map(|n| n.name.as_str())
        .collect();
    assert_eq!(carrier_preview.output_count, 1);
    assert_eq!(carrier_names, vec!["clip.bin"]);

    let nested = builtin_presets()
        .into_iter()
        .find(|r| r.id == "nested-split-wrap")
        .unwrap();
    let nested_preview = preview_plan(&nested, &ctx, &[], Path::new(""), "clip");
    let nested_names: Vec<&str> = nested_preview
        .names
        .iter()
        .map(|n| n.name.as_str())
        .collect();
    assert_eq!(nested_preview.output_count, 1);
    assert_eq!(nested_preview.layer_count, 2);
    assert_eq!(nested_names, vec!["clip.jpg"]);

    let remask_ctx = ValidateCtx {
        start_mode: StartMode::ReMaskOnly,
        payload_format: Some(PackFormat::Zip),
        ..ValidateCtx::bare(&settings)
    };
    let remask_nested = preview_plan(&nested, &remask_ctx, &[], Path::new(""), "clip");
    assert_eq!(remask_nested.output_count, 1);
    assert_eq!(remask_nested.layer_count, 1);
    assert_eq!(
        remask_nested
            .names
            .iter()
            .map(|n| n.name.as_str())
            .collect::<Vec<_>>(),
        vec!["clip.jpg"]
    );

    let compress_only = recipe_stages("compress-only", vec![store_stage(PackFormat::Zip)]);
    let remask_only_compress =
        preview_plan(&compress_only, &remask_ctx, &[], Path::new(""), "clip");
    assert_eq!(remask_only_compress.layer_count, 0);

    let tmp = TempDir::new("preview_empty_raw_split");
    let empty_file = tmp.join("empty.txt");
    fs::write(&empty_file, b"").unwrap();
    let empty_split = recipe_stages(
        "empty-raw-split",
        vec![
            store_stage(PackFormat::Zip),
            RecipeStage::Split {
                enabled: true,
                mode: SplitMode::RawBytes { bytes: 65_536 },
            },
        ],
    );
    let empty_preview = preview_plan(
        &empty_split,
        &ctx,
        std::slice::from_ref(&empty_file),
        Path::new(""),
        "clip",
    );
    assert_eq!(empty_preview.output_count, 1);
    assert_eq!(
        empty_preview
            .names
            .iter()
            .map(|n| n.name.as_str())
            .collect::<Vec<_>>(),
        vec!["clip.zip"]
    );
    let empty_out = tmp.join("out");
    fs::create_dir_all(&empty_out).unwrap();
    let empty_outcome = crate::packer::execute_pack(crate::packer::PackRequest {
        recipe_id: Some(empty_split.id.as_str()),
        recipe: &empty_split,
        sources: std::slice::from_ref(&empty_file),
        dest_dir: &empty_out,
        base_stem: "clip",
        password: None,
        layer_passwords: vec![],
        settings: &settings,
        data_dir: &tmp.path,
        vault: None,
        start_mode: StartMode::FullPipeline,
        payload_format: None,
        cancel: Arc::new(AtomicBool::new(false)),
    })
    .unwrap();
    let actual_names: Vec<String> = empty_outcome
        .created
        .iter()
        .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert_eq!(actual_names, vec!["clip.zip"]);
}

#[test]
fn validate_recipe_shape_skips_disabled_rename_checks() {
    use crate::recipes::*;
    let disabled_custom = recipe_stages(
        "disabled-custom-rename",
        vec![
            store_stage(PackFormat::Zip),
            RecipeStage::Rename {
                enabled: false,
                pattern: RenamePattern::Custom { name: "".into() },
                suffix: Some("bad/ext".into()),
            },
        ],
    );
    assert!(
        validate_recipe_shape(&disabled_custom).is_ok(),
        "disabled Custom rename with empty name must pass validate_recipe_shape"
    );

    let enabled_custom = recipe_stages(
        "enabled-custom-rename",
        vec![
            store_stage(PackFormat::Zip),
            RecipeStage::Rename {
                enabled: true,
                pattern: RenamePattern::Custom { name: "".into() },
                suffix: None,
            },
        ],
    );
    assert!(
        validate_recipe_shape(&enabled_custom).is_err(),
        "enabled Custom rename with empty name must still fail validate_recipe_shape"
    );
}

#[test]
fn remask_7z_raw_split_keep_stem_uses_7z_extension_in_engine_and_preview() {
    use crate::pack_verify::{preview_plan, StartMode, ValidateCtx};
    use crate::recipes::*;
    let tmp = TempDir::new("remask_7z_keep_stem");
    let src_file = tmp.join("payload.bin");
    fs::write(&src_file, vec![0x5Au8; 160 * 1024]).unwrap();
    let stage_out = tmp.join("seed_7z");
    fs::create_dir_all(&stage_out).unwrap();
    let settings = EngineSettings::default();

    let make_7z = recipe_stages("seed-7z", vec![store_stage(PackFormat::SevenZ)]);
    let seed = crate::packer::execute_pack(crate::packer::PackRequest {
        recipe_id: Some(make_7z.id.as_str()),
        recipe: &make_7z,
        sources: std::slice::from_ref(&src_file),
        dest_dir: &stage_out,
        base_stem: "clip",
        password: None,
        layer_passwords: vec![],
        settings: &settings,
        data_dir: &tmp.path,
        vault: None,
        start_mode: StartMode::FullPipeline,
        payload_format: None,
        cancel: Arc::new(AtomicBool::new(false)),
    })
    .expect("seed 7z pack must succeed");
    let sevenz_archive = seed.created[0].clone();
    assert_eq!(
        sevenz_archive.extension().and_then(|e| e.to_str()),
        Some("7z")
    );

    let recipe = recipe_stages(
        "remask-7z-split-keep",
        vec![
            store_stage(PackFormat::Zip),
            RecipeStage::Split {
                enabled: true,
                mode: SplitMode::RawPartCount { count: 2 },
            },
            RecipeStage::Rename {
                enabled: true,
                pattern: RenamePattern::KeepStem,
                suffix: None,
            },
        ],
    );
    let ctx = ValidateCtx {
        start_mode: StartMode::ReMaskOnly,
        payload_format: Some(PackFormat::SevenZ),
        ..ValidateCtx::bare(&settings)
    };
    let preview = preview_plan(
        &recipe,
        &ctx,
        std::slice::from_ref(&sevenz_archive),
        Path::new(""),
        "clip",
    );
    let preview_names: Vec<&str> = preview.names.iter().map(|n| n.name.as_str()).collect();
    assert_eq!(preview_names, vec!["part_0000.7z", "part_0001.7z"]);

    let dest = tmp.join("out");
    fs::create_dir_all(&dest).unwrap();
    let outcome = crate::packer::execute_pack(crate::packer::PackRequest {
        recipe_id: Some(recipe.id.as_str()),
        recipe: &recipe,
        sources: std::slice::from_ref(&sevenz_archive),
        dest_dir: &dest,
        base_stem: "clip",
        password: None,
        layer_passwords: vec![],
        settings: &settings,
        data_dir: &tmp.path,
        vault: None,
        start_mode: StartMode::ReMaskOnly,
        payload_format: Some(PackFormat::SevenZ),
        cancel: Arc::new(AtomicBool::new(false)),
    })
    .expect("remask 7z split + KeepStem must succeed");
    let promoted: Vec<String> = outcome
        .created
        .iter()
        .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert_eq!(promoted, vec!["part_0000.7z", "part_0001.7z"]);
}

#[test]
fn bridge_pack_jobs_async_uses_explicit_snapshot_sources_and_remask() {
    let tmp = TempDir::new("bridge_pack_snapshot");
    let data = tmp.join("data");
    let dest1 = tmp.join("out1");
    let dest2 = tmp.join("out2");
    fs::create_dir_all(&dest1).unwrap();
    fs::create_dir_all(&dest2).unwrap();
    let src_a = tmp.join("alpha.txt");
    let src_b = tmp.join("beta.txt");
    fs::write(&src_a, b"alpha-only").unwrap();
    fs::write(&src_b, b"beta-should-not-pack").unwrap();

    let bridge = AppBridge::new(&data);
    let wait_pack = |b: &AppBridge| {
        let start = std::time::Instant::now();
        while b.get_bootstrap_state(false)["packBusy"] == Value::Bool(true) {
            if start.elapsed().as_secs() > 20 {
                panic!("pack did not finish");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    };

    bridge
        .dispatch(
            "add_pack_sources",
            vec![Value::Array(vec![Value::String(
                src_a.to_string_lossy().into_owned(),
            )])],
        )
        .unwrap();
    bridge
        .dispatch(
            "add_pack_sources",
            vec![Value::Array(vec![Value::String(
                src_b.to_string_lossy().into_owned(),
            )])],
        )
        .unwrap();
    bridge
        .dispatch("set_pack_re_mask", vec![Value::Bool(true)])
        .unwrap();

    let zip_recipe = serde_json::json!({
        "schema_version": 1,
        "id": "snap-zip",
        "name": "Snap Zip",
        "builtin": false,
        "pinned_slot": null,
        "bundle_mode": "single_bundle",
        "conflict_policy": "auto_suffix",
        "password_policy": {"type": "none"},
        "verify_before_promote": true,
        "auto_copy_share_card": false,
        "stages": [{
            "type": "compress",
            "enabled": true,
            "format": "zip",
            "level": "store",
            "encrypt_headers": false,
            "exclude_globs": [],
            "strip_metadata": false,
            "rar_recovery_pct": null
        }]
    });
    let res = bridge
        .dispatch(
            "pack_jobs_async",
            vec![
                zip_recipe,
                Value::String(dest1.to_string_lossy().into_owned()),
                Value::String("clip".into()),
                Value::Null,
                Value::Array(vec![]),
                Value::Array(vec![Value::String(src_a.to_string_lossy().into_owned())]),
                Value::Bool(false),
            ],
        )
        .unwrap();
    assert_eq!(res["status"], "started");
    wait_pack(&bridge);

    let archive = dest1.join("clip.zip");
    assert!(
        archive.is_file(),
        "expected compressed archive at {archive:?}"
    );
    let mut zf = zip::ZipArchive::new(fs::File::open(&archive).unwrap()).unwrap();
    let names: Vec<String> = (0..zf.len())
        .map(|i| {
            zf.by_index(i)
                .unwrap()
                .name()
                .map(|n| n.into_owned())
                .unwrap_or_default()
        })
        .collect();
    assert_eq!(names, vec!["alpha.txt"]);
    let remaining: Vec<String> = bridge.get_bootstrap_state(false)["packSources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["path"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(remaining, vec![src_b.to_string_lossy().into_owned()]);

    let raw_zip_bytes = fs::read(&archive).unwrap();
    bridge
        .dispatch("set_pack_re_mask", vec![Value::Bool(false)])
        .unwrap();
    let remask_recipe = serde_json::json!({
        "schema_version": 1,
        "id": "snap-remask",
        "name": "Snap Remask",
        "builtin": false,
        "pinned_slot": null,
        "bundle_mode": "single_bundle",
        "conflict_policy": "auto_suffix",
        "password_policy": {"type": "none"},
        "verify_before_promote": true,
        "auto_copy_share_card": false,
        "stages": [
            {
                "type": "compress",
                "enabled": true,
                "format": "zip",
                "level": "store",
                "encrypt_headers": false,
                "exclude_globs": [],
                "strip_metadata": false,
                "rar_recovery_pct": null
            },
            {
                "type": "rename",
                "enabled": true,
                "pattern": {"pattern": "keep_stem"},
                "suffix": "jpg"
            }
        ]
    });
    let res2 = bridge
        .dispatch(
            "pack_jobs_async",
            vec![
                remask_recipe,
                Value::String(dest2.to_string_lossy().into_owned()),
                Value::String("remasked".into()),
                Value::Null,
                Value::Array(vec![]),
                Value::Array(vec![Value::String(archive.to_string_lossy().into_owned())]),
                Value::Bool(true),
            ],
        )
        .unwrap();
    assert_eq!(res2["status"], "started");
    wait_pack(&bridge);

    let masked = dest2.join("remasked.jpg");
    assert!(masked.is_file(), "expected remasked output at {masked:?}");
    assert_eq!(
        fs::read(&masked).unwrap(),
        raw_zip_bytes,
        "re-mask snapshot must skip compress even when live pack_re_mask is false"
    );
}

#[test]
fn bridge_pack_sources_and_preview_size_folder_recursively() {
    let tmp = TempDir::new("bridge_folder_size");
    let data = tmp.join("data");
    let folder = tmp.join("album");
    let nested = folder.join("sub");
    fs::create_dir_all(&nested).unwrap();
    let five_mib = 5 * 1024 * 1024;
    fs::write(folder.join("a.bin"), vec![0u8; five_mib]).unwrap();
    fs::write(nested.join("b.bin"), vec![1u8; five_mib]).unwrap();
    let expected_bytes = (five_mib * 2) as u64;

    let bridge = AppBridge::new(&data);
    let added = bridge
        .dispatch(
            "add_pack_sources",
            vec![Value::Array(vec![Value::String(
                folder.to_string_lossy().into_owned(),
            )])],
        )
        .unwrap();
    let source = &added["state"]["packSources"][0];
    assert_eq!(source["isDir"], Value::Bool(true));
    assert_eq!(
        source["bytes"].as_u64(),
        Some(expected_bytes),
        "packSources must report recursive tree_bytes for directories, not metadata len"
    );

    let recipe = serde_json::json!({
        "schema_version": 1,
        "id": "folder-split",
        "name": "Folder Split",
        "builtin": false,
        "pinned_slot": null,
        "bundle_mode": "single_bundle",
        "conflict_policy": "auto_suffix",
        "password_policy": {"type": "none"},
        "verify_before_promote": true,
        "auto_copy_share_card": false,
        "stages": [
            {
                "type": "compress",
                "enabled": true,
                "format": "zip",
                "level": "store",
                "encrypt_headers": false,
                "exclude_globs": [],
                "strip_metadata": false,
                "rar_recovery_pct": null
            },
            {
                "type": "split",
                "enabled": true,
                "mode": {"mode": "raw_bytes", "bytes": 4_194_304}
            }
        ]
    });
    let preview = bridge
        .dispatch(
            "preview_pack",
            vec![
                recipe,
                Value::String(String::new()),
                Value::String("album".into()),
            ],
        )
        .unwrap();
    assert_eq!(preview["totalBytes"].as_u64(), Some(expected_bytes));
    assert_eq!(preview["outputCount"].as_u64(), Some(3));
}

#[test]
fn bridge_pack_secret_retention_and_dismiss() {
    use std::sync::Mutex;

    struct EventRecorder {
        events: Mutex<Vec<(String, Value)>>,
    }
    impl UiHost for EventRecorder {
        fn emit(&self, event: &str, payload: Value) {
            self.events
                .lock()
                .unwrap()
                .push((event.to_string(), payload));
        }
        fn set_mini_orb(&self, _enabled: bool) {}
        fn pick_files(&self, _title: &str) -> Vec<PathBuf> {
            Vec::new()
        }
        fn pick_folder(&self, _title: &str) -> Option<PathBuf> {
            None
        }
        fn pick_seven_zip_file(&self, _title: &str) -> Option<PathBuf> {
            None
        }
    }

    assert_eq!(
        crate::bridge::merge_unsaved_secrets(
            Some("L1: alpha\nL2: beta"),
            &["L1: alpha".to_string(), "L1: gamma".to_string()],
        ),
        Some("L1: alpha\nL2: beta\nL1: gamma".to_string())
    );

    let tmp = TempDir::new("bridge_secret_retention");
    let data = tmp.join("data");
    let dest = tmp.join("out");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&dest).unwrap();
    fs::create_dir_all(data.join("vault.json")).unwrap();
    let src = tmp.join("note.txt");
    fs::write(&src, b"payload-secret-test").unwrap();

    let bridge = AppBridge::new(&data);
    let host = Arc::new(EventRecorder {
        events: Mutex::new(Vec::new()),
    });
    bridge.set_host(host.clone());

    let wait_finished = |b: &AppBridge, expected: usize| -> Value {
        let start = Instant::now();
        loop {
            let busy = b.get_bootstrap_state(false)["packBusy"] == Value::Bool(true);
            let finished: Vec<Value> = host
                .events
                .lock()
                .unwrap()
                .iter()
                .filter(|(name, _)| name == "pack_finished")
                .map(|(_, payload)| payload.clone())
                .collect();
            if !busy && finished.len() >= expected {
                return finished.into_iter().last().expect("pack_finished event");
            }
            if start.elapsed().as_secs() > 20 {
                panic!("pack did not finish");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    };

    let gen_recipe = serde_json::json!({
        "schema_version": 1,
        "id": "gen-unsaved",
        "name": "Gen Unsaved",
        "builtin": false,
        "pinned_slot": null,
        "bundle_mode": "single_bundle",
        "conflict_policy": "auto_suffix",
        "password_policy": {"type": "generate_and_save", "length": 16},
        "verify_before_promote": true,
        "auto_copy_share_card": false,
        "stages": [{
            "type": "compress",
            "enabled": true,
            "format": "zip",
            "level": "store",
            "encrypt_headers": false,
            "exclude_globs": [],
            "strip_metadata": false,
            "rar_recovery_pct": null
        }]
    });
    let plain_recipe = serde_json::json!({
        "schema_version": 1,
        "id": "plain-next",
        "name": "Plain Next",
        "builtin": false,
        "pinned_slot": null,
        "bundle_mode": "single_bundle",
        "conflict_policy": "auto_suffix",
        "password_policy": {"type": "none"},
        "verify_before_promote": true,
        "auto_copy_share_card": false,
        "stages": [{
            "type": "compress",
            "enabled": true,
            "format": "zip",
            "level": "store",
            "encrypt_headers": false,
            "exclude_globs": [],
            "strip_metadata": false,
            "rar_recovery_pct": null
        }]
    });
    let invalid_recipe = serde_json::json!({
        "schema_version": 1,
        "id": "bad-next",
        "name": "Bad Next",
        "builtin": false,
        "pinned_slot": null,
        "bundle_mode": "single_bundle",
        "conflict_policy": "auto_suffix",
        "password_policy": {"type": "none"},
        "verify_before_promote": true,
        "auto_copy_share_card": false,
        "stages": [
            {
                "type": "compress",
                "enabled": true,
                "format": "zip",
                "level": "store",
                "encrypt_headers": false,
                "exclude_globs": [],
                "strip_metadata": false,
                "rar_recovery_pct": null
            },
            {"type": "strip_pk", "enabled": true},
            {"type": "split", "enabled": true, "mode": {"mode": "raw_part_count", "count": 2}}
        ]
    });

    let mut expected_finishes = 0usize;
    let mut start_pack = |recipe: Value, stem: &str| {
        expected_finishes += 1;
        let res = bridge
            .dispatch(
                "pack_jobs_async",
                vec![
                    recipe,
                    Value::String(dest.to_string_lossy().into_owned()),
                    Value::String(stem.into()),
                    Value::Null,
                    Value::Array(vec![]),
                    Value::Array(vec![Value::String(src.to_string_lossy().into_owned())]),
                    Value::Bool(false),
                ],
            )
            .unwrap();
        assert_eq!(res["started"], Value::Bool(true), "{res:?}");
        wait_finished(&bridge, expected_finishes)
    };

    let fin1 = start_pack(gen_recipe.clone(), "one");
    assert_eq!(fin1["status"], "ok");
    let secret1 = fin1["secret"]
        .as_str()
        .expect("first unsaved secret")
        .to_string();
    assert!(secret1.starts_with("L1: "), "{secret1}");
    assert_eq!(
        bridge.get_bootstrap_state(false)["packShare"]["secret"].as_str(),
        Some(secret1.as_str())
    );

    let fin2 = start_pack(gen_recipe, "two");
    assert_eq!(fin2["status"], "ok");
    let secret2 = fin2["secret"]
        .as_str()
        .expect("merged unsaved secret")
        .to_string();
    let lines2: Vec<&str> = secret2.lines().collect();
    assert_eq!(lines2.len(), 2, "{secret2}");
    assert_eq!(lines2[0], secret1);
    assert!(lines2[1].starts_with("L1: "), "{secret2}");
    assert_eq!(
        bridge.get_bootstrap_state(false)["packShare"]["secret"].as_str(),
        Some(secret2.as_str())
    );

    let fin3 = start_pack(plain_recipe, "three");
    assert_eq!(fin3["status"], "ok");
    assert_eq!(fin3["secret"].as_str(), Some(secret2.as_str()));
    let state3 = bridge.get_bootstrap_state(false);
    let card3 = state3["packShare"]["text"].as_str().unwrap().to_string();
    assert!(card3.contains("three.zip"), "{card3}");
    assert_eq!(
        state3["packShare"]["secret"].as_str(),
        Some(secret2.as_str())
    );

    let fin4 = start_pack(invalid_recipe, "four");
    assert_eq!(fin4["status"], "invalid_recipe");
    let state4 = bridge.get_bootstrap_state(false);
    assert_eq!(state4["packShare"]["text"].as_str(), Some(card3.as_str()));
    assert_eq!(
        state4["packShare"]["secret"].as_str(),
        Some(secret2.as_str())
    );
    assert!(state4["packShare"]["vaultSaveError"].is_string());

    let dismissed = bridge.dispatch("dismiss_pack_secret", vec![]).unwrap();
    assert_eq!(dismissed["ok"], Value::Bool(true));
    assert!(dismissed["state"]["packShare"]["secret"].is_null());
    assert!(dismissed["state"]["packShare"]["vaultSaveError"].is_null());
    assert_eq!(
        dismissed["state"]["packShare"]["text"].as_str(),
        Some(card3.as_str())
    );
}

#[test]
fn bridge_pack_id_monotonic_and_echoed_on_finish() {
    use std::sync::Mutex;

    struct EventRecorder {
        events: Mutex<Vec<(String, Value)>>,
    }
    impl UiHost for EventRecorder {
        fn emit(&self, event: &str, payload: Value) {
            self.events
                .lock()
                .unwrap()
                .push((event.to_string(), payload));
        }
        fn set_mini_orb(&self, _enabled: bool) {}
        fn pick_files(&self, _title: &str) -> Vec<PathBuf> {
            Vec::new()
        }
        fn pick_folder(&self, _title: &str) -> Option<PathBuf> {
            None
        }
        fn pick_seven_zip_file(&self, _title: &str) -> Option<PathBuf> {
            None
        }
    }

    let tmp = TempDir::new("bridge_pack_id");
    let data = tmp.join("data");
    let dest = tmp.join("out");
    fs::create_dir_all(&dest).unwrap();
    let src = tmp.join("item.txt");
    fs::write(&src, b"pack-id-check").unwrap();

    let bridge = AppBridge::new(&data);
    let host = Arc::new(EventRecorder {
        events: Mutex::new(Vec::new()),
    });
    bridge.set_host(host.clone());

    let recipe = serde_json::json!({
        "schema_version": 1,
        "id": "id-zip",
        "name": "Id Zip",
        "builtin": false,
        "pinned_slot": null,
        "bundle_mode": "single_bundle",
        "conflict_policy": "auto_suffix",
        "password_policy": {"type": "none"},
        "verify_before_promote": true,
        "auto_copy_share_card": false,
        "stages": [{
            "type": "compress",
            "enabled": true,
            "format": "zip",
            "level": "store",
            "encrypt_headers": false,
            "exclude_globs": [],
            "strip_metadata": false,
            "rar_recovery_pct": null
        }]
    });

    let rejected = bridge
        .dispatch(
            "pack_jobs_async",
            vec![
                recipe.clone(),
                Value::String(dest.to_string_lossy().into_owned()),
                Value::String("empty".into()),
            ],
        )
        .unwrap();
    assert_eq!(rejected["started"], Value::Bool(false));
    assert!(rejected.get("packId").is_none(), "{rejected:?}");

    let wait_pack = |b: &AppBridge, expected: usize| {
        let start = Instant::now();
        loop {
            let busy = b.get_bootstrap_state(false)["packBusy"] == Value::Bool(true);
            let count = host
                .events
                .lock()
                .unwrap()
                .iter()
                .filter(|(name, _)| name == "pack_finished")
                .count();
            if !busy && count >= expected {
                return;
            }
            if start.elapsed().as_secs() > 20 {
                panic!("pack did not finish");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    };

    let start1 = bridge
        .dispatch(
            "pack_jobs_async",
            vec![
                recipe.clone(),
                Value::String(dest.to_string_lossy().into_owned()),
                Value::String("first".into()),
                Value::Null,
                Value::Array(vec![]),
                Value::Array(vec![Value::String(src.to_string_lossy().into_owned())]),
                Value::Bool(false),
            ],
        )
        .unwrap();
    assert_eq!(start1["started"], Value::Bool(true));
    let id1 = start1["packId"].as_u64().expect("first packId");
    wait_pack(&bridge, 1);

    let start2 = bridge
        .dispatch(
            "pack_jobs_async",
            vec![
                recipe,
                Value::String(dest.to_string_lossy().into_owned()),
                Value::String("second".into()),
                Value::Null,
                Value::Array(vec![]),
                Value::Array(vec![Value::String(src.to_string_lossy().into_owned())]),
                Value::Bool(false),
            ],
        )
        .unwrap();
    assert_eq!(start2["started"], Value::Bool(true));
    let id2 = start2["packId"].as_u64().expect("second packId");
    assert!(id2 > id1, "packId must be monotonic: {id1} -> {id2}");
    wait_pack(&bridge, 2);

    let finished_ids: Vec<u64> = host
        .events
        .lock()
        .unwrap()
        .iter()
        .filter(|(name, _)| name == "pack_finished")
        .filter_map(|(_, payload)| payload["packId"].as_u64())
        .collect();
    assert_eq!(finished_ids, vec![id1, id2]);
}

#[test]
fn bridge_preview_disguised_7z_reports_payload_format_and_names() {
    use crate::pack_verify::StartMode;
    use crate::recipes::*;

    let tmp = TempDir::new("bridge_disguised_7z_preview");
    let data = tmp.join("data");
    let seed_dir = tmp.join("seed");
    fs::create_dir_all(&seed_dir).unwrap();
    let payload_file = tmp.join("raw.bin");
    fs::write(&payload_file, vec![0x42u8; 4096]).unwrap();

    let seed_recipe = Recipe {
        schema_version: 1,
        id: "seed-7z".into(),
        name: "Seed 7z".into(),
        builtin: false,
        pinned_slot: None,
        bundle_mode: BundleMode::SingleBundle,
        conflict_policy: ConflictPolicy::AutoSuffix,
        password_policy: PasswordPolicy::None,
        verify_before_promote: true,
        auto_copy_share_card: false,
        stages: vec![RecipeStage::Compress {
            enabled: true,
            format: PackFormat::SevenZ,
            level: CompressionLevel::Store,
            encrypt_headers: false,
            exclude_globs: vec![],
            strip_metadata: false,
            rar_recovery_pct: None,
            password_policy: None,
        }],
    };
    let settings = EngineSettings::default();
    let seed = crate::packer::execute_pack(crate::packer::PackRequest {
        recipe_id: Some("seed-7z"),
        recipe: &seed_recipe,
        sources: std::slice::from_ref(&payload_file),
        dest_dir: &seed_dir,
        base_stem: "clip",
        password: None,
        layer_passwords: vec![],
        settings: &settings,
        data_dir: &tmp.path,
        vault: None,
        start_mode: StartMode::FullPipeline,
        payload_format: None,
        cancel: Arc::new(AtomicBool::new(false)),
    })
    .expect("seed 7z pack must succeed");
    let disguised = tmp.join("clip.jpg");
    fs::rename(&seed.created[0], &disguised).unwrap();

    let bridge = AppBridge::new(&data);
    bridge
        .dispatch(
            "add_pack_sources",
            vec![Value::Array(vec![Value::String(
                disguised.to_string_lossy().into_owned(),
            )])],
        )
        .unwrap();
    bridge
        .dispatch("set_pack_re_mask", vec![Value::Bool(true)])
        .unwrap();

    let recipe = serde_json::json!({
        "schema_version": 1,
        "id": "remask-7z-jpg",
        "name": "Remask 7z",
        "builtin": false,
        "pinned_slot": null,
        "bundle_mode": "single_bundle",
        "conflict_policy": "auto_suffix",
        "password_policy": {"type": "none"},
        "verify_before_promote": true,
        "auto_copy_share_card": false,
        "stages": [
            {
                "type": "compress",
                "enabled": true,
                "format": "zip",
                "level": "store",
                "encrypt_headers": false,
                "exclude_globs": [],
                "strip_metadata": false,
                "rar_recovery_pct": null
            },
            {
                "type": "split",
                "enabled": true,
                "mode": {"mode": "raw_part_count", "count": 2}
            },
            {
                "type": "rename",
                "enabled": true,
                "pattern": {"pattern": "keep_stem"},
                "suffix": null
            }
        ]
    });

    let preview = bridge
        .dispatch(
            "preview_pack",
            vec![
                recipe.clone(),
                Value::String(String::new()),
                Value::String("clip".into()),
            ],
        )
        .unwrap();
    assert_eq!(preview["payloadFormat"], Value::String("7z".into()));
    let names: Vec<&str> = preview["names"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["name"].as_str())
        .collect();
    assert_eq!(names, vec!["part_0000.7z", "part_0001.7z"]);

    bridge
        .dispatch("set_pack_re_mask", vec![Value::Bool(false)])
        .unwrap();
    let full_preview = bridge
        .dispatch(
            "preview_pack",
            vec![
                recipe,
                Value::String(String::new()),
                Value::String("clip".into()),
            ],
        )
        .unwrap();
    assert!(full_preview["payloadFormat"].is_null());
}

#[test]
fn bridge_preview_deep_folder_depth_9_counts_bytes_and_skips_symlinks() {
    let tmp = TempDir::new("bridge_depth9_size");
    let data = tmp.join("data");
    let root = tmp.join("deep_root");
    let mut dir = root.clone();
    for level in 1..=9 {
        dir = dir.join(format!("d{level}"));
    }
    fs::create_dir_all(&dir).unwrap();
    let ten_mib = 10 * 1024 * 1024;
    let payload = dir.join("payload.bin");
    fs::write(&payload, vec![0x11u8; ten_mib]).unwrap();

    #[cfg(unix)]
    {
        let target = tmp.join("outside.bin");
        fs::write(&target, vec![0x22u8; 2 * 1024 * 1024]).unwrap();
        std::os::unix::fs::symlink(&target, root.join("link.bin")).unwrap();
    }

    let bridge = AppBridge::new(&data);
    let added = bridge
        .dispatch(
            "add_pack_sources",
            vec![Value::Array(vec![Value::String(
                root.to_string_lossy().into_owned(),
            )])],
        )
        .unwrap();
    assert_eq!(
        added["state"]["packSources"][0]["bytes"].as_u64(),
        Some(ten_mib as u64)
    );

    let recipe = serde_json::json!({
        "schema_version": 1,
        "id": "deep-split",
        "name": "Deep Split",
        "builtin": false,
        "pinned_slot": null,
        "bundle_mode": "single_bundle",
        "conflict_policy": "auto_suffix",
        "password_policy": {"type": "none"},
        "verify_before_promote": true,
        "auto_copy_share_card": false,
        "stages": [
            {
                "type": "compress",
                "enabled": true,
                "format": "zip",
                "level": "store",
                "encrypt_headers": false,
                "exclude_globs": [],
                "strip_metadata": false,
                "rar_recovery_pct": null
            },
            {
                "type": "split",
                "enabled": true,
                "mode": {"mode": "raw_bytes", "bytes": 4_194_304}
            }
        ]
    });
    let preview = bridge
        .dispatch(
            "preview_pack",
            vec![
                recipe,
                Value::String(String::new()),
                Value::String("deep_root".into()),
            ],
        )
        .unwrap();
    assert_eq!(preview["totalBytes"].as_u64(), Some(ten_mib as u64));
    assert_eq!(preview["outputCount"].as_u64(), Some(3));
}

#[test]
fn preview_plan_keeps_earlier_rename_stems_and_extensions() {
    use crate::pack_verify::{preview_plan, StartMode, ValidateCtx};
    use crate::recipes::*;
    let tmp = TempDir::new("preview_holiday_keep_stem");
    let data = tmp.join("data");
    let src_file = tmp.join("payload.bin");
    fs::write(&src_file, vec![0x33u8; 160 * 1024]).unwrap();
    let settings = EngineSettings::default();
    let ctx = ValidateCtx::bare(&settings);

    let mut disabled_compress = store_stage(PackFormat::Zip);
    if let RecipeStage::Compress { enabled, .. } = &mut disabled_compress {
        *enabled = false;
    }
    let recipe = recipe_stages(
        "holiday-split-keep-stem",
        vec![
            store_stage(PackFormat::Zip),
            RecipeStage::Split {
                enabled: true,
                mode: SplitMode::RawPartCount { count: 2 },
            },
            RecipeStage::Rename {
                enabled: true,
                pattern: RenamePattern::Custom {
                    name: "holiday".into(),
                },
                suffix: Some("jpg".into()),
            },
            disabled_compress,
            RecipeStage::Rename {
                enabled: true,
                pattern: RenamePattern::KeepStem,
                suffix: None,
            },
        ],
    );

    let preview = preview_plan(
        &recipe,
        &ctx,
        std::slice::from_ref(&src_file),
        Path::new(""),
        "clip",
    );
    let preview_names: Vec<&str> = preview.names.iter().map(|n| n.name.as_str()).collect();
    assert_eq!(preview_names, vec!["holiday_01.jpg", "holiday_02.jpg"]);

    let bridge = AppBridge::new(&data);
    bridge
        .dispatch(
            "add_pack_sources",
            vec![Value::Array(vec![Value::String(
                src_file.to_string_lossy().into_owned(),
            )])],
        )
        .unwrap();
    let bridge_preview = bridge
        .dispatch(
            "preview_pack",
            vec![
                serde_json::to_value(&recipe).unwrap(),
                Value::String(String::new()),
                Value::String("clip".into()),
            ],
        )
        .unwrap();
    let bridge_names: Vec<&str> = bridge_preview["names"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["name"].as_str())
        .collect();
    assert_eq!(bridge_names, vec!["holiday_01.jpg", "holiday_02.jpg"]);

    let dest = tmp.join("out");
    fs::create_dir_all(&dest).unwrap();
    let outcome = crate::packer::execute_pack(crate::packer::PackRequest {
        recipe_id: Some(recipe.id.as_str()),
        recipe: &recipe,
        sources: std::slice::from_ref(&src_file),
        dest_dir: &dest,
        base_stem: "clip",
        password: None,
        layer_passwords: vec![],
        settings: &settings,
        data_dir: &tmp.path,
        vault: None,
        start_mode: StartMode::FullPipeline,
        payload_format: None,
        cancel: Arc::new(AtomicBool::new(false)),
    })
    .expect("holiday split + KeepStem pack must succeed");
    let promoted: Vec<String> = outcome
        .created
        .iter()
        .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert_eq!(promoted, vec!["holiday_01.jpg", "holiday_02.jpg"]);
}

#[test]
fn remask_disguised_7z_clip_jpg_keep_stem_and_split_preview() {
    use crate::pack_verify::{preview_plan, StartMode, ValidateCtx};
    use crate::recipes::*;
    let tmp = TempDir::new("remask_clip_jpg_7z");
    let src_file = tmp.join("payload.bin");
    fs::write(&src_file, vec![0x44u8; 160 * 1024]).unwrap();
    let seed_out = tmp.join("seed");
    fs::create_dir_all(&seed_out).unwrap();
    let settings = EngineSettings::default();

    let make_7z = recipe_stages("seed-7z-disguised", vec![store_stage(PackFormat::SevenZ)]);
    let seed = crate::packer::execute_pack(crate::packer::PackRequest {
        recipe_id: Some(make_7z.id.as_str()),
        recipe: &make_7z,
        sources: std::slice::from_ref(&src_file),
        dest_dir: &seed_out,
        base_stem: "clip",
        password: None,
        layer_passwords: vec![],
        settings: &settings,
        data_dir: &tmp.path,
        vault: None,
        start_mode: StartMode::FullPipeline,
        payload_format: None,
        cancel: Arc::new(AtomicBool::new(false)),
    })
    .expect("seed 7z must succeed");
    let disguised = tmp.join("clip.jpg");
    fs::rename(&seed.created[0], &disguised).unwrap();

    let ctx = ValidateCtx {
        start_mode: StartMode::ReMaskOnly,
        payload_format: Some(PackFormat::SevenZ),
        ..ValidateCtx::bare(&settings)
    };

    let keep_null = recipe_stages(
        "remask-keep-null",
        vec![
            store_stage(PackFormat::Zip),
            RecipeStage::Rename {
                enabled: true,
                pattern: RenamePattern::KeepStem,
                suffix: None,
            },
        ],
    );
    let preview_null = preview_plan(
        &keep_null,
        &ctx,
        std::slice::from_ref(&disguised),
        Path::new(""),
        "clip",
    );
    let names_null: Vec<&str> = preview_null.names.iter().map(|n| n.name.as_str()).collect();
    assert_eq!(names_null, vec!["clip.jpg"]);

    let out_null = tmp.join("out_null");
    fs::create_dir_all(&out_null).unwrap();
    let res_null = crate::packer::execute_pack(crate::packer::PackRequest {
        recipe_id: Some(keep_null.id.as_str()),
        recipe: &keep_null,
        sources: std::slice::from_ref(&disguised),
        dest_dir: &out_null,
        base_stem: "clip",
        password: None,
        layer_passwords: vec![],
        settings: &settings,
        data_dir: &tmp.path,
        vault: None,
        start_mode: StartMode::ReMaskOnly,
        payload_format: Some(PackFormat::SevenZ),
        cancel: Arc::new(AtomicBool::new(false)),
    })
    .expect("remask clip.jpg KeepStem null suffix must succeed");
    let created_null: Vec<String> = res_null
        .created
        .iter()
        .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert_eq!(created_null, vec!["clip.jpg"]);

    let keep_png = recipe_stages(
        "remask-keep-png",
        vec![
            store_stage(PackFormat::Zip),
            RecipeStage::Rename {
                enabled: true,
                pattern: RenamePattern::KeepStem,
                suffix: Some("png".into()),
            },
        ],
    );
    let preview_png = preview_plan(
        &keep_png,
        &ctx,
        std::slice::from_ref(&disguised),
        Path::new(""),
        "clip",
    );
    let names_png: Vec<&str> = preview_png.names.iter().map(|n| n.name.as_str()).collect();
    assert_eq!(names_png, vec!["clip.png"]);

    let keep_empty = recipe_stages(
        "remask-keep-empty",
        vec![
            store_stage(PackFormat::Zip),
            RecipeStage::Rename {
                enabled: true,
                pattern: RenamePattern::KeepStem,
                suffix: Some(String::new()),
            },
        ],
    );
    let preview_empty = preview_plan(
        &keep_empty,
        &ctx,
        std::slice::from_ref(&disguised),
        Path::new(""),
        "clip",
    );
    let names_empty: Vec<&str> = preview_empty
        .names
        .iter()
        .map(|n| n.name.as_str())
        .collect();
    assert_eq!(names_empty, vec!["clip"]);

    let split_keep = recipe_stages(
        "remask-split-keep-7z",
        vec![
            store_stage(PackFormat::Zip),
            RecipeStage::Split {
                enabled: true,
                mode: SplitMode::RawPartCount { count: 2 },
            },
            RecipeStage::Rename {
                enabled: true,
                pattern: RenamePattern::KeepStem,
                suffix: None,
            },
        ],
    );
    let preview_split = preview_plan(
        &split_keep,
        &ctx,
        std::slice::from_ref(&disguised),
        Path::new(""),
        "clip",
    );
    let names_split: Vec<&str> = preview_split
        .names
        .iter()
        .map(|n| n.name.as_str())
        .collect();
    assert_eq!(names_split, vec!["part_0000.7z", "part_0001.7z"]);

    let out_split = tmp.join("out_split");
    fs::create_dir_all(&out_split).unwrap();
    let res_split = crate::packer::execute_pack(crate::packer::PackRequest {
        recipe_id: Some(split_keep.id.as_str()),
        recipe: &split_keep,
        sources: std::slice::from_ref(&disguised),
        dest_dir: &out_split,
        base_stem: "clip",
        password: None,
        layer_passwords: vec![],
        settings: &settings,
        data_dir: &tmp.path,
        vault: None,
        start_mode: StartMode::ReMaskOnly,
        payload_format: Some(PackFormat::SevenZ),
        cancel: Arc::new(AtomicBool::new(false)),
    })
    .expect("remask clip.jpg split KeepStem must succeed");
    let created_split: Vec<String> = res_split
        .created
        .iter()
        .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert_eq!(created_split, vec!["part_0000.7z", "part_0001.7z"]);
}

#[test]
fn bridge_preview_pack_blank_stem_matches_execution_and_keeps_explicit_stem() {
    use crate::pack_verify::StartMode;
    use crate::recipes::{
        BundleMode, CompressionLevel, ConflictPolicy, PackFormat, PasswordPolicy, Recipe,
        RecipeStage,
    };
    use std::sync::Mutex;

    struct EventRecorder {
        events: Mutex<Vec<(String, Value)>>,
    }
    impl UiHost for EventRecorder {
        fn emit(&self, event: &str, payload: Value) {
            self.events
                .lock()
                .unwrap()
                .push((event.to_string(), payload));
        }
        fn set_mini_orb(&self, _enabled: bool) {}
        fn pick_files(&self, _title: &str) -> Vec<PathBuf> {
            Vec::new()
        }
        fn pick_folder(&self, _title: &str) -> Option<PathBuf> {
            None
        }
        fn pick_seven_zip_file(&self, _title: &str) -> Option<PathBuf> {
            None
        }
    }

    let tmp = TempDir::new("bridge_preview_blank_stem");
    let data = tmp.join("data");
    let seed_dir = tmp.join("seed");
    let out_dir = tmp.join("out");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&seed_dir).unwrap();
    fs::create_dir_all(&out_dir).unwrap();

    let payload_file = tmp.join("raw.bin");
    fs::write(&payload_file, vec![0x55u8; 2048]).unwrap();
    let seed_recipe = Recipe {
        schema_version: 1,
        id: "seed-zip".into(),
        name: "Seed Zip".into(),
        builtin: false,
        pinned_slot: None,
        bundle_mode: BundleMode::SingleBundle,
        conflict_policy: ConflictPolicy::AutoSuffix,
        password_policy: PasswordPolicy::None,
        verify_before_promote: true,
        auto_copy_share_card: false,
        stages: vec![RecipeStage::Compress {
            enabled: true,
            format: PackFormat::Zip,
            level: CompressionLevel::Store,
            encrypt_headers: false,
            exclude_globs: vec![],
            strip_metadata: false,
            rar_recovery_pct: None,
            password_policy: None,
        }],
    };
    let settings = EngineSettings::default();
    let seed = crate::packer::execute_pack(crate::packer::PackRequest {
        recipe_id: Some("seed-zip"),
        recipe: &seed_recipe,
        sources: std::slice::from_ref(&payload_file),
        dest_dir: &seed_dir,
        base_stem: "seed",
        password: None,
        layer_passwords: vec![],
        settings: &settings,
        data_dir: &tmp.path,
        vault: None,
        start_mode: StartMode::FullPipeline,
        payload_format: None,
        cancel: Arc::new(AtomicBool::new(false)),
    })
    .expect("seed zip pack must succeed");
    let disguised = tmp.join("clip.jpg");
    fs::rename(&seed.created[0], &disguised).unwrap();

    let bridge = AppBridge::new(&data);
    let host = Arc::new(EventRecorder {
        events: Mutex::new(Vec::new()),
    });
    bridge.set_host(host.clone());
    bridge
        .dispatch(
            "add_pack_sources",
            vec![Value::Array(vec![Value::String(
                disguised.to_string_lossy().into_owned(),
            )])],
        )
        .unwrap();
    bridge
        .dispatch("set_pack_re_mask", vec![Value::Bool(true)])
        .unwrap();

    let recipe = serde_json::json!({
        "schema_version": 1,
        "id": "remask-keep-blank-stem",
        "name": "Remask Keep",
        "builtin": false,
        "pinned_slot": null,
        "bundle_mode": "single_bundle",
        "conflict_policy": "auto_suffix",
        "password_policy": {"type": "none"},
        "verify_before_promote": true,
        "auto_copy_share_card": false,
        "stages": [
            {
                "type": "compress",
                "enabled": true,
                "format": "zip",
                "level": "store",
                "encrypt_headers": false,
                "exclude_globs": [],
                "strip_metadata": false,
                "rar_recovery_pct": null
            },
            {
                "type": "rename",
                "enabled": true,
                "pattern": {"pattern": "keep_stem"},
                "suffix": null
            }
        ]
    });

    let blank_preview = bridge
        .dispatch(
            "preview_pack",
            vec![
                recipe.clone(),
                Value::String(out_dir.to_string_lossy().into_owned()),
                Value::String(String::new()),
            ],
        )
        .unwrap();
    let blank_names: Vec<&str> = blank_preview["names"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["name"].as_str())
        .collect();
    assert_eq!(blank_names, vec!["clip.jpg"]);

    let space_preview = bridge
        .dispatch(
            "preview_pack",
            vec![
                recipe.clone(),
                Value::String(out_dir.to_string_lossy().into_owned()),
                Value::String("   ".into()),
            ],
        )
        .unwrap();
    let space_names: Vec<&str> = space_preview["names"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["name"].as_str())
        .collect();
    assert_eq!(space_names, vec!["clip.jpg"]);

    let explicit_preview = bridge
        .dispatch(
            "preview_pack",
            vec![
                recipe.clone(),
                Value::String(out_dir.to_string_lossy().into_owned()),
                Value::String("custom".into()),
            ],
        )
        .unwrap();
    let explicit_names: Vec<&str> = explicit_preview["names"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["name"].as_str())
        .collect();
    assert_eq!(explicit_names, vec!["custom.jpg"]);

    let started = bridge
        .dispatch(
            "pack_jobs_async",
            vec![
                recipe,
                Value::String(out_dir.to_string_lossy().into_owned()),
                Value::String(String::new()),
            ],
        )
        .unwrap();
    assert_eq!(started["started"], Value::Bool(true));

    let start = Instant::now();
    let finished = loop {
        let busy = bridge.get_bootstrap_state(false)["packBusy"] == Value::Bool(true);
        let found = host
            .events
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|(name, _)| name == "pack_finished")
            .map(|(_, payload)| payload.clone());
        if !busy {
            if let Some(payload) = found {
                break payload;
            }
        }
        assert!(start.elapsed().as_secs() <= 20, "pack did not finish");
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    assert_eq!(finished["status"], Value::String("ok".into()));
    let created: Vec<String> = finished["created"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p.as_str())
        .map(|p| {
            Path::new(p)
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert_eq!(created, vec!["clip.jpg"]);
}

#[test]
fn bridge_pack_source_change_after_finish_has_higher_state_rev() {
    use std::sync::Mutex;

    struct EventRecorder {
        events: Mutex<Vec<(String, Value)>>,
    }
    impl UiHost for EventRecorder {
        fn emit(&self, event: &str, payload: Value) {
            self.events
                .lock()
                .unwrap()
                .push((event.to_string(), payload));
        }
        fn set_mini_orb(&self, _enabled: bool) {}
        fn pick_files(&self, _title: &str) -> Vec<PathBuf> {
            Vec::new()
        }
        fn pick_folder(&self, _title: &str) -> Option<PathBuf> {
            None
        }
        fn pick_seven_zip_file(&self, _title: &str) -> Option<PathBuf> {
            None
        }
    }

    let tmp = TempDir::new("bridge_state_rev_pack");
    let data = tmp.join("data");
    let out_dir = tmp.join("out");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&out_dir).unwrap();

    let src_a = tmp.join("a.txt");
    let src_b = tmp.join("b.txt");
    fs::write(&src_a, b"alpha").unwrap();
    fs::write(&src_b, b"bravo").unwrap();

    let bridge = AppBridge::new(&data);
    let host = Arc::new(EventRecorder {
        events: Mutex::new(Vec::new()),
    });
    bridge.set_host(host.clone());

    let read_1 = bridge.get_bootstrap_state(false);
    let read_2 = bridge.get_bootstrap_state(false);
    let initial_rev = read_1["stateRev"].as_u64().expect("initial stateRev");
    assert_eq!(read_2["stateRev"].as_u64(), Some(initial_rev));

    let added_a = bridge
        .dispatch(
            "add_pack_sources",
            vec![Value::Array(vec![Value::String(
                src_a.to_string_lossy().into_owned(),
            )])],
        )
        .unwrap();
    let add_a_rev = added_a["state"]["stateRev"].as_u64().unwrap();
    assert!(add_a_rev > initial_rev);

    let recipe = serde_json::json!({
        "schema_version": 1,
        "id": "state-rev-zip",
        "name": "State Rev Zip",
        "builtin": false,
        "pinned_slot": null,
        "bundle_mode": "single_bundle",
        "conflict_policy": "auto_suffix",
        "password_policy": {"type": "none"},
        "verify_before_promote": true,
        "auto_copy_share_card": false,
        "stages": [
            {
                "type": "compress",
                "enabled": true,
                "format": "zip",
                "level": "store",
                "encrypt_headers": false,
                "exclude_globs": [],
                "strip_metadata": false,
                "rar_recovery_pct": null
            }
        ]
    });

    let started = bridge
        .dispatch(
            "pack_jobs_async",
            vec![
                recipe,
                Value::String(out_dir.to_string_lossy().into_owned()),
                Value::String("bundle".into()),
            ],
        )
        .unwrap();
    assert_eq!(started["started"], Value::Bool(true));
    let started_rev = started["state"]["stateRev"].as_u64().unwrap();
    assert!(started_rev > add_a_rev);

    let start = Instant::now();
    let finished = loop {
        let busy = bridge.get_bootstrap_state(false)["packBusy"] == Value::Bool(true);
        let found = host
            .events
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|(name, _)| name == "pack_finished")
            .map(|(_, payload)| payload.clone());
        if !busy {
            if let Some(payload) = found {
                break payload;
            }
        }
        assert!(start.elapsed().as_secs() <= 20, "pack did not finish");
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    assert_eq!(finished["status"], Value::String("ok".into()));
    let finish_rev = finished["state"]["stateRev"].as_u64().unwrap();
    assert!(finish_rev > started_rev);

    let read_after_finish = bridge.get_bootstrap_state(false);
    assert_eq!(read_after_finish["stateRev"].as_u64(), Some(finish_rev));

    let added_b = bridge
        .dispatch(
            "add_pack_sources",
            vec![Value::Array(vec![Value::String(
                src_b.to_string_lossy().into_owned(),
            )])],
        )
        .unwrap();
    let add_b_rev = added_b["state"]["stateRev"].as_u64().unwrap();
    assert!(add_b_rev > finish_rev);

    let read_after_add_b = bridge.get_bootstrap_state(false);
    assert_eq!(read_after_add_b["stateRev"].as_u64(), Some(add_b_rev));
    let names: Vec<&str> = added_b["state"]["packSources"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["name"].as_str())
        .collect();
    assert_eq!(names, vec!["b.txt"]);
}

fn incompressible_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut state = seed;
    for _ in 0..len {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        out.push((state >> 56) as u8);
    }
    out
}

fn created_file_names(paths: &[PathBuf]) -> Vec<String> {
    paths
        .iter()
        .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect()
}

fn preview_file_names(preview: &crate::pack_verify::PackPreview) -> Vec<String> {
    preview.names.iter().map(|n| n.name.clone()).collect()
}

fn concat_files(paths: &[PathBuf]) -> Vec<u8> {
    let mut out = Vec::new();
    for path in paths {
        out.extend_from_slice(&fs::read(path).unwrap());
    }
    out
}

fn read_single_zip_payload(zip_bytes: &[u8]) -> Vec<u8> {
    let mut archive = zip::ZipArchive::new(Cursor::new(zip_bytes))
        .expect("concatenated split volumes must open as a valid ZIP archive");
    assert_eq!(archive.len(), 1, "expected 1 entry in packed ZIP");
    let mut entry = archive.by_index(0).unwrap();
    let mut buf = Vec::new();
    entry.read_to_end(&mut buf).unwrap();
    buf
}

fn read_single_7z_payload(sevenz_bytes: &[u8]) -> Vec<u8> {
    let mut reader = sevenz_turbo::ArchiveReader::new(
        Cursor::new(sevenz_bytes),
        sevenz_turbo::Password::empty(),
    )
    .expect("concatenated split volumes must open as a valid 7z archive");
    let mut extracted: Option<Vec<u8>> = None;
    reader
        .for_each_entries(|entry, src| {
            if !entry.is_directory() {
                let mut buf = Vec::new();
                src.read_to_end(&mut buf)?;
                extracted = Some(buf);
            }
            Ok(true)
        })
        .expect("reading concatenated 7z entry must succeed");
    extracted.expect("expected a file entry in packed 7z archive")
}

#[test]
fn split_zip_raw_part_count_standard_volume_names_and_autosuffix() {
    use crate::models::is_disguised;
    use crate::pack_verify::{preview_plan, StartMode, ValidateCtx};
    use crate::recipes::*;

    let tmp = TempDir::new("split_zip_part_count_std");
    let payload = incompressible_bytes(180 * 1024, 0xA11C_E001);
    let src_file = tmp.join("payload.bin");
    fs::write(&src_file, &payload).unwrap();

    let mut recipe = recipe_stages(
        "split-zip-count-2",
        vec![
            store_stage(PackFormat::Zip),
            RecipeStage::Split {
                enabled: true,
                mode: SplitMode::RawPartCount { count: 2 },
            },
        ],
    );
    recipe.conflict_policy = ConflictPolicy::AutoSuffix;

    let settings = EngineSettings::default();
    let ctx = ValidateCtx::bare(&settings);
    let dest = tmp.join("out");
    fs::create_dir_all(&dest).unwrap();

    let preview = preview_plan(
        &recipe,
        &ctx,
        std::slice::from_ref(&src_file),
        &dest,
        "clip",
    );
    assert_eq!(
        preview_file_names(&preview),
        vec!["clip.zip.001", "clip.zip.002"]
    );

    let first = run_execute(
        &tmp,
        &recipe,
        std::slice::from_ref(&src_file),
        &dest,
        "clip",
        None,
        StartMode::FullPipeline,
        None,
        None,
    )
    .expect("first raw split zip pack must succeed");
    assert_eq!(
        created_file_names(&first.created),
        vec!["clip.zip.001", "clip.zip.002"]
    );
    assert_eq!(
        read_single_zip_payload(&concat_files(&first.created)),
        payload
    );

    let jobs = ready_jobs(&dest);
    assert_eq!(jobs.len(), 1, "expected 1 grouped job, got {jobs:?}");
    assert_eq!(jobs[0].status, "ready");
    assert!(
        !is_disguised(&jobs[0]),
        "standard .zip.001 split volumes must not be flagged as disguised"
    );

    let second = run_execute(
        &tmp,
        &recipe,
        std::slice::from_ref(&src_file),
        &dest,
        "clip",
        None,
        StartMode::FullPipeline,
        None,
        None,
    )
    .expect("second raw split zip pack with AutoSuffix must succeed");
    assert_eq!(
        created_file_names(&second.created),
        vec!["clip (2).zip.001", "clip (2).zip.002"]
    );
    assert_eq!(
        read_single_zip_payload(&concat_files(&second.created)),
        payload
    );
}

#[test]
fn split_zip_raw_bytes_and_split_single_wrap_preset_standard_volume_names() {
    use crate::models::is_disguised;
    use crate::pack_verify::{preview_plan, StartMode, ValidateCtx};
    use crate::recipes::*;

    let tmp = TempDir::new("split_zip_raw_bytes_std");
    let settings = EngineSettings::default();
    let ctx = ValidateCtx::bare(&settings);

    // RawBytes producing 3 volumes
    let small_payload = incompressible_bytes(180 * 1024, 0xB22D_0002);
    let small_src = tmp.join("small.bin");
    fs::write(&small_src, &small_payload).unwrap();
    let mut raw_bytes_recipe = recipe_stages(
        "split-zip-raw-bytes-80k",
        vec![
            store_stage(PackFormat::Zip),
            RecipeStage::Split {
                enabled: true,
                mode: SplitMode::RawBytes { bytes: 80 * 1024 },
            },
        ],
    );
    raw_bytes_recipe.conflict_policy = ConflictPolicy::AutoSuffix;

    let dest_raw = tmp.join("out_raw");
    fs::create_dir_all(&dest_raw).unwrap();
    let raw_preview = preview_plan(
        &raw_bytes_recipe,
        &ctx,
        std::slice::from_ref(&small_src),
        &dest_raw,
        "clip",
    );
    assert_eq!(
        preview_file_names(&raw_preview),
        vec!["clip.zip.001", "clip.zip.002", "clip.zip.003"]
    );

    let raw_first = run_execute(
        &tmp,
        &raw_bytes_recipe,
        std::slice::from_ref(&small_src),
        &dest_raw,
        "clip",
        None,
        StartMode::FullPipeline,
        None,
        None,
    )
    .expect("RawBytes split zip pack must succeed");
    assert_eq!(
        created_file_names(&raw_first.created),
        vec!["clip.zip.001", "clip.zip.002", "clip.zip.003"]
    );
    assert_eq!(
        read_single_zip_payload(&concat_files(&raw_first.created)),
        small_payload
    );

    let raw_jobs = ready_jobs(&dest_raw);
    assert_eq!(raw_jobs.len(), 1);
    assert_eq!(raw_jobs[0].status, "ready");
    assert!(!is_disguised(&raw_jobs[0]));

    let raw_second = run_execute(
        &tmp,
        &raw_bytes_recipe,
        std::slice::from_ref(&small_src),
        &dest_raw,
        "clip",
        None,
        StartMode::FullPipeline,
        None,
        None,
    )
    .expect("second RawBytes split zip pack with AutoSuffix must succeed");
    assert_eq!(
        created_file_names(&raw_second.created),
        vec!["clip (2).zip.001", "clip (2).zip.002", "clip (2).zip.003"]
    );

    // Built-in split-single-wrap preset (4 MiB RawBytes) with 5 MiB incompressible payload
    let preset = builtin_presets()
        .into_iter()
        .find(|r| r.id == "split-single-wrap")
        .expect("split-single-wrap preset must exist");
    assert_eq!(preset.conflict_policy, ConflictPolicy::AutoSuffix);

    let large_payload = incompressible_bytes(5 * 1024 * 1024, 0xC33E_0003);
    let large_src = tmp.join("large.bin");
    fs::write(&large_src, &large_payload).unwrap();

    let dest_preset = tmp.join("out_preset");
    fs::create_dir_all(&dest_preset).unwrap();

    let preset_preview = preview_plan(
        &preset,
        &ctx,
        std::slice::from_ref(&large_src),
        &dest_preset,
        "clip",
    );
    assert_eq!(
        preview_file_names(&preset_preview),
        vec!["clip.zip.001", "clip.zip.002"]
    );

    let preset_first = run_execute(
        &tmp,
        &preset,
        std::slice::from_ref(&large_src),
        &dest_preset,
        "clip",
        None,
        StartMode::FullPipeline,
        None,
        None,
    )
    .expect("split-single-wrap pack must succeed");
    assert_eq!(
        created_file_names(&preset_first.created),
        vec!["clip.zip.001", "clip.zip.002"]
    );
    assert_eq!(
        read_single_zip_payload(&concat_files(&preset_first.created)),
        large_payload
    );

    let preset_jobs = ready_jobs(&dest_preset);
    assert_eq!(preset_jobs.len(), 1);
    assert_eq!(preset_jobs[0].status, "ready");
    assert!(!is_disguised(&preset_jobs[0]));

    let preset_second = run_execute(
        &tmp,
        &preset,
        std::slice::from_ref(&large_src),
        &dest_preset,
        "clip",
        None,
        StartMode::FullPipeline,
        None,
        None,
    )
    .expect("second split-single-wrap pack with AutoSuffix must succeed");
    assert_eq!(
        created_file_names(&preset_second.created),
        vec!["clip (2).zip.001", "clip (2).zip.002"]
    );
    assert_eq!(
        read_single_zip_payload(&concat_files(&preset_second.created)),
        large_payload
    );
}

#[test]
fn split_7z_raw_part_count_standard_volume_names() {
    use crate::pack_verify::{preview_plan, StartMode, ValidateCtx};
    use crate::recipes::*;

    let tmp = TempDir::new("split_7z_part_count_std");
    let payload = incompressible_bytes(180 * 1024, 0xD44F_0004);
    let src_file = tmp.join("payload.bin");
    fs::write(&src_file, &payload).unwrap();

    let recipe = recipe_stages(
        "split-7z-count-2",
        vec![
            store_stage(PackFormat::SevenZ),
            RecipeStage::Split {
                enabled: true,
                mode: SplitMode::RawPartCount { count: 2 },
            },
        ],
    );

    let settings = EngineSettings::default();
    let ctx = ValidateCtx::bare(&settings);
    let dest = tmp.join("out");
    fs::create_dir_all(&dest).unwrap();

    let preview = preview_plan(
        &recipe,
        &ctx,
        std::slice::from_ref(&src_file),
        &dest,
        "clip",
    );
    assert_eq!(
        preview_file_names(&preview),
        vec!["clip.7z.001", "clip.7z.002"]
    );

    let outcome = run_execute(
        &tmp,
        &recipe,
        std::slice::from_ref(&src_file),
        &dest,
        "clip",
        None,
        StartMode::FullPipeline,
        None,
        None,
    )
    .expect("raw split 7z pack must succeed");
    assert_eq!(
        created_file_names(&outcome.created),
        vec!["clip.7z.001", "clip.7z.002"]
    );
    assert_eq!(
        read_single_7z_payload(&concat_files(&outcome.created)),
        payload
    );
}

#[test]
fn nested_split_wrap_preset_standard_volume_names() {
    use crate::pack_verify::{preview_plan, StartMode, ValidateCtx};
    use crate::recipes::*;

    let tmp = TempDir::new("nested_split_wrap_std");
    let payload = incompressible_bytes(180 * 1024, 0xE550_0005);
    let src_file = tmp.join("payload.bin");
    fs::write(&src_file, &payload).unwrap();

    let preset = builtin_presets()
        .into_iter()
        .find(|r| r.id == "nested-split-wrap")
        .expect("nested-split-wrap preset must exist");

    let settings = EngineSettings::default();
    let ctx = ValidateCtx::bare(&settings);
    let dest = tmp.join("out");
    fs::create_dir_all(&dest).unwrap();

    let preview = preview_plan(
        &preset,
        &ctx,
        std::slice::from_ref(&src_file),
        &dest,
        "clip",
    );
    assert_eq!(preview_file_names(&preview), vec!["clip.jpg"]);

    let outcome = run_execute(
        &tmp,
        &preset,
        std::slice::from_ref(&src_file),
        &dest,
        "clip",
        None,
        StartMode::FullPipeline,
        None,
        None,
    )
    .expect("nested-split-wrap pack must succeed");
    assert_eq!(created_file_names(&outcome.created), vec!["clip.jpg"]);

    let outer_bytes = fs::read(&outcome.created[0]).unwrap();
    let mut outer = zip::ZipArchive::new(Cursor::new(outer_bytes))
        .expect("outer clip.jpg must open as a valid ZIP archive");
    let mut entry_names: Vec<String> = (0..outer.len())
        .map(|i| outer.by_index(i).unwrap().name().unwrap().into_owned())
        .collect();
    entry_names.sort();
    assert_eq!(entry_names, vec!["clip.zip.001", "clip.zip.002"]);

    let mut inner_combined = Vec::new();
    for part_name in &entry_names {
        let mut entry = outer.by_name(part_name).unwrap();
        entry.read_to_end(&mut inner_combined).unwrap();
    }
    assert_eq!(read_single_zip_payload(&inner_combined), payload);
}

#[test]
fn split_rename_keep_stem_standard_volume_names() {
    use crate::pack_verify::{preview_plan, StartMode, ValidateCtx};
    use crate::recipes::*;

    let tmp = TempDir::new("split_rename_keep_stem_std");
    let payload = incompressible_bytes(180 * 1024, 0xF661_0006);
    let src_file = tmp.join("payload.bin");
    fs::write(&src_file, &payload).unwrap();

    let settings = EngineSettings::default();
    let ctx = ValidateCtx::bare(&settings);

    // 1. Split + Rename(KeepStem, None) -> ["clip.zip.001", "clip.zip.002"]
    let keep_none = recipe_stages(
        "split-keep-none",
        vec![
            store_stage(PackFormat::Zip),
            RecipeStage::Split {
                enabled: true,
                mode: SplitMode::RawPartCount { count: 2 },
            },
            RecipeStage::Rename {
                enabled: true,
                pattern: RenamePattern::KeepStem,
                suffix: None,
            },
        ],
    );
    let dest_none = tmp.join("out_none");
    fs::create_dir_all(&dest_none).unwrap();
    let preview_none = preview_plan(
        &keep_none,
        &ctx,
        std::slice::from_ref(&src_file),
        &dest_none,
        "clip",
    );
    assert_eq!(
        preview_file_names(&preview_none),
        vec!["clip.zip.001", "clip.zip.002"]
    );
    let out_none = run_execute(
        &tmp,
        &keep_none,
        std::slice::from_ref(&src_file),
        &dest_none,
        "clip",
        None,
        StartMode::FullPipeline,
        None,
        None,
    )
    .expect("split + Rename(KeepStem, None) must succeed");
    assert_eq!(
        created_file_names(&out_none.created),
        vec!["clip.zip.001", "clip.zip.002"]
    );

    // 2. Split + Rename(KeepStem, Some("jpg")) -> ["clip.zip.001.jpg", "clip.zip.002.jpg"]
    let keep_jpg = recipe_stages(
        "split-keep-jpg",
        vec![
            store_stage(PackFormat::Zip),
            RecipeStage::Split {
                enabled: true,
                mode: SplitMode::RawPartCount { count: 2 },
            },
            RecipeStage::Rename {
                enabled: true,
                pattern: RenamePattern::KeepStem,
                suffix: Some("jpg".into()),
            },
        ],
    );
    let dest_jpg = tmp.join("out_jpg");
    fs::create_dir_all(&dest_jpg).unwrap();
    let preview_jpg = preview_plan(
        &keep_jpg,
        &ctx,
        std::slice::from_ref(&src_file),
        &dest_jpg,
        "clip",
    );
    assert_eq!(
        preview_file_names(&preview_jpg),
        vec!["clip.zip.001.jpg", "clip.zip.002.jpg"]
    );
    let out_jpg = run_execute(
        &tmp,
        &keep_jpg,
        std::slice::from_ref(&src_file),
        &dest_jpg,
        "clip",
        None,
        StartMode::FullPipeline,
        None,
        None,
    )
    .expect("split + Rename(KeepStem, Some(\"jpg\")) must succeed");
    assert_eq!(
        created_file_names(&out_jpg.created),
        vec!["clip.zip.001.jpg", "clip.zip.002.jpg"]
    );

    // 3. Chaining a second Rename(KeepStem, None) after a disabled compress keeps ["clip.zip.001.jpg", "clip.zip.002.jpg"]
    let mut disabled_compress = store_stage(PackFormat::Zip);
    if let RecipeStage::Compress { enabled, .. } = &mut disabled_compress {
        *enabled = false;
    }
    let keep_jpg_chained = recipe_stages(
        "split-keep-jpg-chained",
        vec![
            store_stage(PackFormat::Zip),
            RecipeStage::Split {
                enabled: true,
                mode: SplitMode::RawPartCount { count: 2 },
            },
            RecipeStage::Rename {
                enabled: true,
                pattern: RenamePattern::KeepStem,
                suffix: Some("jpg".into()),
            },
            disabled_compress,
            RecipeStage::Rename {
                enabled: true,
                pattern: RenamePattern::KeepStem,
                suffix: None,
            },
        ],
    );
    let dest_chained = tmp.join("out_chained");
    fs::create_dir_all(&dest_chained).unwrap();
    let preview_chained = preview_plan(
        &keep_jpg_chained,
        &ctx,
        std::slice::from_ref(&src_file),
        &dest_chained,
        "clip",
    );
    assert_eq!(
        preview_file_names(&preview_chained),
        vec!["clip.zip.001.jpg", "clip.zip.002.jpg"]
    );
    let out_chained = run_execute(
        &tmp,
        &keep_jpg_chained,
        std::slice::from_ref(&src_file),
        &dest_chained,
        "clip",
        None,
        StartMode::FullPipeline,
        None,
        None,
    )
    .expect(
        "chained split + Rename(KeepStem, Some(\"jpg\")) + Rename(KeepStem, None) must succeed",
    );
    assert_eq!(
        created_file_names(&out_chained.created),
        vec!["clip.zip.001.jpg", "clip.zip.002.jpg"]
    );
}

#[test]
fn split_rename_custom_and_sequential_standard_volume_names() {
    use crate::pack_verify::{preview_plan, StartMode, ValidateCtx};
    use crate::recipes::*;

    let tmp = TempDir::new("split_rename_custom_seq_std");
    let payload = incompressible_bytes(180 * 1024, 0x0772_0007);
    let src_file = tmp.join("payload.bin");
    fs::write(&src_file, &payload).unwrap();

    let settings = EngineSettings::default();
    let ctx = ValidateCtx::bare(&settings);

    // 1. Split + Rename(Custom { name: "holiday" }, None) -> ["holiday.zip.001", "holiday.zip.002"]
    let custom_recipe = recipe_stages(
        "split-custom-holiday",
        vec![
            store_stage(PackFormat::Zip),
            RecipeStage::Split {
                enabled: true,
                mode: SplitMode::RawPartCount { count: 2 },
            },
            RecipeStage::Rename {
                enabled: true,
                pattern: RenamePattern::Custom {
                    name: "holiday".into(),
                },
                suffix: None,
            },
        ],
    );
    let dest_custom = tmp.join("out_custom");
    fs::create_dir_all(&dest_custom).unwrap();
    let preview_custom = preview_plan(
        &custom_recipe,
        &ctx,
        std::slice::from_ref(&src_file),
        &dest_custom,
        "clip",
    );
    assert_eq!(
        preview_file_names(&preview_custom),
        vec!["holiday.zip.001", "holiday.zip.002"]
    );
    let out_custom = run_execute(
        &tmp,
        &custom_recipe,
        std::slice::from_ref(&src_file),
        &dest_custom,
        "clip",
        None,
        StartMode::FullPipeline,
        None,
        None,
    )
    .expect("split + Rename(Custom, None) must succeed");
    assert_eq!(
        created_file_names(&out_custom.created),
        vec!["holiday.zip.001", "holiday.zip.002"]
    );

    // 2. Chaining a second Rename(KeepStem, None) keeps ["holiday.zip.001", "holiday.zip.002"]
    let custom_chained = recipe_stages(
        "split-custom-holiday-chained",
        vec![
            store_stage(PackFormat::Zip),
            RecipeStage::Split {
                enabled: true,
                mode: SplitMode::RawPartCount { count: 2 },
            },
            RecipeStage::Rename {
                enabled: true,
                pattern: RenamePattern::Custom {
                    name: "holiday".into(),
                },
                suffix: None,
            },
            RecipeStage::Rename {
                enabled: true,
                pattern: RenamePattern::KeepStem,
                suffix: None,
            },
        ],
    );
    let dest_chained = tmp.join("out_chained");
    fs::create_dir_all(&dest_chained).unwrap();
    let preview_chained = preview_plan(
        &custom_chained,
        &ctx,
        std::slice::from_ref(&src_file),
        &dest_chained,
        "clip",
    );
    assert_eq!(
        preview_file_names(&preview_chained),
        vec!["holiday.zip.001", "holiday.zip.002"]
    );
    let out_chained = run_execute(
        &tmp,
        &custom_chained,
        std::slice::from_ref(&src_file),
        &dest_chained,
        "clip",
        None,
        StartMode::FullPipeline,
        None,
        None,
    )
    .expect("split + Rename(Custom, None) + Rename(KeepStem, None) must succeed");
    assert_eq!(
        created_file_names(&out_chained.created),
        vec!["holiday.zip.001", "holiday.zip.002"]
    );

    // 3. Split + Rename(Sequential { prefix: "piece", pad: 2 }, None) -> ["piece01.zip", "piece02.zip"]
    let seq_recipe = recipe_stages(
        "split-sequential-piece",
        vec![
            store_stage(PackFormat::Zip),
            RecipeStage::Split {
                enabled: true,
                mode: SplitMode::RawPartCount { count: 2 },
            },
            RecipeStage::Rename {
                enabled: true,
                pattern: RenamePattern::Sequential {
                    prefix: "piece".into(),
                    pad: 2,
                },
                suffix: None,
            },
        ],
    );
    let dest_seq = tmp.join("out_seq");
    fs::create_dir_all(&dest_seq).unwrap();
    let preview_seq = preview_plan(
        &seq_recipe,
        &ctx,
        std::slice::from_ref(&src_file),
        &dest_seq,
        "clip",
    );
    assert_eq!(
        preview_file_names(&preview_seq),
        vec!["piece01.zip", "piece02.zip"]
    );
    let out_seq = run_execute(
        &tmp,
        &seq_recipe,
        std::slice::from_ref(&src_file),
        &dest_seq,
        "clip",
        None,
        StartMode::FullPipeline,
        None,
        None,
    )
    .expect("split + Rename(Sequential, None) must succeed");
    assert_eq!(
        created_file_names(&out_seq.created),
        vec!["piece01.zip", "piece02.zip"]
    );
}

#[test]
fn split_carrier_prepend_standard_volume_names() {
    use crate::pack_verify::{preview_plan, StartMode, ValidateCtx};
    use crate::recipes::*;

    let tmp = TempDir::new("split_carrier_prepend_std");
    let payload = incompressible_bytes(180 * 1024, 0x1883_0008);
    let src_file = tmp.join("payload.bin");
    fs::write(&src_file, &payload).unwrap();

    let carrier_path = tmp.join("cover.png");
    fs::write(&carrier_path, png_carrier(1024)).unwrap();

    let recipe = recipe_stages(
        "split-carrier-prepend",
        vec![
            store_stage(PackFormat::Zip),
            RecipeStage::Split {
                enabled: true,
                mode: SplitMode::RawPartCount { count: 2 },
            },
            RecipeStage::CarrierPrepend {
                enabled: true,
                carrier_path: carrier_path.to_string_lossy().into_owned(),
            },
        ],
    );

    let settings = EngineSettings::default();
    let ctx = ValidateCtx::bare(&settings);
    let dest = tmp.join("out");
    fs::create_dir_all(&dest).unwrap();

    let preview = preview_plan(
        &recipe,
        &ctx,
        std::slice::from_ref(&src_file),
        &dest,
        "clip",
    );
    assert_eq!(
        preview_file_names(&preview),
        vec!["clip.bin.001", "clip.bin.002"]
    );

    let outcome = run_execute(
        &tmp,
        &recipe,
        std::slice::from_ref(&src_file),
        &dest,
        "clip",
        None,
        StartMode::FullPipeline,
        None,
        None,
    )
    .expect("split + CarrierPrepend pack must succeed");
    assert_eq!(
        created_file_names(&outcome.created),
        vec!["clip.bin.001", "clip.bin.002"]
    );
}
