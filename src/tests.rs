use crate::bridge::{AppBridge, UiHost};
use crate::detector::parse_7z_start_header;
use crate::extractor::{
    apply_encoding_to_job, clean_output_stem, detect_legacy_encoding, dispose_job_sources,
    extract_job_single, inspect_job, DestinationPolicy,
};
use crate::grouper::group_paths_into_jobs;
use crate::i18n::{locale_from_lcid, normalize_locale, t, translations};
use crate::models::ExtractError;
use crate::models::{
    has_legacy_encoding, new_id, ArchiveJob, ArchiveMember, EngineSettings, FileProbe,
    SourceDisposal, UiMessage,
};
use crate::sevenz::sanitize_member_relpath;
use crate::vault::{extract_passwords_from_text, PasswordVault};
use crate::win32::{long_path_no_follow, remove_regular_file_no_follow};
use encoding_rs::BIG5;
use rand::{RngCore, SeedableRng};
use serde_json::Value;
use sevenz_turbo::{ArchiveEntry, ArchiveWriter};
use std::fs;
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};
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
    let (ok, _, errs) = bridge.extract_jobs_sync(&ids, Some(&out));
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
    let (ok, _, errs) = bridge.extract_jobs_sync(&ids, Some(&out));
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
    let (ok, _, errs) = bridge.extract_jobs_sync(&ids, Some(&out));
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
    let (ok, _, _) = bridge.extract_jobs_sync(&ids, Some(&out));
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
    let (ok, _, errs) = bridge.extract_jobs_sync(&ids, Some(&out));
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
    let (ok, _, errs) = bridge.extract_jobs_sync(&ids, Some(&out));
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
    let (ok, followups, errs) = bridge.extract_jobs_sync(&ids, Some(&out));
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
    let (ok, followups, errs) = bridge.extract_jobs_sync(&ids, Some(&out));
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

    let (ok2, _, errs2) = bridge.extract_jobs_sync(&[child_id], Some(&out));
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
    let (ok, follow, _) = bridge.extract_jobs_sync(&ids, Some(&out1));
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
    let (ok2, follow2, _) = bridge2.extract_jobs_sync(&ids2, Some(&out2));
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
    bridge.extract_jobs_sync(&ids, Some(&out));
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
    let (ok, _, errs) = bridge.extract_jobs_sync(&ids, Some(&out));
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
    let (ok, _, errs) = bridge.extract_jobs_sync(&ids, Some(&out));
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
    let (ok, _, errs) = bridge.extract_jobs_sync(&ids, Some(&out));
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
    let (ok, _, errs) = bridge.extract_jobs_sync(&ids, Some(&out));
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
    let (ok, followups, errs) = bridge.extract_jobs_sync(&ids, Some(&out));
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

    let server = SingleInstanceIpc::start(lock.clone(), move |paths| {
        rx.lock().unwrap().extend(paths);
    });
    assert!(lock.is_file());
    assert!(SingleInstanceIpc::try_forward(
        &lock,
        &["/tmp/a.mp4".to_string(), "/tmp/b.jpg".to_string()]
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
        bridge_b.extract_jobs_async(ids_b, false)
    });
    barrier.wait();
    let first = bridge.extract_jobs_async(ids, false);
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
    let (ok, _, errs) = bridge.extract_jobs_sync(&ids, Some(&tmp.join("out")));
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
    let (ok, _, errs) = bridge.extract_jobs_sync(&ids, Some(&downloads));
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
    let (_ok, _, _errs) = bridge.extract_jobs_sync(&ids, Some(&out));
    assert!(!out.join("locked/empty.txt").exists());

    let (wrong, _) = bridge.try_job_password(&job_id, "nope", false);
    assert!(!wrong);
    let (ok_w, _, _) = bridge.extract_jobs_sync(std::slice::from_ref(&job_id), Some(&out));
    assert_eq!(ok_w, 0);
    assert!(!out.join("locked/empty.txt").exists());

    let (right, st2) = bridge.try_job_password(&job_id, "123", false);
    assert!(right);
    assert_eq!(st2["jobs"][0]["status"], "ready");
    let (ok2, _, errs2) = bridge.extract_jobs_sync(&[job_id], Some(&out));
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
    let (ok, followups, errs) = bridge.extract_jobs_sync(&ids, Some(&out));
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
    let (ok, _, errs) = bridge.extract_jobs_sync(&ids, Some(&out));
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
    let (ok, _, errs) = bridge.extract_jobs_sync(&ids, Some(&split_out));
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
    let (ok, _, errs) = bridge.extract_jobs_sync(&ids, Some(&off_out));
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
    let (ok, _, errs) = bridge.extract_jobs_sync(&ids, Some(&out));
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
    let (ok, _, _) = bridge.extract_jobs_sync(&ids, Some(&out));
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
    let (ok, _, errs) = bridge.extract_jobs_sync(&ids, Some(&kept_out));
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
    let (ok, _, _) = bridge.extract_jobs_sync(&ids, Some(&tmp.join("recycle_out")));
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
    let (ok, _, errs) = bridge.extract_jobs_sync(&ids, Some(&out));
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
    let err =
        extract_7z_builtin(&job, &stage, None, &settings, None, &cancel, &mut |_| {}).unwrap_err();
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
    let (ok, _, errs) = bridge.extract_jobs_sync(&ids, Some(&out.clone()));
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
    let (ok, _, errs) = bridge.extract_jobs_sync(&ids, Some(&out2));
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
    let (ok, _, errs) = bridge.extract_jobs_sync(&ids, Some(&out));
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
    let err =
        extract_7z_builtin(&job, &stage, None, &settings, None, &cancel, &mut |_| {}).unwrap_err();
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
