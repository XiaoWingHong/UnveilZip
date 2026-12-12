use crate::bridge::{AppBridge, UiHost};
use crate::detector::parse_7z_start_header;
use crate::extractor::detect_legacy_encoding;
use crate::i18n::{locale_from_lcid, normalize_locale, translations};
use crate::models::{new_id, EngineSettings};
use crate::sevenz::sanitize_member_relpath;
use crate::vault::{extract_passwords_from_text, PasswordVault};
use encoding_rs::BIG5;
use rand::{RngCore, SeedableRng};
use serde_json::Value;
use sevenz_rust::{SevenZArchiveEntry, SevenZWriter};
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
    let mut sz = SevenZWriter::create(dst).unwrap();
    for (name, data) in entries {
        let mut entry = SevenZArchiveEntry::new();
        entry.name = (*name).to_string();
        entry.has_stream = !data.is_empty();
        entry.size = data.len() as u64;
        sz.push_archive_entry(entry, Some(Cursor::new(*data)))
            .unwrap();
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
    assert_eq!(en.len(), 221);
    assert_eq!(en.len(), cn.len());
    assert_eq!(en.len(), tw.len());
    for k in en.keys() {
        assert!(cn.contains_key(k), "missing zh_CN key {k}");
        assert!(tw.contains_key(k), "missing zh_TW key {k}");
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
    let payload = b"Pure Rust 7z raw split extraction payload!".repeat(200);
    make_7z_file(&sz_path, &[("folder/hello.txt", &payload)]);
    let raw = fs::read(&sz_path).unwrap();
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
        fn pick_files(&self) -> Vec<PathBuf> {
            Vec::new()
        }
        fn pick_folder(&self, _title: &str) -> Option<PathBuf> {
            None
        }
        fn pick_seven_zip_file(&self) -> Option<PathBuf> {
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
    use sevenz_rust::{Password, SevenZMethod, SevenZMethodConfiguration};
    let tmp = TempDir::new("enc7z");
    let sz_path = tmp.join("secret_clip.mp4");
    let mut sz = SevenZWriter::create(&sz_path).unwrap();
    sz.set_content_methods(vec![
        sevenz_rust::AesEncoderOptions::new(Password::from("hk2026!")).into(),
        SevenZMethodConfiguration::new(SevenZMethod::LZMA2),
    ]);
    let payload = b"Pure Rust AES-256 7z decryption verified!";
    let mut entry = SevenZArchiveEntry::new();
    entry.name = "memo.txt".to_string();
    entry.has_stream = true;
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
