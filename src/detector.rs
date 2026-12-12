use crate::models::{EngineSettings, FileProbe, HexWindow};
use crate::win32::{long_path, read_zone_identifier};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::time::UNIX_EPOCH;

pub const LFH_SIG: &[u8] = b"PK\x03\x04";
pub const ZIP_EMPTY_SIG: &[u8] = b"PK\x05\x06";
pub const ZIP_SPANNED_SIG: &[u8] = b"PK\x07\x08";
pub const SEVEN_Z_SIG: &[u8] = &[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C];
pub const RAR5_SIG: &[u8] = &[0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00];
pub const RAR4_SIG: &[u8] = &[0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00];

const DIRECT_SIGS: &[(&str, usize, &[u8])] = &[
    ("zip", 0, LFH_SIG),
    ("zip", 0, ZIP_EMPTY_SIG),
    ("zip_spanned", 0, ZIP_SPANNED_SIG),
    ("7z", 0, SEVEN_Z_SIG),
    ("rar5", 0, RAR5_SIG),
    ("rar4", 0, RAR4_SIG),
    ("gzip", 0, &[0x1F, 0x8B, 0x08]),
    ("bzip2", 0, b"BZh"),
    ("xz", 0, &[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00]),
    ("zstd", 0, &[0x28, 0xB5, 0x2F, 0xFD]),
    ("tar", 257, b"ustar"),
];

const POLYGLOT_TARGETS: &[(&str, &[u8])] = &[
    ("zip", LFH_SIG),
    ("zip_spanned", ZIP_SPANNED_SIG),
    ("7z", SEVEN_Z_SIG),
    ("rar5", RAR5_SIG),
    ("rar4", RAR4_SIG),
];

#[derive(Debug, Clone, Copy)]
pub struct EocdInfo {
    pub file_offset: u64,
    pub disk_number: u32,
    pub cd_start_disk: u32,
    pub total_entries: u32,
    pub cd_size: u64,
    pub cd_offset: u64,
}

fn find_subslice(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || from + needle.len() > hay.len() {
        return None;
    }
    hay[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|i| from + i)
}

fn rfind_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > hay.len() {
        return None;
    }
    hay.windows(needle.len()).rposition(|w| w == needle)
}

pub fn parse_eocd_tail(tail: &[u8], tail_start: u64) -> Option<EocdInfo> {
    if tail.len() < 22 {
        return None;
    }
    let mut end = tail.len();
    while end >= 22 {
        let pos = rfind_subslice(&tail[..end], ZIP_EMPTY_SIG)?;
        if pos + 22 <= tail.len() {
            let comment_len = u16::from_le_bytes([tail[pos + 20], tail[pos + 21]]) as usize;
            if pos + 22 + comment_len == tail.len() {
                return Some(EocdInfo {
                    file_offset: tail_start + pos as u64,
                    disk_number: u16::from_le_bytes([tail[pos + 4], tail[pos + 5]]) as u32,
                    cd_start_disk: u16::from_le_bytes([tail[pos + 6], tail[pos + 7]]) as u32,
                    total_entries: u16::from_le_bytes([tail[pos + 10], tail[pos + 11]]) as u32,
                    cd_size: u32::from_le_bytes([
                        tail[pos + 12],
                        tail[pos + 13],
                        tail[pos + 14],
                        tail[pos + 15],
                    ]) as u64,
                    cd_offset: u32::from_le_bytes([
                        tail[pos + 16],
                        tail[pos + 17],
                        tail[pos + 18],
                        tail[pos + 19],
                    ]) as u64,
                });
            }
        }
        if pos == 0 {
            break;
        }
        end = pos + 3;
    }
    None
}

/// Validates a 7z 32-byte Start Header CRC-32 and returns expected total archive byte size.
pub fn parse_7z_start_header(hdr: &[u8]) -> Option<u64> {
    if hdr.len() < 32 || !hdr.starts_with(SEVEN_Z_SIG) {
        return None;
    }
    let stored_crc = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
    let calc_crc = crc32fast::hash(&hdr[12..32]);
    if stored_crc != calc_crc {
        return None;
    }
    let next_off = u64::from_le_bytes(hdr[12..20].try_into().ok()?);
    let next_size = u64::from_le_bytes(hdr[20..28].try_into().ok()?);
    32u64.checked_add(next_off)?.checked_add(next_size)
}

fn read_vint(buf: &[u8], mut pos: usize) -> Option<(u64, usize)> {
    let mut val = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let b = *buf.get(pos)?;
        pos += 1;
        val |= ((b & 0x7F) as u64) << shift;
        if b & 0x80 == 0 {
            return Some((val, pos));
        }
        shift += 7;
    }
    None
}

pub fn parse_rar_volume_info(head: &[u8], fmt: &str) -> (bool, Option<u32>) {
    if fmt == "rar4" && head.len() >= 14 {
        let hdr_type = head[9];
        let flags = u16::from_le_bytes([head[10], head[11]]);
        if hdr_type == 0x73 {
            let is_vol = (flags & 0x0001) != 0;
            let is_first = (flags & 0x0100) != 0;
            return (is_vol, if is_vol && is_first { Some(1) } else { None });
        }
    } else if fmt == "rar5" && head.len() >= 16 {
        let pos = 12; // skip 8-byte sig + 4-byte header CRC32
        if let Some((_hsize, p1)) = read_vint(head, pos) {
            if let Some((htype, p2)) = read_vint(head, p1) {
                if htype == 1 {
                    if let Some((hflags, mut p3)) = read_vint(head, p2) {
                        if hflags & 0x0001 != 0 {
                            let (_, pn) = match read_vint(head, p3) {
                                Some(x) => x,
                                None => return (false, None),
                            };
                            p3 = pn;
                        }
                        if hflags & 0x0002 != 0 {
                            let (_, pn) = match read_vint(head, p3) {
                                Some(x) => x,
                                None => return (false, None),
                            };
                            p3 = pn;
                        }
                        if let Some((aflags, p4)) = read_vint(head, p3) {
                            let is_vol = (aflags & 0x0001) != 0;
                            let has_vnum = (aflags & 0x0002) != 0;
                            if is_vol {
                                if has_vnum {
                                    if let Some((vnum, _)) = read_vint(head, p4) {
                                        return (true, Some(vnum as u32 + 1));
                                    }
                                }
                                return (true, Some(1));
                            }
                        }
                    }
                }
            }
        }
    }
    (false, None)
}

fn read_at(fh: &mut File, offset: u64, max_len: usize) -> Vec<u8> {
    if fh.seek(SeekFrom::Start(offset)).is_err() {
        return Vec::new();
    }
    let mut buf = vec![0u8; max_len];
    let mut got = 0usize;
    while got < max_len {
        match fh.read(&mut buf[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(_) => break,
        }
    }
    buf.truncate(got);
    buf
}

fn walk_mp4_trailer(fh: &mut File, size: u64) -> u64 {
    let mut pos = 0u64;
    let mut boxes = 0u32;
    while pos + 8 <= size && boxes < 2048 {
        let hdr = read_at(fh, pos, 16);
        if hdr.len() < 8 {
            break;
        }
        if !hdr[4..8].iter().all(|&b| (32..=126).contains(&b)) {
            break;
        }
        let mut bsize = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as u64;
        if bsize == 1 && hdr.len() == 16 {
            bsize = u64::from_be_bytes(hdr[8..16].try_into().unwrap());
        } else if bsize == 0 {
            return size;
        }
        if bsize < 8 || pos.saturating_add(bsize) > size {
            break;
        }
        pos += bsize;
        boxes += 1;
    }
    if boxes > 0 {
        pos
    } else {
        12
    }
}

fn walk_png_trailer(fh: &mut File, size: u64) -> u64 {
    let mut pos = 8u64;
    let mut count = 0u32;
    while pos + 12 <= size && count < 4096 {
        let hdr = read_at(fh, pos, 8);
        if hdr.len() < 8 {
            break;
        }
        let clen = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as u64;
        let is_iend = &hdr[4..8] == b"IEND";
        let next = pos.saturating_add(12).saturating_add(clen);
        if next > size {
            break;
        }
        pos = next;
        if is_iend {
            return pos;
        }
        count += 1;
    }
    8
}

fn compute_quick_hash(fh: &mut File, size: u64) -> String {
    let mut h = Sha256::new();
    h.update(size.to_le_bytes());
    let head = read_at(fh, 0, 65536);
    h.update(&head);
    if size > 65536 {
        let tail = read_at(fh, size - 65536, 65536);
        h.update(&tail);
    }
    let digest = h.finalize();
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn probe_file(path: &Path, settings: &EngineSettings) -> std::io::Result<FileProbe> {
    let lp = long_path(path);
    let meta = std::fs::metadata(&lp)?;
    let size = meta.len();
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0);
    let claimed_ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| format!(".{}", e.to_lowercase()))
        .unwrap_or_default();

    let mut fh = File::open(&lp)?;
    let head = read_at(&mut fh, 0, 512);
    let tail_len = size.min(65557) as usize;
    let tail_start = size.saturating_sub(tail_len as u64);
    let tail = read_at(&mut fh, tail_start, tail_len);
    let eocd = parse_eocd_tail(&tail, tail_start);
    let quick_hash = compute_quick_hash(&mut fh, size);

    let mut detected_format: Option<String> = None;
    let mut archive_offset = 0u64;
    let mut cover_format: Option<String> = None;
    let mut is_polyglot = false;
    let mut missing_pk_prefix = false;

    for &(fmt, off, sig) in DIRECT_SIGS {
        if head.len() >= off + sig.len() && &head[off..off + sig.len()] == sig {
            detected_format = Some(fmt.to_string());
            archive_offset = 0;
            break;
        }
    }

    if detected_format.is_none() && head.len() >= 2 && head[0] == 0x03 && head[1] == 0x04 {
        if let Some(e) = eocd {
            if e.cd_offset + e.cd_size == e.file_offset + 2 {
                detected_format = Some("zip".to_string());
                missing_pk_prefix = true;
            }
        }
    }

    if detected_format.is_none() && size > 8 {
        let scan_cap = settings.max_polyglot_scan_bytes() as usize;
        let scan_start = if head.starts_with(&[0xFF, 0xD8, 0xFF]) {
            cover_format = Some("JPEG".to_string());
            let buf = read_at(&mut fh, 0, (size as usize).min(scan_cap));
            find_subslice(&buf, &[0xFF, 0xD9], 2)
                .map(|i| i as u64 + 2)
                .unwrap_or(2)
        } else if head.starts_with(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) {
            cover_format = Some("PNG".to_string());
            walk_png_trailer(&mut fh, size)
        } else if head.len() >= 8 && &head[4..8] == b"ftyp" {
            cover_format = Some("MP4".to_string());
            walk_mp4_trailer(&mut fh, size)
        } else if head.starts_with(b"%PDF-") {
            cover_format = Some("PDF".to_string());
            let buf = read_at(&mut fh, 0, (size as usize).min(2 * 1024 * 1024));
            rfind_subslice(&buf, b"%%EOF")
                .map(|i| i as u64 + 5)
                .unwrap_or(5)
        } else if head.starts_with(b"GIF8") {
            cover_format = Some("GIF".to_string());
            6
        } else {
            1
        };

        if scan_start < size {
            let region = read_at(
                &mut fh,
                scan_start,
                ((size - scan_start) as usize).min(scan_cap),
            );
            for &(fmt, sig) in POLYGLOT_TARGETS {
                let mut search_from = 0usize;
                while let Some(rel) = find_subslice(&region, sig, search_from) {
                    let abs_off = scan_start + rel as u64;
                    if fmt == "zip" {
                        if let Some(e) = eocd {
                            let cd_end = e.cd_offset + e.cd_size;
                            if cd_end == e.file_offset || cd_end + abs_off == e.file_offset {
                                detected_format = Some("zip".to_string());
                                archive_offset = abs_off;
                                is_polyglot = true;
                                break;
                            }
                            search_from = rel + 4;
                            continue;
                        }
                        if cover_format.is_some() && rel <= 128 {
                            detected_format = Some("zip".to_string());
                            archive_offset = abs_off;
                            is_polyglot = true;
                            break;
                        }
                        break;
                    } else if fmt == "7z" {
                        let sh = read_at(&mut fh, abs_off, 32);
                        if parse_7z_start_header(&sh).is_some() {
                            detected_format = Some("7z".to_string());
                            archive_offset = abs_off;
                            is_polyglot = true;
                            break;
                        }
                        search_from = rel + 6;
                        continue;
                    } else if cover_format.is_some() && rel <= 128 {
                        detected_format = Some(fmt.to_string());
                        archive_offset = abs_off;
                        is_polyglot = true;
                        break;
                    } else {
                        break;
                    }
                }
                if detected_format.is_some() {
                    break;
                }
            }
        }
    }

    let seven_zip_expected_total = if detected_format.as_deref() == Some("7z") {
        let sh = if archive_offset == 0 {
            head.clone()
        } else {
            read_at(&mut fh, archive_offset, 32)
        };
        parse_7z_start_header(&sh)
    } else {
        None
    };

    let (rar_is_volume, rar_volume_number) = match detected_format.as_deref() {
        Some(f @ ("rar4" | "rar5")) => {
            let rh = if archive_offset == 0 {
                head.clone()
            } else {
                read_at(&mut fh, archive_offset, 64)
            };
            parse_rar_volume_info(&rh, f)
        }
        _ => (false, None),
    };

    let (motw_raw, host_url, motw_zone_label) = read_zone_identifier(path);

    Ok(FileProbe {
        path: path.to_path_buf(),
        size,
        claimed_ext,
        mtime,
        quick_hash,
        cover_format,
        detected_format,
        archive_offset,
        is_polyglot,
        missing_pk_prefix,
        has_zip_eocd: eocd.is_some(),
        eocd_file_offset: eocd.map(|e| e.file_offset),
        eocd_cd_size: eocd.map(|e| e.cd_size),
        eocd_cd_offset: eocd.map(|e| e.cd_offset),
        eocd_disk_number: eocd.map(|e| e.disk_number).unwrap_or(0),
        eocd_cd_start_disk: eocd.map(|e| e.cd_start_disk).unwrap_or(0),
        eocd_total_entries: eocd.map(|e| e.total_entries).unwrap_or(0),
        seven_zip_expected_total,
        rar_is_volume,
        rar_volume_number,
        host_url,
        motw_raw,
        motw_zone_label,
    })
}

pub fn read_hex_window(path: &Path, offset: u64, length: usize) -> HexWindow {
    let base = offset.saturating_sub(16);
    let bytes = File::open(long_path(path))
        .map(|mut fh| read_at(&mut fh, base, length))
        .unwrap_or_default();
    HexWindow { base, bytes }
}
