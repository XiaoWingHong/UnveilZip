use crate::detector::{probe_file, LFH_SIG};
use crate::models::{new_id, ui_msg, ArchiveJob, EngineSettings, FileProbe, UiMessage};
use crate::streams::{open_raw_stream, open_spanned_zip_stream, VirtualSplitStream, CD_SIG};
use crate::win32::long_path;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;

const MAX_CRC_DISAMBIGUATE_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum NatChunk {
    Num(u64),
    Text(String),
}

fn natural_sort_key(p: &FileProbe) -> (Vec<NatChunk>, i64) {
    let name = p
        .path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_lowercase();
    let mut chunks = Vec::new();
    let mut digits = String::new();
    let mut text = String::new();
    for ch in name.chars() {
        if ch.is_ascii_digit() {
            if !text.is_empty() {
                chunks.push(NatChunk::Text(std::mem::take(&mut text)));
            }
            digits.push(ch);
        } else {
            if !digits.is_empty() {
                chunks.push(NatChunk::Num(digits.parse::<u64>().unwrap_or(0)));
                digits.clear();
            }
            text.push(ch);
        }
    }
    if !digits.is_empty() {
        chunks.push(NatChunk::Num(digits.parse::<u64>().unwrap_or(0)));
    }
    if !text.is_empty() {
        chunks.push(NatChunk::Text(text));
    }
    (chunks, (p.mtime * 1000.0) as i64)
}

fn parse_cd_entries(buf: &[u8]) -> Vec<(u64, Vec<u8>, usize)> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos + 46 <= buf.len() && buf[pos..pos + 4] == CD_SIG {
        let name_len = u16::from_le_bytes([buf[pos + 28], buf[pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([buf[pos + 30], buf[pos + 31]]) as usize;
        let comment_len = u16::from_le_bytes([buf[pos + 32], buf[pos + 33]]) as usize;
        let comp_size =
            u32::from_le_bytes([buf[pos + 20], buf[pos + 21], buf[pos + 22], buf[pos + 23]]);
        let uncomp_size =
            u32::from_le_bytes([buf[pos + 24], buf[pos + 25], buf[pos + 26], buf[pos + 27]]);
        let mut disk_start = u16::from_le_bytes([buf[pos + 34], buf[pos + 35]]) as usize;
        let mut lfh_off =
            u32::from_le_bytes([buf[pos + 42], buf[pos + 43], buf[pos + 44], buf[pos + 45]]) as u64;
        if pos + 46 + name_len > buf.len() {
            break;
        }
        let extra_at = pos + 46 + name_len;
        if extra_at + extra_len <= buf.len()
            && (uncomp_size == 0xFFFF_FFFF
                || comp_size == 0xFFFF_FFFF
                || lfh_off == 0xFFFF_FFFF
                || disk_start == 0xFFFF)
        {
            apply_zip64_extra(
                &buf[extra_at..extra_at + extra_len],
                uncomp_size,
                comp_size,
                &mut lfh_off,
                &mut disk_start,
            );
        }
        out.push((
            lfh_off,
            buf[pos + 46..pos + 46 + name_len].to_vec(),
            disk_start,
        ));
        pos += 46 + name_len + extra_len + comment_len;
    }
    out
}

fn apply_zip64_extra(
    extra: &[u8],
    uncomp_size: u32,
    comp_size: u32,
    lfh_off: &mut u64,
    disk_start: &mut usize,
) {
    let mut epos = 0usize;
    while epos + 4 <= extra.len() {
        let id = u16::from_le_bytes([extra[epos], extra[epos + 1]]);
        let sz = u16::from_le_bytes([extra[epos + 2], extra[epos + 3]]) as usize;
        let data_at = epos + 4;
        if data_at + sz > extra.len() {
            break;
        }
        if id == 0x0001 {
            let data = &extra[data_at..data_at + sz];
            let mut d = 0usize;
            if uncomp_size == 0xFFFF_FFFF {
                d += 8;
            }
            if comp_size == 0xFFFF_FFFF {
                d += 8;
            }
            if *lfh_off == 0xFFFF_FFFF && d + 8 <= data.len() {
                *lfh_off = u64::from_le_bytes(data[d..d + 8].try_into().unwrap());
                d += 8;
            }
            if *disk_start == 0xFFFF && d + 4 <= data.len() {
                *disk_start = u32::from_le_bytes(data[d..d + 4].try_into().unwrap()) as usize;
            }
            return;
        }
        epos = data_at + sz;
    }
}

pub fn verify_raw_zip_order(ordered: &[FileProbe], archive_offset: u64) -> (bool, usize) {
    let tail = match ordered.last() {
        Some(t) if t.has_zip_eocd => t,
        _ => return (false, 0),
    };
    let (Some(cd_off), Some(cd_size), Some(eocd_off)) = (
        tail.eocd_cd_offset,
        tail.eocd_cd_size,
        tail.eocd_file_offset,
    ) else {
        return (false, 0);
    };
    let anchor = tail.eocd_zip64_offset.unwrap_or(eocd_off);
    let mut stream = open_raw_stream(ordered, archive_offset, false);
    let eocd_abs = stream
        .total_size
        .saturating_sub(tail.size.saturating_sub(anchor));
    if cd_off.saturating_add(cd_size) != eocd_abs || cd_size > 64 * 1024 * 1024 {
        return (false, 0);
    }
    if stream.seek(SeekFrom::Start(cd_off)).is_err() {
        return (false, 0);
    }
    let mut cd = vec![0u8; cd_size as usize];
    if stream.read_exact(&mut cd).is_err() {
        return (false, 0);
    }
    let entries = parse_cd_entries(&cd);
    if entries.is_empty() {
        return (false, 0);
    }
    let mut matched = 0usize;
    for (lfh_off, name_bytes, _) in entries {
        let need = 30 + name_bytes.len();
        if lfh_off.saturating_add(need as u64) > stream.total_size {
            return (false, matched);
        }
        if stream.seek(SeekFrom::Start(lfh_off)).is_err() {
            return (false, matched);
        }
        let mut hdr = vec![0u8; need];
        if stream.read_exact(&mut hdr).is_err() {
            return (false, matched);
        }
        if !hdr.starts_with(LFH_SIG) || &hdr[30..] != name_bytes.as_slice() {
            return (false, matched);
        }
        matched += 1;
    }
    (true, matched)
}

pub fn verify_spanned_zip_order(ordered: &[FileProbe], archive_offset: u64) -> (bool, usize) {
    if ordered.len() < 2 {
        return (false, 0);
    }
    let tail = &ordered[ordered.len() - 1];
    let (Some(cd_off), Some(cd_size)) = (tail.eocd_cd_offset, tail.eocd_cd_size) else {
        return (false, 0);
    };
    if tail.eocd_disk_number as usize != ordered.len() - 1 {
        return (false, 0);
    }
    let mut bases = Vec::with_capacity(ordered.len());
    let mut cur = 0u64;
    for (i, p) in ordered.iter().enumerate() {
        let st = if i == 0 { archive_offset } else { 0 };
        bases.push(cur);
        cur = cur.saturating_add(p.size.saturating_sub(st));
    }
    let cd_disk = tail.eocd_cd_start_disk as usize;
    if cd_disk >= bases.len() || cd_size > 64 * 1024 * 1024 {
        return (false, 0);
    }
    let cd_abs = bases[cd_disk].saturating_add(cd_off);
    let mut stream = open_raw_stream(ordered, archive_offset, false);
    if cd_abs.saturating_add(cd_size) > stream.total_size {
        return (false, 0);
    }
    if stream.seek(SeekFrom::Start(cd_abs)).is_err() {
        return (false, 0);
    }
    let mut cd = vec![0u8; cd_size as usize];
    if stream.read_exact(&mut cd).is_err() {
        return (false, 0);
    }
    let entries = parse_cd_entries(&cd);
    if entries.is_empty() {
        return (false, 0);
    }
    let mut matched = 0usize;
    for (lfh_off, name_bytes, disk_idx) in entries {
        if disk_idx >= bases.len() {
            return (false, matched);
        }
        let abs_off = bases[disk_idx].saturating_add(lfh_off);
        let need = 30 + name_bytes.len();
        if abs_off.saturating_add(need as u64) > stream.total_size {
            return (false, matched);
        }
        if stream.seek(SeekFrom::Start(abs_off)).is_err() {
            return (false, matched);
        }
        let mut hdr = vec![0u8; need];
        if stream.read_exact(&mut hdr).is_err() {
            return (false, matched);
        }
        if !hdr.starts_with(LFH_SIG) || &hdr[30..] != name_bytes.as_slice() {
            return (false, matched);
        }
        matched += 1;
    }
    (true, matched)
}

fn verify_7z_tail_crc(ordered: &[FileProbe], archive_offset: u64) -> bool {
    let head = match ordered.first() {
        Some(h) => h,
        None => return false,
    };
    let mut fh = match File::open(long_path(&head.path)) {
        Ok(f) => f,
        Err(_) => return false,
    };
    if fh.seek(SeekFrom::Start(archive_offset)).is_err() {
        return false;
    }
    let mut sh = [0u8; 32];
    if fh.read_exact(&mut sh).is_err() {
        return false;
    }
    let next_off = u64::from_le_bytes(sh[12..20].try_into().unwrap());
    let next_size = u64::from_le_bytes(sh[20..28].try_into().unwrap());
    let expected_crc = u32::from_le_bytes(sh[28..32].try_into().unwrap());
    if next_size > 64 * 1024 * 1024 {
        return false;
    }
    let mut stream = open_raw_stream(ordered, archive_offset, false);
    if 32u64.saturating_add(next_off).saturating_add(next_size) != stream.total_size {
        return false;
    }
    if stream.seek(SeekFrom::Start(32 + next_off)).is_err() {
        return false;
    }
    let mut data = vec![0u8; next_size as usize];
    if stream.read_exact(&mut data).is_err() {
        return false;
    }
    crc32fast::hash(&data) == expected_crc
}

enum StreamCrc {
    Match,
    Mismatch,
    Unchecked,
}

fn stream_crc(stream: VirtualSplitStream) -> StreamCrc {
    let mut archive = match zip::ZipArchive::new(stream) {
        Ok(a) => a,
        Err(_) => return StreamCrc::Unchecked,
    };
    let mut checked = 0usize;
    let mut buf = [0u8; 65536];
    for i in 0..archive.len() {
        match archive.by_index(i) {
            Ok(mut entry) => {
                if entry.is_dir() || entry.encrypted() {
                    continue;
                }
                let mut hasher = crc32fast::Hasher::new();
                loop {
                    match entry.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => hasher.update(&buf[..n]),
                        Err(_) => return StreamCrc::Mismatch,
                    }
                }
                if hasher.finalize() != entry.crc32() {
                    return StreamCrc::Mismatch;
                }
                checked += 1;
            }
            Err(err) => {
                if zip_password_blocks(&err) {
                    if checked == 0 {
                        return StreamCrc::Unchecked;
                    }
                    continue;
                }
                return StreamCrc::Mismatch;
            }
        }
    }
    if checked > 0 {
        StreamCrc::Match
    } else {
        StreamCrc::Unchecked
    }
}

fn zip_password_blocks(err: &zip::result::ZipError) -> bool {
    matches!(
        err,
        zip::result::ZipError::UnsupportedArchive(zip::result::ZipError::PASSWORD_REQUIRED)
            | zip::result::ZipError::InvalidPassword
    )
}

fn crc_valid_stream(stream: VirtualSplitStream) -> bool {
    matches!(stream_crc(stream), StreamCrc::Match)
}

/// `part_0000` … `part_0009`, and the same run before one extension
/// (`clip.part_0000.jpg` … `clip.part_0009.jpg`), share a prefix and a counter
/// that steps by one. `clip.part_0000.par2` is number 0. Random names are not proof.
fn contiguous_numeric_names(parts: &[FileProbe]) -> bool {
    if parts.len() < 2 {
        return false;
    }
    let mut parsed = Vec::with_capacity(parts.len());
    for part in parts {
        let Some(name) = part.path.file_name().and_then(|n| n.to_str()) else {
            return false;
        };
        let Some(item) = split_trailing_number(&name.to_ascii_lowercase()) else {
            return false;
        };
        parsed.push(item);
    }
    let (prefix, first, suffix) = &parsed[0];
    if !parsed.iter().all(|(p, _, s)| p == prefix && s == suffix) {
        return false;
    }
    parsed
        .windows(2)
        .all(|w| w[1].1 == w[0].1.saturating_add(1))
        && *first != parsed[1].1
}

pub(crate) fn split_trailing_number(name: &str) -> Option<(String, u64, String)> {
    let (stem, suffix) = if let Some(idx) = name.rfind('.') {
        let ext = &name[idx + 1..];
        let stem_ends_with_digit = idx > 0 && name.as_bytes()[idx - 1].is_ascii_digit();
        if stem_ends_with_digit && !ext.is_empty() && !ext.bytes().all(|b| b.is_ascii_digit()) {
            (&name[..idx], name[idx..].to_string())
        } else {
            (name, String::new())
        }
    } else {
        (name, String::new())
    };
    let bytes = stem.as_bytes();
    let mut i = bytes.len();
    while i > 0 && bytes[i - 1].is_ascii_digit() {
        i -= 1;
    }
    if i == bytes.len() || i == 0 {
        return None;
    }
    let num = stem[i..].parse().ok()?;
    Some((stem[..i].to_string(), num, suffix))
}

fn zip_order_confidence(ord: &[FileProbe], archive_offset: u64) -> Option<&'static str> {
    if !verify_raw_zip_order(ord, archive_offset).0 {
        return None;
    }
    let est_total: u64 = ord.iter().map(|p| p.size).sum();
    let proof = if est_total > MAX_CRC_DISAMBIGUATE_BYTES {
        StreamCrc::Unchecked
    } else {
        stream_crc(open_raw_stream(ord, archive_offset, false))
    };
    match proof {
        StreamCrc::Match => Some("high"),
        StreamCrc::Unchecked if contiguous_numeric_names(ord) => Some("high"),
        StreamCrc::Unchecked | StreamCrc::Mismatch => None,
    }
}

fn permute_indices(n: usize) -> Vec<Vec<usize>> {
    let mut cur: Vec<usize> = (0..n).collect();
    let mut out = Vec::new();
    fn heap(k: usize, a: &mut [usize], out: &mut Vec<Vec<usize>>) {
        if k == 1 {
            out.push(a.to_vec());
            return;
        }
        heap(k - 1, a, out);
        for i in 0..k - 1 {
            if k.is_multiple_of(2) {
                a.swap(i, k - 1);
            } else {
                a.swap(0, k - 1);
            }
            heap(k - 1, a, out);
        }
    }
    if n == 0 {
        out.push(Vec::new());
    } else {
        heap(n, &mut cur, &mut out);
    }
    out
}

fn solve_raw_zip_middles(
    head: &FileProbe,
    middles: &[FileProbe],
    tail: &FileProbe,
) -> (Vec<FileProbe>, String) {
    if middles.is_empty() {
        let ord = vec![head.clone(), tail.clone()];
        let (ok, _) = verify_raw_zip_order(&ord, head.archive_offset);
        return (ord, if ok { "high" } else { "manual" }.to_string());
    }

    let chunk = head.size.saturating_sub(head.archive_offset);
    if !middles.is_empty() {
        let mut sorted = middles.to_vec();
        sorted.sort_by_key(natural_sort_key);
        let mut ord = Vec::with_capacity(middles.len() + 2);
        ord.push(head.clone());
        ord.extend(sorted);
        ord.push(tail.clone());
        if let Some(conf) = zip_order_confidence(&ord, head.archive_offset) {
            return (ord, conf.to_string());
        }
    }
    if let (Some(cd_off), Some(cd_size)) = (tail.eocd_cd_offset, tail.eocd_cd_size) {
        let total_virtual = chunk * (1 + middles.len() as u64) + tail.size;
        let tail_start = total_virtual.saturating_sub(tail.size);
        if cd_off >= tail_start && cd_size <= 64 * 1024 * 1024 {
            if let Ok(mut tfh) = File::open(long_path(&tail.path)) {
                let mut cd = vec![0u8; cd_size as usize];
                if tfh.seek(SeekFrom::Start(cd_off - tail_start)).is_ok()
                    && tfh.read_exact(&mut cd).is_ok()
                {
                    let mut pins: HashMap<usize, Vec<(u64, Vec<u8>)>> = HashMap::new();
                    for (lfh_off, nb, _) in parse_cd_entries(&cd) {
                        let slot = (lfh_off / chunk) as usize;
                        let inner = lfh_off % chunk;
                        let need = 30u64.saturating_add(nb.len() as u64);
                        if (1..=middles.len()).contains(&slot)
                            && inner.saturating_add(need) <= chunk
                        {
                            pins.entry(slot).or_default().push((inner, nb));
                        }
                    }
                    let mut assigned: HashMap<usize, FileProbe> = HashMap::new();
                    let mut used: HashSet<PathBuf> = HashSet::new();
                    for (slot, checks) in pins {
                        let mut hits = Vec::new();
                        for m in middles {
                            if used.contains(&m.path) {
                                continue;
                            }
                            if let Ok(mut mfh) = File::open(long_path(&m.path)) {
                                let all_ok = checks.iter().all(|(inner, nb)| {
                                    let mut hdr = vec![0u8; 30 + nb.len()];
                                    mfh.seek(SeekFrom::Start(*inner)).is_ok()
                                        && mfh.read_exact(&mut hdr).is_ok()
                                        && hdr.starts_with(LFH_SIG)
                                        && &hdr[30..] == nb.as_slice()
                                });
                                if all_ok {
                                    hits.push(m.clone());
                                }
                            }
                        }
                        if hits.len() == 1 {
                            used.insert(hits[0].path.clone());
                            assigned.insert(slot, hits.remove(0));
                        }
                    }
                    if assigned.len() == middles.len() {
                        let mut ord = Vec::with_capacity(middles.len() + 2);
                        ord.push(head.clone());
                        for i in 1..=middles.len() {
                            ord.push(assigned.remove(&i).unwrap());
                        }
                        ord.push(tail.clone());
                        if verify_raw_zip_order(&ord, head.archive_offset).0 {
                            return (ord, "high".to_string());
                        }
                    }
                }
            }
        }
    }

    if middles.len() <= 5 {
        let mut valid: Vec<Vec<FileProbe>> = Vec::new();
        for perm in permute_indices(middles.len()) {
            let mut cand = Vec::with_capacity(middles.len() + 2);
            cand.push(head.clone());
            for idx in perm {
                cand.push(middles[idx].clone());
            }
            cand.push(tail.clone());
            if verify_raw_zip_order(&cand, head.archive_offset).0 {
                valid.push(cand);
            }
        }
        if valid.len() == 1 {
            let only = valid.remove(0);
            if let Some(conf) = zip_order_confidence(&only, head.archive_offset) {
                return (only, conf.to_string());
            }
            return (only, "manual".to_string());
        }
        if valid.len() > 1 {
            let est_total: u64 = valid[0].iter().map(|p| p.size).sum();
            if est_total <= MAX_CRC_DISAMBIGUATE_BYTES {
                let mut crc_hits = Vec::new();
                let mut unchecked = 0usize;
                for cand in &valid {
                    match stream_crc(open_raw_stream(cand, head.archive_offset, false)) {
                        StreamCrc::Match => {
                            crc_hits.push(cand.clone());
                            if crc_hits.len() > 1 {
                                break;
                            }
                        }
                        StreamCrc::Unchecked => unchecked += 1,
                        StreamCrc::Mismatch => {}
                    }
                }
                if crc_hits.len() == 1 {
                    return (crc_hits.remove(0), "high".to_string());
                }
                if unchecked == valid.len() {
                    valid.sort_by_key(|o| o.iter().map(natural_sort_key).collect::<Vec<_>>());
                    let best = valid.remove(0);
                    if contiguous_numeric_names(&best) {
                        return (best, "high".to_string());
                    }
                    return (best, "manual".to_string());
                }
            } else {
                valid.sort_by_key(|o| o.iter().map(natural_sort_key).collect::<Vec<_>>());
                let best = valid.remove(0);
                if contiguous_numeric_names(&best) {
                    return (best, "high".to_string());
                }
                return (best, "manual".to_string());
            }
            valid.sort_by_key(|o| o.iter().map(natural_sort_key).collect::<Vec<_>>());
            return (valid.remove(0), "medium".to_string());
        }
    }

    let mut sorted = middles.to_vec();
    sorted.sort_by_key(natural_sort_key);
    let mut ord = vec![head.clone()];
    ord.extend(sorted);
    ord.push(tail.clone());
    (ord, "manual".to_string())
}

fn solve_spanned_zip_middles(
    head: &FileProbe,
    middles: &[FileProbe],
    tail: &FileProbe,
) -> (Vec<FileProbe>, String) {
    if middles.is_empty() {
        let ord = vec![head.clone(), tail.clone()];
        let (ok, _) = verify_spanned_zip_order(&ord, head.archive_offset);
        return (ord, if ok { "high" } else { "manual" }.to_string());
    }

    if tail.eocd_cd_start_disk == tail.eocd_disk_number {
        if let (Some(cd_off), Some(cd_size)) = (tail.eocd_cd_offset, tail.eocd_cd_size) {
            if cd_size <= 64 * 1024 * 1024 {
                if let Ok(mut tfh) = File::open(long_path(&tail.path)) {
                    let mut cd = vec![0u8; cd_size as usize];
                    if tfh.seek(SeekFrom::Start(cd_off)).is_ok() && tfh.read_exact(&mut cd).is_ok()
                    {
                        let mut pins: HashMap<usize, Vec<(u64, Vec<u8>)>> = HashMap::new();
                        for (lfh_off, nb, disk_idx) in parse_cd_entries(&cd) {
                            if (1..=middles.len()).contains(&disk_idx) {
                                pins.entry(disk_idx).or_default().push((lfh_off, nb));
                            }
                        }
                        let mut assigned: HashMap<usize, FileProbe> = HashMap::new();
                        let mut used: HashSet<PathBuf> = HashSet::new();
                        for (disk_idx, checks) in pins {
                            let mut hits = Vec::new();
                            for m in middles {
                                if used.contains(&m.path) {
                                    continue;
                                }
                                if let Ok(mut mfh) = File::open(long_path(&m.path)) {
                                    let all_ok = checks.iter().all(|(off, nb)| {
                                        let need = 30u64.saturating_add(nb.len() as u64);
                                        if off.saturating_add(need) > m.size {
                                            return false;
                                        }
                                        let mut hdr = vec![0u8; 30 + nb.len()];
                                        mfh.seek(SeekFrom::Start(*off)).is_ok()
                                            && mfh.read_exact(&mut hdr).is_ok()
                                            && hdr.starts_with(LFH_SIG)
                                            && &hdr[30..] == nb.as_slice()
                                    });
                                    if all_ok {
                                        hits.push(m.clone());
                                    }
                                }
                            }
                            if hits.len() == 1 {
                                used.insert(hits[0].path.clone());
                                assigned.insert(disk_idx, hits.remove(0));
                            }
                        }
                        if assigned.len() == middles.len() {
                            let mut ord = Vec::with_capacity(middles.len() + 2);
                            ord.push(head.clone());
                            for i in 1..=middles.len() {
                                ord.push(assigned.remove(&i).unwrap());
                            }
                            ord.push(tail.clone());
                            if verify_spanned_zip_order(&ord, head.archive_offset).0 {
                                return (ord, "high".to_string());
                            }
                        }
                    }
                }
            }
        }
    }

    if middles.len() <= 5 {
        let mut valid: Vec<Vec<FileProbe>> = Vec::new();
        for perm in permute_indices(middles.len()) {
            let mut cand = Vec::with_capacity(middles.len() + 2);
            cand.push(head.clone());
            for idx in perm {
                cand.push(middles[idx].clone());
            }
            cand.push(tail.clone());
            if verify_spanned_zip_order(&cand, head.archive_offset).0 {
                valid.push(cand);
            }
        }
        if valid.len() == 1 {
            return (valid.remove(0), "high".to_string());
        }
        if valid.len() > 1 {
            let est_total: u64 = valid[0].iter().map(|p| p.size).sum();
            if est_total <= MAX_CRC_DISAMBIGUATE_BYTES {
                let mut crc_hits = Vec::new();
                for cand in &valid {
                    if let Ok(s) = open_spanned_zip_stream(cand, head.archive_offset) {
                        if crc_valid_stream(s) {
                            crc_hits.push(cand.clone());
                            if crc_hits.len() > 1 {
                                break;
                            }
                        }
                    }
                }
                if crc_hits.len() == 1 {
                    return (crc_hits.remove(0), "high".to_string());
                }
            }
            valid.sort_by_key(|o| o.iter().map(natural_sort_key).collect::<Vec<_>>());
            return (valid.remove(0), "medium".to_string());
        }
    }

    let mut sorted = middles.to_vec();
    sorted.sort_by_key(natural_sort_key);
    let mut ord = vec![head.clone()];
    ord.extend(sorted);
    ord.push(tail.clone());
    (ord, "manual".to_string())
}

pub fn verify_job_part_order(job: &ArchiveJob, ordered: &[FileProbe]) -> (bool, usize) {
    let offset = ordered.first().map(|p| p.archive_offset).unwrap_or(0);
    if job.kind == "multi_disk" {
        return verify_spanned_zip_order(ordered, offset);
    }
    if job.kind == "raw_split" && job.archive_format.as_deref() == Some("zip") {
        return verify_raw_zip_order(ordered, offset);
    }
    if job.kind == "raw_split" && job.archive_format.as_deref() == Some("7z") {
        if let Some(exp) = ordered.first().and_then(|h| h.seven_zip_expected_total) {
            let total: u64 = ordered
                .iter()
                .enumerate()
                .map(|(i, p)| p.size.saturating_sub(if i == 0 { offset } else { 0 }))
                .sum();
            return (
                total == exp && verify_7z_tail_crc(ordered, offset),
                ordered.len(),
            );
        }
        return (false, 0);
    }
    (true, ordered.len())
}

fn solve_raw_zip_part_order(job: &ArchiveJob) -> (Vec<FileProbe>, String) {
    let mut head = job
        .parts
        .iter()
        .find(|p| p.detected_format.as_deref() == Some("zip"))
        .cloned();
    let mut tail = job.parts.iter().find(|p| p.has_zip_eocd).cloned();
    if head.is_none() {
        head = job.parts.first().cloned();
    }
    if tail.is_none() {
        tail = job.parts.last().cloned();
    }
    let (Some(h), Some(t)) = (head, tail) else {
        return (job.parts.clone(), "manual".to_string());
    };
    let middles: Vec<FileProbe> = job
        .parts
        .iter()
        .filter(|p| p.path != h.path && p.path != t.path)
        .cloned()
        .collect();
    solve_raw_zip_middles(&h, &middles, &t)
}

pub fn auto_solve_job_order(job: &ArchiveJob) -> (Vec<FileProbe>, String) {
    if job.parts.len() <= 1 {
        return (job.parts.clone(), "high".to_string());
    }
    if job.kind == "multi_disk" {
        let head = job
            .parts
            .iter()
            .find(|p| p.detected_format.as_deref() == Some("zip_spanned"))
            .or_else(|| job.parts.first())
            .cloned()
            .unwrap();
        let tail = job
            .parts
            .iter()
            .find(|p| p.has_zip_eocd)
            .or_else(|| job.parts.last())
            .cloned()
            .unwrap();
        let middles: Vec<FileProbe> = job
            .parts
            .iter()
            .filter(|p| p.path != head.path && p.path != tail.path)
            .cloned()
            .collect();
        return solve_spanned_zip_middles(&head, &middles, &tail);
    }
    if job.kind == "raw_split" && job.archive_format.as_deref() == Some("zip") {
        return solve_raw_zip_part_order(job);
    }
    if job.kind == "raw_split" && job.archive_format.as_deref() == Some("7z") {
        if let Some(head) = job
            .parts
            .iter()
            .find(|p| p.detected_format.as_deref() == Some("7z"))
            .cloned()
        {
            let rest: Vec<FileProbe> = job
                .parts
                .iter()
                .filter(|p| p.path != head.path)
                .cloned()
                .collect();
            if rest.len() <= 5 {
                for perm in permute_indices(rest.len()) {
                    let mut cand = vec![head.clone()];
                    for i in perm {
                        cand.push(rest[i].clone());
                    }
                    if verify_7z_tail_crc(&cand, head.archive_offset) {
                        return (cand, "high".to_string());
                    }
                }
            }
        }
    }
    let mut sorted = job.parts.clone();
    sorted.sort_by_key(|p| (p.rar_volume_number.unwrap_or(u32::MAX), natural_sort_key(p)));
    let (ok, _) = verify_job_part_order(job, &sorted);
    (sorted, if ok { "medium" } else { "manual" }.to_string())
}

fn make_title(parts: &[FileProbe]) -> String {
    parts
        .first()
        .and_then(|p| p.path.file_name())
        .and_then(|n| n.to_str())
        .unwrap_or("archive")
        .to_string()
}

fn rar_group_stem(path: &std::path::Path) -> String {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("archive")
        .to_ascii_lowercase();
    let mut stem = name.strip_suffix(".rar").unwrap_or(&name).to_string();
    if let Some(idx) = stem.rfind(".part") {
        let tail = &stem[idx + 5..];
        if !tail.is_empty() && tail.chars().all(|c| c.is_ascii_digit()) {
            stem.truncate(idx);
        }
    } else if let Some(idx) = stem.rfind('.') {
        let ext = &stem[idx + 1..];
        if ext.len() >= 2 && ext.starts_with('r') && ext[1..].chars().all(|c| c.is_ascii_digit()) {
            stem.truncate(idx);
        }
    }
    stem
}

#[allow(clippy::too_many_arguments)]
fn build_job(
    parts: Vec<FileProbe>,
    archive_format: Option<String>,
    archive_offset: u64,
    total_bytes: u64,
    expected_total_bytes: Option<u64>,
    kind: &str,
    missing_pk_prefix: bool,
    status: &str,
    status_message: UiMessage,
    order_confidence: &str,
    settings: &EngineSettings,
    depth: u32,
    parent_title: Option<String>,
) -> ArchiveJob {
    let backend = match archive_format.as_deref() {
        Some("zip") => "zip",
        Some("7z") => "sevenz_builtin",
        Some(_) => "7z",
        None => "none",
    };
    ArchiveJob {
        job_id: new_id("job"),
        title: make_title(&parts),
        parts,
        archive_format,
        archive_offset,
        total_bytes,
        expected_total_bytes,
        kind: kind.to_string(),
        missing_pk_prefix,
        status: status.to_string(),
        status_message,
        order_confidence: order_confidence.to_string(),
        header_encrypted: false,
        matched_password: None,
        matched_password_label: None,
        detected_encoding: "utf-8".to_string(),
        selected_encoding: settings.default_encoding.clone(),
        members: Vec::new(),
        warning_messages: Vec::new(),
        output_dir: None,
        created_paths: Vec::new(),
        progress: 0,
        depth,
        parent_title,
        backend: backend.to_string(),
        nested_reports: Vec::new(),
        followup_jobs: Vec::new(),
    }
}

struct Deferred7z {
    head: FileProbe,
    solved: Option<(Vec<FileProbe>, String)>,
}

pub(crate) fn zip_cd_end_matches(
    cd_off: u64,
    cd_size: u64,
    archive_offset: u64,
    anchor: u64,
    pk_bonus: u64,
) -> bool {
    let cd_end = cd_off.saturating_add(cd_size);
    let anchor_end = anchor.saturating_add(pk_bonus);
    cd_end == anchor_end || cd_end.saturating_add(archive_offset) == anchor_end
}

pub fn group_paths_into_jobs(
    paths: &[PathBuf],
    settings: &EngineSettings,
    depth: u32,
    parent_title: Option<String>,
) -> (Vec<ArchiveJob>, Vec<PathBuf>) {
    let mut seen_paths = HashSet::new();
    let mut unique = Vec::new();
    let mut dupes = Vec::new();

    for p in paths {
        if !p.is_file() {
            continue;
        }
        if let Ok(pr) = probe_file(p, settings) {
            if !seen_paths.insert(pr.path.clone()) {
                dupes.push(p.clone());
                continue;
            }
            unique.push(pr);
        }
    }

    let mut consumed: HashSet<PathBuf> = HashSet::new();
    let mut jobs = Vec::new();

    // 1. Standalone complete ZIP (including polyglots & missing-PK repaired archives)
    for pr in &unique {
        if pr.detected_format.as_deref() == Some("zip")
            && pr.has_zip_eocd
            && pr.eocd_disk_number == 0
        {
            if let (Some(cd_off), Some(cd_size), Some(eocd_off)) =
                (pr.eocd_cd_offset, pr.eocd_cd_size, pr.eocd_file_offset)
            {
                let pk_bonus = if pr.missing_pk_prefix { 2 } else { 0 };
                let anchor = pr.eocd_zip64_offset.unwrap_or(eocd_off);
                if zip_cd_end_matches(cd_off, cd_size, pr.archive_offset, anchor, pk_bonus) {
                    let kind = if pr.is_polyglot { "polyglot" } else { "single" };
                    consumed.insert(pr.path.clone());
                    jobs.push(build_job(
                        vec![pr.clone()],
                        Some("zip".to_string()),
                        pr.archive_offset,
                        pr.size,
                        Some(pr.size),
                        kind,
                        pr.missing_pk_prefix,
                        "ready",
                        UiMessage::default(),
                        "high",
                        settings,
                        depth,
                        parent_title.clone(),
                    ));
                }
            }
        }
    }

    // 2. Native multi-disk spanned ZIPs (PK\x07\x08; .z01/.z02/.zip even when renamed and when a middle disk begins on PK\x03\x04)
    let span_tails: Vec<FileProbe> = unique
        .iter()
        .filter(|pr| {
            !consumed.contains(&pr.path)
                && pr.has_zip_eocd
                && pr.eocd_disk_number > 0
                && matches!(pr.detected_format.as_deref(), None | Some("zip"))
        })
        .cloned()
        .collect();
    for tail in span_tails {
        if consumed.contains(&tail.path) {
            continue;
        }
        let head = unique
            .iter()
            .find(|h| {
                !consumed.contains(&h.path)
                    && h.path != tail.path
                    && h.detected_format.as_deref() == Some("zip_spanned")
            })
            .cloned();
        let Some(head) = head else { continue };
        let needed = (tail.eocd_disk_number as usize).saturating_sub(1);
        let chunk = head.size.saturating_sub(head.archive_offset);
        let pool_opaque: Vec<FileProbe> = unique
            .iter()
            .filter(|pr| {
                !consumed.contains(&pr.path)
                    && pr.path != head.path
                    && pr.path != tail.path
                    && pr.detected_format.is_none()
                    && !pr.has_zip_eocd
            })
            .cloned()
            .collect();
        let pool_all: Vec<FileProbe> = unique
            .iter()
            .filter(|pr| {
                !consumed.contains(&pr.path)
                    && pr.path != head.path
                    && pr.path != tail.path
                    && matches!(pr.detected_format.as_deref(), None | Some("zip"))
                    && !pr.has_zip_eocd
                    && !pr.is_polyglot
            })
            .cloned()
            .collect();

        let mut best: Option<(Vec<FileProbe>, String)> = None;
        for pool in [&pool_opaque, &pool_all] {
            let same_sz: Vec<FileProbe> =
                pool.iter().filter(|p| p.size == chunk).cloned().collect();
            let mut cands = if same_sz.len() >= needed {
                same_sz
            } else {
                pool.clone()
            };
            if cands.len() >= needed {
                cands.sort_by_key(natural_sort_key);
                let chosen = &cands[..needed];
                let (ord, conf) = solve_spanned_zip_middles(&head, chosen, &tail);
                let is_high = conf == "high";
                best = Some((ord, conf));
                if is_high {
                    break;
                }
            }
        }
        if let Some((ordered, conf)) = best {
            let total: u64 = ordered.iter().map(|p| p.size).sum();
            let status = if conf != "manual" {
                "ready"
            } else {
                "needs_order"
            };
            let detail = if conf != "manual" {
                UiMessage::default()
            } else {
                ui_msg("msg.needsOrder")
            };
            for p in &ordered {
                consumed.insert(p.path.clone());
            }
            jobs.push(build_job(
                ordered,
                Some("zip".to_string()),
                head.archive_offset,
                total,
                Some(total),
                "multi_disk",
                false,
                status,
                detail,
                &conf,
                settings,
                depth,
                parent_title.clone(),
            ));
        } else {
            let missing = needed.saturating_sub(pool_all.len());
            let mut parts = vec![head.clone()];
            parts.extend(pool_all);
            parts.push(tail.clone());
            let total: u64 = parts.iter().map(|p| p.size).sum();
            for p in &parts {
                consumed.insert(p.path.clone());
            }
            jobs.push(build_job(
                parts,
                Some("zip".to_string()),
                head.archive_offset,
                total,
                None,
                "multi_disk",
                false,
                "incomplete",
                ui_msg("msg.missingParts").var("count", missing),
                "incomplete",
                settings,
                depth,
                parent_title.clone(),
            ));
        }
    }

    // 3. Raw byte-split ZIPs (.zip.001/.002/.003 even with scrambled extensions and names)
    let zip_heads: Vec<FileProbe> = unique
        .iter()
        .filter(|pr| {
            !consumed.contains(&pr.path)
                && pr.detected_format.as_deref() == Some("zip")
                && !pr.has_zip_eocd
        })
        .cloned()
        .collect();
    for head in zip_heads {
        if consumed.contains(&head.path) {
            continue;
        }
        let chunk = head.size.saturating_sub(head.archive_offset);
        if chunk == 0 {
            continue;
        }
        let mut matched: Option<(FileProbe, u64)> = None;
        for tail in &unique {
            if consumed.contains(&tail.path)
                || tail.path == head.path
                || !tail.has_zip_eocd
                || tail.eocd_disk_number != 0
                || !(matches!(tail.detected_format.as_deref(), None | Some("zip"))
                    || (tail.is_polyglot && tail.cover_format.is_none()))
            {
                continue;
            }
            if let (Some(cd_off), Some(cd_size), Some(eocd_off)) = (
                tail.eocd_cd_offset,
                tail.eocd_cd_size,
                tail.eocd_file_offset,
            ) {
                let eocd_anchor = tail.eocd_zip64_offset.unwrap_or(eocd_off);
                let cand_total = cd_off
                    .saturating_add(cd_size)
                    .saturating_add(tail.size.saturating_sub(eocd_anchor));
                if cand_total > tail.size && (cand_total - tail.size) % chunk == 0 {
                    matched = Some((tail.clone(), cand_total));
                    break;
                }
            }
        }
        if let Some((tail, expected)) = matched {
            let needed = ((expected - tail.size) / chunk) as usize - 1;
            let middles_opaque: Vec<FileProbe> = unique
                .iter()
                .filter(|pr| {
                    !consumed.contains(&pr.path)
                        && pr.path != head.path
                        && pr.path != tail.path
                        && pr.detected_format.is_none()
                        && !pr.has_zip_eocd
                        && pr.size == chunk
                })
                .cloned()
                .collect();
            let mut middles = if middles_opaque.len() >= needed {
                middles_opaque
            } else {
                unique
                    .iter()
                    .filter(|pr| {
                        !consumed.contains(&pr.path)
                            && pr.path != head.path
                            && pr.path != tail.path
                            && matches!(pr.detected_format.as_deref(), None | Some("zip"))
                            && !pr.has_zip_eocd
                            && pr.size == chunk
                    })
                    .cloned()
                    .collect::<Vec<_>>()
            };
            if middles.len() < needed {
                for pr in &unique {
                    if consumed.contains(&pr.path)
                        || pr.path == head.path
                        || pr.path == tail.path
                        || middles.iter().any(|m| m.path == pr.path)
                    {
                        continue;
                    }
                    let embedded_7z = pr.detected_format.as_deref() == Some("7z")
                        && !pr.is_polyglot
                        && !pr.has_zip_eocd
                        && pr.size == chunk;
                    if embedded_7z
                        || (pr.is_polyglot
                            && pr.cover_format.is_none()
                            && !pr.has_zip_eocd
                            && pr.size == chunk)
                    {
                        middles.push(pr.clone());
                    }
                }
            }
            if middles.len() >= needed {
                let (ordered, conf) = solve_raw_zip_middles(&head, &middles[..needed], &tail);
                let total: u64 = ordered.iter().map(|p| p.size).sum();
                let status = if conf != "manual" {
                    "ready"
                } else {
                    "needs_order"
                };
                let detail = if conf != "manual" {
                    UiMessage::default()
                } else {
                    ui_msg("msg.needsOrder")
                };
                for p in &ordered {
                    consumed.insert(p.path.clone());
                }
                jobs.push(build_job(
                    ordered,
                    Some("zip".to_string()),
                    head.archive_offset,
                    total,
                    Some(expected),
                    "raw_split",
                    false,
                    status,
                    detail,
                    &conf,
                    settings,
                    depth,
                    parent_title.clone(),
                ));
            } else {
                let missing = needed - middles.len();
                let mut parts = vec![head.clone()];
                parts.extend(middles);
                parts.push(tail);
                let total: u64 = parts.iter().map(|p| p.size).sum();
                for p in &parts {
                    consumed.insert(p.path.clone());
                }
                jobs.push(build_job(
                    parts,
                    Some("zip".to_string()),
                    head.archive_offset,
                    total,
                    Some(expected),
                    "raw_split",
                    false,
                    "incomplete",
                    ui_msg("msg.missingParts").var("count", missing),
                    "incomplete",
                    settings,
                    depth,
                    parent_title.clone(),
                ));
            }
        }
    }

    // 4. Raw byte-split 7z validated by 32-byte Start Header expected total size + trailing NextHeader CRC-32.
    // A middle slice that itself starts with a 7z header is not consumed until every
    // candidate head has had a chance to assemble a CRC-proven set.
    let mut sz_heads: Vec<FileProbe> = unique
        .iter()
        .filter(|pr| {
            !consumed.contains(&pr.path)
                && pr.detected_format.as_deref() == Some("7z")
                && pr
                    .seven_zip_expected_total
                    .is_some_and(|exp| exp > pr.size.saturating_sub(pr.archive_offset))
        })
        .cloned()
        .collect();
    sz_heads.sort_by(|a, b| {
        b.seven_zip_expected_total
            .cmp(&a.seven_zip_expected_total)
            .then_with(|| natural_sort_key(a).cmp(&natural_sort_key(b)))
    });
    let mut deferred_7z: Vec<Deferred7z> = Vec::new();
    for head in sz_heads {
        if consumed.contains(&head.path) {
            continue;
        }
        let chunk = head.size.saturating_sub(head.archive_offset);
        let expected = head.seven_zip_expected_total.unwrap();
        if chunk == 0 {
            continue;
        }
        let rem_bytes = expected - chunk;
        let full_middles = ((rem_bytes - 1) / chunk) as usize;
        let tail_size = rem_bytes - (full_middles as u64) * chunk;
        let opaque: Vec<FileProbe> = unique
            .iter()
            .filter(|pr| {
                !consumed.contains(&pr.path)
                    && pr.path != head.path
                    && !pr.has_zip_eocd
                    && (pr.detected_format.is_none()
                        || (pr.detected_format.as_deref() == Some("7z") && !pr.is_polyglot))
            })
            .cloned()
            .collect();
        let mut middles: Vec<FileProbe> =
            opaque.iter().filter(|p| p.size == chunk).cloned().collect();
        let mut tails: Vec<FileProbe> = opaque
            .iter()
            .filter(|p| p.size == tail_size)
            .cloned()
            .collect();
        let need_middles = if tail_size == chunk {
            full_middles + 1
        } else {
            full_middles
        };
        if middles.len() < need_middles || (tail_size != chunk && tails.is_empty()) {
            for pr in &unique {
                if consumed.contains(&pr.path)
                    || pr.path == head.path
                    || !(pr.is_polyglot && pr.cover_format.is_none())
                {
                    continue;
                }
                if pr.size == chunk && middles.iter().all(|m| m.path != pr.path) {
                    middles.push(pr.clone());
                } else if pr.size == tail_size && tails.iter().all(|m| m.path != pr.path) {
                    tails.push(pr.clone());
                }
            }
        }

        let mut solved: Option<(Vec<FileProbe>, String)> = None;
        if tail_size == chunk {
            let need = full_middles + 1;
            if middles.len() >= need {
                let mut slice: Vec<FileProbe> = middles[..need].to_vec();
                slice.sort_by_key(natural_sort_key);
                let mut natural = vec![head.clone()];
                natural.extend(slice.iter().cloned());
                if verify_7z_tail_crc(&natural, head.archive_offset) {
                    solved = Some((natural.clone(), "high".to_string()));
                }
                if solved.is_none() && need <= 5 {
                    for perm in permute_indices(need) {
                        let mut cand = vec![head.clone()];
                        for i in perm {
                            cand.push(slice[i].clone());
                        }
                        if verify_7z_tail_crc(&cand, head.archive_offset) {
                            solved = Some((cand, "high".to_string()));
                            break;
                        }
                    }
                }
                if solved.is_none() {
                    solved = Some((natural, "medium".to_string()));
                }
            }
        } else if middles.len() >= full_middles && !tails.is_empty() {
            let mut mid_sorted: Vec<FileProbe> = middles[..full_middles].to_vec();
            mid_sorted.sort_by_key(natural_sort_key);
            let mut tails_sorted = tails.clone();
            tails_sorted.sort_by_key(natural_sort_key);
            let mut natural = vec![head.clone()];
            natural.extend(mid_sorted.iter().cloned());
            natural.push(tails_sorted[0].clone());
            if verify_7z_tail_crc(&natural, head.archive_offset) {
                solved = Some((natural.clone(), "high".to_string()));
            }
            if solved.is_none() && full_middles <= 5 {
                let mid_slice = &middles[..full_middles];
                for t in &tails {
                    for perm in permute_indices(full_middles) {
                        let mut cand = vec![head.clone()];
                        for i in perm {
                            cand.push(mid_slice[i].clone());
                        }
                        cand.push(t.clone());
                        if verify_7z_tail_crc(&cand, head.archive_offset) {
                            solved = Some((cand, "high".to_string()));
                            break;
                        }
                    }
                    if solved.is_some() {
                        break;
                    }
                }
            }
            if solved.is_none() {
                solved = Some((natural, "medium".to_string()));
            }
        }

        if let Some((ordered, conf)) = solved {
            if conf == "high" {
                let total: u64 = ordered.iter().map(|p| p.size).sum();
                for p in &ordered {
                    consumed.insert(p.path.clone());
                }
                jobs.push(build_job(
                    ordered,
                    Some("7z".to_string()),
                    head.archive_offset,
                    total,
                    Some(expected),
                    "raw_split",
                    false,
                    "ready",
                    UiMessage::default(),
                    "high",
                    settings,
                    depth,
                    parent_title.clone(),
                ));
            } else {
                deferred_7z.push(Deferred7z {
                    head: head.clone(),
                    solved: Some((ordered, conf)),
                });
            }
        } else {
            deferred_7z.push(Deferred7z {
                head: head.clone(),
                solved: None,
            });
        }
    }
    for Deferred7z { head, solved } in deferred_7z {
        if consumed.contains(&head.path) {
            continue;
        }
        let expected = head.seven_zip_expected_total.unwrap_or(head.size);
        match solved {
            Some((ordered, conf))
                if ordered
                    .iter()
                    .all(|p| p.path == head.path || !consumed.contains(&p.path)) =>
            {
                let total: u64 = ordered.iter().map(|p| p.size).sum();
                for p in &ordered {
                    consumed.insert(p.path.clone());
                }
                jobs.push(build_job(
                    ordered,
                    Some("7z".to_string()),
                    head.archive_offset,
                    total,
                    Some(expected),
                    "raw_split",
                    false,
                    "needs_order",
                    ui_msg("msg.needsOrder"),
                    &conf,
                    settings,
                    depth,
                    parent_title.clone(),
                ));
            }
            _ => {
                consumed.insert(head.path.clone());
                jobs.push(build_job(
                    vec![head.clone()],
                    Some("7z".to_string()),
                    head.archive_offset,
                    head.size,
                    Some(expected),
                    "raw_split",
                    false,
                    "incomplete",
                    ui_msg("msg.missingPartsUnknown"),
                    "incomplete",
                    settings,
                    depth,
                    parent_title.clone(),
                ));
            }
        }
    }

    let rar_vols: Vec<FileProbe> = unique
        .iter()
        .filter(|pr| {
            !consumed.contains(&pr.path)
                && matches!(pr.detected_format.as_deref(), Some("rar4" | "rar5"))
                && pr.rar_is_volume
        })
        .cloned()
        .collect();
    let mut rar_groups: std::collections::BTreeMap<String, Vec<FileProbe>> =
        std::collections::BTreeMap::new();
    for pr in rar_vols {
        rar_groups
            .entry(rar_group_stem(&pr.path))
            .or_default()
            .push(pr);
    }
    for mut vols in rar_groups.into_values() {
        vols.sort_by_key(|p| (p.rar_volume_number.unwrap_or(u32::MAX), natural_sort_key(p)));
        let fmt = vols[0].detected_format.clone();
        let off = vols[0].archive_offset;
        let total: u64 = vols.iter().map(|p| p.size).sum();
        let has_nums = vols.iter().all(|p| p.rar_volume_number.is_some());
        let complete = vols.len() >= 2;
        for p in &vols {
            consumed.insert(p.path.clone());
        }
        jobs.push(build_job(
            vols,
            fmt,
            off,
            total,
            if complete { Some(total) } else { None },
            "rar_volume",
            false,
            if complete { "ready" } else { "incomplete" },
            if complete {
                UiMessage::default()
            } else {
                ui_msg("msg.missingPartsUnknown")
            },
            if !complete {
                "incomplete"
            } else if has_nums {
                "high"
            } else {
                "medium"
            },
            settings,
            depth,
            parent_title.clone(),
        ));
    }

    // 6. Remaining standalone archives, orphan split fragments, or skipped non-archives
    for pr in unique {
        if consumed.contains(&pr.path) {
            continue;
        }
        if let Some(fmt) = pr.detected_format.clone() {
            if fmt == "zip" && !pr.has_zip_eocd {
                jobs.push(build_job(
                    vec![pr.clone()],
                    Some("zip".to_string()),
                    pr.archive_offset,
                    pr.size,
                    None,
                    "raw_split",
                    false,
                    "incomplete",
                    ui_msg("msg.missingPartsUnknown"),
                    "incomplete",
                    settings,
                    depth,
                    parent_title.clone(),
                ));
            } else if fmt == "zip_spanned" {
                jobs.push(build_job(
                    vec![pr.clone()],
                    Some("zip".to_string()),
                    pr.archive_offset,
                    pr.size,
                    None,
                    "multi_disk",
                    false,
                    "incomplete",
                    ui_msg("msg.missingPartsUnknown"),
                    "incomplete",
                    settings,
                    depth,
                    parent_title.clone(),
                ));
            } else {
                let kind = if pr.is_polyglot { "polyglot" } else { "single" };
                jobs.push(build_job(
                    vec![pr.clone()],
                    Some(fmt),
                    pr.archive_offset,
                    pr.size,
                    Some(pr.size),
                    kind,
                    false,
                    "ready",
                    UiMessage::default(),
                    "high",
                    settings,
                    depth,
                    parent_title.clone(),
                ));
            }
        } else if pr.has_zip_eocd {
            jobs.push(build_job(
                vec![pr.clone()],
                Some("zip".to_string()),
                0,
                pr.size,
                None,
                if pr.eocd_disk_number > 0 {
                    "multi_disk"
                } else {
                    "raw_split"
                },
                false,
                "incomplete",
                ui_msg("msg.missingPartsUnknown"),
                "incomplete",
                settings,
                depth,
                parent_title.clone(),
            ));
        } else {
            let detail = ui_msg("msg.notArchive");
            jobs.push(build_job(
                vec![pr.clone()],
                None,
                0,
                pr.size,
                None,
                "skipped",
                false,
                "skipped",
                detail,
                "high",
                settings,
                depth,
                parent_title.clone(),
            ));
        }
    }

    (jobs, dupes)
}
