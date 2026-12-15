use crate::models::{EngineSettings, FileProbe};
use crate::win32::{long_path, read_zone_identifier};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::time::UNIX_EPOCH;

const SNIFF_HEADER: usize = 512;
const SNIFF_TAIL: usize = 65557;
const SNIFF_OVERLAP: usize = 8;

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
    pub disk_entries: u64,
    pub total_entries: u64,
    pub cd_size: u64,
    pub cd_offset: u64,
    pub needs_zip64: bool,
    pub zip64_eocd_offset: Option<u64>,
}

fn find_subslice(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || from >= hay.len() || needle.len() > hay.len() - from {
        return None;
    }
    memchr::memmem::find(&hay[from..], needle).map(|i| from + i)
}

fn rfind_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > hay.len() {
        return None;
    }
    memchr::memmem::rfind(hay, needle)
}

fn header_matches_direct(head: &[u8]) -> bool {
    DIRECT_SIGS
        .iter()
        .any(|&(_, off, sig)| head.len() >= off + sig.len() && &head[off..off + sig.len()] == sig)
}

fn looks_like_cover(head: &[u8]) -> bool {
    head.starts_with(&[0xFF, 0xD8, 0xFF])
        || head.starts_with(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])
        || (head.len() >= 8 && &head[4..8] == b"ftyp")
        || head.starts_with(b"%PDF-")
        || head.starts_with(b"GIF8")
        || (head.len() >= 12 && &head[0..4] == b"RIFF" && &head[8..12] == b"WEBP")
}

fn sig_in(hay: &[u8], needles: &[&[u8]]) -> bool {
    needles
        .iter()
        .any(|needle| memchr::memmem::find(hay, needle).is_some())
}

/// Bytes already being written, sniffed for a nested archive without a second pass.
///
/// A file is a candidate when its header, its EOCD tail, or a signature inside
/// the polyglot window could start a job. Cover-less bodies do not search
/// signatures that cannot match (`zip` without an EOCD, spanned zip, RAR).
pub struct ExtractSniff {
    header: [u8; SNIFF_HEADER],
    header_len: usize,
    tail: Vec<u8>,
    seen: u64,
    expected: u64,
    max_scan: u64,
    /// Bytes from the start of the file that `scan_window` actually examined.
    scanned: u64,
    cover: bool,
    cover_known: bool,
    hit: bool,
    overlap: [u8; SNIFF_OVERLAP],
    overlap_len: usize,
}

impl ExtractSniff {
    pub fn new(max_scan: u64, expected_size: u64) -> Self {
        Self {
            header: [0; SNIFF_HEADER],
            header_len: 0,
            tail: Vec::new(),
            seen: 0,
            expected: expected_size,
            max_scan,
            scanned: 0,
            cover: false,
            cover_known: false,
            hit: false,
            overlap: [0; SNIFF_OVERLAP],
            overlap_len: 0,
        }
    }

    pub fn push(&mut self, buf: &[u8]) {
        if buf.is_empty() {
            return;
        }
        if self.header_len < SNIFF_HEADER {
            let n = (SNIFF_HEADER - self.header_len).min(buf.len());
            self.header[self.header_len..self.header_len + n].copy_from_slice(&buf[..n]);
            self.header_len += n;
        }
        if !self.cover_known && self.header_len >= 8 {
            let header = &self.header[..self.header_len];
            let wait_for_riff = header.starts_with(b"RIFF") && self.header_len < 12;
            if !wait_for_riff {
                self.cover = looks_like_cover(header);
                self.cover_known = true;
            }
        }
        self.note_tail(buf);
        self.scan_window(buf);
        self.seen = self.seen.saturating_add(buf.len() as u64);
    }

    pub fn is_candidate(&self) -> bool {
        self.hit
            || header_matches_direct(&self.header[..self.header_len])
            || parse_eocd_tail(&self.tail, 0).is_some()
    }

    /// True only when this file cannot still hide an archive `probe_file` would open.
    ///
    /// A file larger than the prefix actually searched stays a candidate, unless it
    /// is not a cover and that prefix already includes the same window `probe_file`
    /// scans (from offset 1, `max_scan` bytes). Cover bytes past the window can
    /// still hold a signature after the trailer, so they are not proven plain.
    pub fn proven_plain(&self) -> bool {
        if self.is_candidate() {
            return false;
        }
        if self.expected == 0 {
            return true;
        }
        let limit = self.scan_limit();
        if self.expected <= limit && self.scanned >= self.expected {
            return true;
        }
        if self.cover_known && !self.cover {
            let probe_end = self.max_scan.saturating_add(1).min(self.expected);
            return self.scanned >= probe_end;
        }
        false
    }

    /// `probe_file` starts a cover-less search at offset 1 and reads `max_scan`
    /// bytes, so the byte at `max_scan` is inside its window.
    fn scan_limit(&self) -> u64 {
        self.max_scan.saturating_add(1)
    }

    fn note_tail(&mut self, buf: &[u8]) {
        let tail_start = self.expected.saturating_sub(SNIFF_TAIL as u64);
        let end = self.seen.saturating_add(buf.len() as u64);
        if end <= tail_start {
            return;
        }
        let skip = tail_start.saturating_sub(self.seen) as usize;
        if skip >= buf.len() {
            return;
        }
        self.tail.extend_from_slice(&buf[skip..]);
        if self.tail.len() > SNIFF_TAIL {
            let drop_n = self.tail.len() - SNIFF_TAIL;
            self.tail.drain(..drop_n);
        }
    }

    fn scan_window(&mut self, buf: &[u8]) {
        let limit_end = self.scan_limit();
        if self.hit || self.seen >= limit_end {
            return;
        }
        let limit = (limit_end - self.seen) as usize;
        let scan = &buf[..buf.len().min(limit)];
        if scan.is_empty() {
            return;
        }
        let needles = self.body_needles();
        if self.overlap_len > 0 {
            let mut bridge = [0u8; SNIFF_OVERLAP * 2];
            let n = self.overlap_len.min(SNIFF_OVERLAP - 1);
            bridge[..n].copy_from_slice(&self.overlap[..n]);
            let take = scan.len().min(SNIFF_OVERLAP);
            bridge[n..n + take].copy_from_slice(&scan[..take]);
            if sig_in(&bridge[..n + take], needles) {
                self.hit = true;
            }
        }
        if !self.hit && sig_in(scan, needles) {
            self.hit = true;
        }
        self.remember_tail(scan);
        self.scanned = self.seen + scan.len() as u64;
    }

    /// Keep the last `SNIFF_OVERLAP - 1` bytes of the previous tail plus this chunk.
    fn remember_tail(&mut self, scan: &[u8]) {
        let keep = SNIFF_OVERLAP - 1;
        if scan.len() >= keep {
            self.overlap[..keep].copy_from_slice(&scan[scan.len() - keep..]);
            self.overlap_len = keep;
            return;
        }
        let need_old = keep - scan.len();
        if self.overlap_len >= need_old {
            let start = self.overlap_len - need_old;
            let mut tmp = [0u8; SNIFF_OVERLAP];
            tmp[..need_old].copy_from_slice(&self.overlap[start..self.overlap_len]);
            tmp[need_old..keep].copy_from_slice(scan);
            self.overlap[..keep].copy_from_slice(&tmp[..keep]);
            self.overlap_len = keep;
        } else {
            let n = self.overlap_len;
            self.overlap[n..n + scan.len()].copy_from_slice(scan);
            self.overlap_len = n + scan.len();
        }
    }

    fn body_needles(&self) -> &'static [&'static [u8]] {
        const PLAIN: &[&[u8]] = &[SEVEN_Z_SIG];
        const COVER: &[&[u8]] = &[
            SEVEN_Z_SIG,
            LFH_SIG,
            ZIP_EMPTY_SIG,
            ZIP_SPANNED_SIG,
            RAR5_SIG,
            RAR4_SIG,
        ];
        if self.cover {
            COVER
        } else {
            PLAIN
        }
    }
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
                let disk_number = u16::from_le_bytes([tail[pos + 4], tail[pos + 5]]) as u32;
                let cd_start_disk = u16::from_le_bytes([tail[pos + 6], tail[pos + 7]]) as u32;
                let disk_entries = u16::from_le_bytes([tail[pos + 8], tail[pos + 9]]) as u64;
                let total_entries = u16::from_le_bytes([tail[pos + 10], tail[pos + 11]]) as u64;
                let cd_size = u32::from_le_bytes([
                    tail[pos + 12],
                    tail[pos + 13],
                    tail[pos + 14],
                    tail[pos + 15],
                ]) as u64;
                let cd_offset = u32::from_le_bytes([
                    tail[pos + 16],
                    tail[pos + 17],
                    tail[pos + 18],
                    tail[pos + 19],
                ]) as u64;
                let needs_zip64 = cd_size == 0xFFFF_FFFF
                    || cd_offset == 0xFFFF_FFFF
                    || disk_number == 0xFFFF
                    || cd_start_disk == 0xFFFF
                    || disk_entries == 0xFFFF
                    || total_entries == 0xFFFF;
                return Some(EocdInfo {
                    file_offset: tail_start + pos as u64,
                    disk_number,
                    cd_start_disk,
                    disk_entries,
                    total_entries,
                    cd_size,
                    cd_offset,
                    needs_zip64,
                    zip64_eocd_offset: None,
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

const ZIP64_EOCD_SIG: &[u8] = b"PK\x06\x06";
const ZIP64_LOC_SIG: &[u8] = b"PK\x06\x07";

/// Resolve a ZIP64 locator sitting 20 bytes before the classic EOCD, before any
/// `cd_offset + cd_size` equality test. The contiguous zip 9.9 trailer
/// (56-byte record, 20-byte locator, classic EOCD) is read at a physical
/// offset and does not wait on `archive_offset`.
pub fn resolve_zip64_eocd(
    fh: &mut File,
    mut eocd: EocdInfo,
    archive_offset: u64,
    missing_pk_prefix: bool,
) -> EocdInfo {
    if !eocd.needs_zip64 {
        return eocd;
    }
    let pk_bonus = if missing_pk_prefix { 2u64 } else { 0 };
    if eocd.file_offset >= 20 {
        let loc = read_at(fh, eocd.file_offset - 20, 20);
        if loc.len() == 20 && loc.starts_with(ZIP64_LOC_SIG) {
            let rel = u64::from_le_bytes(loc[8..16].try_into().unwrap());
            let mapped = archive_offset.saturating_add(rel).saturating_sub(pk_bonus);
            if apply_zip64_record(fh, &mut eocd, mapped) {
                return eocd;
            }
        }
    }
    let contiguous = eocd.file_offset.saturating_sub(76);
    if eocd.file_offset >= 76 && apply_zip64_record(fh, &mut eocd, contiguous) {
        return eocd;
    }
    if eocd.file_offset >= 56 {
        let window_start = eocd.file_offset.saturating_sub(256);
        let window = read_at(fh, window_start, (eocd.file_offset - window_start) as usize);
        if let Some(rel) = rfind_subslice(&window, ZIP64_EOCD_SIG) {
            let at = window_start + rel as u64;
            if at + 56 <= eocd.file_offset && apply_zip64_record(fh, &mut eocd, at) {
                return eocd;
            }
        }
    }
    eocd
}

fn apply_zip64_record(fh: &mut File, eocd: &mut EocdInfo, at: u64) -> bool {
    let rec = read_at(fh, at, 56);
    if rec.len() < 56 || !rec.starts_with(ZIP64_EOCD_SIG) {
        return false;
    }
    eocd.disk_number = u32::from_le_bytes(rec[16..20].try_into().unwrap());
    eocd.cd_start_disk = u32::from_le_bytes(rec[20..24].try_into().unwrap());
    eocd.disk_entries = u64::from_le_bytes(rec[24..32].try_into().unwrap());
    eocd.total_entries = u64::from_le_bytes(rec[32..40].try_into().unwrap());
    eocd.cd_size = u64::from_le_bytes(rec[40..48].try_into().unwrap());
    eocd.cd_offset = u64::from_le_bytes(rec[48..56].try_into().unwrap());
    eocd.zip64_eocd_offset = Some(at);
    eocd.needs_zip64 = false;
    true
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

/// Any top-level box with `bsize == 0` runs to EOF, so a following archive is unreachable.
pub fn mp4_has_unbounded_box(fh: &mut File, size: u64) -> bool {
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
        let bsize32 = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        if bsize32 == 0 {
            return true;
        }
        let mut bsize = bsize32 as u64;
        if bsize == 1 && hdr.len() == 16 {
            bsize = u64::from_be_bytes(hdr[8..16].try_into().unwrap());
        }
        if bsize < 8 || pos.saturating_add(bsize) > size {
            break;
        }
        pos += bsize;
        boxes += 1;
    }
    false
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

pub fn rar5_header_encrypted(head: &[u8]) -> bool {
    if head.len() < 16 || !head.starts_with(RAR5_SIG) {
        return false;
    }
    let Some((_hsize, p1)) = read_vint(head, 12) else {
        return false;
    };
    matches!(read_vint(head, p1), Some((4, _)))
}

pub fn rar_volume_number_from_name(path: &Path) -> Option<u32> {
    let name = path.file_name()?.to_str()?.to_ascii_lowercase();
    let stem = name.strip_suffix(".rar").unwrap_or(&name);
    if let Some(idx) = stem.rfind(".part") {
        let tail = &stem[idx + 5..];
        if !tail.is_empty() && tail.chars().all(|c| c.is_ascii_digit()) {
            return tail.parse().ok();
        }
    }
    if let Some(idx) = stem.rfind('.') {
        let ext = &stem[idx + 1..];
        if ext.len() >= 2 && ext.starts_with('r') && ext[1..].chars().all(|c| c.is_ascii_digit()) {
            let n: u32 = ext[1..].parse().ok()?;
            return Some(n.saturating_add(2));
        }
    }
    None
}

fn walk_webp_trailer(fh: &mut File, size: u64) -> u64 {
    let head = read_at(fh, 0, 12);
    if head.len() < 12 || &head[0..4] != b"RIFF" || &head[8..12] != b"WEBP" {
        return 12;
    }
    let declared = 8u64.saturating_add(u32::from_le_bytes(head[4..8].try_into().unwrap()) as u64);
    if declared >= 12 && declared <= size {
        declared
    } else {
        12
    }
}

fn walk_jpeg_trailer(fh: &mut File, size: u64) -> u64 {
    let mut pos = 2u64;
    let mut markers = 0u32;
    while pos + 1 < size && markers < 8192 {
        let buf = read_at(fh, pos, 4);
        if buf.len() < 2 || buf[0] != 0xFF {
            return 2;
        }
        let mut i = 0usize;
        while i < buf.len() && buf[i] == 0xFF {
            i += 1;
        }
        if i >= buf.len() {
            pos += i as u64;
            continue;
        }
        let marker = buf[i];
        let marker_at = pos + i as u64;
        pos = marker_at + 1;
        markers += 1;
        if marker == 0xD9 {
            return pos;
        }
        if marker == 0x00 || marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
            continue;
        }
        if marker == 0xDA {
            return walk_jpeg_entropy(fh, pos, size);
        }
        let lenb = read_at(fh, pos, 2);
        if lenb.len() < 2 {
            return 2;
        }
        let seglen = u16::from_be_bytes([lenb[0], lenb[1]]) as u64;
        if seglen < 2 || pos.saturating_add(seglen) > size {
            return 2;
        }
        pos = pos.saturating_add(seglen);
    }
    2
}

fn walk_jpeg_entropy(fh: &mut File, mut pos: u64, size: u64) -> u64 {
    while pos + 1 < size {
        let buf = read_at(fh, pos, 64 * 1024);
        if buf.is_empty() {
            break;
        }
        let mut i = 0usize;
        while i + 1 < buf.len() {
            if buf[i] != 0xFF {
                i += 1;
                continue;
            }
            let mut j = i;
            while j < buf.len() && buf[j] == 0xFF {
                j += 1;
            }
            if j >= buf.len() {
                let next = pos + (j.saturating_sub(1).max(i) as u64);
                pos = if next > pos { next } else { pos + 1 };
                break;
            }
            let marker = buf[j];
            if marker == 0x00 || marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
                i = j + 1;
                continue;
            }
            if marker == 0xD9 {
                return pos + j as u64 + 1;
            }
            i = j + 1;
        }
        if i + 1 >= buf.len() {
            let step = buf.len().saturating_sub(1).max(1) as u64;
            pos = pos.saturating_add(step);
        }
    }
    2
}

fn walk_gif_trailer(fh: &mut File, size: u64) -> u64 {
    if size < 13 {
        return 6;
    }
    let lsd = read_at(fh, 6, 7);
    if lsd.len() < 7 {
        return 6;
    }
    let packed = lsd[4];
    let mut pos = 13u64;
    if packed & 0x80 != 0 {
        let n = 1u64 << ((packed & 0x07) + 1);
        pos = pos.saturating_add(n.saturating_mul(3));
    }
    let mut steps = 0u32;
    while pos < size && steps < 8192 {
        let b = read_at(fh, pos, 1);
        if b.is_empty() {
            return 6;
        }
        steps += 1;
        match b[0] {
            0x3B => return pos + 1,
            0x2C => {
                let desc = read_at(fh, pos, 10);
                if desc.len() < 10 {
                    return 6;
                }
                pos += 10;
                if desc[9] & 0x80 != 0 {
                    let n = 1u64 << ((desc[9] & 0x07) + 1);
                    pos = pos.saturating_add(n.saturating_mul(3));
                }
                pos += 1;
                if !skip_gif_subblocks(fh, &mut pos, size) {
                    return 6;
                }
            }
            0x21 => {
                pos += 2;
                if !skip_gif_subblocks(fh, &mut pos, size) {
                    return 6;
                }
            }
            _ => return 6,
        }
    }
    6
}

fn skip_gif_subblocks(fh: &mut File, pos: &mut u64, size: u64) -> bool {
    for _ in 0..4096 {
        if *pos >= size {
            return false;
        }
        let lenb = read_at(fh, *pos, 1);
        if lenb.is_empty() {
            return false;
        }
        let n = lenb[0] as u64;
        *pos += 1;
        if n == 0 {
            return true;
        }
        *pos = pos.saturating_add(n);
        if *pos > size {
            return false;
        }
    }
    false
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
    let mut eocd = parse_eocd_tail(&tail, tail_start);
    if let Some(e) = eocd {
        let missing_guess = head.len() >= 2 && head[0] == 0x03 && head[1] == 0x04;
        eocd = Some(resolve_zip64_eocd(&mut fh, e, 0, missing_guess));
    }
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
            let anchor = e.zip64_eocd_offset.unwrap_or(e.file_offset);
            if e.cd_offset.saturating_add(e.cd_size) == anchor.saturating_add(2) {
                detected_format = Some("zip".to_string());
                missing_pk_prefix = true;
            }
        }
    }

    if detected_format.is_none() && size > 8 {
        let scan_cap = settings.max_polyglot_scan_bytes() as usize;
        let scan_start = if head.starts_with(&[0xFF, 0xD8, 0xFF]) {
            cover_format = Some("JPEG".to_string());
            walk_jpeg_trailer(&mut fh, size)
        } else if head.len() >= 12 && &head[0..4] == b"RIFF" && &head[8..12] == b"WEBP" {
            cover_format = Some("WEBP".to_string());
            walk_webp_trailer(&mut fh, size)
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
            walk_gif_trailer(&mut fh, size)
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
                if cover_format.is_none()
                    && (fmt == "zip_spanned"
                        || fmt == "rar5"
                        || fmt == "rar4"
                        || (fmt == "zip" && eocd.is_none()))
                {
                    continue;
                }
                let mut search_from = 0usize;
                while let Some(rel) = find_subslice(&region, sig, search_from) {
                    let abs_off = scan_start + rel as u64;
                    if fmt == "zip" {
                        if let Some(e) = eocd {
                            let mut resolved = e;
                            if resolved.needs_zip64 {
                                resolved = resolve_zip64_eocd(&mut fh, resolved, abs_off, false);
                                eocd = Some(resolved);
                            }
                            let anchor = resolved.zip64_eocd_offset.unwrap_or(resolved.file_offset);
                            let cd_end = resolved.cd_offset.saturating_add(resolved.cd_size);
                            if cd_end == anchor
                                || cd_end.saturating_add(abs_off) == anchor
                                || cd_end == resolved.file_offset
                                || cd_end.saturating_add(abs_off) == resolved.file_offset
                            {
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
            let (mut is_vol, mut vnum) = parse_rar_volume_info(&rh, f);
            if f == "rar5" && rar5_header_encrypted(&rh) {
                if let Some(n) = rar_volume_number_from_name(path) {
                    is_vol = true;
                    vnum = Some(n);
                }
            }
            (is_vol, vnum)
        }
        _ => (false, None),
    };

    let (motw_raw, host_url) = read_zone_identifier(path);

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
        eocd_zip64_offset: eocd.and_then(|e| e.zip64_eocd_offset),
        eocd_disk_number: eocd.map(|e| e.disk_number).unwrap_or(0),
        eocd_cd_start_disk: eocd.map(|e| e.cd_start_disk).unwrap_or(0),
        seven_zip_expected_total,
        rar_is_volume,
        rar_volume_number,
        host_url,
        motw_raw,
    })
}

/// Cover kind and the byte offset where a following archive may start.
/// `None` for an unrecognized header and for an MP4 whose first box runs to EOF.
#[allow(dead_code)]
pub fn carrier_scan_start(path: &Path, max_scan_bytes: u64) -> Option<(String, u64)> {
    let mut fh = File::open(long_path(path)).ok()?;
    let meta = std::fs::metadata(long_path(path)).ok()?;
    let size = meta.len().min(max_scan_bytes.max(64));
    let head = read_at(&mut fh, 0, 16);
    if head.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Some(("JPEG".to_string(), walk_jpeg_trailer(&mut fh, meta.len())));
    }
    if head.starts_with(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) {
        return Some(("PNG".to_string(), walk_png_trailer(&mut fh, meta.len())));
    }
    if head.len() >= 12 && &head[0..4] == b"RIFF" && &head[8..12] == b"WEBP" {
        return Some(("WEBP".to_string(), walk_webp_trailer(&mut fh, meta.len())));
    }
    if head.len() >= 8 && &head[4..8] == b"ftyp" {
        if mp4_has_unbounded_box(&mut fh, meta.len()) {
            return None;
        }
        return Some(("MP4".to_string(), walk_mp4_trailer(&mut fh, meta.len())));
    }
    if head.starts_with(b"%PDF-") {
        let buf = read_at(&mut fh, 0, (meta.len() as usize).min(2 * 1024 * 1024));
        let at = rfind_subslice(&buf, b"%%EOF")
            .map(|i| i as u64 + 5)
            .unwrap_or(5);
        return Some(("PDF".to_string(), at));
    }
    if head.starts_with(b"GIF8") {
        return Some(("GIF".to_string(), walk_gif_trailer(&mut fh, meta.len())));
    }
    let _ = size;
    None
}

pub fn mp4_carrier_rejected(path: &Path) -> bool {
    let Ok(mut fh) = File::open(long_path(path)) else {
        return false;
    };
    let Ok(meta) = std::fs::metadata(long_path(path)) else {
        return false;
    };
    let head = read_at(&mut fh, 0, 12);
    if head.len() < 8 || &head[4..8] != b"ftyp" {
        return false;
    }
    mp4_has_unbounded_box(&mut fh, meta.len())
}
