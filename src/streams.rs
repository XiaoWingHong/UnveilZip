use crate::models::FileProbe;
use crate::win32::long_path;
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::PathBuf;

pub const CD_SIG: [u8; 4] = [0x50, 0x4B, 0x01, 0x02];
pub const EOCD_SIG: [u8; 4] = [0x50, 0x4B, 0x05, 0x06];

#[derive(Debug, Clone)]
pub enum Segment {
    FileSlice { path: PathBuf, start: u64, len: u64 },
    Memory(Vec<u8>),
}

impl Segment {
    pub fn len(&self) -> u64 {
        match self {
            Segment::FileSlice { len, .. } => *len,
            Segment::Memory(v) => v.len() as u64,
        }
    }
}

/// Zero-copy virtual stream unifying split files, offset polyglot slices, and small in-memory patches.
pub struct VirtualSplitStream {
    segments: Vec<Segment>,
    offsets: Vec<u64>,
    pub total_size: u64,
    pos: u64,
    handles: HashMap<usize, File>,
}

impl VirtualSplitStream {
    pub fn new(segments: Vec<Segment>) -> Self {
        let mut offsets = Vec::with_capacity(segments.len());
        let mut cur = 0u64;
        let filtered: Vec<Segment> = segments.into_iter().filter(|s| s.len() > 0).collect();
        for seg in &filtered {
            offsets.push(cur);
            cur = cur.saturating_add(seg.len());
        }
        Self {
            segments: filtered,
            offsets,
            total_size: cur,
            pos: 0,
            handles: HashMap::new(),
        }
    }

    fn find_segment(&self, pos: u64) -> usize {
        match self.offsets.binary_search(&pos) {
            Ok(i) => i,
            Err(i) => i.saturating_sub(1),
        }
    }
}

impl Read for VirtualSplitStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.pos >= self.total_size || self.segments.is_empty() {
            return Ok(0);
        }
        let mut total_read = 0usize;
        while total_read < buf.len() && self.pos < self.total_size {
            let idx = self.find_segment(self.pos);
            let seg_start = self.offsets[idx];
            let seg_len = self.segments[idx].len();
            let inner = self.pos - seg_start;
            let avail = (seg_len - inner) as usize;
            let want = (buf.len() - total_read).min(avail);
            if want == 0 {
                break;
            }
            match &self.segments[idx] {
                Segment::Memory(data) => {
                    let s = inner as usize;
                    buf[total_read..total_read + want].copy_from_slice(&data[s..s + want]);
                    total_read += want;
                    self.pos += want as u64;
                }
                Segment::FileSlice { path, start, .. } => {
                    if let std::collections::hash_map::Entry::Vacant(e) = self.handles.entry(idx) {
                        let fh = File::open(long_path(path))?;
                        e.insert(fh);
                    }
                    let fh = self.handles.get_mut(&idx).unwrap();
                    fh.seek(SeekFrom::Start(*start + inner))?;
                    let n = fh.read(&mut buf[total_read..total_read + want])?;
                    if n == 0 {
                        break;
                    }
                    total_read += n;
                    self.pos += n as u64;
                }
            }
        }
        Ok(total_read)
    }
}

impl Seek for VirtualSplitStream {
    fn seek(&mut self, style: SeekFrom) -> io::Result<u64> {
        let next: i128 = match style {
            SeekFrom::Start(n) => n as i128,
            SeekFrom::Current(d) => self.pos as i128 + d as i128,
            SeekFrom::End(d) => self.total_size as i128 + d as i128,
        };
        if next < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot seek before start of virtual stream",
            ));
        }
        self.pos = next as u64;
        Ok(self.pos)
    }
}

pub fn open_raw_stream(
    parts: &[FileProbe],
    archive_offset: u64,
    missing_pk_prefix: bool,
) -> VirtualSplitStream {
    let mut segs = Vec::with_capacity(parts.len() + 1);
    if missing_pk_prefix {
        segs.push(Segment::Memory(b"PK".to_vec()));
    }
    for (i, p) in parts.iter().enumerate() {
        let start = if i == 0 { archive_offset } else { 0 };
        let len = p.size.saturating_sub(start);
        segs.push(Segment::FileSlice {
            path: p.path.clone(),
            start,
            len,
        });
    }
    VirtualSplitStream::new(segs)
}

/// Rebases a native multi-disk spanned ZIP (PK\x07\x08, .z01/.z02/.zip) into a single virtual stream.
/// Payload bytes stay completely zero-copy on disk; only the Central Directory + EOCD are patched in RAM.
pub fn open_spanned_zip_stream(
    ordered_parts: &[FileProbe],
    archive_offset: u64,
) -> io::Result<VirtualSplitStream> {
    let tail = ordered_parts
        .last()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "empty spanned ZIP"))?;
    let cd_offset = tail
        .eocd_cd_offset
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing EOCD cd_offset"))?;
    let cd_size = tail
        .eocd_cd_size
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing EOCD cd_size"))?;
    let eocd_file_offset = tail
        .eocd_file_offset
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing EOCD file_offset"))?;

    let mut raw_segs = Vec::with_capacity(ordered_parts.len());
    let mut disk_bases = Vec::with_capacity(ordered_parts.len());
    let mut cursor = 0u64;
    for (idx, part) in ordered_parts.iter().enumerate() {
        let start = if idx == 0 { archive_offset } else { 0 };
        let len = part.size.saturating_sub(start);
        raw_segs.push(Segment::FileSlice {
            path: part.path.clone(),
            start,
            len,
        });
        disk_bases.push(cursor);
        cursor = cursor.saturating_add(len);
    }

    let cd_start_disk = tail.eocd_cd_start_disk as usize;
    if cd_start_disk >= disk_bases.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "CD start disk exceeds disk volume count",
        ));
    }
    let cd_abs_start = disk_bases[cd_start_disk] + cd_offset;
    let eocd_abs_start = disk_bases[ordered_parts.len() - 1]
        + eocd_file_offset.saturating_sub(if ordered_parts.len() == 1 {
            archive_offset
        } else {
            0
        });
    if cd_size > 128 * 1024 * 1024
        || cd_abs_start + cd_size > cursor
        || eocd_abs_start + 22 > cursor
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "spanned ZIP Central Directory out of range",
        ));
    }

    let mut raw = VirtualSplitStream::new(raw_segs.clone());
    raw.seek(SeekFrom::Start(cd_abs_start))?;
    let mut cd_buf = vec![0u8; cd_size as usize];
    raw.read_exact(&mut cd_buf)?;

    let eocd_len = (cursor - eocd_abs_start) as usize;
    raw.seek(SeekFrom::Start(eocd_abs_start))?;
    let mut eocd_buf = vec![0u8; eocd_len];
    raw.read_exact(&mut eocd_buf)?;
    if !eocd_buf.starts_with(&EOCD_SIG) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid EOCD signature",
        ));
    }

    // Rebase each Central Directory entry's disk_number_start -> 0 and local_header_offset -> flat offset
    let mut pos = 0usize;
    while pos + 46 <= cd_buf.len() && cd_buf[pos..pos + 4] == CD_SIG {
        let name_len = u16::from_le_bytes([cd_buf[pos + 28], cd_buf[pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([cd_buf[pos + 30], cd_buf[pos + 31]]) as usize;
        let comment_len = u16::from_le_bytes([cd_buf[pos + 32], cd_buf[pos + 33]]) as usize;
        let disk_start = u16::from_le_bytes([cd_buf[pos + 34], cd_buf[pos + 35]]) as usize;
        let rel_lfh = u32::from_le_bytes([
            cd_buf[pos + 42],
            cd_buf[pos + 43],
            cd_buf[pos + 44],
            cd_buf[pos + 45],
        ]) as u64;
        if disk_start >= disk_bases.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "entry disk out of range",
            ));
        }
        let abs_lfh = disk_bases[disk_start] + rel_lfh;
        if abs_lfh > u32::MAX as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "rebased offset exceeds 4 GiB",
            ));
        }
        cd_buf[pos + 34..pos + 36].copy_from_slice(&0u16.to_le_bytes());
        cd_buf[pos + 42..pos + 46].copy_from_slice(&(abs_lfh as u32).to_le_bytes());
        pos += 46 + name_len + extra_len + comment_len;
    }

    // Patch EOCD: disk_number=0, cd_start_disk=0, disk_entries=total_entries, cd_offset=cd_abs_start
    let total_entries = u16::from_le_bytes([eocd_buf[10], eocd_buf[11]]);
    eocd_buf[4..6].copy_from_slice(&0u16.to_le_bytes());
    eocd_buf[6..8].copy_from_slice(&0u16.to_le_bytes());
    eocd_buf[8..10].copy_from_slice(&total_entries.to_le_bytes());
    eocd_buf[12..16].copy_from_slice(&(cd_buf.len() as u32).to_le_bytes());
    eocd_buf[16..20].copy_from_slice(&(cd_abs_start as u32).to_le_bytes());

    // Build spliced segment list keeping all bytes before cd_abs_start zero-copy
    let mut out_segs: Vec<Segment> = Vec::new();
    let mut rem = cd_abs_start;
    for seg in raw_segs {
        if rem == 0 {
            break;
        }
        let take = seg.len().min(rem);
        if let Segment::FileSlice { path, start, .. } = seg {
            out_segs.push(Segment::FileSlice {
                path,
                start,
                len: take,
            });
        }
        rem -= take;
    }
    out_segs.push(Segment::Memory(cd_buf));
    out_segs.push(Segment::Memory(eocd_buf));
    Ok(VirtualSplitStream::new(out_segs))
}
