use crate::models::{ExtractProgress, ProgressGate};
use crate::win32::long_path_no_follow;
use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

pub const MIN_PART_BYTES: u64 = 65_536;
const LRU_CAP: usize = 4;

/// One physical layout. `part_0000` holds `base_offset + part_size` bytes
/// (carrier plus one payload slice). Every later full slice is `part_size`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SinkSplit {
    Single,
    UniformPayload(u64),
}

pub struct PackSink {
    dir: PathBuf,
    base_offset: u64,
    skip_leading_bytes: u8,
    split: SinkSplit,
    logical_pos: u64,
    logical_len: u64,
    skipped: [u8; 2],
    skipped_filled: u8,
    did_seek_backward: bool,
    part_count: usize,
    open: VecDeque<OpenPart>,
    peak_open: usize,
    cancel: Option<Arc<AtomicBool>>,
    progress: Option<Arc<dyn Fn(ExtractProgress) + Send + Sync>>,
    gate: ProgressGate,
    since_poll: u64,
}

struct OpenPart {
    index: usize,
    file: File,
}

pub struct SinkFinish {
    pub parts: Vec<PathBuf>,
    pub did_seek_backward: bool,
    pub peak_open: usize,
}

impl PackSink {
    pub fn create(
        dir: &Path,
        base_offset: u64,
        skip_leading_bytes: u8,
        split: SinkSplit,
    ) -> io::Result<Self> {
        if skip_leading_bytes != 0 && skip_leading_bytes != 2 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "skip_leading_bytes must be 0 or 2",
            ));
        }
        if let SinkSplit::UniformPayload(part) = split {
            if part < MIN_PART_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "part size below 65536",
                ));
            }
        }
        std::fs::create_dir_all(long_path_no_follow(dir))?;
        let mut sink = Self {
            dir: dir.to_path_buf(),
            base_offset,
            skip_leading_bytes,
            split,
            logical_pos: 0,
            logical_len: 0,
            skipped: [0; 2],
            skipped_filled: 0,
            did_seek_backward: false,
            part_count: 0,
            open: VecDeque::new(),
            peak_open: 0,
            cancel: None,
            progress: None,
            gate: ProgressGate::new(),
            since_poll: 0,
        };
        if base_offset > 0 {
            let file = sink.open_part(0)?;
            file.set_len(base_offset)?;
        }
        Ok(sink)
    }

    pub fn set_cancel(&mut self, cancel: Arc<AtomicBool>) {
        self.cancel = Some(cancel);
    }

    pub fn set_progress(&mut self, progress: Arc<dyn Fn(ExtractProgress) + Send + Sync>) {
        self.progress = Some(progress);
    }

    pub fn copy_carrier(&mut self, carrier: &Path) -> io::Result<()> {
        let mut src = File::open(long_path_no_follow(carrier))?;
        let mut buf = [0u8; 65_536];
        let mut n = 0u64;
        loop {
            self.poll_cancel()?;
            let got = src.read(&mut buf)?;
            if got == 0 {
                break;
            }
            let file = self.open_part(0)?;
            file.seek(SeekFrom::Start(n))?;
            file.write_all(&buf[..got])?;
            n += got as u64;
        }
        if n != self.base_offset {
            self.base_offset = n;
            let file = self.open_part(0)?;
            file.set_len(n)?;
        }
        Ok(())
    }

    fn poll_cancel(&self) -> io::Result<()> {
        if self
            .cancel
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Relaxed))
        {
            return Err(io::Error::other("cancelled"));
        }
        Ok(())
    }

    pub fn peak_open(&self) -> usize {
        self.peak_open
    }

    pub fn finish(mut self) -> io::Result<SinkFinish> {
        self.coalesce_zip_trailer()?;
        if self.skip_leading_bytes == 2 {
            self.check_pk_prefix()?;
        }
        self.open.clear();
        let mut parts = Vec::new();
        for i in 0..self.part_count.max(1) {
            let path = self.part_path(i);
            if path.exists() {
                parts.push(path);
            }
        }
        if parts.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "pack sink wrote no parts",
            ));
        }
        Ok(SinkFinish {
            parts,
            did_seek_backward: self.did_seek_backward,
            peak_open: self.peak_open,
        })
    }

    fn check_pk_prefix(&mut self) -> io::Result<()> {
        if self.skipped_filled != 2 || &self.skipped != b"PK" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "stripped prefix is not PK\\x03\\x04",
            ));
        }
        let mut next = [0u8; 2];
        self.read_payload_at(0, &mut next)?;
        if next != [0x03, 0x04] {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "stripped prefix is not PK\\x03\\x04",
            ));
        }
        Ok(())
    }

    fn coalesce_zip_trailer(&mut self) -> io::Result<()> {
        if self.part_count < 2 {
            return Ok(());
        }
        let Some(trailer) = self.zip_trailer_len()? else {
            return Ok(());
        };
        let last = self.part_count - 1;
        let last_len = self.part_len(last)?;
        if last_len == 0 || last_len >= trailer {
            return Ok(());
        }
        let prev = last - 1;
        let mut buf = vec![0u8; last_len as usize];
        {
            let file = self.open_part(last)?;
            file.seek(SeekFrom::Start(0))?;
            file.read_exact(&mut buf)?;
        }
        {
            let dest = self.open_part(prev)?;
            dest.seek(SeekFrom::End(0))?;
            dest.write_all(&buf)?;
        }
        self.open.retain(|p| p.index != last);
        let last_path = self.part_path(last);
        std::fs::remove_file(long_path_no_follow(&last_path))?;
        self.part_count -= 1;
        Ok(())
    }

    fn zip_trailer_len(&mut self) -> io::Result<Option<u64>> {
        let last = self.part_count - 1;
        let last_len = self.part_len(last)?;
        if last_len == 0 {
            return Ok(None);
        }
        let prev_len = if last > 0 {
            self.part_len(last - 1)?
        } else {
            0
        };
        let want = 64 * 1024u64;
        let from_prev = want.saturating_sub(last_len).min(prev_len);
        let mut buf = Vec::new();
        if from_prev > 0 {
            let mut prev_buf = vec![0u8; from_prev as usize];
            let file = self.open_part(last - 1)?;
            file.seek(SeekFrom::End(-(from_prev as i64)))?;
            file.read_exact(&mut prev_buf)?;
            buf.extend_from_slice(&prev_buf);
        }
        let window = last_len.min(64 * 1024 + 22 + 65_535 + 76);
        let mut last_buf = vec![0u8; window as usize];
        {
            let file = self.open_part(last)?;
            file.seek(SeekFrom::End(-(window as i64)))?;
            file.read_exact(&mut last_buf)?;
        }
        buf.extend_from_slice(&last_buf);
        let mut end = buf.len();
        let (pos, comment) = loop {
            if end < 22 {
                return Ok(None);
            }
            let Some(pos) = memchr::memmem::rfind(&buf[..end], b"PK\x05\x06") else {
                return Ok(None);
            };
            if pos + 22 <= buf.len() {
                let comment = u16::from_le_bytes([buf[pos + 20], buf[pos + 21]]) as usize;
                if pos + 22 + comment == buf.len() {
                    break (pos, comment);
                }
            }
            if pos == 0 {
                return Ok(None);
            }
            end = pos;
        };
        let eocd_len = 22 + comment as u64;
        let zip64 = pos >= 76
            && &buf[pos - 76..pos - 72] == b"PK\x06\x06"
            && &buf[pos - 20..pos - 16] == b"PK\x06\x07";
        Ok(Some(if zip64 { 76 + eocd_len } else { eocd_len }))
    }

    fn part_path(&self, index: usize) -> PathBuf {
        self.dir.join(format!("part_{index:04}"))
    }

    fn part_len(&self, index: usize) -> io::Result<u64> {
        let path = self.part_path(index);
        if !path.exists() {
            return Ok(0);
        }
        Ok(std::fs::metadata(long_path_no_follow(&path))?.len())
    }

    fn open_part(&mut self, index: usize) -> io::Result<&mut File> {
        if let Some(pos) = self.open.iter().position(|p| p.index == index) {
            if pos + 1 != self.open.len() {
                let part = self.open.remove(pos).expect("open part");
                self.open.push_back(part);
            }
            return Ok(&mut self.open.back_mut().expect("open part").file);
        }
        while self.open.len() >= LRU_CAP {
            self.open.pop_front();
        }
        if index + 1 > self.part_count {
            self.part_count = index + 1;
        }
        let path = self.part_path(index);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(long_path_no_follow(&path))?;
        self.open.push_back(OpenPart { index, file });
        self.peak_open = self.peak_open.max(self.open.len());
        Ok(&mut self.open.back_mut().unwrap().file)
    }

    fn locate(&self, payload_off: u64) -> (usize, u64) {
        match self.split {
            SinkSplit::Single => (0, self.base_offset + payload_off),
            SinkSplit::UniformPayload(part) => {
                let idx = (payload_off / part) as usize;
                let within = payload_off % part;
                if idx == 0 {
                    (0, self.base_offset + within)
                } else {
                    (idx, within)
                }
            }
        }
    }

    fn payload_len(&self) -> u64 {
        self.logical_len
            .saturating_sub(self.skip_leading_bytes as u64)
    }

    fn write_payload_at(&mut self, mut payload_off: u64, mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            let (idx, at) = self.locate(payload_off);
            let room = match self.split {
                SinkSplit::Single => data.len(),
                SinkSplit::UniformPayload(part) => {
                    let used = if idx == 0 {
                        at.saturating_sub(self.base_offset)
                    } else {
                        at
                    };
                    (part - used) as usize
                }
            };
            let n = room.min(data.len()).max(1).min(data.len());
            let file = self.open_part(idx)?;
            let end = at + n as u64;
            if file.metadata()?.len() < at {
                let gap = at - file.metadata()?.len();
                file.seek(SeekFrom::End(0))?;
                write_zeros(file, gap)?;
            }
            file.seek(SeekFrom::Start(at))?;
            file.write_all(&data[..n])?;
            if file.metadata()?.len() < end {
                file.set_len(end)?;
            }
            data = &data[n..];
            payload_off += n as u64;
        }
        Ok(())
    }

    fn read_payload_at(&mut self, payload_off: u64, buf: &mut [u8]) -> io::Result<()> {
        let (idx, at) = self.locate(payload_off);
        let file = self.open_part(idx)?;
        file.seek(SeekFrom::Start(at))?;
        file.read_exact(buf)
    }

    fn note_progress(&mut self) {
        let Some(cb) = &self.progress else {
            return;
        };
        let sample = ExtractProgress {
            percent: 0,
            current_entry: String::new(),
            completed_entries: 0,
            total_entries: 0,
            written_bytes: self.logical_len,
            total_bytes: self.logical_len,
            indeterminate: true,
            stage_label: None,
            stage_index: None,
            stage_total: None,
        };
        if self.gate.allow(&sample) {
            cb(sample);
        }
    }
}

impl Write for PackSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.poll_cancel()?;
        if self.logical_pos < self.logical_len {
            self.did_seek_backward = true;
        }
        let mut rest = buf;
        if self.logical_pos < self.skip_leading_bytes as u64 {
            let into = (self.skip_leading_bytes as u64 - self.logical_pos) as usize;
            let n = into.min(rest.len());
            let start = self.logical_pos as usize;
            self.skipped[start..start + n].copy_from_slice(&rest[..n]);
            self.skipped_filled = self.skipped_filled.max((start + n) as u8);
            self.logical_pos += n as u64;
            self.logical_len = self.logical_len.max(self.logical_pos);
            rest = &rest[n..];
        }
        if !rest.is_empty() {
            let payload_off = self
                .logical_pos
                .saturating_sub(self.skip_leading_bytes as u64);
            self.write_payload_at(payload_off, rest)?;
            self.logical_pos += rest.len() as u64;
            self.logical_len = self.logical_len.max(self.logical_pos);
        }
        self.since_poll += buf.len() as u64;
        if self.since_poll >= 65_536 {
            self.since_poll = 0;
            self.note_progress();
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        for part in &mut self.open {
            part.file.flush()?;
        }
        Ok(())
    }
}

impl Seek for PackSink {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let target = match pos {
            SeekFrom::Start(n) => n as i128,
            SeekFrom::End(n) => self.logical_len as i128 + n as i128,
            SeekFrom::Current(n) => self.logical_pos as i128 + n as i128,
        };
        if target < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "seek before start",
            ));
        }
        let target = target as u64;
        if target > self.logical_len {
            let gap = target - self.logical_len;
            let resume = self.logical_pos;
            self.logical_pos = self.logical_len;
            write_zeros_logical(self, gap)?;
            let _ = resume;
            self.logical_pos = target;
        } else {
            self.logical_pos = target;
        }
        Ok(self.logical_pos)
    }
}

fn write_zeros(file: &mut File, mut n: u64) -> io::Result<()> {
    let zeros = [0u8; 8192];
    while n > 0 {
        let chunk = (n as usize).min(zeros.len());
        file.write_all(&zeros[..chunk])?;
        n -= chunk as u64;
    }
    Ok(())
}

fn write_zeros_logical(sink: &mut PackSink, mut n: u64) -> io::Result<()> {
    let zeros = [0u8; 8192];
    while n > 0 {
        let chunk = (n as usize).min(zeros.len());
        sink.write_all(&zeros[..chunk])?;
        n -= chunk as u64;
    }
    Ok(())
}

/// Stream `src` into a new sink. Carrier bytes occupy slice 0 only, and the
/// payload is split on `part_size` so middle slices stay uniform.
pub fn stream_uniform(
    dir: &Path,
    src: &Path,
    carrier: Option<&Path>,
    part_size: u64,
    skip_leading_bytes: u8,
) -> io::Result<SinkFinish> {
    stream_uniform_cancellable(dir, src, carrier, part_size, skip_leading_bytes, None)
}

pub fn stream_uniform_cancellable(
    dir: &Path,
    src: &Path,
    carrier: Option<&Path>,
    part_size: u64,
    skip_leading_bytes: u8,
    cancel: Option<Arc<AtomicBool>>,
) -> io::Result<SinkFinish> {
    let carrier_len = match carrier {
        Some(path) => std::fs::metadata(long_path_no_follow(path))?.len(),
        None => 0,
    };
    let split = if part_size == 0 {
        SinkSplit::Single
    } else {
        SinkSplit::UniformPayload(part_size)
    };
    let mut sink = PackSink::create(dir, carrier_len, skip_leading_bytes, split)?;
    if let Some(flag) = cancel {
        sink.set_cancel(flag);
    }
    if let Some(path) = carrier {
        sink.copy_carrier(path)?;
    }
    let mut input = File::open(long_path_no_follow(src))?;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = input.read(&mut buf)?;
        if n == 0 {
            break;
        }
        sink.write_all(&buf[..n])?;
    }
    sink.finish()
}

pub fn part_size_for_count(input_size: u64, count: u32) -> u64 {
    let count = count.max(2) as u64;
    input_size.div_ceil(count).max(MIN_PART_BYTES)
}
