//! Append-only event log for one gateway, stored as a chain of segments.
//!
//! Indices are global: event `i` keeps its index for its whole life, also
//! after retention removed everything before it. The log lives in a
//! directory of segment files named by the index of their first event:
//!
//! * `<first:020>.seg`: plain segment. Each record is a [`StoredEvent`]
//!   (100 bytes) followed by its CRC32, so record `i` sits at a fixed offset.
//!   Only the newest segment is appended to; a torn tail (crash mid-write) is
//!   detected by CRC and truncated on open.
//! * `<first:020>.lz`: packed segment. A sealed segment is rewritten once as
//!   independent blocks of [`BLOCK_RECORDS`] events, byte-shuffled and LZ4
//!   compressed, with a footer that holds each block's offset, CRC and first
//!   key. Seeks decompress one block; binary search by key touches only the
//!   footer and one block.
//!
//! Retention drops whole segments from the front ([`FileLog::drop_before`]);
//! the partition first writes a twin snapshot at the new first index, so the
//! state there can still be rebuilt.

use edge_common::{EventKey, StoredEvent};
use edge_twin::replay::{EventLog, ReplayError};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::ops::Range;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

pub const RECORD_LEN: usize = StoredEvent::ENCODED_LEN + 4;
const READ_CHUNK: u64 = 4096;
/// Events per compressed block of a packed segment.
pub const BLOCK_RECORDS: u64 = 4096;
/// Default number of events per segment (about 27 MB plain).
pub const DEFAULT_SEGMENT_EVENTS: u64 = 262_144;
const PACK_MAGIC: &[u8; 4] = b"EVZ1";
const PACK_HEADER: u64 = 4 + 8 + 8 + 4;
const PACK_TRAILER: u64 = 8 + 4 + 4;
const KEY_LEN: usize = 4 + 8 + 8;
const BLOCK_ENTRY: usize = 8 + 4 + 4 + KEY_LEN;

fn encode_record(e: &StoredEvent, out: &mut Vec<u8>) {
    let start = out.len();
    e.encode_into(out);
    let crc = crc32fast::hash(&out[start..]);
    out.extend_from_slice(&crc.to_le_bytes());
}

fn decode_record(b: &[u8]) -> Option<StoredEvent> {
    let body = &b[..StoredEvent::ENCODED_LEN];
    let crc = u32::from_le_bytes(b[StoredEvent::ENCODED_LEN..RECORD_LEN].try_into().unwrap());
    if crc32fast::hash(body) != crc {
        return None;
    }
    StoredEvent::decode(body).ok()
}

fn encode_key(k: &EventKey, out: &mut Vec<u8>) {
    out.extend_from_slice(&k.epoch.to_le_bytes());
    out.extend_from_slice(&k.timestamp_ns.to_le_bytes());
    out.extend_from_slice(&k.seq_id.to_le_bytes());
}

fn decode_key(b: &[u8]) -> EventKey {
    EventKey {
        epoch: u32::from_le_bytes(b[0..4].try_into().unwrap()),
        timestamp_ns: u64::from_le_bytes(b[4..12].try_into().unwrap()),
        seq_id: u64::from_le_bytes(b[12..20].try_into().unwrap()),
    }
}

fn bad(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

fn log_err(e: io::Error) -> ReplayError {
    ReplayError::Log(e.to_string())
}

/// One block of a packed segment.
#[derive(Clone, Copy, Debug)]
struct Block {
    offset: u64,
    len: u32,
    crc: u32,
    first_key: EventKey,
}

enum Body {
    Plain,
    Packed(Vec<Block>),
}

struct Segment {
    first: u64,
    len: u64,
    bytes: u64,
    first_key: Option<EventKey>,
    modified: SystemTime,
    path: PathBuf,
    file: File,
    body: Body,
}

impl Segment {
    fn end(&self) -> u64 {
        self.first + self.len
    }

    fn open_plain(path: &Path, first: u64, writable: bool, last: bool) -> io::Result<Self> {
        let file = OpenOptions::new().read(true).append(writable).create(writable).open(path)?;
        let size = file.metadata()?.len();
        let mut n = size / RECORD_LEN as u64;
        if last {
            // Drop a torn or corrupt tail.
            let mut buf = vec![0u8; RECORD_LEN];
            while n > 0 {
                file.read_exact_at(&mut buf, (n - 1) * RECORD_LEN as u64)?;
                if decode_record(&buf).is_some() {
                    break;
                }
                tracing::warn!(index = first + n - 1, "dropping corrupt log tail record");
                n -= 1;
            }
            if n * RECORD_LEN as u64 != size {
                file.set_len(n * RECORD_LEN as u64)?;
            }
        } else if size % RECORD_LEN as u64 != 0 {
            return Err(bad(format!("{}: sealed segment with a partial record", path.display())));
        }
        let mut seg = Segment {
            first,
            len: n,
            bytes: n * RECORD_LEN as u64,
            first_key: None,
            modified: file.metadata()?.modified().unwrap_or(SystemTime::now()),
            path: path.to_path_buf(),
            file,
            body: Body::Plain,
        };
        if n > 0 {
            seg.first_key = Some(seg.read(first)?.key());
        }
        Ok(seg)
    }

    fn open_packed(path: &Path, first: u64) -> io::Result<Self> {
        let file = File::open(path)?;
        let size = file.metadata()?.len();
        if size < PACK_HEADER + PACK_TRAILER {
            return Err(bad(format!("{}: truncated packed segment", path.display())));
        }
        let mut head = [0u8; PACK_HEADER as usize];
        file.read_exact_at(&mut head, 0)?;
        let mut tail = [0u8; PACK_TRAILER as usize];
        file.read_exact_at(&mut tail, size - PACK_TRAILER)?;
        if &head[0..4] != PACK_MAGIC || &tail[12..16] != PACK_MAGIC {
            return Err(bad(format!("{}: not a packed segment", path.display())));
        }
        let hdr_first = u64::from_le_bytes(head[4..12].try_into().unwrap());
        let len = u64::from_le_bytes(head[12..20].try_into().unwrap());
        let per_block = u32::from_le_bytes(head[20..24].try_into().unwrap()) as u64;
        if hdr_first != first || per_block != BLOCK_RECORDS {
            return Err(bad(format!("{}: header does not match its name", path.display())));
        }
        let footer_at = u64::from_le_bytes(tail[0..8].try_into().unwrap());
        let n_blocks = u32::from_le_bytes(tail[8..12].try_into().unwrap()) as usize;
        if n_blocks as u64 != len.div_ceil(BLOCK_RECORDS) {
            return Err(bad(format!("{}: block count does not match", path.display())));
        }
        let mut footer = vec![0u8; n_blocks * BLOCK_ENTRY];
        file.read_exact_at(&mut footer, footer_at)?;
        let blocks: Vec<Block> = footer
            .as_chunks::<BLOCK_ENTRY>()
            .0
            .iter()
            .map(|b| Block {
                offset: u64::from_le_bytes(b[0..8].try_into().unwrap()),
                len: u32::from_le_bytes(b[8..12].try_into().unwrap()),
                crc: u32::from_le_bytes(b[12..16].try_into().unwrap()),
                first_key: decode_key(&b[16..]),
            })
            .collect();
        Ok(Segment {
            first,
            len,
            bytes: size,
            first_key: blocks.first().map(|b| b.first_key),
            modified: file.metadata()?.modified().unwrap_or(SystemTime::now()),
            path: path.to_path_buf(),
            file,
            body: Body::Packed(blocks),
        })
    }

    /// Decode block `b` of a packed segment.
    fn block(&self, blocks: &[Block], b: usize) -> io::Result<Vec<StoredEvent>> {
        let blk = blocks[b];
        let mut raw = vec![0u8; blk.len as usize];
        self.file.read_exact_at(&mut raw, blk.offset)?;
        if crc32fast::hash(&raw) != blk.crc {
            return Err(bad(format!("{}: CRC mismatch in block {b}", self.path.display())));
        }
        let shuffled = lz4_flex::block::decompress_size_prepended(&raw).map_err(|e| bad(e.to_string()))?;
        let n = (self.len - b as u64 * BLOCK_RECORDS).min(BLOCK_RECORDS) as usize;
        if shuffled.len() != n * StoredEvent::ENCODED_LEN {
            return Err(bad(format!("{}: block {b} has the wrong size", self.path.display())));
        }
        let plain = unshuffle(&shuffled, n, StoredEvent::ENCODED_LEN);
        plain
            .as_chunks::<{ StoredEvent::ENCODED_LEN }>()
            .0
            .iter()
            .map(|r| StoredEvent::decode(r).map_err(|e| bad(e.to_string())))
            .collect()
    }

    fn read(&self, index: u64) -> io::Result<StoredEvent> {
        let i = index - self.first;
        match &self.body {
            Body::Plain => {
                let mut buf = [0u8; RECORD_LEN];
                self.file.read_exact_at(&mut buf, i * RECORD_LEN as u64)?;
                decode_record(&buf).ok_or_else(|| bad(format!("CRC mismatch at record {index}")))
            }
            Body::Packed(blocks) => {
                let b = (i / BLOCK_RECORDS) as usize;
                Ok(self.block(blocks, b)?[(i % BLOCK_RECORDS) as usize])
            }
        }
    }

    /// Events with key `<= key` in this segment.
    fn count_le(&self, key: &EventKey) -> io::Result<u64> {
        match &self.body {
            Body::Plain => {
                let (mut lo, mut hi) = (0u64, self.len);
                while lo < hi {
                    let mid = lo + (hi - lo) / 2;
                    if self.read(self.first + mid)?.key() <= *key {
                        lo = mid + 1;
                    } else {
                        hi = mid;
                    }
                }
                Ok(lo)
            }
            Body::Packed(blocks) => {
                let b = blocks.partition_point(|blk| blk.first_key <= *key);
                if b == 0 {
                    return Ok(0);
                }
                let evs = self.block(blocks, b - 1)?;
                Ok((b as u64 - 1) * BLOCK_RECORDS + evs.partition_point(|e| e.key() <= *key) as u64)
            }
        }
    }

    fn visit(&self, range: Range<u64>, f: &mut dyn FnMut(&StoredEvent)) -> io::Result<()> {
        let (start, end) = (range.start.max(self.first), range.end.min(self.end()));
        if start >= end {
            return Ok(());
        }
        match &self.body {
            Body::Plain => {
                let mut i = start;
                let mut buf = Vec::new();
                while i < end {
                    let n = (end - i).min(READ_CHUNK);
                    buf.resize(n as usize * RECORD_LEN, 0);
                    self.file.read_exact_at(&mut buf, (i - self.first) * RECORD_LEN as u64)?;
                    for (j, rec) in buf.as_chunks::<RECORD_LEN>().0.iter().enumerate() {
                        let e = decode_record(rec)
                            .ok_or_else(|| bad(format!("CRC mismatch at record {}", i + j as u64)))?;
                        f(&e);
                    }
                    i += n;
                }
            }
            Body::Packed(blocks) => {
                let (b0, b1) = ((start - self.first) / BLOCK_RECORDS, (end - 1 - self.first) / BLOCK_RECORDS);
                for b in b0..=b1 {
                    let evs = self.block(blocks, b as usize)?;
                    let at = self.first + b * BLOCK_RECORDS;
                    for (j, e) in evs.iter().enumerate() {
                        let idx = at + j as u64;
                        if idx >= start && idx < end {
                            f(e);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn last_key(&self) -> io::Result<Option<EventKey>> {
        if self.len == 0 {
            return Ok(None);
        }
        Ok(Some(self.read(self.end() - 1)?.key()))
    }
}

/// Byte-plane shuffle: byte `j` of every record, then byte `j + 1`, ... so
/// the slowly changing fields (epoch, timestamps, kinds, ids) form long runs
/// that LZ4 compresses well.
fn shuffle(plain: &[u8], n: usize, width: usize) -> Vec<u8> {
    let mut out = vec![0u8; plain.len()];
    for (i, rec) in plain.chunks_exact(width).enumerate() {
        for (j, &b) in rec.iter().enumerate() {
            out[j * n + i] = b;
        }
    }
    out
}

fn unshuffle(shuffled: &[u8], n: usize, width: usize) -> Vec<u8> {
    let mut out = vec![0u8; shuffled.len()];
    for (j, plane) in shuffled.chunks_exact(n).enumerate() {
        for (i, &b) in plane.iter().enumerate() {
            out[i * width + j] = b;
        }
    }
    out
}

/// Size of a segment on disk and whether it is packed.
#[derive(Clone, Debug, serde::Serialize)]
pub struct SegmentInfo {
    pub first: u64,
    pub len: u64,
    pub bytes: u64,
    pub packed: bool,
    pub modified: SystemTime,
}

/// Work order for [`pack_segment`]: a sealed plain segment.
#[derive(Clone, Debug)]
pub struct PackJob {
    pub first: u64,
    pub len: u64,
    pub src: PathBuf,
    pub dst: PathBuf,
}

/// Rewrite a sealed plain segment as a packed one at `job.dst` + `.tmp`
/// (no locks needed: sealed segments never change). Returns the packed size.
pub fn pack_segment(job: &PackJob) -> io::Result<u64> {
    let tmp = job.dst.with_extension("lz.tmp");
    let src = File::open(&job.src)?;
    let mut out = io::BufWriter::new(File::create(&tmp)?);
    let mut head = Vec::with_capacity(PACK_HEADER as usize);
    head.extend_from_slice(PACK_MAGIC);
    head.extend_from_slice(&job.first.to_le_bytes());
    head.extend_from_slice(&job.len.to_le_bytes());
    head.extend_from_slice(&(BLOCK_RECORDS as u32).to_le_bytes());
    out.write_all(&head)?;
    let mut offset = PACK_HEADER;
    let mut footer = Vec::new();
    let mut n_blocks = 0u32;
    let mut buf = Vec::new();
    let mut plain = Vec::new();
    let mut i = 0u64;
    while i < job.len {
        let n = (job.len - i).min(BLOCK_RECORDS) as usize;
        buf.resize(n * RECORD_LEN, 0);
        src.read_exact_at(&mut buf, i * RECORD_LEN as u64)?;
        plain.clear();
        let mut first_key = None;
        for (j, rec) in buf.as_chunks::<RECORD_LEN>().0.iter().enumerate() {
            let e = decode_record(rec).ok_or_else(|| bad(format!("CRC mismatch at record {}", job.first + i + j as u64)))?;
            first_key.get_or_insert(e.key());
            plain.extend_from_slice(&rec[..StoredEvent::ENCODED_LEN]);
        }
        let packed = lz4_flex::block::compress_prepend_size(&shuffle(&plain, n, StoredEvent::ENCODED_LEN));
        out.write_all(&packed)?;
        footer.extend_from_slice(&offset.to_le_bytes());
        footer.extend_from_slice(&(packed.len() as u32).to_le_bytes());
        footer.extend_from_slice(&crc32fast::hash(&packed).to_le_bytes());
        encode_key(&first_key.expect("block is not empty"), &mut footer);
        offset += packed.len() as u64;
        n_blocks += 1;
        i += n as u64;
    }
    out.write_all(&footer)?;
    let mut tail = Vec::with_capacity(PACK_TRAILER as usize);
    tail.extend_from_slice(&offset.to_le_bytes());
    tail.extend_from_slice(&n_blocks.to_le_bytes());
    tail.extend_from_slice(PACK_MAGIC);
    out.write_all(&tail)?;
    let f = out.into_inner().map_err(|e| e.into_error())?;
    // Age-based retention goes by when the events were written, not packed.
    f.set_modified(src.metadata()?.modified()?)?;
    f.sync_all()?;
    Ok(f.metadata()?.len())
}

/// Split a single-file log from an older version into segments. Written to
/// a scratch directory that is renamed into place, so a crash leaves either
/// the old file or the finished segments.
fn migrate(old: &Path, dir: &Path, segment_events: u64) -> io::Result<()> {
    let scratch = dir.with_extension("migrate");
    if scratch.exists() {
        fs::remove_dir_all(&scratch)?;
    }
    fs::create_dir_all(&scratch)?;
    let src = File::open(old)?;
    let records = src.metadata()?.len() / RECORD_LEN as u64;
    tracing::info!(from = %old.display(), records, "splitting single-file log into segments");
    let mut buf = vec![0u8; (READ_CHUNK * 16) as usize * RECORD_LEN];
    let mut first = 0;
    loop {
        let n = (records - first).min(segment_events);
        let mut out = File::create(seg_path(&scratch, first, false))?;
        let mut done = 0;
        while done < n {
            let k = (n - done).min(READ_CHUNK * 16);
            let b = &mut buf[..k as usize * RECORD_LEN];
            src.read_exact_at(b, (first + done) * RECORD_LEN as u64)?;
            out.write_all(b)?;
            done += k;
        }
        out.sync_all()?;
        first += n;
        if first >= records {
            break;
        }
    }
    fs::rename(&scratch, dir)?;
    fs::remove_file(old)
}

pub struct FileLog {
    dir: PathBuf,
    segments: BTreeMap<u64, Segment>,
    base: u64,
    len: u64,
    last_key: Option<EventKey>,
    segment_events: u64,
}

fn seg_path(dir: &Path, first: u64, packed: bool) -> PathBuf {
    dir.join(format!("{first:020}.{}", if packed { "lz" } else { "seg" }))
}

impl FileLog {
    /// Open the segment directory `dir`. Segments that end at or before
    /// `base` are leftovers of an interrupted retention run and are removed.
    /// A single-file log from an older version (`legacy`) becomes the first
    /// segment.
    pub fn open(dir: &Path, base: u64, segment_events: u64, legacy: Option<&Path>) -> io::Result<Self> {
        if let Some(old) = legacy.filter(|p| p.exists() && !dir.exists()) {
            migrate(old, dir, segment_events)?;
        }
        fs::create_dir_all(dir)?;
        let mut found: BTreeMap<u64, (bool, bool)> = BTreeMap::new();
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.ends_with(".tmp") {
                fs::remove_file(entry.path())?;
                continue;
            }
            let (stem, packed) = match (name.strip_suffix(".seg"), name.strip_suffix(".lz")) {
                (Some(s), _) => (s, false),
                (_, Some(s)) => (s, true),
                _ => continue,
            };
            if let Ok(first) = stem.parse::<u64>() {
                let e = found.entry(first).or_default();
                if packed {
                    e.1 = true;
                } else {
                    e.0 = true;
                }
            }
        }
        let n = found.len();
        let mut segments = BTreeMap::new();
        for (k, (&first, &(plain, packed))) in found.iter().enumerate() {
            let last = k + 1 == n;
            if packed && plain {
                // Packing finished (the packed file is renamed into place
                // last); the plain copy was not removed yet.
                fs::remove_file(seg_path(dir, first, false))?;
            }
            let seg = if packed {
                Segment::open_packed(&seg_path(dir, first, true), first)?
            } else {
                Segment::open_plain(&seg_path(dir, first, false), first, last, last)?
            };
            if seg.end() <= base && !(last && seg.len == 0 && first == base) {
                tracing::info!(path = %seg.path.display(), "removing segment below the retained base");
                fs::remove_file(&seg.path)?;
                continue;
            }
            segments.insert(first, seg);
        }
        let mut expect = None;
        for s in segments.values() {
            if expect.is_some_and(|e| e != s.first) {
                return Err(bad(format!("{}: gap in the log before index {}", dir.display(), s.first)));
            }
            expect = Some(s.end());
        }
        let first_seg = segments.values().next().map(|s| s.first);
        if let Some(f) = first_seg.filter(|&f| f > base) {
            return Err(bad(format!("{}: log starts at {f} but the retained base is {base}", dir.display())));
        }
        let len = segments.values().next_back().map_or(base, |s| s.end());
        let mut last_key = None;
        for s in segments.values().rev() {
            if let Some(k) = s.last_key()? {
                last_key = Some(k);
                break;
            }
        }
        Ok(Self { dir: dir.to_path_buf(), segments, base: first_seg.unwrap_or(base).max(base), len, last_key, segment_events })
    }

    /// Append events, which must sort after everything already in the log.
    pub fn append(&mut self, events: &[StoredEvent]) -> io::Result<()> {
        let mut last = self.last_key;
        for e in events {
            let k = e.key();
            if last.is_some_and(|l| k < l) {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("out-of-order append {k:?} < {last:?}")));
            }
            last = Some(k);
        }
        let mut rest = events;
        while !rest.is_empty() {
            let need_new = match self.segments.values().next_back() {
                None => true,
                Some(s) => !matches!(s.body, Body::Plain) || s.len >= self.segment_events,
            };
            if need_new {
                let first = self.len;
                let path = seg_path(&self.dir, first, false);
                let file = OpenOptions::new().read(true).append(true).create(true).open(&path)?;
                file.set_len(0)?;
                self.segments.insert(
                    first,
                    Segment {
                        first,
                        len: 0,
                        bytes: 0,
                        first_key: None,
                        modified: SystemTime::now(),
                        path,
                        file,
                        body: Body::Plain,
                    },
                );
            }
            let seg = self.segments.values_mut().next_back().unwrap();
            let take = ((self.segment_events - seg.len.min(self.segment_events)) as usize).max(1).min(rest.len());
            let (now, later) = rest.split_at(take);
            let mut buf = Vec::with_capacity(now.len() * RECORD_LEN);
            for e in now {
                encode_record(e, &mut buf);
            }
            (&seg.file).write_all(&buf)?;
            seg.first_key.get_or_insert(now[0].key());
            seg.len += now.len() as u64;
            seg.bytes += buf.len() as u64;
            seg.modified = SystemTime::now();
            self.len += now.len() as u64;
            rest = later;
        }
        self.last_key = last;
        Ok(())
    }

    pub fn sync(&self) -> io::Result<()> {
        match self.segments.values().next_back() {
            Some(s) => s.file.sync_data(),
            None => Ok(()),
        }
    }

    pub fn last_key(&self) -> Option<EventKey> {
        self.last_key
    }

    /// Bytes on disk of all segments.
    pub fn bytes(&self) -> u64 {
        self.segments.values().map(|s| s.bytes).sum()
    }

    pub fn segments(&self) -> Vec<SegmentInfo> {
        self.segments
            .values()
            .map(|s| SegmentInfo {
                first: s.first,
                len: s.len,
                bytes: s.bytes,
                packed: matches!(s.body, Body::Packed(_)),
                modified: s.modified,
            })
            .collect()
    }

    /// Sealed plain segments (every plain one but the newest), to pack.
    pub fn pack_jobs(&self) -> Vec<PackJob> {
        let newest = self.segments.keys().next_back().copied();
        self.segments
            .values()
            .filter(|s| matches!(s.body, Body::Plain) && Some(s.first) != newest && s.len > 0)
            .map(|s| PackJob { first: s.first, len: s.len, src: s.path.clone(), dst: seg_path(&self.dir, s.first, true) })
            .collect()
    }

    /// Swap in a segment packed by [`pack_segment`]. Returns the bytes saved,
    /// or `None` if the segment is gone or changed meanwhile.
    pub fn install_packed(&mut self, job: &PackJob) -> io::Result<Option<u64>> {
        let tmp = job.dst.with_extension("lz.tmp");
        let current = self.segments.get(&job.first).is_some_and(|s| matches!(s.body, Body::Plain) && s.len == job.len);
        if !current {
            let _ = fs::remove_file(&tmp);
            return Ok(None);
        }
        fs::rename(&tmp, &job.dst)?;
        let seg = Segment::open_packed(&job.dst, job.first)?;
        let old = self.segments.insert(job.first, seg).unwrap();
        fs::remove_file(&old.path)?;
        Ok(Some(old.bytes.saturating_sub(self.segments[&job.first].bytes)))
    }

    /// Remove every segment that ends at or before `index`, which must be the
    /// first index of a segment (or the end of the log). Returns the events
    /// and bytes removed.
    pub fn drop_before(&mut self, index: u64) -> io::Result<(u64, u64)> {
        if index > self.len || (index < self.len && !self.segments.contains_key(&index)) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{index} is not a segment boundary")));
        }
        let gone: Vec<u64> = self.segments.range(..index).map(|(&k, _)| k).collect();
        let (mut events, mut bytes) = (0, 0);
        for k in gone {
            let s = self.segments.remove(&k).unwrap();
            fs::remove_file(&s.path)?;
            events += s.len;
            bytes += s.bytes;
        }
        self.base = self.base.max(index);
        Ok((events, bytes))
    }

    fn segment(&self, index: u64) -> Result<&Segment, ReplayError> {
        self.segments
            .range(..=index)
            .next_back()
            .map(|(_, s)| s)
            .filter(|s| index < s.end())
            .ok_or_else(|| {
                if index < self.base {
                    ReplayError::Retained(self.base)
                } else {
                    ReplayError::Log(format!("index {index} is beyond the log"))
                }
            })
    }
}

impl EventLog for FileLog {
    fn len(&self) -> u64 {
        self.len
    }

    fn first_index(&self) -> u64 {
        self.base
    }

    fn partition_point(&self, key: &EventKey) -> Result<u64, ReplayError> {
        // The last segment whose first event is <= key holds the boundary.
        let seg = self.segments.values().rev().find(|s| s.first_key.is_some_and(|k| k <= *key));
        match seg {
            None => Ok(self.base),
            Some(s) => Ok(s.first + s.count_le(key).map_err(log_err)?),
        }
    }

    fn key_at(&self, index: u64) -> Result<Option<EventKey>, ReplayError> {
        if index >= self.len || index < self.base {
            return Ok(None);
        }
        Ok(Some(self.segment(index)?.read(index).map_err(log_err)?.key()))
    }

    fn visit(&self, range: Range<u64>, f: &mut dyn FnMut(&StoredEvent)) -> Result<(), ReplayError> {
        let end = range.end.min(self.len);
        let start = range.start.min(end);
        if start >= end {
            return Ok(());
        }
        if start < self.base {
            return Err(ReplayError::Retained(self.base));
        }
        let first_seg = self.segment(start)?.first;
        for s in self.segments.range(first_seg..end).map(|(_, s)| s) {
            s.visit(start..end, f).map_err(log_err)?;
        }
        Ok(())
    }
}

/// Raw append-only file of [`StoredEvent`] records with CRC (used for the
/// reorder journal and for late events).
pub struct RecordFile {
    file: File,
    bytes: u64,
}

impl RecordFile {
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new().read(true).append(true).create(true).open(path)?;
        let bytes = file.metadata()?.len();
        Ok(Self { file, bytes })
    }

    pub fn append(&mut self, events: &[StoredEvent]) -> io::Result<()> {
        let mut buf = Vec::with_capacity(events.len() * RECORD_LEN);
        for e in events {
            encode_record(e, &mut buf);
        }
        (&self.file).write_all(&buf)?;
        self.bytes += buf.len() as u64;
        Ok(())
    }

    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    pub fn sync(&self) -> io::Result<()> {
        self.file.sync_data()
    }

    /// All valid records (a torn tail is ignored).
    pub fn read_all(&self) -> io::Result<Vec<StoredEvent>> {
        let mut buf = vec![0u8; self.bytes as usize];
        self.file.read_exact_at(&mut buf, 0)?;
        Ok(buf.as_chunks::<RECORD_LEN>().0.iter().map_while(|r| decode_record(r)).collect())
    }

    pub fn truncate(&mut self) -> io::Result<()> {
        self.file.set_len(0)?;
        self.bytes = 0;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use edge_common::TelemetryEvent;

    fn ev(epoch: u32, ts: u64, seq: u64) -> StoredEvent {
        let mut e = TelemetryEvent::zeroed();
        e.timestamp_ns = ts;
        e.seq_id = seq;
        e.payload[0] = (seq % 251) as u8;
        StoredEvent { epoch, ev: e }
    }

    fn all(log: &FileLog, r: Range<u64>) -> Vec<u64> {
        let mut seen = Vec::new();
        log.visit(r, &mut |e| seen.push(e.ev.seq_id)).unwrap();
        seen
    }

    #[test]
    fn append_search_visit_and_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("log");
        let mut log = FileLog::open(&p, 0, 3_000, None).unwrap();
        let events: Vec<_> = (0..10_000).map(|i| ev(1, 100 + i / 3, i)).collect();
        log.append(&events[..5000]).unwrap();
        log.append(&events[5000..]).unwrap();
        assert_eq!(log.len(), 10_000);
        assert_eq!(log.segments().len(), 4, "rolled over every 3,000 events");
        assert_eq!(log.partition_point(&EventKey::end_of(1, 100)).unwrap(), 3);
        assert_eq!(log.partition_point(&EventKey::MIN).unwrap(), 0);
        assert_eq!(log.partition_point(&EventKey::MAX).unwrap(), 10_000);
        assert_eq!(all(&log, 2990..3010), (2990..3010).collect::<Vec<_>>());
        assert!(log.append(&[ev(1, 5, 0)]).is_err(), "out of order must be refused");
        drop(log);

        // Simulate a torn write: half a record at the end of the newest segment.
        let f = OpenOptions::new().append(true).open(p.join(format!("{:020}.seg", 9_000))).unwrap();
        (&f).write_all(&[0xAB; RECORD_LEN / 2]).unwrap();
        let log = FileLog::open(&p, 0, 3_000, None).unwrap();
        assert_eq!(log.len(), 10_000);
        assert_eq!(log.last_key().unwrap().seq_id, 9_999);
    }

    #[test]
    fn corrupt_tail_record_is_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("log");
        let mut log = FileLog::open(&p, 0, 100, None).unwrap();
        log.append(&(0..10).map(|i| ev(1, i, i)).collect::<Vec<_>>()).unwrap();
        drop(log);
        let f = OpenOptions::new().write(true).open(p.join(format!("{:020}.seg", 0))).unwrap();
        f.write_all_at(&[0xFF; 8], 9 * RECORD_LEN as u64 + 10).unwrap();
        let log = FileLog::open(&p, 0, 100, None).unwrap();
        assert_eq!(log.len(), 9);
    }

    #[test]
    fn single_file_log_is_migrated() {
        let dir = tempfile::tempdir().unwrap();
        let mut buf = Vec::new();
        for i in 0..500 {
            encode_record(&ev(1, i, i), &mut buf);
        }
        fs::write(dir.path().join("events.log"), &buf).unwrap();
        let mut log = FileLog::open(&dir.path().join("log"), 0, 200, Some(&dir.path().join("events.log"))).unwrap();
        assert_eq!(log.len(), 500);
        assert!(!dir.path().join("events.log").exists());
        assert_eq!(log.segments().iter().map(|s| (s.first, s.len)).collect::<Vec<_>>(), vec![(0, 200), (200, 200), (400, 100)]);
        log.append(&[ev(1, 600, 500)]).unwrap();
        assert_eq!(log.segments().len(), 3);
        assert_eq!(all(&log, 0..501), (0..501).collect::<Vec<_>>());
    }

    #[test]
    fn packed_segments_read_like_plain_ones_and_retention_drops_a_prefix() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("log");
        let seg = 10_000;
        let mut log = FileLog::open(&p, 0, seg, None).unwrap();
        let events: Vec<_> = (0..45_000u64).map(|i| ev(1 + (i >= 30_000) as u32, 1_000 + i / 2, i)).collect();
        for c in events.chunks(1_234) {
            log.append(c).unwrap();
        }
        let keys: Vec<EventKey> = events.iter().map(|e| e.key()).collect();
        let probes = [EventKey::MIN, keys[0], keys[4_095], keys[4_096], keys[12_345], keys[29_999], keys[30_000], keys[44_999]];
        let before: Vec<u64> = probes.iter().map(|k| log.partition_point(k).unwrap()).collect();
        let plain_bytes = log.bytes();

        let jobs = log.pack_jobs();
        assert_eq!(jobs.iter().map(|j| j.first).collect::<Vec<_>>(), vec![0, 10_000, 20_000, 30_000]);
        for j in &jobs {
            pack_segment(j).unwrap();
            assert!(log.install_packed(j).unwrap().unwrap() > 0);
        }
        assert!(log.bytes() * 3 < plain_bytes, "packed {} vs plain {plain_bytes}", log.bytes());
        let after: Vec<u64> = probes.iter().map(|k| log.partition_point(k).unwrap()).collect();
        assert_eq!(before, after);
        assert_eq!(all(&log, 4_000..26_000), (4_000..26_000).collect::<Vec<_>>());
        assert_eq!(log.key_at(20_001).unwrap(), Some(keys[20_001]));

        // Packed segments survive a reopen; appends continue in plain form.
        drop(log);
        let mut log = FileLog::open(&p, 0, seg, None).unwrap();
        assert_eq!(log.len(), 45_000);
        log.append(&[ev(2, 1_000_000, 45_000)]).unwrap();
        assert_eq!(all(&log, 44_990..45_001), (44_990..45_001).collect::<Vec<_>>());

        // Retention: only whole segments, from the front.
        assert!(log.drop_before(15_000).is_err());
        let (n, _) = log.drop_before(20_000).unwrap();
        assert_eq!(n, 20_000);
        assert_eq!(log.first_index(), 20_000);
        assert_eq!(log.key_at(19_999).unwrap(), None);
        assert!(matches!(log.visit(19_999..20_001, &mut |_| ()), Err(ReplayError::Retained(20_000))));
        assert_eq!(log.partition_point(&keys[100]).unwrap(), 20_000);
        assert_eq!(log.partition_point(&keys[25_000]).unwrap(), 25_001);
        drop(log);
        let log = FileLog::open(&p, 20_000, seg, None).unwrap();
        assert_eq!((log.first_index(), log.len()), (20_000, 45_001));
    }

    #[test]
    fn interrupted_retention_is_finished_on_open() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("log");
        let mut log = FileLog::open(&p, 0, 100, None).unwrap();
        log.append(&(0..350).map(|i| ev(1, i, i)).collect::<Vec<_>>()).unwrap();
        drop(log);
        // The partition recorded base 200, then crashed before deleting.
        let log = FileLog::open(&p, 200, 100, None).unwrap();
        assert_eq!((log.first_index(), log.len(), log.segments().len()), (200, 350, 2));
    }
}
