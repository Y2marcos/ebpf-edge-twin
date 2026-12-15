//! Flash-safe write-ahead log for encoded batches.
//!
//! * Fixed-size segments (64 KiB by default), preallocated at creation and
//!   written with large positional writes, so steady-state writes never
//!   change file size or metadata (kinder to eMMC/SD flash translation layers).
//! * A bounded ring of segments: when it is full the oldest segment is
//!   recycled even if unsent, and its events are counted as `dropped_events`
//!   (reported upstream so the twin can explain the sequence gap).
//! * Records carry a CRC; a torn tail after power loss is ignored on reopen.
//! * Upload is at-least-once: batches stay until the store acknowledges them,
//!   and batch ids are strictly increasing across restarts so the store can
//!   apply each exactly once.
//!
//! Segment: `"EWAL" | version u32 | seq u64` then records
//! `len u32 | crc32 u32 | batch_id u64 | events u32 | payload[len]`,
//! terminated by a zero `len` (the preallocated zero fill).

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const SEG_MAGIC: &[u8; 4] = b"EWAL";
const SEG_VERSION: u32 = 1;
const SEG_HEADER: usize = 16;
const REC_HEADER: usize = 20;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct WalConfig {
    pub dir: PathBuf,
    pub segment_bytes: u32,
    /// Ring size: segment_bytes * max_segments of history survives an outage
    /// (16 MiB by default).
    pub max_segments: u32,
    /// Write buffered records to the device once this many bytes are pending...
    pub flush_bytes: usize,
    /// ...or this long after the first unflushed record (bounded data loss on
    /// power failure versus flash wear). Point `dir` at tmpfs and raise this to
    /// trade durability for zero flash writes.
    pub flush_interval_ms: u64,
    /// fsync after each flush.
    pub fsync: bool,
}

impl Default for WalConfig {
    fn default() -> Self {
        Self {
            dir: PathBuf::from("/var/lib/edge-agent/wal"),
            segment_bytes: 64 * 1024,
            max_segments: 256,
            flush_bytes: 32 * 1024,
            flush_interval_ms: 1_000,
            fsync: true,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub batch_id: u64,
    pub events: u32,
    seg: u64,
    offset: u32,
    len: u32,
}

struct Active {
    seq: u64,
    file: File,
    buf: Vec<u8>,
    /// Bytes of `buf` already written to the file.
    flushed: usize,
    first_unflushed: Option<Instant>,
}

pub struct Wal {
    cfg: WalConfig,
    /// seq -> highest batch id in that segment.
    segments: BTreeMap<u64, u64>,
    active: Option<Active>,
    unacked: VecDeque<Entry>,
    acked: u64,
    ack_written: u64,
    ack_written_at: Instant,
    next_batch_id: u64,
    /// Events lost because unsent segments were recycled (cumulative).
    pub dropped_events: u64,
}

fn seg_path(dir: &Path, seq: u64) -> PathBuf {
    dir.join(format!("{seq:020}.seg"))
}

fn rec_crc(batch_id: u64, events: u32, payload: &[u8]) -> u32 {
    let mut h = crc32fast::Hasher::new();
    h.update(&batch_id.to_le_bytes());
    h.update(&events.to_le_bytes());
    h.update(payload);
    h.finalize()
}

impl Wal {
    /// Largest payload that fits one segment.
    pub fn max_payload(&self) -> usize {
        self.cfg.segment_bytes as usize - SEG_HEADER - REC_HEADER
    }

    pub fn open(cfg: WalConfig) -> io::Result<Self> {
        fs::create_dir_all(&cfg.dir)?;
        let acked = read_u64_file(&cfg.dir.join("ack"))?.unwrap_or(0);
        let mut segments = BTreeMap::new();
        let mut unacked = VecDeque::new();
        let mut max_id = acked;
        let mut seqs: Vec<u64> = fs::read_dir(&cfg.dir)?
            .filter_map(|e| e.ok()?.file_name().to_str()?.strip_suffix(".seg")?.parse().ok())
            .collect();
        seqs.sort_unstable();
        for seq in seqs {
            let data = fs::read(seg_path(&cfg.dir, seq))?;
            if data.len() < SEG_HEADER || &data[..4] != SEG_MAGIC {
                tracing::warn!(seq, "discarding unreadable WAL segment");
                fs::remove_file(seg_path(&cfg.dir, seq))?;
                continue;
            }
            let mut off = SEG_HEADER;
            let mut seg_max = 0;
            while off + REC_HEADER <= data.len() {
                let len = u32::from_le_bytes(data[off..off + 4].try_into().unwrap()) as usize;
                if len == 0 || off + REC_HEADER + len > data.len() {
                    break;
                }
                let crc = u32::from_le_bytes(data[off + 4..off + 8].try_into().unwrap());
                let batch_id = u64::from_le_bytes(data[off + 8..off + 16].try_into().unwrap());
                let events = u32::from_le_bytes(data[off + 16..off + 20].try_into().unwrap());
                let payload = &data[off + REC_HEADER..off + REC_HEADER + len];
                if rec_crc(batch_id, events, payload) != crc {
                    tracing::warn!(seq, off, "torn WAL record, ignoring the rest of the segment");
                    break;
                }
                seg_max = seg_max.max(batch_id);
                max_id = max_id.max(batch_id);
                if batch_id > acked {
                    unacked.push_back(Entry { batch_id, events, seg: seq, offset: off as u32, len: len as u32 });
                }
                off += REC_HEADER + len;
            }
            segments.insert(seq, seg_max);
        }
        let mut wal = Self {
            cfg,
            segments,
            active: None,
            unacked,
            acked,
            ack_written: acked,
            ack_written_at: Instant::now(),
            next_batch_id: max_id + 1,
            dropped_events: 0,
        };
        wal.gc()?;
        Ok(wal)
    }

    pub fn next_batch_id(&self) -> u64 {
        self.next_batch_id
    }

    pub fn acked(&self) -> u64 {
        self.acked
    }

    pub fn pending(&self) -> &VecDeque<Entry> {
        &self.unacked
    }

    pub fn pending_events(&self) -> u64 {
        self.unacked.iter().map(|e| e.events as u64).sum()
    }

    /// Append one batch. `encode` receives the batch id to embed.
    pub fn append(&mut self, events: u32, encode: impl FnOnce(u64) -> Vec<u8>) -> io::Result<u64> {
        let id = self.next_batch_id;
        let payload = encode(id);
        if payload.len() > self.max_payload() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "batch larger than a WAL segment"));
        }
        let need = REC_HEADER + payload.len();
        let fits = self.active.as_ref().is_some_and(|a| a.buf.len() + need <= self.cfg.segment_bytes as usize);
        if !fits {
            self.roll()?;
        }
        let a = self.active.as_mut().unwrap();
        let offset = a.buf.len() as u32;
        a.buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        a.buf.extend_from_slice(&rec_crc(id, events, &payload).to_le_bytes());
        a.buf.extend_from_slice(&id.to_le_bytes());
        a.buf.extend_from_slice(&events.to_le_bytes());
        a.buf.extend_from_slice(&payload);
        a.first_unflushed.get_or_insert_with(Instant::now);
        let seq = a.seq;
        self.segments.insert(seq, id);
        self.unacked.push_back(Entry { batch_id: id, events, seg: seq, offset, len: payload.len() as u32 });
        self.next_batch_id += 1;
        self.maybe_flush()?;
        Ok(id)
    }

    /// Close the active segment and start a new one, recycling the oldest
    /// segment if the ring is full.
    fn roll(&mut self) -> io::Result<()> {
        self.flush()?;
        self.active = None;
        while self.segments.len() >= self.cfg.max_segments as usize {
            let (&oldest, _) = self.segments.first_key_value().unwrap();
            let lost: u64 = self.unacked.iter().filter(|e| e.seg == oldest).map(|e| e.events as u64).sum();
            if lost > 0 {
                tracing::warn!(segment = oldest, events = lost, "WAL full: recycling unsent segment");
            }
            self.dropped_events += lost;
            self.unacked.retain(|e| e.seg != oldest);
            self.segments.remove(&oldest);
            fs::remove_file(seg_path(&self.cfg.dir, oldest))?;
        }
        let seq = self.segments.last_key_value().map_or(0, |(s, _)| s + 1);
        let file = OpenOptions::new().read(true).write(true).create_new(true).open(seg_path(&self.cfg.dir, seq))?;
        file.set_len(self.cfg.segment_bytes as u64)?; // preallocate, zero filled
        let mut buf = Vec::with_capacity(self.cfg.segment_bytes as usize);
        buf.extend_from_slice(SEG_MAGIC);
        buf.extend_from_slice(&SEG_VERSION.to_le_bytes());
        buf.extend_from_slice(&seq.to_le_bytes());
        self.segments.insert(seq, 0);
        self.active = Some(Active { seq, file, buf, flushed: 0, first_unflushed: Some(Instant::now()) });
        Ok(())
    }

    /// Flush if the byte or time threshold is reached.
    pub fn maybe_flush(&mut self) -> io::Result<()> {
        let due = self.active.as_ref().is_some_and(|a| {
            a.buf.len() - a.flushed >= self.cfg.flush_bytes
                || a.first_unflushed.is_some_and(|t| t.elapsed() >= Duration::from_millis(self.cfg.flush_interval_ms))
        });
        if due {
            self.flush()?;
        }
        if self.acked > self.ack_written && self.ack_written_at.elapsed() >= Duration::from_millis(self.cfg.flush_interval_ms) {
            self.write_ack()?;
        }
        Ok(())
    }

    pub fn flush(&mut self) -> io::Result<()> {
        if let Some(a) = self.active.as_mut() {
            if a.flushed < a.buf.len() {
                a.file.write_all_at(&a.buf[a.flushed..], a.flushed as u64)?;
                if self.cfg.fsync {
                    a.file.sync_data()?;
                }
                a.flushed = a.buf.len();
            }
            a.first_unflushed = None;
        }
        Ok(())
    }

    /// Read a pending batch's bytes.
    pub fn read(&self, e: &Entry) -> io::Result<Vec<u8>> {
        let start = e.offset as usize + REC_HEADER;
        if let Some(a) = self.active.as_ref().filter(|a| a.seq == e.seg) {
            return Ok(a.buf[start..start + e.len as usize].to_vec());
        }
        let f = File::open(seg_path(&self.cfg.dir, e.seg))?;
        let mut out = vec![0u8; e.len as usize];
        f.read_exact_at(&mut out, start as u64)?;
        Ok(out)
    }

    /// The store has applied every batch up to and including `batch_id`.
    pub fn ack(&mut self, batch_id: u64) -> io::Result<()> {
        if batch_id <= self.acked {
            return Ok(());
        }
        self.acked = batch_id;
        while self.unacked.front().is_some_and(|e| e.batch_id <= batch_id) {
            self.unacked.pop_front();
        }
        self.gc()
    }

    /// Delete closed segments whose batches are all acknowledged.
    fn gc(&mut self) -> io::Result<()> {
        let active = self.active.as_ref().map(|a| a.seq);
        let done: Vec<u64> = self
            .segments
            .iter()
            .filter(|(seq, max)| Some(**seq) != active && **max <= self.acked)
            .map(|(s, _)| *s)
            .collect();
        if !done.is_empty() {
            // Persist the ack before deleting, so ids never go backwards.
            self.write_ack()?;
            for s in done {
                self.segments.remove(&s);
                fs::remove_file(seg_path(&self.cfg.dir, s))?;
            }
        }
        Ok(())
    }

    fn write_ack(&mut self) -> io::Result<()> {
        write_u64_file(&self.cfg.dir.join("ack"), self.acked, self.cfg.fsync)?;
        self.ack_written = self.acked;
        self.ack_written_at = Instant::now();
        Ok(())
    }

    /// Bump and persist the probe epoch (called once per probe load).
    pub fn next_epoch(&self) -> io::Result<u32> {
        let p = self.cfg.dir.join("epoch");
        let e = read_u64_file(&p)?.unwrap_or(0) + 1;
        write_u64_file(&p, e, true)?;
        Ok(e as u32)
    }
}

fn read_u64_file(p: &Path) -> io::Result<Option<u64>> {
    match fs::read(p) {
        Ok(b) if b.len() == 12 => {
            let v = u64::from_le_bytes(b[..8].try_into().unwrap());
            let crc = u32::from_le_bytes(b[8..12].try_into().unwrap());
            Ok((crc32fast::hash(&b[..8]) == crc).then_some(v))
        }
        Ok(_) => Ok(None),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn write_u64_file(p: &Path, v: u64, sync: bool) -> io::Result<()> {
    let tmp = p.with_extension("tmp");
    let mut b = v.to_le_bytes().to_vec();
    b.extend_from_slice(&crc32fast::hash(&b).to_le_bytes());
    let f = File::create(&tmp)?;
    f.write_all_at(&b, 0)?;
    if sync {
        f.sync_data()?;
    }
    fs::rename(tmp, p)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(dir: &Path) -> WalConfig {
        WalConfig {
            dir: dir.to_path_buf(),
            segment_bytes: 4096,
            max_segments: 4,
            flush_bytes: 1 << 20,
            flush_interval_ms: 60_000,
            fsync: false,
        }
    }

    fn payload(id: u64, n: usize) -> Vec<u8> {
        (0..n).map(|i| (id as usize + i) as u8).collect()
    }

    #[test]
    fn append_read_ack_and_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = Wal::open(cfg(dir.path())).unwrap();
        let ids: Vec<u64> = (0..20).map(|_| w.append(3, |id| payload(id, 900)).unwrap()).collect();
        assert_eq!(ids, (1..=20).collect::<Vec<_>>());
        // 4 KiB segments hold 4 records each -> ring of 4 recycled 1 segment so far.
        assert_eq!(w.dropped_events, 4 * 3);
        assert_eq!(w.pending().front().unwrap().batch_id, 5);
        for e in w.pending().clone() {
            assert_eq!(w.read(&e).unwrap(), payload(e.batch_id, 900));
        }
        w.ack(10).unwrap();
        assert_eq!(w.pending().front().unwrap().batch_id, 11);
        w.flush().unwrap();
        drop(w);

        let mut w = Wal::open(cfg(dir.path())).unwrap();
        assert_eq!(w.acked(), 10);
        assert_eq!(w.pending().len(), 10);
        assert_eq!(w.next_batch_id(), 21);
        for e in w.pending().clone() {
            assert_eq!(w.read(&e).unwrap(), payload(e.batch_id, 900));
        }
        w.ack(20).unwrap();
        assert!(w.pending().is_empty());
        assert_eq!(w.append(1, |id| payload(id, 10)).unwrap(), 21);
    }

    #[test]
    fn unflushed_tail_is_lost_but_ids_stay_monotonic() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = Wal::open(cfg(dir.path())).unwrap();
        for _ in 0..3 {
            w.append(1, |id| payload(id, 100)).unwrap();
        }
        w.flush().unwrap();
        w.append(1, |id| payload(id, 100)).unwrap(); // never flushed: "power loss"
        drop(w);
        let w = Wal::open(cfg(dir.path())).unwrap();
        assert_eq!(w.pending().len(), 3);
        assert_eq!(w.next_batch_id(), 4);
    }

    #[test]
    fn torn_record_is_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = Wal::open(cfg(dir.path())).unwrap();
        for _ in 0..3 {
            w.append(1, |id| payload(id, 100)).unwrap();
        }
        w.flush().unwrap();
        drop(w);
        // Corrupt the last record's payload.
        let seg = seg_path(dir.path(), 0);
        let f = OpenOptions::new().write(true).open(&seg).unwrap();
        f.write_all_at(&[0xFF; 4], (SEG_HEADER + 2 * (REC_HEADER + 100) + REC_HEADER + 50) as u64).unwrap();
        let w = Wal::open(cfg(dir.path())).unwrap();
        assert_eq!(w.pending().len(), 2);
    }

    #[test]
    fn segments_are_preallocated_and_fully_acked_ones_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = Wal::open(cfg(dir.path())).unwrap();
        for _ in 0..9 {
            w.append(1, |id| payload(id, 900)).unwrap();
        }
        let sizes: Vec<u64> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().is_some_and(|x| x == "seg"))
            .map(|e| e.metadata().unwrap().len())
            .collect();
        assert_eq!(sizes, vec![4096; 3]);
        w.ack(8).unwrap();
        let segs = fs::read_dir(dir.path()).unwrap().filter(|e| e.as_ref().unwrap().path().extension().is_some_and(|x| x == "seg")).count();
        assert_eq!(segs, 1, "only the active segment remains");
    }

    #[test]
    fn epochs_increase() {
        let dir = tempfile::tempdir().unwrap();
        let w = Wal::open(cfg(dir.path())).unwrap();
        assert_eq!(w.next_epoch().unwrap(), 1);
        assert_eq!(w.next_epoch().unwrap(), 2);
    }
}
