//! Append-only, fixed-record event log for one gateway.
//!
//! Each record is a [`StoredEvent`] (100 bytes) followed by its CRC32, so record
//! `i` lives at byte `i * RECORD_LEN`: random access and binary search by key
//! need no separate index. A torn tail (crash mid-write) is detected by CRC
//! and truncated on open.

use edge_common::{EventKey, StoredEvent};
use edge_twin::replay::{EventLog, ReplayError};
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::ops::Range;
use std::os::unix::fs::FileExt;
use std::path::Path;

pub const RECORD_LEN: usize = StoredEvent::ENCODED_LEN + 4;
const READ_CHUNK: u64 = 4096;

pub struct FileLog {
    file: File,
    len: u64,
    last_key: Option<EventKey>,
}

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

impl FileLog {
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new().read(true).append(true).create(true).open(path)?;
        let mut n = file.metadata()?.len() / RECORD_LEN as u64;
        // Drop a torn or corrupt tail.
        let mut buf = vec![0u8; RECORD_LEN];
        let mut last_key = None;
        while n > 0 {
            file.read_exact_at(&mut buf, (n - 1) * RECORD_LEN as u64)?;
            if let Some(e) = decode_record(&buf) {
                last_key = Some(e.key());
                break;
            }
            tracing::warn!(index = n - 1, "dropping corrupt log tail record");
            n -= 1;
        }
        file.set_len(n * RECORD_LEN as u64)?;
        Ok(Self { file, len: n, last_key })
    }

    /// Append events, which must sort after everything already in the log.
    pub fn append(&mut self, events: &[StoredEvent]) -> io::Result<()> {
        let mut buf = Vec::with_capacity(events.len() * RECORD_LEN);
        let mut last = self.last_key;
        for e in events {
            let k = e.key();
            if last.is_some_and(|l| k < l) {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("out-of-order append {k:?} < {last:?}")));
            }
            last = Some(k);
            encode_record(e, &mut buf);
        }
        (&self.file).write_all(&buf)?;
        self.len += events.len() as u64;
        self.last_key = last;
        Ok(())
    }

    pub fn sync(&self) -> io::Result<()> {
        self.file.sync_data()
    }

    pub fn last_key(&self) -> Option<EventKey> {
        self.last_key
    }

    fn read(&self, index: u64) -> Result<StoredEvent, ReplayError> {
        let mut buf = [0u8; RECORD_LEN];
        self.file
            .read_exact_at(&mut buf, index * RECORD_LEN as u64)
            .map_err(|e| ReplayError::Log(e.to_string()))?;
        decode_record(&buf).ok_or_else(|| ReplayError::Log(format!("CRC mismatch at record {index}")))
    }
}

impl EventLog for FileLog {
    fn len(&self) -> u64 {
        self.len
    }

    fn partition_point(&self, key: &EventKey) -> Result<u64, ReplayError> {
        let (mut lo, mut hi) = (0u64, self.len);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if self.read(mid)?.key() <= *key {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        Ok(lo)
    }

    fn key_at(&self, index: u64) -> Result<Option<EventKey>, ReplayError> {
        if index >= self.len {
            return Ok(None);
        }
        Ok(Some(self.read(index)?.key()))
    }

    fn visit(&self, range: Range<u64>, f: &mut dyn FnMut(&StoredEvent)) -> Result<(), ReplayError> {
        let end = range.end.min(self.len);
        let mut i = range.start.min(end);
        let mut buf = Vec::new();
        while i < end {
            let n = (end - i).min(READ_CHUNK);
            buf.resize(n as usize * RECORD_LEN, 0);
            self.file
                .read_exact_at(&mut buf, i * RECORD_LEN as u64)
                .map_err(|e| ReplayError::Log(e.to_string()))?;
            for (j, rec) in buf.as_chunks::<RECORD_LEN>().0.iter().enumerate() {
                let e = decode_record(rec)
                    .ok_or_else(|| ReplayError::Log(format!("CRC mismatch at record {}", i + j as u64)))?;
                f(&e);
            }
            i += n;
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
        StoredEvent { epoch, ev: e }
    }

    #[test]
    fn append_search_visit_and_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("events.log");
        let mut log = FileLog::open(&p).unwrap();
        let events: Vec<_> = (0..10_000).map(|i| ev(1, 100 + i / 3, i)).collect();
        log.append(&events[..5000]).unwrap();
        log.append(&events[5000..]).unwrap();
        assert_eq!(log.len(), 10_000);
        assert_eq!(log.partition_point(&EventKey::end_of(1, 100)).unwrap(), 3);
        assert_eq!(log.partition_point(&EventKey::MIN).unwrap(), 0);
        assert_eq!(log.partition_point(&EventKey::MAX).unwrap(), 10_000);
        let mut seen = Vec::new();
        log.visit(4090..4200, &mut |e| seen.push(e.ev.seq_id)).unwrap();
        assert_eq!(seen, (4090..4200).collect::<Vec<_>>());
        assert!(log.append(&[ev(1, 5, 0)]).is_err(), "out of order must be refused");
        drop(log);

        // Simulate a torn write: half a record at the end.
        let f = OpenOptions::new().append(true).open(&p).unwrap();
        (&f).write_all(&[0xAB; RECORD_LEN / 2]).unwrap();
        let log = FileLog::open(&p).unwrap();
        assert_eq!(log.len(), 10_000);
        assert_eq!(log.last_key().unwrap().seq_id, 9_999);
    }

    #[test]
    fn corrupt_tail_record_is_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("events.log");
        let mut log = FileLog::open(&p).unwrap();
        log.append(&(0..10).map(|i| ev(1, i, i)).collect::<Vec<_>>()).unwrap();
        drop(log);
        let f = OpenOptions::new().write(true).open(&p).unwrap();
        f.write_all_at(&[0xFF; 8], 9 * RECORD_LEN as u64 + 10).unwrap();
        let log = FileLog::open(&p).unwrap();
        assert_eq!(log.len(), 9);
    }
}
