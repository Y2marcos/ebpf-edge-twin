//! One gateway's stream: exactly-once batch application, a bounded reorder
//! window that turns "roughly ordered" ring-buffer output into a strictly
//! ordered log, and a snapshot builder that follows the log head.

use crate::log::{FileLog, RecordFile};
use crate::snapshots::FileSnapshots;
use edge_common::{Batch, EventKey, StoredEvent, TelemetryEvent};
use edge_twin::replay::{EventLog, SnapshotBuilder, SnapshotPolicy, SnapshotStore};
use edge_twin::{Twin, TwinState};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PartitionMeta {
    pub gateway_id: u64,
    /// Highest batch id applied; anything at or below is a retransmission.
    pub last_batch_id: Option<u64>,
    pub epoch: u32,
    pub mono_to_wall_ns: i64,
    pub kernel_lost: u64,
    pub shed: u64,
    pub batches: u64,
    pub duplicate_batches: u64,
    /// Events that arrived after the reorder window had already passed them.
    pub late_events: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IngestOutcome {
    Applied { events: usize, late: usize },
    Duplicate,
}

pub struct PartitionConfig {
    pub twin: Twin,
    pub policy: SnapshotPolicy,
    /// Events wait this long (kernel time) in the reorder buffer before they
    /// are committed to the log, so cross-CPU ktime skew is absorbed.
    pub reorder_window_ns: u64,
    pub durable: bool,
}

pub struct Partition {
    pub meta: PartitionMeta,
    dir: PathBuf,
    pub log: FileLog,
    pub snaps: FileSnapshots,
    builder: SnapshotBuilder,
    reorder: BTreeMap<EventKey, TelemetryEvent>,
    journal: RecordFile,
    late: RecordFile,
    window_ns: u64,
    durable: bool,
    /// Cached cursor state of the last UI seek (makes scrubbing incremental).
    pub cursor: Option<TwinState>,
}

const JOURNAL_COMPACT_BYTES: u64 = 4 << 20;

impl Partition {
    pub fn open(root: &Path, gateway_id: u64, cfg: &PartitionConfig) -> io::Result<Self> {
        let dir = root.join(format!("gw-{gateway_id:016x}"));
        fs::create_dir_all(&dir)?;
        let log = FileLog::open(&dir.join("events.log"))?;
        let mut snaps = FileSnapshots::open(&dir.join("snapshots"), cfg.durable)?;
        snaps.retain_up_to(log.len())?;
        let meta = match fs::read(dir.join("meta.json")) {
            Ok(b) => serde_json::from_slice(&b).map_err(io::Error::other)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => PartitionMeta { gateway_id, ..Default::default() },
            Err(e) => return Err(e),
        };

        // Rebuild the head state: latest snapshot + log tail.
        let mut builder = match snaps.floor(log.len()) {
            Some(i) => SnapshotBuilder::resume(cfg.twin.clone(), cfg.policy, snaps.load(i).map_err(io::Error::other)?),
            None => SnapshotBuilder::new(cfg.twin.clone(), cfg.policy),
        };
        let from = builder.state.applied;
        let mut tail = Vec::new();
        log.visit(from..log.len(), &mut |e| tail.push(*e)).map_err(io::Error::other)?;
        for e in &tail {
            builder.push(e, &mut snaps).map_err(io::Error::other)?;
        }

        // Recover events that were acknowledged but still in the reorder window.
        let journal = RecordFile::open(&dir.join("reorder.journal"))?;
        let mut reorder = BTreeMap::new();
        let last = log.last_key();
        for e in journal.read_all()? {
            if last.is_none_or(|l| e.key() > l) {
                reorder.insert(e.key(), e.ev);
            }
        }
        let late = RecordFile::open(&dir.join("late.log"))?;
        Ok(Self {
            meta,
            dir,
            log,
            snaps,
            builder,
            reorder,
            journal,
            late,
            window_ns: cfg.reorder_window_ns,
            durable: cfg.durable,
            cursor: None,
        })
    }

    /// Live state at the head of the committed log.
    pub fn head(&self) -> &TwinState {
        &self.builder.state
    }

    pub fn pending(&self) -> usize {
        self.reorder.len()
    }

    pub fn ingest(&mut self, batch: &Batch) -> io::Result<IngestOutcome> {
        let h = &batch.header;
        if self.meta.last_batch_id.is_some_and(|l| h.batch_id <= l) {
            self.meta.duplicate_batches += 1;
            return Ok(IngestOutcome::Duplicate);
        }
        let committed = self.log.last_key();
        let mut accepted = Vec::with_capacity(batch.events.len());
        let mut late = Vec::new();
        for ev in &batch.events {
            let e = StoredEvent { epoch: h.epoch, ev: *ev };
            if committed.is_some_and(|c| e.key() <= c) {
                late.push(e);
            } else {
                accepted.push(e);
            }
        }
        // Journal first, then acknowledge: an acked batch survives a crash
        // even while its events are still inside the reorder window.
        self.journal.append(&accepted)?;
        if !late.is_empty() {
            self.late.append(&late)?;
            tracing::warn!(gateway = self.meta.gateway_id, n = late.len(), "late events kept in late.log");
        }
        if self.durable {
            self.journal.sync()?;
        }
        for e in &accepted {
            self.reorder.insert(e.key(), e.ev);
        }
        self.meta.last_batch_id = Some(h.batch_id);
        self.meta.epoch = h.epoch;
        self.meta.mono_to_wall_ns = h.mono_to_wall_ns;
        self.meta.kernel_lost = h.kernel_lost;
        self.meta.shed = h.shed;
        self.meta.batches += 1;
        self.meta.late_events += late.len() as u64;
        self.flush(false)?;
        self.save_meta()?;
        Ok(IngestOutcome::Applied { events: accepted.len(), late: late.len() })
    }

    /// Commit events that have left the reorder window (all of them if `all`).
    pub fn flush(&mut self, all: bool) -> io::Result<usize> {
        let Some((&newest, _)) = self.reorder.last_key_value() else { return Ok(0) };
        let mut out = Vec::new();
        while let Some((&k, _)) = self.reorder.first_key_value() {
            let ripe = all
                || k.epoch < newest.epoch
                || k.timestamp_ns.saturating_add(self.window_ns) <= newest.timestamp_ns;
            if !ripe {
                break;
            }
            let (k, ev) = self.reorder.pop_first().unwrap();
            out.push(StoredEvent { epoch: k.epoch, ev });
        }
        if out.is_empty() {
            return Ok(0);
        }
        self.log.append(&out)?;
        if self.durable {
            self.log.sync()?;
        }
        for e in &out {
            self.builder.push(e, &mut self.snaps).map_err(io::Error::other)?;
        }
        if self.reorder.is_empty() {
            self.journal.truncate()?;
        } else if self.journal.bytes() > JOURNAL_COMPACT_BYTES {
            self.compact_journal()?;
        }
        Ok(out.len())
    }

    fn compact_journal(&mut self) -> io::Result<()> {
        let tmp = self.dir.join("reorder.journal.tmp");
        let _ = fs::remove_file(&tmp);
        let mut f = RecordFile::open(&tmp)?;
        let pending: Vec<_> = self.reorder.iter().map(|(k, ev)| StoredEvent { epoch: k.epoch, ev: *ev }).collect();
        f.append(&pending)?;
        f.sync()?;
        fs::rename(&tmp, self.dir.join("reorder.journal"))?;
        self.journal = RecordFile::open(&self.dir.join("reorder.journal"))?;
        Ok(())
    }

    fn save_meta(&self) -> io::Result<()> {
        let tmp = self.dir.join("meta.json.tmp");
        fs::write(&tmp, serde_json::to_vec_pretty(&self.meta)?)?;
        fs::rename(tmp, self.dir.join("meta.json"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use edge_common::synth::{Incident, Synth, SynthConfig};
    use edge_common::BatchHeader;
    use edge_twin::replay::Replayer;
    use edge_twin::{Dbc, Rules, SAMPLE_DBC, SAMPLE_RULES};

    fn cfg() -> PartitionConfig {
        let rules: Rules = serde_json::from_str(SAMPLE_RULES).unwrap();
        PartitionConfig {
            twin: Twin::new(Dbc::parse(SAMPLE_DBC).unwrap(), rules),
            policy: SnapshotPolicy { every_events: 1_000, every_ns: u64::MAX },
            reorder_window_ns: 50_000_000,
            durable: false,
        }
    }

    fn batches(n_events: usize, per_batch: usize) -> Vec<Batch> {
        let events: Vec<_> = Synth::new(SynthConfig {
            incident: Some(Incident::spread_over(n_events as u64 * 100_000)),
            ..Default::default()
        })
        .take(n_events)
        .collect();
        events
            .chunks(per_batch)
            .enumerate()
            .map(|(i, c)| {
                // Simulate cross-CPU skew: swap neighbours inside each batch.
                let mut c = c.to_vec();
                for j in (1..c.len()).step_by(7) {
                    c.swap(j - 1, j);
                }
                Batch {
                    header: BatchHeader { gateway_id: 7, epoch: 1, batch_id: i as u64 + 1, ..Default::default() },
                    events: c,
                }
            })
            .collect()
    }

    #[test]
    fn reorders_dedupes_and_recovers() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = cfg();
        let bs = batches(20_000, 500);
        let mut p = Partition::open(dir.path(), 7, &cfg).unwrap();
        for (i, b) in bs.iter().enumerate() {
            assert!(matches!(p.ingest(b).unwrap(), IngestOutcome::Applied { late: 0, .. }));
            if i == 10 {
                // Retransmission after a lost ack.
                assert_eq!(p.ingest(&bs[9]).unwrap(), IngestOutcome::Duplicate);
                assert_eq!(p.ingest(b).unwrap(), IngestOutcome::Duplicate);
            }
        }
        assert!(p.pending() > 0, "tail stays inside the reorder window");
        let committed = p.log.len();
        drop(p); // crash without a final flush

        let mut p = Partition::open(dir.path(), 7, &cfg).unwrap();
        assert_eq!(p.log.len(), committed);
        assert_eq!(p.meta.duplicate_batches, 2);
        assert!(p.pending() > 0, "journal restored the reorder buffer");
        p.flush(true).unwrap();
        assert_eq!(p.log.len(), 20_000);
        // The log is strictly ordered and seq ids are complete.
        let mut prev = None;
        let mut seqs = Vec::new();
        p.log.visit(0..p.log.len(), &mut |e| {
            assert!(prev.is_none_or(|k| k < e.key()));
            prev = Some(e.key());
            seqs.push(e.ev.seq_id);
        }).unwrap();
        seqs.sort();
        assert_eq!(seqs, (0..20_000).collect::<Vec<_>>());
        // The head state equals a full replay of the log.
        let reference = edge_twin::replay_from_genesis(&cfg.twin, &p.log, p.log.len()).unwrap();
        assert_eq!(p.head().digest(), reference.digest());
        let mut r = Replayer::new(cfg.twin.clone(), &p.log, &p.snaps);
        r.seek_index(12_345).unwrap();
        assert_eq!(r.state().digest(), edge_twin::replay_from_genesis(&cfg.twin, &p.log, 12_345).unwrap().digest());
    }

    #[test]
    fn late_events_are_set_aside() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = cfg();
        let bs = batches(3_000, 1_000);
        let mut p = Partition::open(dir.path(), 7, &cfg).unwrap();
        p.ingest(&bs[0]).unwrap();
        p.ingest(&bs[1]).unwrap();
        p.flush(true).unwrap();
        // Replay batch 1's events under a new batch id: all are behind the log head.
        let mut again = bs[0].clone();
        again.header.batch_id = 99;
        assert_eq!(p.ingest(&again).unwrap(), IngestOutcome::Applied { events: 0, late: 1_000 });
        assert_eq!(p.meta.late_events, 1_000);
    }
}
