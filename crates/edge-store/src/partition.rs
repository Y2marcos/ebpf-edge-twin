//! One gateway's stream: exactly-once batch application, a bounded reorder
//! window that turns "roughly ordered" ring-buffer output into a strictly
//! ordered log, and a snapshot builder that follows the log head.

use crate::log::{FileLog, PackJob, RecordFile};
use crate::snapshots::FileSnapshots;
use edge_common::{Batch, EventKey, StoredEvent, TelemetryEvent};
use edge_twin::replay::{EventLog, Replayer, SnapshotBuilder, SnapshotPolicy, SnapshotSink, SnapshotStore};
use edge_twin::{Alert, Twin, TwinState};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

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
    /// Batches refused because the batch sent before them has not arrived yet
    /// (UDP transports); the agent sends them again.
    #[serde(default)]
    pub out_of_order_batches: u64,
    /// Events that arrived after the reorder window had already passed them.
    pub late_events: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IngestOutcome {
    Applied {
        events: usize,
        late: usize,
    },
    Duplicate,
    /// `prev_batch_id` has not been applied yet: not stored, not acknowledged.
    OutOfOrder,
}

pub struct PartitionConfig {
    pub twin: Twin,
    pub policy: SnapshotPolicy,
    /// Events wait this long (kernel time) in the reorder buffer before they
    /// are committed to the log, so cross-CPU ktime skew is absorbed.
    pub reorder_window_ns: u64,
    pub durable: bool,
    /// Events per log segment (the unit of packing and retention).
    pub segment_events: u64,
    pub retention: Retention,
}

/// How much history a gateway keeps.
#[derive(Clone, Copy, Debug, Default)]
pub struct Retention {
    /// Disk budget per gateway: log segments, snapshots, alerts and late
    /// events together. The oldest segments go first.
    pub max_bytes: Option<u64>,
    /// Drop sealed segments whose newest event was written longer ago.
    pub max_age: Option<Duration>,
    /// Compress sealed segments (byte-shuffled LZ4 blocks).
    pub pack: bool,
}

/// What retention and compaction have done to a gateway, persisted in
/// `retention.json`. `base` is written before any file is removed, so a
/// crash in the middle is finished on the next open.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RetentionState {
    /// First event index still stored; the twin state at it is a snapshot.
    pub base: u64,
    pub dropped_segments: u64,
    pub dropped_events: u64,
    pub dropped_bytes: u64,
    pub dropped_alerts: u64,
    pub packed_segments: u64,
    pub packed_saved_bytes: u64,
    /// Store wall clock of the last segment drop.
    pub last_drop_wall_ns: u64,
}

/// Disk use of one gateway.
#[derive(Clone, Debug, Serialize)]
pub struct DiskUsage {
    pub total_bytes: u64,
    pub log_bytes: u64,
    pub snapshot_bytes: u64,
    /// Alerts file, late events and the reorder journal.
    pub other_bytes: u64,
    pub budget_bytes: Option<u64>,
    pub segments: usize,
    pub packed_segments: usize,
    /// Events stored per byte of log, packed and plain together.
    pub bytes_per_event: f64,
    /// Kernel time span still stored.
    pub first_key: Option<EventKey>,
}

/// One retention run that removed data.
#[derive(Clone, Debug, Serialize)]
pub struct Compaction {
    pub base: u64,
    pub events: u64,
    pub bytes: u64,
    pub reason: &'static str,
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
    /// Batches that overtook their predecessor (UDP), keyed by the id of the
    /// batch they follow. Not acknowledged, so not journaled: if the store
    /// restarts, the agent sends them again.
    held: BTreeMap<u64, Batch>,
    /// Every alert the head has raised (newest `MAX_MARKS` in memory, all of
    /// them in `alerts.jsonl`), for marking the whole timeline.
    marks: VecDeque<Alert>,
    marks_total: u64,
    marks_file: fs::File,
    /// Store wall-clock time of the last applied batch.
    pub last_ingest_wall_ns: u64,
    /// Events applied per store wall-clock second (newest last).
    ingest_hist: VecDeque<(u64, u64)>,
    pub retention: RetentionState,
    marks_bytes: u64,
    /// Alerts raised by live ingest since the last [`Partition::take_fresh_alerts`]
    /// (not the ones re-raised while rebuilding the head on open).
    fresh: Vec<Alert>,
}

/// Alerts kept in memory for the timeline.
const MAX_MARKS: usize = 20_000;
/// Live alerts waiting to be handed to the notifier.
const MAX_FRESH: usize = 10_000;
/// Seconds of ingest history kept for the fleet view.
const INGEST_HISTORY_S: u64 = 120;

/// Out-of-order batches kept per gateway while their predecessor is missing.
const MAX_HELD: usize = 256;

const JOURNAL_COMPACT_BYTES: u64 = 4 << 20;

impl Partition {
    pub fn open(root: &Path, gateway_id: u64, cfg: &PartitionConfig) -> io::Result<Self> {
        let dir = root.join(format!("gw-{gateway_id:016x}"));
        fs::create_dir_all(&dir)?;
        let retention: RetentionState = match fs::read(dir.join("retention.json")) {
            Ok(b) => serde_json::from_slice(&b).map_err(io::Error::other)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => RetentionState::default(),
            Err(e) => return Err(e),
        };
        let log =
            FileLog::open(&dir.join("log"), retention.base, cfg.segment_events, Some(&dir.join("events.log")))?;
        let mut snaps = FileSnapshots::open(&dir.join("snapshots"), cfg.durable)?;
        snaps.retain_up_to(log.len())?;
        let base = log.first_index();
        snaps.remove_before(base)?;
        if base > 0 && !snaps.contains(base) {
            // Snapshots of an older state layout were discarded above, and the
            // events before `base` are gone: the twin restarts cold there.
            tracing::warn!(gateway = format!("{gateway_id:016x}"), base, "no snapshot at the retained base; twin state restarts cold");
            snaps
                .put(&TwinState { applied: base, ..Default::default() })
                .map_err(io::Error::other)?;
        }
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
        let mut tail_alerts = Vec::new();
        for e in &tail {
            builder.push_collect(e, &mut snaps, &mut tail_alerts).map_err(io::Error::other)?;
        }

        // Alerts before the replayed tail come from the file; the tail's were
        // just raised again. Rewrite the file so both agree.
        let marks_path = dir.join("alerts.jsonl");
        let mut marks: Vec<Alert> = match fs::File::open(&marks_path) {
            Ok(f) => io::BufReader::new(f)
                .lines()
                .map_while(Result::ok)
                .filter_map(|l| serde_json::from_str::<Alert>(&l).ok())
                .filter(|a| a.index < from && a.index >= base)
                .collect(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e),
        };
        marks.extend(tail_alerts);
        let tmp = dir.join("alerts.jsonl.tmp");
        let mut text = Vec::new();
        for a in &marks {
            serde_json::to_writer(&mut text, a)?;
            text.push(b'\n');
        }
        let marks_bytes = text.len() as u64;
        fs::write(&tmp, text)?;
        fs::rename(&tmp, &marks_path)?;
        let marks_file = fs::OpenOptions::new().append(true).open(&marks_path)?;
        let marks_total = marks.len() as u64;
        let marks: VecDeque<Alert> = marks.into_iter().rev().take(MAX_MARKS).rev().collect();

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
            held: BTreeMap::new(),
            marks,
            marks_total,
            marks_file,
            last_ingest_wall_ns: 0,
            ingest_hist: VecDeque::new(),
            retention,
            marks_bytes,
            fresh: Vec::new(),
        })
    }

    /// Alerts raised by live ingest since the last call, oldest first.
    pub fn take_fresh_alerts(&mut self) -> Vec<Alert> {
        std::mem::take(&mut self.fresh)
    }

    /// All alerts in memory as one slice (for root-cause hints).
    pub fn marks_slice(&mut self) -> &[Alert] {
        self.marks.make_contiguous()
    }

    /// Live state at the head of the committed log.
    pub fn head(&self) -> &TwinState {
        &self.builder.state
    }

    pub fn pending(&self) -> usize {
        self.reorder.len()
    }

    /// Alerts raised so far, oldest first (the newest `MAX_MARKS`).
    pub fn marks(&self) -> &VecDeque<Alert> {
        &self.marks
    }

    /// Alerts raised over the whole log, including ones no longer in memory.
    pub fn marks_total(&self) -> u64 {
        self.marks_total
    }

    /// Events applied in each of the last `secs` complete store wall-clock
    /// seconds before `now_ns`, oldest first.
    pub fn ingest_rate(&self, now_ns: u64, secs: u64) -> Vec<u64> {
        let now_s = now_ns / 1_000_000_000;
        let first = now_s.saturating_sub(secs);
        let mut out = vec![0; secs as usize];
        for &(s, n) in &self.ingest_hist {
            if s >= first && s < now_s {
                out[(s - first) as usize] += n;
            }
        }
        out
    }

    /// Highest batch id applied (everything up to it is in the log).
    pub fn last_batch_id(&self) -> Option<u64> {
        self.meta.last_batch_id
    }

    pub fn ingest(&mut self, batch: &Batch) -> io::Result<IngestOutcome> {
        let h = &batch.header;
        if self.meta.last_batch_id.is_some_and(|l| h.batch_id <= l) {
            self.meta.duplicate_batches += 1;
            return Ok(IngestOutcome::Duplicate);
        }
        // The agent names the batch it sent before this one. Apply only once
        // that one is here, so batches apply in send order on any transport.
        if self.meta.last_batch_id.is_some_and(|l| h.prev_batch_id > l) {
            self.meta.out_of_order_batches += 1;
            if self.held.len() < MAX_HELD || self.held.contains_key(&h.prev_batch_id) {
                self.held.insert(h.prev_batch_id, batch.clone());
            }
            return Ok(IngestOutcome::OutOfOrder);
        }
        let out = self.apply(batch)?;
        // Batches that were waiting for this one can follow now.
        while let Some(next) = self.meta.last_batch_id.and_then(|l| self.held.remove(&l)) {
            self.apply(&next)?;
        }
        if let Some(l) = self.meta.last_batch_id {
            self.held.retain(|&prev, b| prev > l && b.header.batch_id > l);
        }
        Ok(out)
    }

    fn apply(&mut self, batch: &Batch) -> io::Result<IngestOutcome> {
        let h = &batch.header;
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
        let now = crate::server::wall_ns();
        self.last_ingest_wall_ns = now;
        let sec = now / 1_000_000_000;
        match self.ingest_hist.back_mut() {
            Some((s, n)) if *s == sec => *n += accepted.len() as u64,
            _ => self.ingest_hist.push_back((sec, accepted.len() as u64)),
        }
        while self.ingest_hist.front().is_some_and(|&(s, _)| s + INGEST_HISTORY_S < sec) {
            self.ingest_hist.pop_front();
        }
        self.flush(false)?;
        self.save_meta()?;
        Ok(IngestOutcome::Applied { events: accepted.len(), late: late.len() })
    }

    /// Commit events that have left the reorder window (all of them if `all`).
    pub fn flush(&mut self, all: bool) -> io::Result<usize> {
        let Some((&newest, _)) = self.reorder.last_key_value() else {
            return Ok(0);
        };
        let mut out = Vec::new();
        while let Some((&k, _)) = self.reorder.first_key_value() {
            let ripe =
                all || k.epoch < newest.epoch || k.timestamp_ns.saturating_add(self.window_ns) <= newest.timestamp_ns;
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
        let mut alerts = Vec::new();
        for e in &out {
            self.builder.push_collect(e, &mut self.snaps, &mut alerts).map_err(io::Error::other)?;
        }
        if !alerts.is_empty() {
            let mut text = Vec::new();
            for a in &alerts {
                serde_json::to_writer(&mut text, a)?;
                text.push(b'\n');
            }
            self.marks_file.write_all(&text)?;
            self.marks_bytes += text.len() as u64;
            self.marks_total += alerts.len() as u64;
            if self.fresh.len() < MAX_FRESH {
                self.fresh.extend(alerts.iter().take(MAX_FRESH - self.fresh.len()).cloned());
            }
            self.marks.extend(alerts);
            while self.marks.len() > MAX_MARKS {
                self.marks.pop_front();
            }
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

    fn save_retention(&self) -> io::Result<()> {
        let tmp = self.dir.join("retention.json.tmp");
        let f = fs::File::create(&tmp)?;
        serde_json::to_writer_pretty(&f, &self.retention)?;
        f.sync_all()?;
        fs::rename(tmp, self.dir.join("retention.json"))
    }

    pub fn disk_usage(&self, budget: Option<u64>) -> DiskUsage {
        let segs = self.log.segments();
        let log_bytes = self.log.bytes();
        let snapshot_bytes = self.snaps.bytes();
        let other_bytes = self.marks_bytes + self.late.bytes() + self.journal.bytes();
        let events = self.log.len() - self.log.first_index();
        DiskUsage {
            total_bytes: log_bytes + snapshot_bytes + other_bytes,
            log_bytes,
            snapshot_bytes,
            other_bytes,
            budget_bytes: budget,
            segments: segs.len(),
            packed_segments: segs.iter().filter(|s| s.packed).count(),
            bytes_per_event: if events > 0 { log_bytes as f64 / events as f64 } else { 0.0 },
            first_key: self.log.key_at(self.log.first_index()).ok().flatten(),
        }
    }

    /// Sealed segments waiting to be packed.
    pub fn pack_jobs(&self) -> Vec<PackJob> {
        self.log.pack_jobs()
    }

    /// Swap in a segment packed outside the lock by [`crate::log::pack_segment`].
    pub fn install_packed(&mut self, job: &PackJob) -> io::Result<Option<u64>> {
        let saved = self.log.install_packed(job)?;
        if let Some(b) = saved {
            self.retention.packed_segments += 1;
            self.retention.packed_saved_bytes += b;
            self.save_retention()?;
        }
        Ok(saved)
    }

    /// Drop the oldest segments while the gateway is over its disk budget or
    /// they are older than the age limit. The newest segment always stays.
    pub fn enforce_retention(&mut self, cfg: &PartitionConfig, now: SystemTime) -> io::Result<Option<Compaction>> {
        let r = cfg.retention;
        if r.max_bytes.is_none() && r.max_age.is_none() {
            return Ok(None);
        }
        let segs = self.log.segments();
        let usage = self.disk_usage(r.max_bytes).total_bytes;
        let (mut k, mut freed, mut reason) = (0, 0u64, "");
        while k + 1 < segs.len() {
            let s = &segs[k];
            let over = r.max_bytes.is_some_and(|b| usage.saturating_sub(freed) > b);
            let old = r.max_age.is_some_and(|a| now.duration_since(s.modified).is_ok_and(|d| d > a));
            if !over && !old {
                break;
            }
            reason = if over { "disk budget" } else { "age" };
            freed += s.bytes + self.snaps.bytes_in(s.first..s.first + s.len);
            k += 1;
        }
        if k == 0 {
            return Ok(None);
        }
        let mut c = self.compact_to(&cfg.twin, segs[k].first)?;
        c.reason = reason;
        if r.max_bytes.is_some_and(|b| self.disk_usage(None).total_bytes > b) {
            tracing::warn!(
                gateway = format!("{:016x}", self.meta.gateway_id),
                "disk budget is smaller than the newest segment; use a larger budget or smaller segments"
            );
        }
        Ok(Some(c))
    }

    /// Make `base` (a segment boundary) the first retained event: fold what
    /// comes before it into a snapshot at `base`, then remove those segments
    /// and the snapshots, alerts and late events that belong to them.
    pub fn compact_to(&mut self, twin: &Twin, base: u64) -> io::Result<Compaction> {
        if !self.snaps.contains(base) {
            let mut r = Replayer::new(twin.clone(), &self.log, &self.snaps);
            r.seek_index(base).map_err(io::Error::other)?;
            let st = r.into_state();
            debug_assert_eq!(st.applied, base);
            self.snaps.put(&st).map_err(io::Error::other)?;
        }
        let base_key = self.log.key_at(base).map_err(io::Error::other)?;
        self.retention.base = base;
        self.save_retention()?;

        let segs_before = self.log.segments().len();
        let (events, log_bytes) = self.log.drop_before(base)?;
        let segs_dropped = (segs_before - self.log.segments().len()) as u64;
        let snap_bytes = self.snaps.remove_before(base)?;

        // Alerts raised before the base.
        let marks_path = self.dir.join("alerts.jsonl");
        let mut kept = Vec::new();
        let mut dropped = 0u64;
        for line in io::BufReader::new(fs::File::open(&marks_path)?).lines() {
            let line = line?;
            match serde_json::from_str::<Alert>(&line) {
                Ok(a) if a.index < base => dropped += 1,
                _ => {
                    kept.extend_from_slice(line.as_bytes());
                    kept.push(b'\n');
                }
            }
        }
        let freed_marks = self.marks_bytes.saturating_sub(kept.len() as u64);
        if dropped > 0 {
            let tmp = self.dir.join("alerts.jsonl.tmp");
            fs::write(&tmp, &kept)?;
            fs::rename(&tmp, &marks_path)?;
            self.marks_file = fs::OpenOptions::new().append(true).open(&marks_path)?;
            self.marks_bytes = kept.len() as u64;
            self.marks_total -= dropped;
            self.marks.retain(|a| a.index >= base);
        }

        // Late events that sort before the new base are history too.
        let late_before = self.late.bytes();
        if late_before > 0 {
            let keep: Vec<StoredEvent> =
                self.late.read_all()?.into_iter().filter(|e| base_key.is_none_or(|k| e.key() >= k)).collect();
            self.late.truncate()?;
            self.late.append(&keep)?;
        }
        let freed_late = late_before.saturating_sub(self.late.bytes());

        if self.cursor.as_ref().is_some_and(|c| c.applied < base) {
            self.cursor = None;
        }
        let bytes = log_bytes + snap_bytes + freed_marks + freed_late;
        let rs = &mut self.retention;
        rs.dropped_segments += segs_dropped;
        rs.dropped_events += events;
        rs.dropped_bytes += bytes;
        rs.dropped_alerts += dropped;
        rs.last_drop_wall_ns = crate::server::wall_ns();
        self.save_retention()?;
        tracing::info!(
            gateway = format!("{:016x}", self.meta.gateway_id),
            base,
            events,
            bytes,
            "retention removed the oldest segments"
        );
        Ok(Compaction { base, events, bytes, reason: "" })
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
            segment_events: crate::log::DEFAULT_SEGMENT_EVENTS,
            retention: Default::default(),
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
        p.log
            .visit(0..p.log.len(), &mut |e| {
                assert!(prev.is_none_or(|k| k < e.key()));
                prev = Some(e.key());
                seqs.push(e.ev.seq_id);
            })
            .unwrap();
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
    fn batches_apply_in_send_order() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = cfg();
        let mut bs = batches(400, 100);
        // Sent as 1, 2, 3, 5 (4 was recycled by the WAL before it was sent).
        bs[3].header.batch_id = 5;
        bs[1].header.prev_batch_id = 1;
        bs[2].header.prev_batch_id = 2;
        bs[3].header.prev_batch_id = 3;
        let mut p = Partition::open(dir.path(), 7, &cfg).unwrap();
        assert!(matches!(p.ingest(&bs[0]).unwrap(), IngestOutcome::Applied { .. }));
        // 3 and 5 overtake 2 on the network: held, not acknowledged.
        assert_eq!(p.ingest(&bs[2]).unwrap(), IngestOutcome::OutOfOrder);
        assert_eq!(p.ingest(&bs[3]).unwrap(), IngestOutcome::OutOfOrder);
        assert_eq!(p.last_batch_id(), Some(1));
        // 2 arrives: 3 and 5 follow it from the hold.
        assert!(matches!(p.ingest(&bs[1]).unwrap(), IngestOutcome::Applied { .. }));
        assert_eq!(p.last_batch_id(), Some(5));
        // Their retransmissions are duplicates.
        assert_eq!(p.ingest(&bs[2]).unwrap(), IngestOutcome::Duplicate);
        assert_eq!(p.ingest(&bs[3]).unwrap(), IngestOutcome::Duplicate);
        assert_eq!(p.meta.out_of_order_batches, 2);
        p.flush(true).unwrap();
        assert_eq!(p.log.len(), 400);
    }

    #[test]
    fn retention_keeps_the_budget_and_the_state_after_the_base() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = cfg();
        cfg.segment_events = 5_000;
        let bs = batches(40_000, 500);
        let mut p = Partition::open(dir.path(), 7, &cfg).unwrap();
        for b in &bs {
            p.ingest(b).unwrap();
        }
        p.flush(true).unwrap();
        let probes = [15_000u64, 15_001, 23_456, 39_999, 40_000];
        let reference: Vec<u64> =
            probes.iter().map(|&n| edge_twin::replay_from_genesis(&cfg.twin, &p.log, n).unwrap().digest()).collect();
        let head = p.head().digest();
        let alerts_before = p.marks_total();

        // Pack the sealed segments, as the store does in the background.
        for j in p.pack_jobs() {
            crate::log::pack_segment(&j).unwrap();
            p.install_packed(&j).unwrap().unwrap();
        }
        let u = p.disk_usage(None);
        assert_eq!((u.segments, u.packed_segments), (8, 7));
        assert!(u.bytes_per_event < 60.0, "packed log is {:.1} bytes/event", u.bytes_per_event);

        // A budget that only fits without the three oldest segments.
        let segs = p.log.segments();
        let budget = u.total_bytes - segs[..3].iter().map(|s| s.bytes).sum::<u64>() - 1;
        cfg.retention = Retention { max_bytes: Some(budget), ..Default::default() };
        let c = p.enforce_retention(&cfg, SystemTime::now()).unwrap().expect("over budget");
        assert_eq!((c.base, c.events, c.reason), (15_000, 15_000, "disk budget"));
        assert!(p.disk_usage(None).total_bytes <= budget);
        assert!(p.enforce_retention(&cfg, SystemTime::now()).unwrap().is_none(), "within budget now");
        assert!(p.marks().iter().all(|a| a.index >= 15_000));
        assert_eq!(p.marks_total() + p.retention.dropped_alerts, alerts_before);

        // Every state after the base is exactly what a full replay gave.
        for (&n, &want) in probes.iter().zip(&reference) {
            let mut r = Replayer::new(cfg.twin.clone(), &p.log, &p.snaps);
            r.seek_index(n).unwrap();
            assert_eq!(r.state().digest(), want, "state at {n}");
        }
        // Positions before the base land on it.
        let mut r = Replayer::new(cfg.twin.clone(), &p.log, &p.snaps);
        assert_eq!(r.seek_index(10).unwrap().index, 15_000);

        // The base survives a restart and the head is unchanged.
        drop(p);
        let mut p = Partition::open(dir.path(), 7, &cfg).unwrap();
        assert_eq!((p.log.first_index(), p.log.len()), (15_000, 40_000));
        assert_eq!(p.head().digest(), head);
        assert_eq!(p.retention.dropped_events, 15_000);

        // Age limit: every sealed segment is older than a nanosecond.
        cfg.retention = Retention { max_age: Some(Duration::from_nanos(1)), ..Default::default() };
        let later = SystemTime::now() + Duration::from_secs(1);
        let c = p.enforce_retention(&cfg, later).unwrap().unwrap();
        assert_eq!((c.base, c.reason), (35_000, "age"));
        let mut r = Replayer::new(cfg.twin.clone(), &p.log, &p.snaps);
        r.seek_index(40_000).unwrap();
        assert_eq!(r.state().digest(), reference[4]);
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
