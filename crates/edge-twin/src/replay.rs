//! Snapshot + delta time travel over an ordered event log.
//!
//! A snapshot "at index n" is the state after applying log events `[0, n)`.
//! Seeking to a timestamp `T` finds `n = #events with key <= T`, loads the
//! nearest snapshot at or before `n`, and replays the remaining deltas.

use crate::engine::Twin;
use crate::state::{Alert, Derived, TwinState};
use edge_common::{EventKey, StoredEvent};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

#[derive(Debug, thiserror::Error)]
pub enum ReplayError {
    #[error("event log: {0}")]
    Log(String),
    #[error("snapshot store: {0}")]
    Snapshot(String),
    #[error("snapshot decode: {0}")]
    Decode(String),
    #[error("log is not ordered at index {0}")]
    Unordered(u64),
    #[error("events before index {0} were removed by retention and no snapshot covers them")]
    Retained(u64),
}

/// Ordered, append-only event log (by [`EventKey`]).
pub trait EventLog {
    /// One past the last index (indices are global and never reused).
    fn len(&self) -> u64;
    /// First index still stored. Retention removes a prefix of the log; the
    /// store keeps a snapshot at exactly this index, so the state there (and
    /// everything after it) can still be rebuilt.
    fn first_index(&self) -> u64 {
        0
    }
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Number of events whose key is `<= key`.
    fn partition_point(&self, key: &EventKey) -> Result<u64, ReplayError>;
    fn key_at(&self, index: u64) -> Result<Option<EventKey>, ReplayError>;
    /// Visit events `range` in order.
    fn visit(&self, range: Range<u64>, f: &mut dyn FnMut(&StoredEvent)) -> Result<(), ReplayError>;
}

/// Indexed store of encoded snapshots.
pub trait SnapshotStore {
    /// Greatest snapshot index `<= at`.
    fn floor(&self, at: u64) -> Option<u64>;
    fn load(&self, index: u64) -> Result<TwinState, ReplayError>;
    fn indices(&self) -> Vec<u64>;
}

pub trait SnapshotSink {
    fn put(&mut self, state: &TwinState) -> Result<(), ReplayError>;
}

// ---------------------------------------------------------------------------
// Snapshot encoding

/// Bumped whenever [`TwinState`] changes shape; stores discard snapshots with
/// another magic and rebuild them from the log.
pub const SNAP_MAGIC: &[u8; 4] = b"TWS3";

/// `magic | fnv1a(body) u64 LE | postcard(state)`.
pub fn encode_snapshot(state: &TwinState) -> Vec<u8> {
    let body = postcard::to_stdvec(state).expect("state serialises");
    let mut out = Vec::with_capacity(12 + body.len());
    out.extend_from_slice(SNAP_MAGIC);
    out.extend_from_slice(&crate::state::fnv1a(&body).to_le_bytes());
    out.extend_from_slice(&body);
    out
}

pub fn decode_snapshot(buf: &[u8]) -> Result<TwinState, ReplayError> {
    if buf.len() < 12 || &buf[..4] != SNAP_MAGIC {
        return Err(ReplayError::Decode("bad snapshot header".into()));
    }
    let sum = u64::from_le_bytes(buf[4..12].try_into().unwrap());
    if crate::state::fnv1a(&buf[12..]) != sum {
        return Err(ReplayError::Decode("snapshot checksum mismatch".into()));
    }
    postcard::from_bytes(&buf[12..]).map_err(|e| ReplayError::Decode(e.to_string()))
}

// ---------------------------------------------------------------------------
// Snapshot policy / builder

/// When to snapshot: every `every_events` events or every `every_ns` of kernel
/// time, whichever comes first. Driven by event time, so where snapshots land
/// is itself deterministic.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct SnapshotPolicy {
    pub every_events: u64,
    pub every_ns: u64,
}

impl Default for SnapshotPolicy {
    fn default() -> Self {
        Self { every_events: 10_000, every_ns: 30_000_000_000 }
    }
}

/// Follows the log head, applying each appended event and writing snapshots.
pub struct SnapshotBuilder {
    pub twin: Twin,
    pub state: TwinState,
    pub policy: SnapshotPolicy,
    last_snap_index: u64,
    last_snap_key: Option<EventKey>,
}

impl SnapshotBuilder {
    pub fn new(twin: Twin, policy: SnapshotPolicy) -> Self {
        Self { twin, state: TwinState::default(), policy, last_snap_index: 0, last_snap_key: None }
    }

    /// Resume from a loaded snapshot (the caller then feeds the log tail).
    pub fn resume(twin: Twin, policy: SnapshotPolicy, state: TwinState) -> Self {
        let idx = state.applied;
        let key = state.last_key;
        Self { twin, state, policy, last_snap_index: idx, last_snap_key: key }
    }

    pub fn push(&mut self, e: &StoredEvent, sink: &mut dyn SnapshotSink) -> Result<bool, ReplayError> {
        self.push_collect(e, sink, &mut Vec::new())
    }

    /// [`SnapshotBuilder::push`], also handing the alerts the event raised to `out`.
    pub fn push_collect(
        &mut self,
        e: &StoredEvent,
        sink: &mut dyn SnapshotSink,
        out: &mut Vec<Alert>,
    ) -> Result<bool, ReplayError> {
        self.twin.apply_into(&mut self.state, e, out);
        let k = e.key();
        let due_count = self.state.applied - self.last_snap_index >= self.policy.every_events;
        let due_time = match self.last_snap_key {
            None => true, // snapshot right after the very first event of the log
            Some(lk) => lk.epoch != k.epoch || k.timestamp_ns.saturating_sub(lk.timestamp_ns) >= self.policy.every_ns,
        };
        if due_count || due_time {
            sink.put(&self.state)?;
            self.last_snap_index = self.state.applied;
            self.last_snap_key = Some(k);
            return Ok(true);
        }
        Ok(false)
    }
}

// ---------------------------------------------------------------------------
// Replayer (scrubbing cursor)

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeekStats {
    /// Snapshot index the state was rebuilt from (None = continued from the
    /// cursor's current state, or from genesis if there was no snapshot).
    pub snapshot: Option<u64>,
    /// Delta events applied for this seek.
    pub replayed: u64,
    /// Log index the cursor ended at.
    pub index: u64,
}

pub struct Replayer<'a, L: EventLog + ?Sized, S: SnapshotStore + ?Sized> {
    pub twin: Twin,
    log: &'a L,
    snaps: &'a S,
    state: TwinState,
}

impl<'a, L: EventLog + ?Sized, S: SnapshotStore + ?Sized> Replayer<'a, L, S> {
    pub fn new(twin: Twin, log: &'a L, snaps: &'a S) -> Self {
        Self { twin, log, snaps, state: TwinState::default() }
    }

    /// Resume a cursor from a state obtained earlier (e.g. cached between UI
    /// scrub requests), so small moves only replay the difference.
    pub fn with_state(twin: Twin, log: &'a L, snaps: &'a S, state: TwinState) -> Self {
        Self { twin, log, snaps, state }
    }

    pub fn into_state(self) -> TwinState {
        self.state
    }

    pub fn state(&self) -> &TwinState {
        &self.state
    }

    pub fn position(&self) -> u64 {
        self.state.applied
    }

    /// Move to the state after applying events `[0, n)`. With a retained
    /// log, positions before [`EventLog::first_index`] clamp to it.
    pub fn seek_index(&mut self, n: u64) -> Result<SeekStats, ReplayError> {
        let base = self.log.first_index();
        let n = n.min(self.log.len()).max(base);
        let pos = self.state.applied;
        let snap = self.snaps.floor(n);
        // Rolling forward from the cursor beats reloading whenever the cursor
        // is already at or past the best snapshot.
        let continue_forward = pos <= n && snap.is_none_or(|s| pos >= s) && pos >= base;
        if !continue_forward && base > 0 && snap.is_none_or(|s| s < base) {
            return Err(ReplayError::Retained(base));
        }
        let mut stats = SeekStats { snapshot: None, replayed: 0, index: n };
        if !continue_forward {
            self.state = match snap {
                Some(s) => {
                    stats.snapshot = Some(s);
                    self.snaps.load(s)?
                }
                None => TwinState::default(),
            };
        }
        let from = self.state.applied;
        let twin = &self.twin;
        let state = &mut self.state;
        let mut prev: Option<EventKey> = state.last_key;
        let mut unordered = None;
        self.log.visit(from..n, &mut |e| {
            let k = e.key();
            if prev.is_some_and(|p| k < p) && unordered.is_none() {
                unordered = Some(state.applied);
            }
            prev = Some(k);
            twin.apply(state, e);
        })?;
        if let Some(i) = unordered {
            return Err(ReplayError::Unordered(i));
        }
        stats.replayed = n - from;
        Ok(stats)
    }

    /// Move to the state just after the last event at or before `key`.
    pub fn seek_key(&mut self, key: &EventKey) -> Result<SeekStats, ReplayError> {
        let n = self.log.partition_point(key)?;
        self.seek_index(n)
    }

    /// Move to kernel time `timestamp_ns` (inclusive) within `epoch`.
    pub fn seek_time(&mut self, epoch: u32, timestamp_ns: u64) -> Result<SeekStats, ReplayError> {
        self.seek_key(&EventKey::end_of(epoch, timestamp_ns))
    }

    /// Step forward (positive) or backward (negative) by `delta` events.
    pub fn step(&mut self, delta: i64) -> Result<SeekStats, ReplayError> {
        let target = (self.state.applied as i64).saturating_add(delta).max(0) as u64;
        self.seek_index(target)
    }
}

/// Replay `[0, n)` from genesis with no snapshots (reference implementation).
pub fn replay_from_genesis<L: EventLog + ?Sized>(twin: &Twin, log: &L, n: u64) -> Result<TwinState, ReplayError> {
    let mut s = TwinState::default();
    log.visit(0..n.min(log.len()), &mut |e| twin.apply(&mut s, e))?;
    Ok(s)
}

// ---------------------------------------------------------------------------
// Counterfactual replay

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CounterfactualReport {
    /// Log indices whose alerts are compared.
    pub range: (u64, u64),
    /// Snapshot both runs started from (detector state reset to cold).
    pub start_snapshot: Option<u64>,
    pub baseline_alerts: Vec<Alert>,
    pub candidate_alerts: Vec<Alert>,
    /// Raised by the baseline rules only (fixed / suppressed by the candidate).
    pub only_baseline: Vec<Alert>,
    /// Raised by the candidate rules only (new detections or new noise).
    pub only_candidate: Vec<Alert>,
    pub baseline_digest: u64,
    pub candidate_digest: u64,
}

/// Replay log range `range` under two rule sets and diff the alerts.
///
/// Snapshots contain rule-dependent detector state from production, so both
/// runs start from the nearest snapshot at or before `range.start` with the
/// *rule-dependent* part ([`Derived`]) reset. Detectors with windows are
/// therefore cold at that snapshot; start `warmup` events earlier to warm them.
pub fn counterfactual<L: EventLog + ?Sized, S: SnapshotStore + ?Sized>(
    log: &L,
    snaps: &S,
    range: Range<u64>,
    warmup: u64,
    baseline: &Twin,
    candidate: &Twin,
) -> Result<CounterfactualReport, ReplayError> {
    let base = log.first_index();
    let end = range.end.min(log.len());
    let begin = range.start.max(base).min(end);
    let warm_from = begin.saturating_sub(warmup).max(base);
    let snap = snaps.floor(warm_from);
    if base > 0 && snap.is_none_or(|s| s < base) {
        return Err(ReplayError::Retained(base));
    }
    let mut base_state = match snap {
        Some(s) => snaps.load(s)?,
        None => TwinState::default(),
    };
    base_state.derived = Derived::default();
    let mut cand_state = base_state.clone();
    let from = base_state.applied;

    let mut base_alerts = Vec::new();
    let mut cand_alerts = Vec::new();
    let mut scratch = Vec::new();
    log.visit(from..end, &mut |e| {
        let idx = base_state.applied;
        scratch.clear();
        baseline.apply_collect(&mut base_state, e, &mut scratch);
        if idx >= begin {
            base_alerts.append(&mut scratch);
        }
        scratch.clear();
        candidate.apply_collect(&mut cand_state, e, &mut scratch);
        if idx >= begin {
            cand_alerts.append(&mut scratch);
        }
    })?;

    let fp_b: BTreeSet<_> = base_alerts.iter().map(Alert::fingerprint).collect();
    let fp_c: BTreeSet<_> = cand_alerts.iter().map(Alert::fingerprint).collect();
    let only_baseline = base_alerts.iter().filter(|a| !fp_c.contains(&a.fingerprint())).cloned().collect();
    let only_candidate = cand_alerts.iter().filter(|a| !fp_b.contains(&a.fingerprint())).cloned().collect();
    Ok(CounterfactualReport {
        range: (begin, end),
        start_snapshot: snap,
        baseline_digest: base_state.digest(),
        candidate_digest: cand_state.digest(),
        baseline_alerts: base_alerts,
        candidate_alerts: cand_alerts,
        only_baseline,
        only_candidate,
    })
}

// ---------------------------------------------------------------------------
// In-memory implementations (tests, benchmarks, small deployments)

#[derive(Default, Clone)]
pub struct MemLog {
    events: Vec<StoredEvent>,
}

impl MemLog {
    pub fn new() -> Self {
        Self::default()
    }

    /// Append; the log must stay ordered by key.
    pub fn push(&mut self, e: StoredEvent) -> Result<(), ReplayError> {
        if let Some(last) = self.events.last() {
            if e.key() < last.key() {
                return Err(ReplayError::Unordered(self.events.len() as u64));
            }
        }
        self.events.push(e);
        Ok(())
    }

    pub fn events(&self) -> &[StoredEvent] {
        &self.events
    }
}

impl EventLog for MemLog {
    fn len(&self) -> u64 {
        self.events.len() as u64
    }

    fn partition_point(&self, key: &EventKey) -> Result<u64, ReplayError> {
        Ok(self.events.partition_point(|e| e.key() <= *key) as u64)
    }

    fn key_at(&self, index: u64) -> Result<Option<EventKey>, ReplayError> {
        Ok(self.events.get(index as usize).map(StoredEvent::key))
    }

    fn visit(&self, range: Range<u64>, f: &mut dyn FnMut(&StoredEvent)) -> Result<(), ReplayError> {
        let end = (range.end as usize).min(self.events.len());
        let start = (range.start as usize).min(end);
        self.events[start..end].iter().for_each(f);
        Ok(())
    }
}

/// Encoded snapshots kept in memory (encoding is kept so seek benchmarks pay
/// the real decode cost).
#[derive(Default, Clone)]
pub struct MemSnapshots {
    snaps: BTreeMap<u64, Vec<u8>>,
}

impl MemSnapshots {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn total_bytes(&self) -> usize {
        self.snaps.values().map(Vec::len).sum()
    }
}

impl SnapshotSink for MemSnapshots {
    fn put(&mut self, state: &TwinState) -> Result<(), ReplayError> {
        self.snaps.insert(state.applied, encode_snapshot(state));
        Ok(())
    }
}

impl SnapshotStore for MemSnapshots {
    fn floor(&self, at: u64) -> Option<u64> {
        self.snaps.range(..=at).next_back().map(|(k, _)| *k)
    }

    fn load(&self, index: u64) -> Result<TwinState, ReplayError> {
        let b = self.snaps.get(&index).ok_or_else(|| ReplayError::Snapshot(format!("no snapshot {index}")))?;
        decode_snapshot(b)
    }

    fn indices(&self) -> Vec<u64> {
        self.snaps.keys().copied().collect()
    }
}
