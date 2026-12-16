//! The twin's state. Only ordered containers (`BTreeMap`, `VecDeque`) are used so
//! that serialisation, hashing and iteration are identical on every replay.

use edge_common::EventKey;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct TwinState {
    /// Number of log events applied so far, i.e. the log index this state is "at".
    pub applied: u64,
    pub last_key: Option<EventKey>,
    pub epoch: u32,
    /// Gateway CPU architecture (`edge_common::arch`), from agent stats.
    pub arch: u8,
    pub seq: SeqTracker,
    /// ifindex -> CAN key -> last frame.
    pub can: BTreeMap<u32, BTreeMap<u32, CanFrameState>>,
    /// CAN key -> last frame seen on any interface (current epoch).
    pub can_last_seen: BTreeMap<u32, Onset>,
    /// "Message.Signal" -> last decoded value.
    pub signals: BTreeMap<String, SignalValue>,
    /// ifindex -> drop counters.
    pub drops: BTreeMap<u32, DropCounters>,
    /// pid -> what the twin knows about the process (from security events).
    pub processes: BTreeMap<u32, ProcessState>,
    /// pid -> "ip:port" -> outbound connection attempts.
    pub sockets: BTreeMap<u32, BTreeMap<String, SocketState>>,
    pub counts: KindCounts,
    /// Loss counters reported by the agent for the current epoch.
    pub edge: EdgeCounters,
    /// Rule-dependent state. Everything above depends only on the events.
    pub derived: Derived,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeCounters {
    pub kernel_lost: u64,
    pub shed: u64,
    pub wal_dropped: u64,
}

impl EdgeCounters {
    /// Sequence ids the agent knowingly never delivered.
    pub fn explained_gaps(&self) -> u64 {
        self.shed + self.wal_dropped
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KindCounts {
    pub can_frames: u64,
    pub skb_drops: u64,
    pub syscall_alerts: u64,
    pub agent_stats: u64,
    pub unknown: u64,
}

/// Detects holes in the kernel sequence ids of the current epoch. Ids are
/// assigned only after a successful ring-buffer reserve, so a hole means the
/// event was dropped after the kernel: edge load shedding or WAL overflow.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeqTracker {
    pub first: Option<u64>,
    pub max: u64,
    pub seen: u64,
}

impl SeqTracker {
    pub fn observe(&mut self, seq: u64) {
        match self.first {
            None => {
                self.first = Some(seq);
                self.max = seq;
            }
            Some(f) => {
                if seq < f {
                    self.first = Some(seq);
                }
                self.max = self.max.max(seq);
            }
        }
        self.seen += 1;
    }

    /// Sequence ids not (yet) observed between the first and highest id.
    pub fn missing(&self) -> u64 {
        match self.first {
            None => 0,
            Some(f) => (self.max - f + 1).saturating_sub(self.seen),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanFrameState {
    pub last_ts: u64,
    pub count: u64,
    pub flags: u8,
    pub data: Vec<u8>,
    /// Exponentially weighted mean inter-arrival time (ns), integer maths only.
    pub period_ns: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct SignalValue {
    pub value: f64,
    /// DBC `VAL_` description of the raw value, e.g. "Drive".
    pub label: Option<String>,
    pub unit: String,
    pub ts: u64,
    pub can_key: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DropCounters {
    pub total: u64,
    /// `enum skb_drop_reason` value -> count.
    pub by_reason: BTreeMap<u32, u64>,
    /// L3 protocol (host order, e.g. 0x0800) -> count.
    pub by_protocol: BTreeMap<u16, u64>,
    pub last_ts: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessState {
    pub comm: String,
    pub uid: u32,
    pub first_seen: u64,
    pub last_seen: u64,
    /// Syscall NR -> number of alerts.
    pub alerts_by_syscall: BTreeMap<u32, u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocketState {
    pub attempts: u64,
    pub denied: u64,
    pub last_ts: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Derived {
    /// Most recent alerts, bounded by `Rules::max_alerts`.
    pub alerts: VecDeque<Alert>,
    pub alerts_total: u64,
    /// ifindex -> timestamps of drops inside the burst window.
    pub drop_windows: BTreeMap<u32, VecDeque<u64>>,
    pub drop_burst_active: BTreeSet<u32>,
    pub signals_out_of_range: BTreeSet<String>,
    /// Out-of-range signal -> kernel time since which it has been back inside.
    pub range_normal_since: BTreeMap<String, u64>,
    pub can_timed_out: BTreeSet<u32>,
    pub reported_missing: u64,
    pub reported_kernel_lost: u64,
    /// "Message.Signal" -> learned mean and spread of its value.
    pub signal_stats: BTreeMap<String, SignalStats>,
    /// Signals currently flagged by the learned-baseline detector.
    pub signals_anomalous: BTreeSet<String>,
    /// Rate bucket (kernel time / window) currently being counted.
    pub rate_bucket: Option<u64>,
    /// First bucket of the epoch (partial, never learned).
    pub rate_first_bucket: u64,
    /// CAN key -> frames per bucket.
    pub can_rates: BTreeMap<u32, RateStats>,
    /// ifindex -> kernel drops per bucket.
    pub drop_rates: BTreeMap<u32, RateStats>,
    /// "Message.Signal" -> first sample of its current excursion from normal.
    pub signal_excursion: BTreeMap<String, Onset>,
    /// ifindex -> current run of closely spaced drops.
    pub drop_runs: BTreeMap<u32, Episode>,
    /// pid -> current run of security events.
    pub proc_episodes: BTreeMap<u32, Episode>,
    /// The previous agent stats marker (losses happened after it).
    pub last_marker: Option<Onset>,
    /// "Message.Signal" -> how far it usually sits from its peers (the other
    /// signals of its message with the same unit).
    #[serde(default)]
    pub correlations: BTreeMap<String, PeerStats>,
}

/// A signal's learned distance from the median of its peers.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct PeerStats {
    pub residual: SignalStats,
    /// Currently flagged as disagreeing with its peers.
    pub flagged: bool,
    /// First sample of the current disagreement (root-cause onset).
    pub excursion: Option<Onset>,
}

/// Where something began: a log index and its kernel time.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Onset {
    pub index: u64,
    pub timestamp_ns: u64,
}

/// A run of related events: where it started and when it was last extended.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Episode {
    pub start: Onset,
    pub last_ts: u64,
}

/// Exponentially weighted mean and variance. A plain running mean for the
/// first `memory` samples, then an EWMA over about the last `memory` samples.
/// Only IEEE-754 add, multiply, divide and square root are used, so every
/// platform computes bit-identical values.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct RunningStats {
    pub n: u64,
    pub mean: f64,
    pub var: f64,
}

impl RunningStats {
    pub fn update(&mut self, x: f64, memory: u64) {
        self.n += 1;
        let a = 1.0 / self.n.min(memory.max(1)) as f64;
        let d = x - self.mean;
        self.mean += a * d;
        self.var = (1.0 - a) * (self.var + a * d * d);
    }

    pub fn std(&self) -> f64 {
        self.var.sqrt()
    }
}

/// What a signal's values normally look like.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct SignalStats {
    pub stats: RunningStats,
    /// Kernel time of the first sample learned in this epoch (0 = none yet).
    pub since_ns: u64,
    /// Learned long enough to be judged.
    pub warm: bool,
    /// While flagged: kernel time since which every sample was normal.
    pub normal_since_ns: u64,
}

/// Events per fixed kernel-time bucket for one CAN id or interface.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct RateStats {
    /// Learned per-bucket count.
    pub stats: RunningStats,
    /// Count in the current bucket.
    pub count: u64,
    /// Current bucket must not be learned (partial, or anomalous).
    pub skip: bool,
    /// A high-rate alert is active (re-armed once a bucket ends normal).
    pub high: bool,
    /// First frame at which the count ran ahead of the usual pace.
    pub surge: Option<Onset>,
    /// A low-rate alert is active (re-armed once a bucket ends normal).
    pub low: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Alert {
    /// Key of the event that raised the alert.
    pub key: EventKey,
    /// Log index of that event.
    pub index: u64,
    pub kind: AlertKind,
    /// Where the episode behind the alert began: the first unusual sample of
    /// the signal, the first frame of a flood, the last frame before a
    /// silence, the first drop of a burst, the first security event of the
    /// process. Root-cause hints start from here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub onset: Option<Onset>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum AlertKind {
    /// Kernel probe flagged a syscall outside the service's allowlist.
    Syscall { pid: u32, comm: String, nr: u32, uid_mismatch: bool, high_priority: bool },
    /// Outbound `connect()` to an address that is not allowed.
    ConnectDenied { pid: u32, comm: String, dest: String },
    /// More than `max_drops` kernel drops on one interface within `window_ns`.
    DropBurst { ifindex: u32, drops: u32, window_ns: u64 },
    /// A decoded CAN signal left its allowed range.
    SignalOutOfRange {
        signal: String,
        value: f64,
        min: f64,
        max: f64,
        /// CAN key of the message carrying the signal.
        #[serde(default)]
        can_key: u32,
    },
    /// A watched CAN id went silent for longer than its timeout.
    CanTimeout { can_key: u32, silent_ns: u64 },
    /// Sequence ids are missing beyond what the agent reported as shed or
    /// dropped: events were lost somewhere between the kernel and the store.
    SequenceGap { missing: u64, explained: u64 },
    /// The kernel ring buffer overflowed (reserve failures).
    KernelLoss { lost: u64 },
    /// A signal moved far from the mean learned for it on this gateway, even
    /// if it is still inside its DBC range.
    SignalAnomaly {
        signal: String,
        value: f64,
        mean: f64,
        std: f64,
        #[serde(default)]
        can_key: u32,
    },
    /// A signal stopped moving with the other signals of its message that
    /// normally track it (one wheel speed of four, one cell of a pack): its
    /// distance from their median left the band learned for it.
    CorrelationBreak {
        signal: String,
        value: f64,
        /// What its peers say it should read (their median plus its usual offset).
        expected: f64,
        /// Learned spread of its distance from the peers.
        std: f64,
        /// The peer signals, without the message name.
        peers: Vec<String>,
        #[serde(default)]
        can_key: u32,
    },
    /// A CAN id sent far more frames than usual in one bucket (flooding or
    /// injection, `high`) or far fewer (silence).
    CanRate { can_key: u32, frames: u64, expected: f64, window_ns: u64, high: bool },
    /// Kernel drops on an interface far above the rate learned for it.
    DropSpike { ifindex: u32, drops: u64, expected: f64, window_ns: u64 },
}

impl AlertKind {
    pub fn tag(&self) -> &'static str {
        match self {
            AlertKind::Syscall { .. } => "syscall",
            AlertKind::ConnectDenied { .. } => "connect_denied",
            AlertKind::DropBurst { .. } => "drop_burst",
            AlertKind::SignalOutOfRange { .. } => "signal_out_of_range",
            AlertKind::CanTimeout { .. } => "can_timeout",
            AlertKind::SequenceGap { .. } => "sequence_gap",
            AlertKind::KernelLoss { .. } => "kernel_loss",
            AlertKind::SignalAnomaly { .. } => "signal_anomaly",
            AlertKind::CorrelationBreak { .. } => "correlation_break",
            AlertKind::CanRate { .. } => "can_rate",
            AlertKind::DropSpike { .. } => "drop_spike",
        }
    }

    /// What the alert is about (for diffing counterfactual runs).
    pub fn subject(&self) -> String {
        match self {
            AlertKind::Syscall { pid, nr, .. } => format!("pid {pid} nr {nr}"),
            AlertKind::ConnectDenied { pid, dest, .. } => format!("pid {pid} -> {dest}"),
            AlertKind::DropBurst { ifindex, .. } => format!("if {ifindex}"),
            AlertKind::SignalOutOfRange { signal, .. } => signal.clone(),
            AlertKind::CanTimeout { can_key, .. } => format!("0x{can_key:X}"),
            AlertKind::SequenceGap { .. } => "seq".into(),
            AlertKind::KernelLoss { .. } => "ringbuf".into(),
            AlertKind::SignalAnomaly { signal, .. } => signal.clone(),
            AlertKind::CorrelationBreak { signal, .. } => format!("{signal} vs peers"),
            AlertKind::CanRate { can_key, high, .. } => {
                format!("0x{can_key:X} {}", if *high { "high" } else { "low" })
            }
            AlertKind::DropSpike { ifindex, .. } => format!("if {ifindex}"),
        }
    }
}

impl AlertKind {
    /// The thing the alert is about: a signal, a CAN id, an interface, a
    /// process, or the capture pipeline itself. Root-cause hints link alerts
    /// about the same thing (and signals with their message's CAN id).
    pub fn entity(&self) -> String {
        match self {
            AlertKind::Syscall { pid, .. } | AlertKind::ConnectDenied { pid, .. } => format!("pid {pid}"),
            AlertKind::SignalOutOfRange { signal, .. }
            | AlertKind::SignalAnomaly { signal, .. }
            | AlertKind::CorrelationBreak { signal, .. } => signal.clone(),
            AlertKind::CanTimeout { can_key, .. } | AlertKind::CanRate { can_key, .. } => can_entity(*can_key),
            AlertKind::DropBurst { ifindex, .. } | AlertKind::DropSpike { ifindex, .. } => format!("if {ifindex}"),
            AlertKind::SequenceGap { .. } | AlertKind::KernelLoss { .. } => "capture pipeline".into(),
        }
    }

    /// CAN key of the frames the alert is about, if any.
    pub fn can_key(&self) -> Option<u32> {
        match self {
            AlertKind::SignalOutOfRange { can_key, .. }
            | AlertKind::SignalAnomaly { can_key, .. }
            | AlertKind::CorrelationBreak { can_key, .. }
            | AlertKind::CanTimeout { can_key, .. }
            | AlertKind::CanRate { can_key, .. } => Some(*can_key),
            _ => None,
        }
    }
}

pub fn can_entity(k: u32) -> String {
    if k & 0x8000_0000 != 0 {
        format!("CAN 0x{:08X}", k & 0x1FFF_FFFF)
    } else {
        format!("CAN 0x{k:03X}")
    }
}

impl Alert {
    pub fn new(key: EventKey, index: u64, kind: AlertKind, onset: Option<Onset>) -> Self {
        Self { key, index, kind, onset }
    }

    pub fn fingerprint(&self) -> (EventKey, &'static str, String) {
        (self.key, self.kind.tag(), self.kind.subject())
    }

    /// Where the alert's episode began (the alert itself if unknown).
    pub fn start(&self) -> Onset {
        self.onset.unwrap_or(Onset { index: self.index, timestamp_ns: self.key.timestamp_ns })
    }
}

impl TwinState {
    /// Stable 64-bit digest of the complete state (FNV-1a over the canonical
    /// postcard encoding). Two replays that end in the same state have the same
    /// digest on any machine.
    pub fn digest(&self) -> u64 {
        let bytes = postcard::to_stdvec(self).expect("state serialises");
        fnv1a(&bytes)
    }
}

pub fn fnv1a(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seq_tracker_counts_holes_even_out_of_order() {
        let mut t = SeqTracker::default();
        for s in [10, 12, 11, 15] {
            t.observe(s);
        }
        assert_eq!(t.missing(), 2); // 13, 14
        t.observe(13);
        t.observe(14);
        assert_eq!(t.missing(), 0);
    }

    #[test]
    fn running_stats_match_the_textbook_until_memory_is_full() {
        let mut r = RunningStats::default();
        for x in [2.0, 4.0, 4.0, 4.0, 5.0, 5.0, 7.0, 9.0] {
            r.update(x, 1_000);
        }
        assert_eq!(r.mean, 5.0);
        assert!((r.std() - 2.0).abs() < 1e-12, "{}", r.std());
        // After `memory` samples it forgets: the mean follows a level shift.
        let mut r = RunningStats::default();
        for _ in 0..100 {
            r.update(0.0, 10);
        }
        for _ in 0..100 {
            r.update(10.0, 10);
        }
        assert!(r.mean > 9.9);
    }
}
