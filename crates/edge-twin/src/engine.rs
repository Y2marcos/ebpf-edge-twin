//! The pure transition function `S_t = f(S_{t-1}, E_t)`.
//!
//! [`Twin::apply`] reads nothing but its arguments: no clocks, no I/O, no
//! randomness, no hash-map iteration. Time inside the twin is the kernel
//! timestamp carried by the events themselves.

use crate::dbc::Dbc;
use crate::state::*;
use edge_common::{agent_stats, alert_flags, alert_payload, can_flags, drop_flags, kind, StoredEvent};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;

/// Anomaly-detection configuration. Part of the transition function's input, so
/// changing it and replaying the same log answers "what would the new rules
/// have flagged?" (counterfactual testing).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Rules {
    pub drop_burst: Option<DropBurstRule>,
    /// Explicit limits per "Message.Signal"; these win over DBC ranges.
    pub signal_limits: BTreeMap<String, Limit>,
    /// Also alert when a signal leaves the [min|max] range declared in the DBC.
    pub use_dbc_ranges: bool,
    /// Re-arm a signal alert only after the value is back inside the range by
    /// this fraction of the range width (stops flapping at the boundary).
    pub signal_hysteresis: f64,
    /// A flagged signal (out of range or anomalous) is re-armed only after it
    /// has looked normal for this long, so good and bad frames interleaving
    /// (a spoofer on the bus) raise one alert per episode.
    pub signal_rearm_ns: u64,
    /// CAN key (bit 31 = extended) -> max silence in ns before a timeout alert.
    pub can_timeouts: BTreeMap<u32, u64>,
    /// Syscall NRs whose kernel alerts are accepted as benign (counterfactual
    /// allowlist changes are tested this way before shipping new probe policy).
    pub ignore_syscalls: Vec<u32>,
    /// Raise a `SequenceGap` alert (checked at each agent stats marker) when at
    /// least this many more ids are missing than the agent explained.
    pub seq_gap_threshold: Option<u64>,
    /// Raise a `KernelLoss` alert when ring-buffer losses grow by this much.
    pub kernel_loss_threshold: Option<u64>,
    /// Size of the retained alert history inside the state.
    pub max_alerts: usize,
    /// Learned-baseline anomaly detection (no hand-set limits needed).
    pub anomaly: Option<AnomalyRule>,
}

/// Detectors that learn what is normal for this gateway and flag large
/// departures: signal values far from their running mean, CAN ids that flood
/// or fall silent, and kernel drop rates far above the usual rate.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AnomalyRule {
    /// A signal is anomalous this many standard deviations from its mean.
    pub signal_z: f64,
    /// Samples, and kernel time, a signal needs before it is judged. The time
    /// should cover the signal's normal cycle (a slow sweep must not look
    /// like a fault because only half of it was seen).
    pub signal_warmup: u64,
    pub signal_warmup_ns: u64,
    /// The signal baseline averages over about this many recent samples.
    pub signal_memory: u64,
    /// A signal's excursion (the root-cause onset of a later alert) starts at
    /// the first sample this many standard deviations from its mean, and ends
    /// once it is back within half of that.
    pub onset_z: f64,
    /// Lower bound on a signal's standard deviation, as a fraction of its DBC
    /// range, so a nearly constant signal is not flagged for a tiny step.
    /// Signals with `VAL_` descriptions (enumerations) are not judged.
    pub min_std_fraction: f64,
    /// Signals of one message with the same unit (three or more, such as
    /// four wheel speeds) are judged against each other: a signal whose
    /// distance from the median of its peers is this many standard
    /// deviations from its usual distance breaks the correlation.
    pub correlation_z: f64,
    /// Lower bound on that standard deviation, as a fraction of the DBC range.
    pub correlation_min_std_fraction: f64,
    /// A flagged signal must agree with its peers this long before it can be
    /// flagged again: a stuck sensor matches them whenever the real value
    /// passes the stuck one, which is not a recovery.
    pub correlation_rearm_ns: u64,
    /// Length of the rate buckets (frames per CAN id, drops per interface).
    pub rate_window_ns: u64,
    /// Complete buckets learned before rates are judged.
    pub rate_warmup: u64,
    /// The rate baseline averages over about this many buckets.
    pub rate_memory: u64,
    /// A CAN id is flagged when a bucket holds more than this multiple of its
    /// usual frame count, or less than the usual count divided by it.
    pub can_rate_factor: f64,
    /// CAN ids that usually send fewer frames per bucket are not judged.
    pub can_min_frames: f64,
    /// Drops in a bucket above mean + `drop_z` standard deviations, and at
    /// least `drop_min`, are a spike.
    pub drop_z: f64,
    pub drop_min: u64,
}

impl Default for AnomalyRule {
    fn default() -> Self {
        Self {
            signal_z: 6.0,
            signal_warmup: 500,
            signal_warmup_ns: 10_000_000_000,
            onset_z: 2.0,
            signal_memory: 100_000,
            min_std_fraction: 0.01,
            correlation_z: 6.0,
            correlation_min_std_fraction: 0.004,
            correlation_rearm_ns: 30_000_000_000,
            rate_window_ns: 1_000_000_000,
            rate_warmup: 3,
            rate_memory: 60,
            can_rate_factor: 2.0,
            can_min_frames: 50.0,
            drop_z: 6.0,
            drop_min: 20,
        }
    }
}

impl Default for Rules {
    fn default() -> Self {
        Self {
            drop_burst: Some(DropBurstRule { window_ns: 1_000_000_000, max_drops: 100 }),
            signal_limits: BTreeMap::new(),
            use_dbc_ranges: true,
            signal_hysteresis: 0.05,
            signal_rearm_ns: 1_000_000_000,
            can_timeouts: BTreeMap::new(),
            ignore_syscalls: Vec::new(),
            seq_gap_threshold: Some(1),
            kernel_loss_threshold: Some(1),
            max_alerts: 256,
            anomaly: Some(AnomalyRule::default()),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct DropBurstRule {
    pub window_ns: u64,
    pub max_drops: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct Limit {
    pub min: f64,
    pub max: f64,
}

/// The twin definition: signal decoder + rules. Cheap to clone.
#[derive(Clone, Debug, Default)]
pub struct Twin {
    pub dbc: Arc<Dbc>,
    pub rules: Arc<Rules>,
}

impl Twin {
    pub fn new(dbc: Dbc, rules: Rules) -> Self {
        Self { dbc: Arc::new(dbc), rules: Arc::new(rules) }
    }

    pub fn with_rules(&self, rules: Rules) -> Self {
        Self { dbc: self.dbc.clone(), rules: Arc::new(rules) }
    }

    /// Apply one event. Alerts are also appended to the bounded history in
    /// `state.derived.alerts`.
    pub fn apply(&self, s: &mut TwinState, e: &StoredEvent) {
        self.apply_into(s, e, &mut Vec::new());
    }

    /// [`Twin::apply`], also handing every new alert to `out`.
    pub fn apply_into(&self, s: &mut TwinState, e: &StoredEvent, out: &mut Vec<Alert>) {
        let before = out.len();
        self.apply_collect(s, e, out);
        for a in &out[before..] {
            s.derived.alerts.push_back(a.clone());
            while s.derived.alerts.len() > self.rules.max_alerts {
                s.derived.alerts.pop_front();
            }
        }
    }

    /// Apply one event and hand every alert it raises to `out` (in addition to
    /// counting it in the state). Used by counterfactual replay.
    pub fn apply_collect(&self, s: &mut TwinState, e: &StoredEvent, out: &mut Vec<Alert>) {
        let key = e.key();
        let index = s.applied;
        let ev = &e.ev;
        let now = ev.timestamp_ns;
        let before = out.len();

        if s.last_key.is_none() || e.epoch != s.epoch {
            // New epoch: kernel time and sequence ids restarted. Time-based
            // detector windows from the old epoch are meaningless now.
            s.epoch = e.epoch;
            s.seq = SeqTracker::default();
            s.can_last_seen.clear();
            s.derived.drop_windows.clear();
            s.derived.drop_burst_active.clear();
            s.derived.can_timed_out.clear();
            s.derived.reported_missing = 0;
            s.derived.reported_kernel_lost = 0;
            s.derived.rate_bucket = None;
            s.derived.can_rates.clear();
            s.derived.drop_rates.clear();
            for st in s.derived.signal_stats.values_mut() {
                st.since_ns = 0;
            }
            for c in s.derived.correlations.values_mut() {
                c.residual.since_ns = 0;
                c.excursion = None;
            }
            s.derived.signal_excursion.clear();
            s.derived.drop_runs.clear();
            s.derived.proc_episodes.clear();
            s.derived.last_marker = None;
            s.edge = EdgeCounters::default();
        }
        if !ev.is_synthetic() {
            s.seq.observe(ev.seq_id);
        }

        if let Some(rule) = &self.rules.anomaly {
            roll_rates(rule, s, e, index, out);
        }

        match ev.kind {
            kind::CAN_FRAME => self.on_can(s, e, index, out),
            kind::SKB_DROP => self.on_drop(s, e, index, out),
            kind::SYSCALL_ALERT => self.on_syscall(s, e, index, out),
            kind::AGENT_STATS => self.on_agent_stats(s, e, index, out),
            _ => s.counts.unknown += 1,
        }

        self.check_can_timeouts(s, e, index, now, out);

        s.derived.alerts_total += (out.len() - before) as u64;
        s.applied += 1;
        s.last_key = Some(key);
    }

    fn on_can(&self, s: &mut TwinState, e: &StoredEvent, index: u64, out: &mut Vec<Alert>) {
        let ev = &e.ev;
        s.counts.can_frames += 1;
        let can_key = ev.can_key();
        let frame = s.can.entry(ev.ifindex).or_default().entry(can_key).or_default();
        if frame.count > 0 && ev.timestamp_ns > frame.last_ts {
            let dt = ev.timestamp_ns - frame.last_ts;
            // EWMA with alpha = 1/8, integer only (deterministic everywhere).
            frame.period_ns = if frame.period_ns == 0 { dt } else { frame.period_ns - frame.period_ns / 8 + dt / 8 };
        }
        frame.last_ts = ev.timestamp_ns;
        frame.count += 1;
        frame.flags = ev.flags;
        frame.data.clear();
        frame.data.extend_from_slice(ev.data());
        let here = Onset { index, timestamp_ns: ev.timestamp_ns };
        s.can_last_seen.insert(can_key, here);
        // The id is alive again, so it may time out again later.
        s.derived.can_timed_out.remove(&can_key);

        if let Some(rule) = &self.rules.anomaly {
            let r =
                s.derived.can_rates.entry(can_key).or_insert_with(|| RateStats { skip: true, ..Default::default() });
            r.count += 1;
            let judged = r.stats.n >= rule.rate_warmup && r.stats.mean >= rule.can_min_frames;
            if judged && r.surge.is_none() {
                // Running ahead of the usual pace for this point of the bucket?
                let window = rule.rate_window_ns.max(1);
                let into = ev.timestamp_ns.saturating_sub(s.derived.rate_bucket.unwrap_or(0) * window);
                let pace = r.stats.mean * (into as f64 / window as f64);
                if r.count as f64 > pace * SURGE_FACTOR + surge_slack(r.stats.mean) {
                    r.surge = Some(here);
                }
            }
            if judged && !r.high && r.count as f64 > r.stats.mean * rule.can_rate_factor {
                r.high = true;
                out.push(Alert::new(
                    e.key(),
                    index,
                    AlertKind::CanRate {
                        can_key,
                        frames: r.count,
                        expected: r.stats.mean,
                        window_ns: rule.rate_window_ns,
                        high: true,
                    },
                    Some(r.surge.unwrap_or(here)),
                ));
            }
        }

        if ev.flags & (can_flags::RTR | can_flags::ERR) != 0 {
            return;
        }
        let Some(msg) = self.dbc.message(can_key) else {
            return;
        };
        if let Some(rule) = &self.rules.anomaly {
            self.judge_peers(rule, s, e, index, msg, out);
        }
        for (sig, value) in msg.decode(ev.data()) {
            let name = format!("{}.{}", msg.name, sig.name);
            if let Some(rule) = &self.rules.anomaly {
                if sig.values.is_empty() && sig.mux != crate::dbc::Mux::Selector {
                    self.judge_signal(rule, s, e, index, &name, sig, value, out);
                }
            }
            let limit = self.rules.signal_limits.get(&name).copied().or_else(|| {
                (self.rules.use_dbc_ranges && sig.has_range()).then_some(Limit { min: sig.min, max: sig.max })
            });
            if let Some(l) = limit {
                let outside = value < l.min || value > l.max;
                let margin = (l.max - l.min) * self.rules.signal_hysteresis;
                let well_inside = value >= l.min + margin && value <= l.max - margin;
                let d = &mut s.derived;
                if outside {
                    d.range_normal_since.remove(&name);
                    if d.signals_out_of_range.insert(name.clone()) {
                        let onset = d.signal_excursion.get(&name).copied().unwrap_or(here);
                        out.push(Alert::new(
                            e.key(),
                            index,
                            AlertKind::SignalOutOfRange { signal: name.clone(), value, min: l.min, max: l.max, can_key },
                            Some(onset),
                        ));
                    }
                } else if d.signals_out_of_range.contains(&name) {
                    if !well_inside {
                        d.range_normal_since.remove(&name);
                    } else {
                        let since = *d.range_normal_since.entry(name.clone()).or_insert(ev.timestamp_ns);
                        if ev.timestamp_ns - since >= self.rules.signal_rearm_ns {
                            d.signals_out_of_range.remove(&name);
                            d.range_normal_since.remove(&name);
                        }
                    }
                }
            }
            let sv = s.signals.entry(name).or_default();
            sv.value = value;
            sv.ts = ev.timestamp_ns;
            sv.can_key = can_key;
            if sv.unit != sig.unit {
                sv.unit = sig.unit.clone();
            }
            let label = sig.label(ev.data());
            if sv.label.as_deref() != label {
                sv.label = label.map(str::to_string);
            }
        }
    }

    /// Judge every signal of a group (same message, same unit, plain numeric
    /// signals with a range, at least three) against the median of the
    /// others. The residual's mean and spread are learned like a signal's.
    fn judge_peers(
        &self,
        rule: &AnomalyRule,
        s: &mut TwinState,
        e: &StoredEvent,
        index: u64,
        msg: &crate::dbc::Message,
        out: &mut Vec<Alert>,
    ) {
        let candidates: Vec<(&crate::dbc::Signal, f64)> = msg
            .decode(e.ev.data())
            .filter(|(sig, _)| sig.values.is_empty() && sig.mux == crate::dbc::Mux::None && sig.has_range())
            .collect();
        if candidates.len() < 3 {
            return;
        }
        // Group by unit; groups of fewer than three are not judged.
        let mut units: Vec<&str> = candidates.iter().map(|(sig, _)| sig.unit.as_str()).collect();
        units.sort_unstable();
        units.dedup();
        let ts = e.ev.timestamp_ns;
        let here = Onset { index, timestamp_ns: ts };
        for unit in units {
            let group: Vec<&(&crate::dbc::Signal, f64)> = candidates.iter().filter(|(sig, _)| sig.unit == unit).collect();
            if group.len() < 3 {
                continue;
            }
            for (i, (sig, value)) in group.iter().enumerate() {
                let mut others: Vec<f64> = group.iter().enumerate().filter(|(j, _)| *j != i).map(|(_, (_, v))| *v).collect();
                others.sort_by(|a, b| a.total_cmp(b));
                let m = others.len();
                let median = if m % 2 == 1 { others[m / 2] } else { (others[m / 2 - 1] + others[m / 2]) / 2.0 };
                let r = value - median;
                let name = format!("{}.{}", msg.name, sig.name);
                let c = s.derived.correlations.entry(name.clone()).or_default();
                let ss = &mut c.residual;
                if !ss.warm {
                    if ss.since_ns == 0 {
                        ss.since_ns = ts.max(1);
                    }
                    ss.warm = ss.stats.n >= rule.signal_warmup && ts.saturating_sub(ss.since_ns) >= rule.signal_warmup_ns;
                }
                let floor = (sig.max - sig.min) * rule.correlation_min_std_fraction;
                let sd = ss.stats.std().max(floor).max(1e-9);
                let z = ((r - ss.stats.mean) / sd).abs();
                if ss.warm {
                    if z > rule.onset_z {
                        c.excursion.get_or_insert(here);
                    } else if z <= rule.onset_z / 2.0 && !c.flagged {
                        c.excursion = None;
                    }
                }
                if ss.warm && z > rule.correlation_z {
                    ss.normal_since_ns = 0;
                    if !c.flagged {
                        c.flagged = true;
                        out.push(Alert::new(
                            e.key(),
                            index,
                            AlertKind::CorrelationBreak {
                                signal: name,
                                value: *value,
                                expected: median + ss.stats.mean,
                                std: sd,
                                peers: group.iter().enumerate().filter(|(j, _)| *j != i).map(|(_, (p, _))| p.name.clone()).collect(),
                                can_key: e.ev.can_key(),
                            },
                            c.excursion,
                        ));
                    }
                    // A broken relation must not become the new normal.
                    continue;
                }
                if c.flagged {
                    if z > rule.correlation_z / 2.0 {
                        ss.normal_since_ns = 0;
                        continue;
                    }
                    if ss.normal_since_ns == 0 {
                        ss.normal_since_ns = ts.max(1);
                    }
                    if ts.saturating_sub(ss.normal_since_ns) < rule.correlation_rearm_ns {
                        continue;
                    }
                    c.flagged = false;
                    ss.normal_since_ns = 0;
                }
                ss.stats.update(r, rule.signal_memory);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn judge_signal(
        &self,
        rule: &AnomalyRule,
        s: &mut TwinState,
        e: &StoredEvent,
        index: u64,
        name: &str,
        sig: &crate::dbc::Signal,
        value: f64,
        out: &mut Vec<Alert>,
    ) {
        let d = &mut s.derived;
        if !d.signal_stats.contains_key(name) {
            d.signal_stats.insert(name.to_string(), SignalStats::default());
        }
        let ss = d.signal_stats.get_mut(name).expect("inserted above");
        let ts = e.ev.timestamp_ns;
        if !ss.warm {
            if ss.since_ns == 0 {
                ss.since_ns = ts.max(1);
            }
            ss.warm = ss.stats.n >= rule.signal_warmup && ts.saturating_sub(ss.since_ns) >= rule.signal_warmup_ns;
        }
        let warm = ss.warm;
        let st = &ss.stats;
        let floor = if sig.has_range() { (sig.max - sig.min) * rule.min_std_fraction } else { 0.0 };
        let sd = st.std().max(floor).max(1e-9);
        let z = ((value - st.mean) / sd).abs();
        let flagged = d.signals_anomalous.contains(name);
        if warm {
            let here = Onset { index, timestamp_ns: ts };
            if z > rule.onset_z {
                if !d.signal_excursion.contains_key(name) {
                    d.signal_excursion.insert(name.to_string(), here);
                }
            } else if z <= rule.onset_z / 2.0 && !flagged && !d.signals_out_of_range.contains(name) {
                d.signal_excursion.remove(name);
            }
        }
        if warm && z > rule.signal_z {
            ss.normal_since_ns = 0;
            if !flagged {
                d.signals_anomalous.insert(name.to_string());
                out.push(Alert::new(
                    e.key(),
                    index,
                    AlertKind::SignalAnomaly {
                        signal: name.to_string(),
                        value,
                        mean: st.mean,
                        std: sd,
                        can_key: e.ev.can_key(),
                    },
                    d.signal_excursion.get(name).copied(),
                ));
            }
            // Anomalous samples are not learned: a fault must not become normal.
            return;
        }
        if flagged {
            if z > rule.signal_z / 2.0 {
                ss.normal_since_ns = 0;
                return;
            }
            if ss.normal_since_ns == 0 {
                ss.normal_since_ns = ts.max(1);
            }
            if ts.saturating_sub(ss.normal_since_ns) < self.rules.signal_rearm_ns {
                return;
            }
            d.signals_anomalous.remove(name);
            ss.normal_since_ns = 0;
        }
        ss.stats.update(value, rule.signal_memory);
    }

    fn on_drop(&self, s: &mut TwinState, e: &StoredEvent, index: u64, out: &mut Vec<Alert>) {
        let ev = &e.ev;
        s.counts.skb_drops += 1;
        let here = Onset { index, timestamp_ns: ev.timestamp_ns };
        let run = s.derived.drop_runs.entry(ev.ifindex).or_insert(Episode { start: here, last_ts: 0 });
        if ev.timestamp_ns.saturating_sub(run.last_ts) > DROP_RUN_GAP_NS {
            run.start = here;
        }
        run.last_ts = ev.timestamp_ns;
        let run_start = run.start;
        if let Some(rule) = &self.rules.anomaly {
            let d = &mut s.derived;
            let r = d.drop_rates.entry(ev.ifindex).or_insert_with(|| {
                // A quiet interface had zero drops in every bucket so far.
                let mut r = RateStats { skip: true, ..Default::default() };
                let elapsed = d.rate_bucket.unwrap_or(0).saturating_sub(d.rate_first_bucket + 1);
                for _ in 0..elapsed.min(rule.rate_memory) {
                    r.stats.update(0.0, rule.rate_memory);
                }
                r
            });
            r.count += 1;
            if r.stats.n >= rule.rate_warmup && !r.high && r.count as f64 > drop_limit(rule, &r.stats) {
                r.high = true;
                out.push(Alert::new(
                    e.key(),
                    index,
                    AlertKind::DropSpike {
                        ifindex: ev.ifindex,
                        drops: r.count,
                        expected: r.stats.mean,
                        window_ns: rule.rate_window_ns,
                    },
                    Some(run_start),
                ));
            }
        }
        let c = s.drops.entry(ev.ifindex).or_default();
        c.total += 1;
        *c.by_reason.entry(ev.code).or_default() += 1;
        if let Some(proto) = l3_protocol(ev) {
            *c.by_protocol.entry(proto).or_default() += 1;
        }
        c.last_ts = ev.timestamp_ns;

        if let Some(rule) = self.rules.drop_burst {
            let w = s.derived.drop_windows.entry(ev.ifindex).or_default();
            w.push_back(ev.timestamp_ns);
            while let Some(&front) = w.front() {
                if ev.timestamp_ns.saturating_sub(front) > rule.window_ns {
                    w.pop_front();
                } else {
                    break;
                }
            }
            // The window never needs more than max_drops + 1 entries.
            while w.len() > rule.max_drops as usize + 1 {
                w.pop_front();
            }
            let over = w.len() > rule.max_drops as usize;
            if over && s.derived.drop_burst_active.insert(ev.ifindex) {
                out.push(Alert::new(
                    e.key(),
                    index,
                    AlertKind::DropBurst { ifindex: ev.ifindex, drops: w.len() as u32, window_ns: rule.window_ns },
                    Some(run_start),
                ));
            } else if !over {
                s.derived.drop_burst_active.remove(&ev.ifindex);
            }
        }
    }

    fn on_syscall(&self, s: &mut TwinState, e: &StoredEvent, index: u64, out: &mut Vec<Alert>) {
        let ev = &e.ev;
        s.counts.syscall_alerts += 1;
        let (comm, uid) = alert_identity(ev);
        let p = s.processes.entry(ev.pid).or_default();
        if p.first_seen == 0 {
            p.first_seen = ev.timestamp_ns;
        }
        p.last_seen = ev.timestamp_ns;
        if p.comm != comm {
            p.comm = comm.clone();
        }
        p.uid = uid;
        *p.alerts_by_syscall.entry(ev.code).or_default() += 1;
        let here = Onset { index, timestamp_ns: ev.timestamp_ns };
        let ep = s.derived.proc_episodes.entry(ev.pid).or_insert(Episode { start: here, last_ts: 0 });
        if ev.timestamp_ns.saturating_sub(ep.last_ts) > PROC_EPISODE_GAP_NS {
            ep.start = here;
        }
        ep.last_ts = ev.timestamp_ns;
        let onset = Some(ep.start);

        if ev.flags & alert_flags::CONNECT_DENIED != 0 {
            let dest = sockaddr_to_string(ev).unwrap_or_else(|| "?".into());
            let sock = s.sockets.entry(ev.pid).or_default().entry(dest.clone()).or_default();
            sock.attempts += 1;
            sock.denied += 1;
            sock.last_ts = ev.timestamp_ns;
            out.push(Alert::new(e.key(), index, AlertKind::ConnectDenied { pid: ev.pid, comm, dest }, onset));
            return;
        }
        if self.rules.ignore_syscalls.contains(&ev.code) {
            return;
        }
        out.push(Alert::new(
            e.key(),
            index,
            AlertKind::Syscall {
                pid: ev.pid,
                comm,
                nr: ev.code,
                uid_mismatch: ev.flags & alert_flags::UID_MISMATCH != 0,
                high_priority: ev.flags & alert_flags::HIGH_PRIORITY != 0,
            },
            onset,
        ));
    }

    fn on_agent_stats(&self, s: &mut TwinState, e: &StoredEvent, index: u64, out: &mut Vec<Alert>) {
        let ev = &e.ev;
        s.counts.agent_stats += 1;
        if (ev.payload_len as usize) < agent_stats::LEN {
            return;
        }
        s.arch = ev.payload[agent_stats::ARCH];
        // Whatever was lost was lost after the previous marker.
        let here = Onset { index, timestamp_ns: ev.timestamp_ns };
        let onset = Some(s.derived.last_marker.unwrap_or(here));
        s.derived.last_marker = Some(here);
        s.edge = EdgeCounters {
            kernel_lost: ev.payload_u64(agent_stats::KERNEL_LOST),
            shed: ev.payload_u64(agent_stats::SHED),
            wal_dropped: ev.payload_u64(agent_stats::WAL_DROPPED),
        };
        if let Some(th) = self.rules.kernel_loss_threshold {
            if s.edge.kernel_lost >= s.derived.reported_kernel_lost + th.max(1) {
                out.push(Alert::new(e.key(), index, AlertKind::KernelLoss { lost: s.edge.kernel_lost }, onset));
                s.derived.reported_kernel_lost = s.edge.kernel_lost;
            }
        }
        // Gaps are judged at batch boundaries, where the agent's counters
        // account for everything it shed inside the batch.
        if let Some(th) = self.rules.seq_gap_threshold {
            let explained = s.edge.explained_gaps();
            let unexplained = s.seq.missing().saturating_sub(explained);
            if unexplained >= s.derived.reported_missing + th.max(1) {
                out.push(Alert::new(
                    e.key(),
                    index,
                    AlertKind::SequenceGap { missing: s.seq.missing(), explained },
                    onset,
                ));
                s.derived.reported_missing = unexplained;
            }
        }
    }

    fn check_can_timeouts(&self, s: &mut TwinState, e: &StoredEvent, index: u64, now: u64, out: &mut Vec<Alert>) {
        for (&can_key, &timeout) in &self.rules.can_timeouts {
            let Some(&last) = s.can_last_seen.get(&can_key) else {
                continue;
            };
            let silent = now.saturating_sub(last.timestamp_ns);
            if silent > timeout && s.derived.can_timed_out.insert(can_key) {
                out.push(Alert::new(e.key(), index, AlertKind::CanTimeout { can_key, silent_ns: silent }, Some(last)));
            }
        }
    }
}

/// Drops less than this far apart belong to one burst (its onset is the first).
const DROP_RUN_GAP_NS: u64 = 10_000_000;
/// Security events of one process less than this far apart are one episode.
const PROC_EPISODE_GAP_NS: u64 = 60_000_000_000;
/// A CAN id is surging once its count runs this far ahead of the usual pace.
const SURGE_FACTOR: f64 = 1.25;

fn surge_slack(mean: f64) -> f64 {
    (mean * 0.05).max(5.0)
}

fn drop_limit(rule: &AnomalyRule, st: &RunningStats) -> f64 {
    (rule.drop_min as f64).max(st.mean + rule.drop_z * st.std())
}

/// Close the rate bucket(s) that ended before this event: learn their counts,
/// and flag CAN ids that went quiet.
fn roll_rates(rule: &AnomalyRule, s: &mut TwinState, e: &StoredEvent, index: u64, out: &mut Vec<Alert>) {
    let b = e.ev.timestamp_ns / rule.rate_window_ns.max(1);
    let d = &mut s.derived;
    let cur = match d.rate_bucket {
        None => {
            d.rate_bucket = Some(b);
            d.rate_first_bucket = b;
            return;
        }
        Some(cur) if b <= cur => return,
        Some(cur) => cur,
    };
    // Empty buckets between the closed one and this event's bucket.
    let empty = (b - cur - 1).min(rule.rate_memory);
    let first = cur == d.rate_first_bucket;
    for (&can_key, r) in d.can_rates.iter_mut() {
        let mut low_now = false;
        if r.count as f64 <= r.stats.mean * SURGE_FACTOR + surge_slack(r.stats.mean) {
            r.surge = None;
        }
        for (i, count) in std::iter::once(r.count).chain(std::iter::repeat_n(0, empty as usize)).enumerate() {
            let judged = r.stats.n >= rule.rate_warmup && r.stats.mean >= rule.can_min_frames;
            let low = judged && (count as f64) * rule.can_rate_factor < r.stats.mean;
            let high = judged && count as f64 > r.stats.mean * rule.can_rate_factor;
            if low && !r.low {
                r.low = true;
                out.push(Alert::new(
                    e.key(),
                    index,
                    AlertKind::CanRate {
                        can_key,
                        frames: count,
                        expected: r.stats.mean,
                        window_ns: rule.rate_window_ns,
                        high: false,
                    },
                    // The silence began after the last frame of the id.
                    s.can_last_seen.get(&can_key).copied(),
                ));
            }
            low_now = low;
            let partial = i == 0 && (r.skip || first);
            if !low && !high && !partial {
                r.stats.update(count as f64, rule.rate_memory);
            }
            if !high {
                r.high = false;
            }
        }
        if !low_now {
            r.low = false;
        }
        r.count = 0;
        r.skip = false;
    }
    for r in d.drop_rates.values_mut() {
        for (i, count) in std::iter::once(r.count).chain(std::iter::repeat_n(0, empty as usize)).enumerate() {
            let over = r.stats.n >= rule.rate_warmup && count as f64 > drop_limit(rule, &r.stats);
            let partial = i == 0 && (r.skip || first);
            if !over && !partial {
                r.stats.update(count as f64, rule.rate_memory);
            }
            if !over {
                r.high = false;
            }
        }
        r.count = 0;
        r.skip = false;
    }
    d.rate_bucket = Some(b);
}

/// Comm and UID recorded by the syscall probe.
pub fn alert_identity(ev: &edge_common::TelemetryEvent) -> (String, u32) {
    let c = &ev.payload[alert_payload::COMM..alert_payload::COMM + alert_payload::COMM_LEN];
    let end = c.iter().position(|&b| b == 0).unwrap_or(c.len());
    let comm = String::from_utf8_lossy(&c[..end]).into_owned();
    let uid = u32::from_le_bytes(ev.payload[alert_payload::UID..alert_payload::UID + 4].try_into().unwrap());
    (comm, uid)
}

/// Render the `sockaddr` captured for a denied connect as "ip:port" or
/// `[ipv6]:port`.
pub fn sockaddr_to_string(ev: &edge_common::TelemetryEvent) -> Option<String> {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
    let sa = &ev.payload[alert_payload::SOCKADDR..alert_payload::SOCKADDR + alert_payload::SOCKADDR_LEN];
    let family = u16::from_le_bytes([sa[0], sa[1]]);
    let port = u16::from_be_bytes([sa[2], sa[3]]);
    match family {
        2 => Some(SocketAddrV4::new(Ipv4Addr::new(sa[4], sa[5], sa[6], sa[7]), port).to_string()),
        10 => {
            let a: [u8; 16] = sa[8..24].try_into().unwrap();
            let scope = u32::from_le_bytes(sa[24..28].try_into().unwrap());
            Some(SocketAddrV6::new(Ipv6Addr::from(a), port, 0, scope).to_string())
        }
        _ => None,
    }
}

/// L3 protocol of a dropped packet, read from the IP version nibble when the
/// probe captured the network header.
fn l3_protocol(ev: &edge_common::TelemetryEvent) -> Option<u16> {
    if ev.flags & drop_flags::L3_PAYLOAD == 0 || ev.payload_len == 0 {
        return None;
    }
    match ev.payload[0] >> 4 {
        4 => Some(0x0800),
        6 => Some(0x86DD),
        _ => Some(0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use edge_common::{kind, TelemetryEvent};

    fn connect_alert(sockaddr: &[u8]) -> TelemetryEvent {
        let mut e = TelemetryEvent::zeroed();
        e.kind = kind::SYSCALL_ALERT;
        e.flags = alert_flags::CONNECT_DENIED;
        e.payload[alert_payload::SOCKADDR..alert_payload::SOCKADDR + sockaddr.len()].copy_from_slice(sockaddr);
        e
    }

    #[test]
    fn renders_ipv4_and_ipv6_destinations() {
        let mut sin = [0u8; 16];
        sin[..2].copy_from_slice(&2u16.to_le_bytes());
        sin[2..4].copy_from_slice(&4444u16.to_be_bytes());
        sin[4..8].copy_from_slice(&[203, 0, 113, 7]);
        assert_eq!(sockaddr_to_string(&connect_alert(&sin)).as_deref(), Some("203.0.113.7:4444"));

        let mut sin6 = [0u8; 28];
        sin6[..2].copy_from_slice(&10u16.to_le_bytes());
        sin6[2..4].copy_from_slice(&443u16.to_be_bytes());
        sin6[8..24].copy_from_slice(&"2001:db8::7".parse::<std::net::Ipv6Addr>().unwrap().octets());
        assert_eq!(sockaddr_to_string(&connect_alert(&sin6)).as_deref(), Some("[2001:db8::7]:443"));

        sin6[8..24].copy_from_slice(&"::ffff:10.0.0.9".parse::<std::net::Ipv6Addr>().unwrap().octets());
        assert_eq!(sockaddr_to_string(&connect_alert(&sin6)).as_deref(), Some("[::ffff:10.0.0.9]:443"));

        assert_eq!(sockaddr_to_string(&connect_alert(&[1, 0])), None);
    }
}
