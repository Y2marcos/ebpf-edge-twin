//! Root-cause hints: given the alerts of a recording, explain one of them by
//! walking back to where its story began.
//!
//! Every alert carries the onset of its own episode (the first unusual sample
//! of a signal, the first frame of a flood, the last frame before a silence,
//! the first drop of a burst, the first security event of a process). Related
//! alerts (same signal, CAN id, interface, process or the capture pipeline; a
//! signal and its message's CAN id when their episodes began within a
//! second) whose episodes run into each other form a chain; the earliest
//! onset in the chain is the probable origin. Alerts about
//! other entities that started shortly before the origin are listed as
//! context: they may be the real cause, or a coincidence.

use crate::state::{Alert, Onset};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Explanation {
    /// The alert being explained.
    pub alert: Alert,
    /// What the alert is about (`AlertKind::entity`).
    pub entity: String,
    /// The earliest onset in the chain: where to look first.
    pub origin: Onset,
    /// The alert whose episode started at `origin`.
    pub origin_alert: Alert,
    /// Alerts about the same entity linked to this one, by onset.
    pub chain: Vec<Alert>,
    /// Alerts about other entities whose episodes began within `lookback_ns`
    /// before the origin (or between the origin and the alert), by onset.
    pub context: Vec<Alert>,
    pub lookback_ns: u64,
}

/// A signal alert and an alert about its message's CAN id are linked when
/// their episodes began this close together (a flood of spoofed frames and
/// the impossible values they carry; not an unrelated signal of the same
/// message that had been drifting for a while).
const CAN_LINK_NS: u64 = 1_000_000_000;

fn related(a: &Alert, b: &Alert) -> bool {
    if a.kind.entity() == b.kind.entity() {
        return true;
    }
    let is_signal = |x: &Alert| matches!(x.kind.tag(), "signal_out_of_range" | "signal_anomaly" | "correlation_break");
    match (a.kind.can_key(), b.kind.can_key()) {
        (Some(ka), Some(kb)) if ka == kb && is_signal(a) != is_signal(b) => {
            a.start().timestamp_ns.abs_diff(b.start().timestamp_ns) <= CAN_LINK_NS
        }
        _ => false,
    }
}

/// Explain `alerts[target]`. `alerts` is in log order (as the store keeps it).
pub fn explain(alerts: &[Alert], target: usize, lookback_ns: u64) -> Option<Explanation> {
    let t = alerts.get(target)?;
    let epoch = t.key.epoch;
    let candidates: Vec<usize> =
        (0..alerts.len()).filter(|&i| i != target && alerts[i].key.epoch == epoch && alerts[i].index <= t.index).collect();

    // Grow the chain backwards: a related alert joins when it was raised no
    // more than `lookback_ns` before the earliest onset found so far.
    let mut chain = vec![target];
    let mut origin = t.start();
    loop {
        let before = chain.len();
        for &i in &candidates {
            let a = &alerts[i];
            if chain.contains(&i) || a.key.timestamp_ns + lookback_ns < origin.timestamp_ns {
                continue;
            }
            if chain.iter().any(|&c| related(&alerts[c], a)) {
                chain.push(i);
                origin = origin.min(a.start());
            }
        }
        if chain.len() == before {
            break;
        }
    }
    chain.sort_by_key(|&i| (alerts[i].start(), alerts[i].index));
    let origin_alert = alerts[chain[0]].clone();

    let from = origin.timestamp_ns.saturating_sub(lookback_ns);
    let context: Vec<Alert> = candidates
        .iter()
        .filter(|i| !chain.contains(i))
        .map(|&i| &alerts[i])
        .filter(|a| a.start().timestamp_ns >= from && a.start().timestamp_ns <= t.key.timestamp_ns)
        .cloned()
        .collect();
    let mut context = context;
    context.sort_by_key(|a| (a.start(), a.index));
    Some(Explanation {
        alert: t.clone(),
        entity: t.kind.entity(),
        origin,
        origin_alert,
        chain: chain.into_iter().map(|i| alerts[i].clone()).collect(),
        context,
        lookback_ns,
    })
}
