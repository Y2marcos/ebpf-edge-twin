//! Plain-text descriptions of alerts, for notifications and logs (the web UI
//! renders the same wording in JavaScript).

use crate::state::{Alert, AlertKind};
use crate::syscalls::syscall_name;

fn can_name(k: u32) -> String {
    if k & 0x8000_0000 != 0 {
        format!("0x{:08X} ext", k & 0x1FFF_FFFF)
    } else {
        format!("0x{k:03X}")
    }
}

fn num(x: f64) -> String {
    if x.abs() >= 100.0 {
        format!("{x:.0}")
    } else if x.abs() >= 10.0 {
        format!("{x:.1}")
    } else {
        format!("{x:.2}")
    }
}

/// A title ("Signal anomaly") and a one-line detail for `alert`, naming
/// syscalls for the gateway's architecture (`edge_common::arch`).
pub fn describe(alert: &Alert, arch: u8) -> (String, String) {
    let sys = |nr: u32| match syscall_name(arch, nr) {
        Some(n) => format!("{n} ({nr})"),
        None => nr.to_string(),
    };
    match &alert.kind {
        AlertKind::Syscall { pid, comm, nr, uid_mismatch, high_priority } => (
            format!(
                "{} {}{}",
                if *high_priority { "High-priority syscall" } else { "Syscall" },
                sys(*nr),
                if *uid_mismatch { " (wrong UID)" } else { "" }
            ),
            format!("{comm} pid {pid}"),
        ),
        AlertKind::ConnectDenied { pid, comm, dest } => {
            ("Connect to unapproved address".into(), format!("{comm} pid {pid} -> {dest}"))
        }
        AlertKind::DropBurst { ifindex, drops, window_ns } => {
            ("Drop burst".into(), format!("if {ifindex}: {drops} drops in {} ms", window_ns / 1_000_000))
        }
        AlertKind::SignalOutOfRange { signal, value, min, max, .. } => (
            "Signal out of range".into(),
            format!("{signal} = {} (allowed {} to {})", num(*value), num(*min), num(*max)),
        ),
        AlertKind::CanTimeout { can_key, silent_ns } => {
            ("CAN id silent".into(), format!("{} silent {} ms", can_name(*can_key), silent_ns / 1_000_000))
        }
        AlertKind::SequenceGap { missing, explained } => (
            "Missing sequence ids".into(),
            format!("{} events lost after the kernel", missing.saturating_sub(*explained)),
        ),
        AlertKind::KernelLoss { lost } => ("Kernel ring buffer full".into(), format!("{lost} events could not be reserved")),
        AlertKind::SignalAnomaly { signal, value, mean, std, .. } => (
            "Signal anomaly".into(),
            format!(
                "{signal} = {}, usually {} +- {} ({:.1} sigma)",
                num(*value),
                num(*mean),
                num(*std),
                (value - mean).abs() / std
            ),
        ),
        AlertKind::CorrelationBreak { signal, value, expected, std, peers, .. } => (
            "Signals disagree".into(),
            format!(
                "{signal} = {}, its peers ({}) say {} +- {} ({:.1} sigma)",
                num(*value),
                peers.join(", "),
                num(*expected),
                num(*std),
                (value - expected).abs() / std
            ),
        ),
        AlertKind::CanRate { can_key, frames, expected, window_ns, high } => (
            if *high { "CAN id flooding" } else { "CAN id quiet" }.into(),
            format!(
                "{}: {frames} frames in {:.1} s, usually {:.0}",
                can_name(*can_key),
                *window_ns as f64 / 1e9,
                expected
            ),
        ),
        AlertKind::DropSpike { ifindex, drops, expected, window_ns } => (
            "Drop spike".into(),
            format!("if {ifindex}: {drops} drops in {:.1} s, usually {}", *window_ns as f64 / 1e9, num(*expected)),
        ),
    }
}

/// How the episode behind `alert` began, in words (the root-cause hint).
pub fn onset_text(alert: &Alert) -> String {
    match &alert.kind {
        AlertKind::SignalOutOfRange { signal, .. } | AlertKind::SignalAnomaly { signal, .. } => {
            format!("{signal} first moved away from its usual values")
        }
        AlertKind::CorrelationBreak { signal, .. } => format!("{signal} first drifted away from its peers"),
        AlertKind::CanRate { can_key, high: true, .. } => {
            format!("{} started arriving faster than usual", can_name(*can_key))
        }
        AlertKind::CanRate { can_key, .. } => format!("last frame from {} before it went quiet", can_name(*can_key)),
        AlertKind::CanTimeout { can_key, .. } => format!("last frame from {} before it went silent", can_name(*can_key)),
        AlertKind::DropBurst { ifindex, .. } | AlertKind::DropSpike { ifindex, .. } => {
            format!("first drop of the burst on if {ifindex}")
        }
        AlertKind::Syscall { pid, comm, .. } | AlertKind::ConnectDenied { pid, comm, .. } => {
            format!("first flagged event of {comm} (pid {pid}) in this episode")
        }
        AlertKind::SequenceGap { .. } | AlertKind::KernelLoss { .. } => {
            "the agent's previous stats marker: the loss happened after it".into()
        }
    }
}
